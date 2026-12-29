//! The consignment file of a name token: its form, its genesis, the output at its end and the RGB validation.
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::num::NonZeroU32;
use std::path::Path;

use bitcoin::{Network, OutPoint, Transaction, Txid};
use rgb_lib::BitcoinNetwork;
use rgb_lib::no_wallet::{ConsignmentValidation, ValidationOptions, validate_consignment_with_resolver};
use rgb_names_chain::{Source, SourceError, Tip};
use rgbstd::containers::{Consignment, UniversalFile};
use rgbstd::validation::{ResolveWitness, WitnessResolverError, WitnessStatus};
use rgbstd::vm::{WitnessOrd, WitnessPos};
use rgbstd::{ChainNet, ContractId, ExposedSeal, Genesis, OpId, Operation};
use tempfile::NamedTempFile;

use crate::Reason;

/// The bytes that name the kind of an RGB file, and the most bytes behind them.
const FILE_KIND: usize = 7;
const FILE_CONTENT: usize = 64 << 20;
/// The most bytes of a consignment: every size that an RGB file can have. A lower limit would lose names, because the
/// consignment has the whole history of the token and each seller can make it longer.
pub const MAX_CONSIGNMENT: usize = FILE_KIND + FILE_CONTENT;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenFault {
    #[error("there is no consignment")]
    None,
    #[error("the consignment has {0} bytes, and the limit is {max}", max = MAX_CONSIGNMENT)]
    TooLarge(usize),
    #[error("the consignment is no RGB file: {0}")]
    File(String),
    #[error("the RGB file is a schema and no consignment")]
    Schema,
    #[error("{0} bytes follow the consignment")]
    BytesAfter(usize),
    #[error("the consignment is for the contract {found}, and the name token is {expected}")]
    OtherContract { found: ContractId, expected: ContractId },
    #[error("the genesis has the contract ID of the name token and differs from the computed genesis")]
    OtherGenesis,
    #[error("RGB validation refuses the consignment: {0}")]
    Invalid(String),
    #[error("RGB validation accepts the consignment with a warning: {0}")]
    Warning(String),
    #[error("the source shows no confirmed transaction {0} of the consignment")]
    NotConfirmed(Txid),
    #[error(
        "the transaction {txid} of the consignment has {confirmations} of the {depth} confirmations that the root needs"
    )]
    Shallow { txid: Txid, confirmations: u64, depth: u64 },
    #[error("the consignment does not show the output that holds the token")]
    Hidden,
    #[error("the output {0} that holds the token is spent")]
    Spent(OutPoint),
    #[error("the consignment puts the token on the output {0}, and the source shows no such confirmed output")]
    NoOutput(OutPoint),
    #[error("the output {0} does not have the token: it is not in the chain, or a transaction spends it")]
    Gone(OutPoint),
    #[error("the output {output} with the token has {confirmations} of the {depth} confirmations that the root needs")]
    ShallowOutput { output: OutPoint, confirmations: u64, depth: u64 },
}

/// The chain of another network says nothing about a name of this root.
pub(crate) fn check_network(source: &dyn Source, root: ChainNet) -> Result<(), SourceError> {
    let network = BitcoinNetwork::try_from(root).map(Network::from);
    if network.is_ok_and(|network| network == source.network()) { Ok(()) } else { Err(SourceError::Network) }
}

/// A fault that follows only from what the source does not show. A server without the trust of the user proves no fault
/// in this way.
pub(crate) fn left_out(source: &dyn Source, fault: TokenFault) -> Reason {
    if source.is_trusted() { fault.into() } else { Reason::Unproven(fault) }
}

/// Writes the consignment to a file, because rgb-lib takes only a path. The file ends with the value.
fn temporary(folder: &Path, consignment: &[u8]) -> Result<NamedTempFile, Reason> {
    // the text of the error holds the path
    let no_file = |e: io::Error| Reason::NoFile(format!("no temporary file: {}", e.kind()));
    let mut file = NamedTempFile::new_in(folder).map_err(no_file)?;
    file.write_all(consignment).map_err(no_file)?;
    Ok(file)
}

/// Gives RGB validation each Bitcoin transaction of a history, if it has the confirmation depth.
pub(crate) struct Witnesses<'a, F> {
    pub source: &'a dyn Source,
    pub tip: &'a Tip,
    pub network: ChainNet,
    pub depth: u64,
    /// Gives a transaction and the height of its block.
    pub find: F,
    /// The exact reason of the first transaction that does not count. RGB validation stops there.
    pub fault: RefCell<Option<Reason>>,
}

impl<F: Fn(&Txid) -> Result<(Transaction, u64), Reason>> Witnesses<'_, F> {
    /// Runs the RGB validation of a consignment of this token.
    pub(crate) fn validate(&self, consignment: &[u8], token: ContractId) -> Result<(), Reason> {
        let file = temporary(&tempfile::env::temp_dir(), consignment)?;
        let path =
            file.path().to_str().ok_or_else(|| Reason::NoFile("the path of its file is no UTF-8 text".into()))?;
        let options = ValidationOptions {
            bitcoin_network: BitcoinNetwork::try_from(self.network).map_err(|_| SourceError::Network)?,
            offchain_txid: None,
            expected_asset_id: Some(token.to_string()),
            inspect: None,
        };
        // no safe height: this resolver alone checks the confirmation depth
        let valid = accepted(validate_consignment_with_resolver(path, self, None, None, None, &options));
        self.fault.take().map_or(valid, Err)
    }

    fn look_up(&self, txid: &Txid) -> Result<WitnessStatus, Reason> {
        let (tx, height) = (self.find)(txid)?;
        let confirmations = self.tip.height.saturating_add(1).saturating_sub(height);
        if confirmations < self.depth {
            return Err(TokenFault::Shallow { txid: *txid, confirmations, depth: self.depth }.into());
        }
        let height = u32::try_from(height).ok().and_then(NonZeroU32::new);
        // validation compares only the heights of two transactions, so the time of the tip serves for each of them
        let time = i64::try_from(self.tip.time).ok();
        let position = height.zip(time).and_then(|(height, time)| WitnessPos::bitcoin(height, time));
        let position = position.ok_or_else(|| SourceError::Form("a block without a valid height or time".into()))?;
        Ok(WitnessStatus::Resolved(tx, WitnessOrd::Mined(position)))
    }
}

impl<F: Fn(&Txid) -> Result<(Transaction, u64), Reason>> ResolveWitness for Witnesses<'_, F> {
    fn resolve_witness(&self, txid: Txid) -> Result<WitnessStatus, WitnessResolverError> {
        self.look_up(&txid).map_err(|reason| {
            self.fault.borrow_mut().get_or_insert(reason);
            WitnessResolverError::InvalidResolverData
        })
    }

    fn check_chain_net(&self, network: ChainNet) -> Result<(), WitnessResolverError> {
        check_network(self.source, network).map_err(|e| {
            self.fault.borrow_mut().get_or_insert(e.into());
            WitnessResolverError::WrongChainNet
        })
    }
}

/// Accepts a consignment only if RGB validation accepts it without a warning.
fn accepted(result: Result<ConsignmentValidation, rgb_lib::Error>) -> Result<(), Reason> {
    match result {
        Ok(valid) => match valid.warnings.first() {
            Some(warning) => Err(TokenFault::Warning(format!("{warning:?}")).into()),
            None => Ok(()),
        },
        Err(rgb_lib::Error::ConsignmentValidationFailed { details }) => Err(TokenFault::Invalid(details).into()),
        // The program has read the same bytes before, so another error is no fault of the consignment. Its text can
        // hold the path of the file.
        Err(_) => Err(Reason::NoFile("rgb-lib gives no result for the temporary file".into())),
    }
}

/// Reads the form of a consignment file.
pub(crate) fn load(bytes: &[u8]) -> Result<UniversalFile, TokenFault> {
    match bytes.len() {
        0 => return Err(TokenFault::None),
        size if size > MAX_CONSIGNMENT => return Err(TokenFault::TooLarge(size)),
        _ => {}
    }
    let mut rest = bytes;
    let file = UniversalFile::load(&mut rest).map_err(|e| TokenFault::File(e.to_string()))?;
    if rest.is_empty() { Ok(file) } else { Err(TokenFault::BytesAfter(rest.len())) }
}

/// What a consignment of the name token says about the holder. It counts only after RGB validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum History {
    Unmoved,
    /// The output of the last transfer. None if its seal is hidden, or if the last transfer is.
    Moved(Option<OutPoint>),
}

impl History {
    /// Refuses a file with another genesis. This needs no source and runs no RGB script.
    pub(crate) fn of_file(file: &UniversalFile, genesis: &Genesis) -> Result<Self, TokenFault> {
        match file {
            UniversalFile::SchemaDefinition(_) => Err(TokenFault::Schema),
            UniversalFile::Contract(contract) => Self::of(contract, genesis),
            UniversalFile::Transfer(transfer) => Self::of(transfer, genesis),
        }
    }

    fn of<const TRANSFER: bool>(consignment: &Consignment<TRANSFER>, genesis: &Genesis) -> Result<Self, TokenFault> {
        let (found, expected) = (consignment.genesis.contract_id(), genesis.contract_id());
        if found != expected {
            return Err(TokenFault::OtherContract { found, expected });
        }
        // the contract ID does not commit to every byte: a hidden seal gives the same ID
        if consignment.genesis != *genesis {
            return Err(TokenFault::OtherGenesis);
        }
        if consignment.bundles.is_empty() {
            return Ok(History::Unmoved);
        }
        // An input map can name any operation as the spender of the token, and RGB validation accepts such an entry. So
        // only a known transition spends here. A hidden one has to spend the output in the chain, which the check of
        // the output finds.
        let known = consignment.bundles.iter().flat_map(|witness| &witness.bundle.known_transitions);
        let inputs = known.flat_map(|known| &known.transition.inputs);
        let spent: BTreeSet<OpId> = inputs.map(|input| input.op).collect();
        let mut seals = consignment.bundles.iter().flat_map(|witness| {
            let transitions = witness.bundle.known_transitions.iter().filter(|known| !spent.contains(&known.opid));
            let assignments = transitions.flat_map(|known| known.transition.assignments.values());
            let seals = assignments.flat_map(|assigned| assigned.seals());
            seals.map(|seal| {
                seal.revealed().map(|seal| seal.to_output_seal_or_default(witness.witness_id()).to_outpoint())
            })
        });
        Ok(History::Moved(match (seals.next(), seals.next()) {
            (Some(only), None) => only,
            _ => None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use amplify::confinement::Confined;
    use bitcoin::ScriptBuf;
    use rgb_lib::AssetSchema;
    use rgb_lib::no_wallet::ValidationWarning;
    use rgb_names_check::{equal, refused};
    use rgb_names_testkit::{NETWORK, Owner, Registrar, SoldName, regtest_rules};
    use rgbstd::containers::FileContent;

    use super::*;
    use crate::{Refusal, check};

    const DEPTH: u8 = 2;

    /// A name whose token moved once, with the confirmation depth.
    fn moved() -> SoldName {
        let mut name = SoldName::new(Registrar::new(regtest_rules(DEPTH), 999), "alice", Owner::new(21), 1_050);
        name.move_to(Owner::new(22));
        name
    }

    #[test]
    fn a_warning_of_the_rgb_validation_refuses_the_history() {
        let (name, source) = (moved(), moved().source());
        let tip = source.tip(0).unwrap();
        let file = temporary(&tempfile::env::temp_dir(), &name.consignment().unwrap()).unwrap();
        let options = ValidationOptions {
            bitcoin_network: BitcoinNetwork::Regtest,
            offchain_txid: None,
            expected_asset_id: None,
            inspect: None,
        };
        let height = name.registrar.chain.place(&name.token.coin.txid).unwrap();
        let validate = |safe_height| {
            let find = |_: &Txid| Ok((name.token.bundles[0].tx.clone(), height.into()));
            let (network, depth, fault) = (NETWORK, DEPTH.into(), RefCell::default());
            let witnesses = Witnesses { source: &source, tip: &tip, network, depth, find, fault };
            let (path, height) = (file.path().to_str().unwrap(), NonZeroU32::new(safe_height).unwrap());
            validate_consignment_with_resolver(path, &witnesses, None, None, Some(height), &options)
        };
        // a transaction above the safe height gives a warning
        let warning = ValidationWarning::UnsafeHistory { txids: vec![name.token.coin.txid.to_string()] };
        let found = [height, height - 1].map(|safe_height| accepted(validate(safe_height)));
        let expected = [Ok(()), Err(TokenFault::Warning(format!("{warning:?}")).into())];
        let fact = format!("safe heights {height} and {}: {found:?}", height - 1);
        equal("REQ-112", "invalid-consignment-refused", found, expected, fact);
    }

    #[test]
    fn the_limit_is_the_largest_file_of_rgb() {
        let name = moved();
        let mut history = name.token.history(&name.registrar.chain);
        let mut fill = |bytes: usize| {
            let mut bundles = history.bundles.to_unconfined();
            bundles[0].tx.output[1].script_pubkey = ScriptBuf::from_bytes(vec![0; bytes]);
            history.bundles = Confined::from_checked(bundles);
            let mut file = Vec::new();
            history.save(&mut file).map(|()| file)
        };
        let rest = fill(0).unwrap().len();
        let full = fill(MAX_CONSIGNMENT - rest).unwrap();
        assert_eq!(full.len(), MAX_CONSIGNMENT);
        let read = History::of_file(&load(&full).unwrap(), &name.token.genesis);
        assert!(matches!(read, Ok(History::Moved(Some(_)))));
        assert!(fill(MAX_CONSIGNMENT - rest + 1).is_err());
    }

    #[test]
    fn a_warning_refuses_a_history_that_rgb_accepts() {
        let result = |warnings| ConsignmentValidation {
            consignment_id: String::new(),
            is_transfer: true,
            asset_id: String::new(),
            asset_schema: AssetSchema::Uda,
            safe_height: None,
            witnesses: vec![],
            warnings,
            inspection: None,
        };
        assert_eq!(accepted(Ok(result(vec![]))), Ok(()));
        let warning = ValidationWarning::UnsafeHistory { txids: vec!["a".into()] };
        let refusal = accepted(Ok(result(vec![warning])));
        refused("REQ-112", "invalid-consignment-refused", refusal, "with a warning: UnsafeHistory");
    }

    #[test]
    fn a_local_failure_is_no_refusal() {
        let folder = tempfile::tempdir().unwrap();
        assert!(temporary(folder.path(), &[1]).is_ok());
        let missing = temporary(&folder.path().join("missing"), &[1]).unwrap_err();
        assert_eq!(missing, Reason::NoFile("no temporary file: entity not found".into()));
        let failure = Reason::NoFile("rgb-lib gives no result for the temporary file".into());
        for error in [
            rgb_lib::Error::InvalidConsignment,
            rgb_lib::Error::InvalidFilePath { file_path: "a".into() },
            rgb_lib::Error::IO { details: "a".into() },
            rgb_lib::Error::Network { details: "a".into() },
            rgb_lib::Error::Internal { details: "a".into() },
        ] {
            assert_eq!(accepted(Err(error)), Err(failure.clone()));
        }
        let invalid = accepted(Err(rgb_lib::Error::ConsignmentValidationFailed { details: "a".into() })).unwrap_err();
        assert_eq!(invalid, TokenFault::Invalid("a".into()).into());
        let is_unknown = |reason: Reason| Refusal::new(check::TOKEN, reason).is_unknown();
        assert_eq!([missing, failure, invalid].map(is_unknown), [true, true, false]);
    }
}
