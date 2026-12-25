//! Check 5: the consignment of the name token and the unspent output that holds it.
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::num::NonZeroU32;
use std::path::Path;

use bitcoin::{OutPoint, Txid};
use rgb_lib::BitcoinNetwork;
use rgb_lib::no_wallet::{ConsignmentValidation, ValidationOptions, validate_consignment_with_resolver};
use rgb_names::root::{ChainNet, PaidRoot};
use rgb_names::token::name_token;
use rgb_names_chain::{OutputState, Source, SourceError, Tip, Unspent, at_one_tip};
use rgbstd::containers::{Consignment, UniversalFile};
use rgbstd::validation::{ResolveWitness, WitnessResolverError, WitnessStatus};
use rgbstd::vm::{WitnessOrd, WitnessPos};
use rgbstd::{ContractId, ExposedSeal, Genesis, OpId, Operation};
use tempfile::NamedTempFile;

use crate::name::check_network;
use crate::{Held, Reason, Refusal, check};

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
}

/// Check 5: the unspent output that holds the token of the name, whose state is `held` at the same chain tip.
///
/// The wallet of a buyer runs this check on the consignment that it receives, before it accepts the purchase.
pub fn check_token(
    source: &dyn Source,
    root: &PaidRoot,
    label: &str,
    held: &Held,
    consignment: &[u8],
    now: u64,
) -> Result<Unspent, Refusal> {
    let output = token_output(source, root, label, held, consignment, now);
    output.map_err(|reason| Refusal::new(check::TOKEN, reason).by(source))
}

fn token_output(
    source: &dyn Source,
    root: &PaidRoot,
    label: &str,
    held: &Held,
    consignment: &[u8],
    now: u64,
) -> Result<Unspent, Reason> {
    let owner = held.holder.owner.outpoint;
    let read = History::read(consignment, &name_token(root, label, owner)?.genesis)?;
    let file = temporary(&tempfile::env::temp_dir(), consignment)?;
    let path = file.path().to_str().ok_or_else(|| Reason::NoFile("the path of its file is no UTF-8 text".into()))?;

    let (_, output) = at_one_tip(source, now, |tip| {
        if tip.hash != held.reading.tip.hash {
            return Err(SourceError::OtherTip.into());
        }
        Witnesses {
            source,
            tip,
            network: root.network(),
            depth: root.numbers().confirmations,
            fault: RefCell::default(),
        }
        .validate(path, held)?;
        let outpoint = match read {
            History::Unmoved => owner,
            History::Moved(outpoint) => outpoint.ok_or(TokenFault::Hidden)?,
        };
        unspent(source, &outpoint, tip)
    })?;
    Ok(output)
}

/// Writes the consignment to a file, because rgb-lib takes only a path. The file ends with the value.
fn temporary(folder: &Path, consignment: &[u8]) -> Result<NamedTempFile, Reason> {
    // the text of the error holds the path
    let no_file = |e: io::Error| Reason::NoFile(format!("no temporary file: {}", e.kind()));
    let mut file = NamedTempFile::new_in(folder).map_err(no_file)?;
    file.write_all(consignment).map_err(no_file)?;
    Ok(file)
}

fn unspent(source: &dyn Source, outpoint: &OutPoint, tip: &Tip) -> Result<Unspent, Reason> {
    match source.output(outpoint, tip)? {
        OutputState::Unspent(output) => Ok(output),
        // the source has proven the transaction that spends it
        OutputState::Spent(Some(_)) => Err(TokenFault::Spent(*outpoint).into()),
        OutputState::Spent(None) => Err(left_out(source, TokenFault::Spent(*outpoint))),
        // the transaction ID proves it
        OutputState::NoOutput => Err(TokenFault::NoOutput(*outpoint).into()),
        OutputState::NotConfirmed => Err(left_out(source, TokenFault::NoOutput(*outpoint))),
    }
}

/// A fault that follows only from what the source does not show. A server without the trust of the user proves no fault
/// in this way.
fn left_out(source: &dyn Source, fault: TokenFault) -> Reason {
    if source.is_trusted() { fault.into() } else { Reason::Unproven(fault) }
}

/// What a consignment of the name token says about the holder. It counts only after RGB validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum History {
    Unmoved,
    /// The output of the last transfer. None if its seal is hidden, or if the last transfer is.
    Moved(Option<OutPoint>),
}

impl History {
    /// Refuses a file with another genesis. This needs no source and runs no RGB script.
    fn read(bytes: &[u8], genesis: &Genesis) -> Result<Self, TokenFault> {
        match bytes.len() {
            0 => return Err(TokenFault::None),
            size if size > MAX_CONSIGNMENT => return Err(TokenFault::TooLarge(size)),
            _ => {}
        }
        let mut rest = bytes;
        let file = UniversalFile::load(&mut rest).map_err(|e| TokenFault::File(e.to_string()))?;
        if !rest.is_empty() {
            return Err(TokenFault::BytesAfter(rest.len()));
        }
        match &file {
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
        // only a known transition spends here. A hidden one has to spend the output in the chain: `unspent` finds that.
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

/// Gives RGB validation each witness transaction from the source, with its proven place and the needed depth.
struct Witnesses<'a> {
    source: &'a dyn Source,
    tip: &'a Tip,
    network: ChainNet,
    depth: u64,
    /// The exact reason of the first witness that does not count. RGB validation stops there.
    fault: RefCell<Option<Reason>>,
}

impl Witnesses<'_> {
    fn validate(self, path: &str, held: &Held) -> Result<(), Reason> {
        let options = ValidationOptions {
            bitcoin_network: BitcoinNetwork::try_from(self.network).map_err(|_| SourceError::Network)?,
            offchain_txid: None,
            expected_asset_id: Some(ContractId::from(held.token).to_string()),
            inspect: None,
        };
        // no safe height: `look_up` alone checks the confirmation depth
        let result = validate_consignment_with_resolver(path, &self, None, None, None, &options);
        self.fault.take().map_or_else(|| accepted(result), Err)
    }

    fn look_up(&self, txid: &Txid) -> Result<WitnessStatus, Reason> {
        let not_confirmed = || left_out(self.source, TokenFault::NotConfirmed(*txid));
        let tx = self.source.transaction(txid)?.ok_or_else(not_confirmed)?;
        let place = self.source.place(txid, self.tip)?.ok_or_else(not_confirmed)?;
        let confirmations = self.tip.height.saturating_add(1).saturating_sub(place.height);
        if confirmations < self.depth {
            return Err(TokenFault::Shallow { txid: *txid, confirmations, depth: self.depth }.into());
        }
        let height = u32::try_from(place.height).ok().and_then(NonZeroU32::new);
        // validation compares only the heights of two witnesses, so the time of the tip serves for each of them
        let time = i64::try_from(self.tip.time).ok();
        let position = height.zip(time).and_then(|(height, time)| WitnessPos::bitcoin(height, time));
        let position = position.ok_or_else(|| SourceError::Form("a block without a valid height or time".into()))?;
        Ok(WitnessStatus::Resolved(tx, WitnessOrd::Mined(position)))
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

impl ResolveWitness for Witnesses<'_> {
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

#[cfg(test)]
mod tests {
    use bitcoin::{Network, ScriptBuf};
    use rgb_lib::no_wallet::ValidationWarning;
    use rgb_names_chain::Unknown;
    use rgb_names_chain::proof::ProofError;
    use rgb_names_check::{equal, holds};
    use rgbstd::containers::{FileContent, Transfer, WitnessBundle};
    use rgbstd::contract::IssuerWrapper;
    use rgbstd::{BuilderSeal, GraphSeal, Opout};
    use schemata::{NonInflatableAsset, OS_ASSET};

    use super::*;
    use crate::check_name;
    use crate::test_name::{Call, Key, NAME, NOW, TestName, root, spend};

    fn check(name: &TestName, consignment: &[u8]) -> Result<Unspent, Reason> {
        check_held(name, &check_name(&name.chain, &name.root, NAME, NOW).unwrap(), consignment)
    }

    fn check_held(name: &TestName, held: &Held, consignment: &[u8]) -> Result<Unspent, Reason> {
        name.chain.asked.lock().unwrap().clear();
        let checked = check_token(&name.chain, &name.root, NAME, held, consignment, NOW);
        checked.map_err(|refusal| {
            assert_eq!(refusal.check, check::TOKEN);
            assert_eq!(refusal.on_trust_of, name.chain.server);
            let is_unknown = matches!(refusal.reason, Reason::Unknown(_) | Reason::Unproven(_));
            assert_eq!(refusal.is_unknown(), is_unknown);
            refusal.reason
        })
    }

    fn outpoint(name: &TestName, consignment: &[u8]) -> Result<OutPoint, Reason> {
        check(name, consignment).map(|output| output.outpoint)
    }

    fn file(content: &impl FileContent) -> Vec<u8> {
        let mut file = Vec::new();
        content.save(&mut file).unwrap();
        file
    }

    /// A name whose token moved this often, each time with the confirmation depth.
    fn moved(times: usize) -> TestName {
        let mut name = TestName::new(&Key::new(2));
        for byte in 0..times {
            let tx = name.transfer(&Key::new(3 + byte as u8));
            name.chain.add(&tx);
        }
        name.chain.height += name.root.numbers().confirmations - 1;
        name
    }

    #[test]
    fn a_token_that_never_moved_is_on_the_owner_output() {
        let name = moved(0);
        let output = check(&name, &name.consignment()).unwrap();
        assert_eq!((output.outpoint, output.output.script_pubkey), (name.owner, Key::new(2).1));
        // a genesis has no transaction, so only the output is read
        assert_eq!(*name.chain.asked.lock().unwrap(), [(Call::Output, name.owner.txid)]);
        // the same genesis in a transfer file
        assert_eq!(outpoint(&name, &file(&name.history())), Ok(name.owner));
    }

    #[test]
    fn each_transaction_of_the_history_is_read_from_the_source() {
        let name = moved(3);
        let output = check(&name, &name.consignment()).unwrap();
        let found = (output.outpoint, output.output.script_pubkey);
        let fact = format!("3 moves from {} to {}, each with the depth", name.owner, name.output);
        equal("REQ-112", "moved-token-ok", found, (name.output, Key::new(5).1), fact);
        let history: BTreeSet<Txid> = name.bundles.iter().map(WitnessBundle::witness_id).collect();
        assert_eq!(history.len(), 3);
        for call in [Call::Transaction, Call::Place] {
            let asked = name.chain.asked.lock().unwrap();
            assert_eq!(
                asked.iter().filter(|(c, _)| *c == call).map(|(_, txid)| *txid).collect::<BTreeSet<_>>(),
                history
            );
        }
    }

    #[test]
    fn each_transaction_needs_the_confirmation_depth() {
        let mut name = moved(0);
        let depth = name.root.numbers().confirmations;
        let tx = name.transfer(&Key::new(3));
        let (txid, consignment) = (tx.compute_txid(), name.consignment());
        assert_eq!(outpoint(&name, &consignment), Err(TokenFault::NotConfirmed(txid).into()));
        name.chain.add(&tx);
        for confirmations in 1..depth {
            let shallow = TokenFault::Shallow { txid, confirmations, depth };
            assert_eq!(outpoint(&name, &consignment), Err(shallow.into()));
            name.chain.height += 1;
        }
        assert_eq!(outpoint(&name, &consignment), Ok(name.output));
    }

    #[test]
    fn a_shallow_transaction_after_a_deep_one_is_refused() {
        let depth = moved(0).root.numbers().confirmations;
        // the transaction IDs decide which of the two validation reads first
        let [first, last] = [true, false].map(|is_read_first| {
            let mut names = (4..20).map(|byte| {
                let mut name = moved(1);
                let tx = name.transfer(&Key::new(byte));
                name.chain.add(&tx);
                name
            });
            let mut name = names
                .find(|name| {
                    outpoint(name, &name.consignment()).ok();
                    (name.chain.asked.lock().unwrap()[0].1 == name.output.txid) == is_read_first
                })
                .expect("a history in this order");
            let shallow = outpoint(&name, &name.consignment());
            name.chain.height += depth - 1;
            let fault = TokenFault::Shallow { txid: name.output.txid, confirmations: 1, depth };
            ([shallow, outpoint(&name, &name.consignment())], [Err(fault.into()), Ok(name.output)])
        });
        let fact = format!("the second transaction, read first and read last: {:?}", [&first.0, &last.0]);
        equal("REQ-112", "shallow-transaction-refused", [first.0, last.0], [first.1, last.1], fact);
    }

    #[test]
    fn a_failure_of_the_source_is_no_refusal() {
        let mut name = moved(1);
        let held = check_name(&name.chain, &name.root, NAME, NOW).unwrap();
        let error = SourceError::Proof(ProofError::Height);
        for call in [Call::Tip, Call::Transaction, Call::Place, Call::Output] {
            name.chain.fault = Some((call, error.clone()));
            let refusal = check_token(&name.chain, &name.root, NAME, &held, &name.consignment(), NOW).unwrap_err();
            assert_eq!(refusal, Refusal::new(check::TOKEN, Unknown::Source(error.clone())), "{call:?}");
            assert!(refusal.is_unknown());
        }
        name.chain.fault = None;
        assert!(check_token(&name.chain, &name.root, NAME, &held, &name.consignment(), NOW).is_ok());
        // the state of the name is from another chain tip
        name.chain.height += 1;
        let refusal = check_token(&name.chain, &name.root, NAME, &held, &name.consignment(), NOW).unwrap_err();
        assert_eq!(refusal.reason, Unknown::Source(SourceError::OtherTip).into());
    }

    #[test]
    fn a_source_of_another_network_is_no_refusal() {
        let mut name = moved(1);
        let held = check_name(&name.chain, &name.root, NAME, NOW).unwrap();
        let mut token = |network| {
            name.chain.network = Some(network);
            check_token(&name.chain, &name.root, NAME, &held, &name.consignment(), NOW).map(|output| output.outpoint)
        };
        let other = Refusal::new(check::TOKEN, Unknown::Source(SourceError::Network));
        assert!(other.is_unknown());
        assert_eq!(token(Network::Signet), Err(other));
        assert_eq!(token(Network::Regtest), Ok(name.output));
    }

    #[test]
    fn what_a_server_leaves_out_is_no_refusal() {
        let mut name = moved(1);
        let (consignment, holder) = (name.consignment(), name.output);
        let unproven = |fault| Err(Reason::Unproven(fault));
        let server = || Some("server:50002".to_owned());
        let (transaction, missing) = (Some(holder.txid), TokenFault::NotConfirmed(holder.txid));
        for (server, hidden, expected) in [
            (None, None, Ok(holder)),
            (server(), None, Ok(holder)),
            (None, transaction, Err(missing.clone().into())),
            (server(), transaction, unproven(missing)),
        ] {
            (name.chain.server, name.chain.hidden) = (server, hidden);
            assert_eq!(outpoint(&name, &consignment), expected);
        }

        // the consignment of a token that never moved has no transaction, so only the output shows the gap
        let mut name = moved(0);
        let (genesis, owner) = (name.consignment(), name.owner);
        let held = check_name(&name.chain, &name.root, NAME, NOW).unwrap();
        for (server, hidden, expected) in [
            (None, None, Ok(owner)),
            (server(), None, Ok(owner)),
            (None, Some(owner.txid), Err(TokenFault::NoOutput(owner).into())),
            (server(), Some(owner.txid), unproven(TokenFault::NoOutput(owner))),
        ] {
            (name.chain.server, name.chain.hidden) = (server, hidden);
            assert_eq!(check_held(&name, &held, &genesis).map(|output| output.outpoint), expected);
        }
        name.chain.hidden = None;
        // the server proves the transaction that spends the output
        name.chain.add(&spend(owner, vec![]));
        assert_eq!(outpoint(&name, &genesis), Err(TokenFault::Spent(owner).into()));
    }

    #[test]
    fn a_spent_output_does_not_hold_the_name() {
        let mut name = moved(1);
        let (old, old_output) = (name.consignment(), name.output);
        assert_eq!(outpoint(&name, &old), Ok(old_output));
        // a transfer that the old consignment does not show
        let tx = name.transfer(&Key::new(4));
        name.chain.add(&tx);
        name.chain.height += 1;
        assert_eq!(outpoint(&name, &old), Err(TokenFault::Spent(old_output).into()));
        assert_eq!(outpoint(&name, &name.consignment()), Ok(name.output));
        // a payment that destroys the token
        name.chain.add(&spend(name.output, vec![]));
        assert_eq!(outpoint(&name, &name.consignment()), Err(TokenFault::Spent(name.output).into()));
    }

    /// A name that the seller moved to the key 3 with more entries in the input map.
    fn sold_with(more: impl Fn(OpId) -> Vec<(Opout, OpId)>) -> TestName {
        let mut name = moved(0);
        let tx = name.transfer_with(GraphSeal::with_blinded_vout(1u32, 0).into(), &Key::new(3), more);
        name.chain.add(&tx);
        name.chain.height += 1;
        name
    }

    #[test]
    fn an_input_map_of_a_seller_does_not_spend_the_token_of_the_buyer() {
        let unknown = OpId::from([7; 32]);
        let mut name = sold_with(|opid| vec![(Opout::new(opid, OS_ASSET, 0), unknown)]);
        let entries: Vec<_> = name.bundles[0].bundle.input_map.values().copied().collect();
        assert!(entries.len() == 2 && entries.contains(&unknown), "{entries:?}");
        assert_eq!(outpoint(&name, &name.consignment()), Ok(name.output));
        let next = name.transfer(&Key::new(4));
        name.chain.add(&next);
        name.chain.height += 1;
        assert_eq!(outpoint(&name, &name.consignment()), Ok(name.output));
        // a transition that the consignment hides spends the output in the chain
        name.chain.add(&spend(name.output, vec![]));
        assert_eq!(outpoint(&name, &name.consignment()), Err(TokenFault::Spent(name.output).into()));
    }

    #[test]
    fn a_seller_cannot_make_the_consignment_too_large() {
        // an input map has at most 65,535 entries, and one of them is the transfer
        let entry = |n: u32| {
            let mut id = [9; 32];
            id[..4].copy_from_slice(&n.to_le_bytes());
            (Opout::new(OpId::from(id), OS_ASSET, 0), OpId::from([8; 32]))
        };
        let mut name = sold_with(|_| (0..65_534).map(entry).collect());
        assert!(name.consignment().len() > 65_534 * 64);
        assert_eq!(outpoint(&name, &name.consignment()), Ok(name.output));
        let next = name.transfer(&Key::new(4));
        name.chain.add(&next);
        name.chain.height += 1;
        assert_eq!(outpoint(&name, &name.consignment()), Ok(name.output));
    }

    #[test]
    fn the_limit_is_the_largest_file_of_rgb() {
        let name = moved(1);
        let mut history = name.history();
        let mut fill = |bytes: usize| {
            let mut bundles = history.bundles.to_unconfined();
            bundles[0].tx.output[1].script_pubkey = ScriptBuf::from_bytes(vec![0; bytes]);
            history.bundles = amplify::confinement::Confined::from_checked(bundles);
            let mut file = Vec::new();
            history.save(&mut file).map(|()| file)
        };
        let rest = fill(0).unwrap().len();
        let full = fill(MAX_CONSIGNMENT - rest).unwrap();
        assert_eq!(full.len(), MAX_CONSIGNMENT);
        assert!(matches!(History::read(&full, &name.contract.genesis), Ok(History::Moved(Some(_)))));
        assert!(fill(MAX_CONSIGNMENT - rest + 1).is_err());
    }

    #[test]
    fn a_warning_of_the_rgb_validation_refuses_the_consignment() {
        let name = moved(1);
        let tip = name.chain.tip(NOW).unwrap();
        let file = temporary(&tempfile::env::temp_dir(), &name.consignment()).unwrap();
        let options = ValidationOptions {
            bitcoin_network: BitcoinNetwork::Regtest,
            offchain_txid: None,
            expected_asset_id: None,
            inspect: None,
        };
        let validate = |safe_height| {
            let (network, depth) = (name.root.network(), name.root.numbers().confirmations);
            let source = Witnesses { source: &name.chain, tip: &tip, network, depth, fault: RefCell::default() };
            let path = file.path().to_str().unwrap();
            let height = NonZeroU32::new(safe_height).unwrap();
            validate_consignment_with_resolver(path, &source, None, None, Some(height), &options)
        };
        let height = u32::try_from(name.chain.place(&name.output.txid, &tip).unwrap().unwrap().height).unwrap();
        // a transaction above the safe height gives a warning
        let warning = ValidationWarning::UnsafeHistory { txids: vec![name.output.txid.to_string()] };
        let found = [height, height - 1].map(|safe_height| accepted(validate(safe_height)));
        let expected = [Ok(()), Err(TokenFault::Warning(format!("{warning:?}")).into())];
        let fact = format!("safe heights {height} and {}: {found:?}", height - 1);
        equal("REQ-112", "invalid-consignment-refused", found, expected, fact);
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

    fn reveal(transfer: &mut Transfer, seal: BuilderSeal<GraphSeal>) {
        let known = &mut transfer.bundles[0].bundle.known_transitions[0];
        known.transition.assignments.values_mut().flat_map(|assigned| assigned.seals_mut()).for_each(|old| *old = seal);
    }

    #[test]
    fn a_hidden_output_is_refused_until_the_consignment_shows_it() {
        let mut name = moved(0);
        let buyer = Key::new(4);
        let coin = spend(name.output, vec![]);
        let blind = |outpoint: OutPoint| GraphSeal::with_blinding(outpoint.txid, outpoint.vout, 7);
        // the output of the buyer is any confirmed one: here the change of another payment
        let other = TestName::new(&buyer);
        let payment = other.chain.blocks.values().last().unwrap()[0].clone();
        assert_ne!(payment.compute_txid(), coin.compute_txid());
        let mine = OutPoint::new(payment.compute_txid(), 1);
        let seal = blind(mine);
        let tx = name.transfer_to(BuilderSeal::Concealed(seal.to_secret_seal()), &buyer);
        name.chain.add(&tx);
        name.chain.add(&payment);
        assert_eq!(outpoint(&name, &name.consignment()), Err(TokenFault::Hidden.into()));

        let mut shown = name.history();
        reveal(&mut shown, BuilderSeal::Revealed(seal));
        assert_eq!(outpoint(&name, &file(&shown)), Ok(mine));
        // another output does not fit the hidden seal
        reveal(&mut shown, BuilderSeal::Revealed(blind(name.owner)));
        let refused = outpoint(&name, &file(&shown)).unwrap_err();
        assert!(matches!(&refused, Reason::Token(TokenFault::Invalid(_))), "{refused}");

        let mut name = moved(0);
        let tx = name.transfer_to(BuilderSeal::Revealed(seal), &buyer);
        name.chain.add(&tx);
        name.chain.height += 1;
        assert_eq!(outpoint(&name, &name.consignment()), Err(TokenFault::NoOutput(mine).into()));
    }

    #[test]
    fn two_open_outputs_give_no_holder() {
        let name = moved(1);
        let mut shown = name.history();
        let holder = |shown: &Transfer| match History::of(shown, &name.contract.genesis) {
            Ok(History::Moved(holder)) => holder,
            _ => panic!("a token that moved"),
        };
        assert_eq!(holder(&shown), Some(name.output));
        shown.bundles.push(shown.bundles.last().unwrap().clone()).unwrap();
        assert_eq!(holder(&shown), None);
        assert!(outpoint(&name, &file(&shown)).is_err());
    }

    #[test]
    fn another_genesis_is_refused() {
        let name = moved(0);
        let expected = name.contract_id();
        let refused = |consignment: &[u8]| match outpoint(&name, consignment) {
            Err(Reason::Token(fault)) => fault,
            other => panic!("{other:?}"),
        };
        let other_label = name_token(&name.root, "alice2", name.owner).unwrap().into_consignment();
        let found = other_label.genesis.contract_id();
        assert_eq!(refused(&file(&other_label)), TokenFault::OtherContract { found, expected });
        // a contract of another schema
        let (other_root, root_file) = root(9);
        let found = ContractId::from(other_root.contract_id());
        assert_eq!(refused(&root_file), TokenFault::OtherContract { found, expected });
        let schema = NonInflatableAsset::schema_definition();
        assert_eq!(refused(&file(&schema)), TokenFault::Schema);
        // the hidden seal keeps the contract ID
        let mut hidden = name.contract.clone();
        let seals = hidden.genesis.assignments.values_mut().flat_map(|assigned| assigned.seals_mut());
        seals.for_each(|seal| *seal = BuilderSeal::Concealed(seal.to_secret_seal()));
        assert_eq!(hidden.genesis.contract_id(), expected);
        assert_eq!(refused(&file(&hidden)), TokenFault::OtherGenesis);
    }

    #[test]
    fn a_hostile_file_gives_an_error_and_no_panic() {
        let name = moved(2);
        let good = name.consignment();
        assert_eq!(outpoint(&name, &good), Ok(name.output));
        let genesis = &name.contract.genesis;
        let read = |bytes: &[u8]| History::read(bytes, genesis);
        assert_eq!(read(&good), Ok(History::Moved(Some(name.output))));

        assert_eq!(read(&[]), Err(TokenFault::None));
        for size in 1..good.len() {
            assert!(matches!(read(&good[..size]), Err(TokenFault::File(_))), "{size} bytes");
        }
        assert_eq!(read(&[&good[..], &[0]].concat()), Err(TokenFault::BytesAfter(1)));
        assert_eq!(read(&vec![0; MAX_CONSIGNMENT + 1]), Err(TokenFault::TooLarge(MAX_CONSIGNMENT + 1)));
        // a file that promises more of everything
        for magic in [&good[..7], &b"RGB\0CON"[..], b"RGB\0SD2"] {
            for byte in [0, 1, 0x7f, 0xff] {
                let mut full = vec![byte; 4 << 20];
                full[..magic.len()].copy_from_slice(magic);
                assert!(read(&full).is_err(), "{magic:?} {byte}");
            }
        }

        // every bit of the file counts
        let mut random = 1u64;
        for _ in 0..200 {
            // a xorshift generator, so that a failure repeats
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let mut bad = good.clone();
            let byte = random as usize % good.len();
            bad[byte] ^= 1 << (random >> 61);
            let refused = outpoint(&name, &bad);
            assert!(matches!(refused, Err(Reason::Token(_))), "byte {byte}: {refused:?}");
        }
    }

    #[test]
    fn a_broken_history_is_refused() {
        let name = moved(3);
        let changed = |change: &dyn Fn(&mut Vec<WitnessBundle>)| {
            let mut history = name.history();
            let mut bundles = history.bundles.to_unconfined();
            change(&mut bundles);
            history.bundles = amplify::confinement::Confined::from_checked(bundles);
            outpoint(&name, &file(&history))
        };
        assert_eq!(changed(&|_| {}), Ok(name.output));
        assert_eq!(
            changed(&|bundles| drop(bundles.pop())),
            Err(TokenFault::Spent(OutPoint::new(name.bundles[1].witness_id(), 1)).into())
        );
        let refused = |reason: &str, change: &dyn Fn(&mut Vec<WitnessBundle>)| {
            let refused = changed(change).unwrap_err();
            let is_invalid = matches!(&refused, Reason::Token(TokenFault::Invalid(e)) if e.contains(reason));
            holds(
                "REQ-112",
                "invalid-consignment-refused",
                is_invalid,
                format!("a changed history of 3 moves: {refused}"),
            );
        };
        refused("references previous state", &|bundles| drop(bundles.remove(0)));
        refused("references previous state", &|bundles| drop(bundles.remove(1)));
        refused("references previous state", &|bundles| bundles.swap(0, 2));
        refused("doesn't close seal with the witness", &|bundles| bundles[1].tx = bundles[0].tx.clone());
    }

    #[test]
    fn a_history_of_thousands_of_transfers_ends_at_the_first_missing_transaction() {
        let mut name = moved(1);
        for _ in 0..2_000 {
            name.transfer(&Key::new(3));
        }
        let consignment = name.consignment();
        assert!(consignment.len() < MAX_CONSIGNMENT);
        let Err(Reason::Token(TokenFault::NotConfirmed(missing))) = outpoint(&name, &consignment) else {
            panic!("no missing transaction");
        };
        assert!(name.bundles[1..].iter().any(|witness| witness.witness_id() == missing));
        // the source is asked for the confirmed transaction and for one more
        let asked = name.chain.asked.lock().unwrap().iter().map(|(_, txid)| *txid).collect::<BTreeSet<_>>();
        assert!(asked.len() <= 2 && asked.contains(&missing), "{asked:?}");
    }
}
