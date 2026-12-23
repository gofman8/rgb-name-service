//! Check 5: the consignment of the name token and the unspent output that holds it.
use std::cell::RefCell;
use std::io::Write;
use std::num::NonZeroU32;

use bitcoin::{OutPoint, Transaction, Txid};
use rgb_lib::BitcoinNetwork;
use rgb_lib::no_wallet::{ValidationOptions, validate_consignment_with_resolver};
use rgb_names::root::{ChainNet, PaidRoot};
use rgb_names::token::name_token;
use rgb_names_chain::{Source, SourceError, Tip, Unspent, at_one_tip};
use rgbstd::containers::{Consignment, UniversalFile};
use rgbstd::validation::{ResolveWitness, WitnessResolverError, WitnessStatus};
use rgbstd::vm::{WitnessOrd, WitnessPos};
use rgbstd::{ContractId, ExposedSeal, Genesis, Operation};

use crate::{Held, Reason, Refusal, check};

/// The most bytes of a consignment, which has the whole history of the token.
pub const MAX_CONSIGNMENT: usize = 4 << 20;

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
pub fn check_token(
    source: &dyn Source,
    root: &PaidRoot,
    label: &str,
    held: &Held,
    consignment: &[u8],
    now: u64,
) -> Result<Unspent, Refusal> {
    token_output(source, root, label, held, consignment, now).map_err(|reason| Refusal::new(check::TOKEN, reason))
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
    let no_file = |e: std::io::Error| Reason::NoFile(e.to_string());
    let mut file = tempfile::NamedTempFile::new().map_err(no_file)?;
    file.write_all(consignment).map_err(no_file)?;
    let path = file.path().to_str().ok_or_else(|| Reason::NoFile("its path is no UTF-8 text".into()))?;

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

fn unspent(source: &dyn Source, outpoint: &OutPoint, tip: &Tip) -> Result<Unspent, Reason> {
    if let Some(output) = source.unspent_output(outpoint, tip)? {
        return Ok(output);
    }
    let has_output = |tx: Transaction| usize::try_from(outpoint.vout).is_ok_and(|vout| vout < tx.output.len());
    if source.transaction(&outpoint.txid)?.is_some_and(has_output) && source.place(&outpoint.txid, tip)?.is_some() {
        return Err(TokenFault::Spent(*outpoint).into());
    }
    Err(TokenFault::NoOutput(*outpoint).into())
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
        let last = consignment.terminal_ops();
        let mut seals = consignment.bundles.iter().flat_map(|witness| {
            let transitions = witness.bundle.known_transitions.iter().filter(|known| last.contains(&known.opid));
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
        let invalid = |e: rgb_lib::Error| TokenFault::Invalid(e.to_string());
        let options = ValidationOptions {
            bitcoin_network: BitcoinNetwork::try_from(self.network).map_err(invalid)?,
            offchain_txid: None,
            expected_asset_id: Some(ContractId::from(held.token).to_string()),
            inspect: None,
        };
        let safe_height = (self.tip.height.saturating_add(1)).saturating_sub(self.depth);
        let safe_height = u32::try_from(safe_height).ok().and_then(NonZeroU32::new);
        let result = validate_consignment_with_resolver(path, &self, None, None, safe_height, &options);
        if let Some(fault) = self.fault.take() {
            return Err(fault);
        }
        match result.map_err(invalid)?.warnings.first() {
            Some(warning) => Err(TokenFault::Warning(format!("{warning:?}")).into()),
            None => Ok(()),
        }
    }

    fn look_up(&self, txid: &Txid) -> Result<WitnessStatus, Reason> {
        let tx = self.source.transaction(txid)?.ok_or(TokenFault::NotConfirmed(*txid))?;
        let place = self.source.place(txid, self.tip)?.ok_or(TokenFault::NotConfirmed(*txid))?;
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

impl ResolveWitness for Witnesses<'_> {
    fn resolve_witness(&self, txid: Txid) -> Result<WitnessStatus, WitnessResolverError> {
        self.look_up(&txid).map_err(|reason| {
            self.fault.borrow_mut().get_or_insert(reason);
            WitnessResolverError::InvalidResolverData
        })
    }

    fn check_chain_net(&self, network: ChainNet) -> Result<(), WitnessResolverError> {
        if network == self.network { Ok(()) } else { Err(WitnessResolverError::WrongChainNet) }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use rgb_names_chain::Unknown;
    use rgb_names_chain::proof::ProofError;
    use rgbstd::containers::{FileContent, Transfer, WitnessBundle};
    use rgbstd::contract::IssuerWrapper;
    use rgbstd::{BuilderSeal, GraphSeal};
    use schemata::NonInflatableAsset;

    use super::*;
    use crate::check_name;
    use crate::test_name::{Call, Key, NAME, NOW, TestName, root, spend};

    fn check(name: &TestName, consignment: &[u8]) -> Result<Unspent, Reason> {
        let held = check_name(&name.chain, &name.root, NAME, NOW).unwrap();
        name.chain.asked.lock().unwrap().clear();
        let checked = check_token(&name.chain, &name.root, NAME, &held, consignment, NOW);
        checked.map_err(|refusal| {
            assert_eq!(refusal.check, check::TOKEN);
            assert_eq!(refusal.is_unknown(), matches!(refusal.reason, Reason::Unknown(_)));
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
        assert_eq!(*name.chain.asked.lock().unwrap(), [(Call::Unspent, name.owner.txid)]);
        // the same genesis in a transfer file
        assert_eq!(outpoint(&name, &file(&name.history())), Ok(name.owner));
    }

    #[test]
    fn each_transaction_of_the_history_is_read_from_the_source() {
        let name = moved(3);
        let output = check(&name, &name.consignment()).unwrap();
        assert_eq!((output.outpoint, output.output.script_pubkey), (name.output, Key::new(5).1));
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
    fn a_failure_of_the_source_is_no_refusal() {
        let mut name = moved(1);
        let held = check_name(&name.chain, &name.root, NAME, NOW).unwrap();
        let error = SourceError::Proof(ProofError::Height);
        for call in [Call::Tip, Call::Transaction, Call::Place, Call::Unspent] {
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
        // a file of the largest size that promises more of everything
        for magic in [&good[..7], &b"RGB\0CON"[..], b"RGB\0SD2"] {
            for byte in [0, 1, 0x7f, 0xff] {
                let mut full = vec![byte; MAX_CONSIGNMENT];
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
            assert!(matches!(&refused, Reason::Token(TokenFault::Invalid(e)) if e.contains(reason)), "{refused}");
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
