//! Files that a stranger makes: parts of a transaction left out or hidden, and random operations with faults.
use std::collections::{BTreeMap, BTreeSet};

use amplify::confinement::{Confined, NonEmptyOrdMap};
use amplify::{ByteArray, Wrapper};
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use rgb_names::audit_log::schema::{APPEND, APPEND_RIGHT, AUDIT_LOG, ENTRY, LINK, LINK_RIGHT, MOVE, NAME, NEXT_LOG};
use rgb_names::audit_log::{Line, Log, file};
use rgbstd::containers::{Transfer, WitnessBundle};
use rgbstd::contract::{FilteredContractState, UnfilteredContractState};
use rgbstd::opret::OpretProof;
use rgbstd::rgbcore::commit_verify::mpc::{self, MPC_MINIMAL_DEPTH};
use rgbstd::rgbcore::commit_verify::{CommitId, Conceal, TryCommitVerify};
use rgbstd::rgbcore::seals::txout::TxPtr;
use rgbstd::validation::{DbcProof, ValidationConfig, Validator};
use rgbstd::{
    Anchor, Assign, AssignmentType, Assignments, ContractId, GlobalState, GlobalStateType, GraphSeal, KnownTransition,
    OpId, Operation, Opout, Transition, TransitionBundle, TransitionType, TypedAssigns, VoidState,
};

use crate::dice::Dice;
use crate::registrar::{OwnLog, outpoint};
use crate::{NETWORK, RULE_SET, entry, hash};

/// The places of the transactions that the validator of the RGB libraries accepts, if each refused one is left out.
pub fn accepted_by_rgb(file: &Transfer) -> Vec<usize> {
    let (mut bundles, mut places) = (file.bundles.to_vec(), (0..file.bundles.len()).collect::<Vec<_>>());
    let config = ValidationConfig { chain_net: file.genesis.chain_net, ..Default::default() };
    let context = (AUDIT_LOG.schema(), file.genesis.contract_id());
    'refused: loop {
        let file = file::assemble(&file.genesis, bundles.clone()).expect("no more than before");
        let start =
            Validator::<FilteredContractState<UnfilteredContractState>, _>::start(&file, &AUDIT_LOG, context, &config);
        let mut validator = start.expect("the genesis of a log");
        for at in 0..=bundles.len() {
            match validator.next_bundle() {
                Ok((_, None)) => break 'refused,
                Ok((next, Some(_))) => validator = next,
                Err(_) => {
                    places.remove(at);
                    bundles.remove(at);
                    continue 'refused;
                }
            }
        }
    }
    places
}

/// The operation or the genesis has only this content as the state of this type.
pub fn put_state(globals: &mut GlobalState, ty: GlobalStateType, length: usize, content: &[u8]) {
    let value = [&content.len().to_le_bytes()[..length], content].concat();
    let _ = globals.remove(&ty);
    globals.add_state(ty, Confined::try_from(value).expect("a short value").into()).expect("room for a state");
}

/// The transaction shows only its operations of this type. None: it has none.
pub fn showing(witness: &WitnessBundle, ty: TransitionType) -> Option<WitnessBundle> {
    let mut witness = witness.clone();
    let mut known = witness.bundle.known_transitions.to_vec();
    known.retain(|known| known.transition.transition_type == ty);
    witness.bundle.known_transitions = Confined::try_from(known).ok()?;
    Some(witness)
}

/// The operations show only the hash of the output of this right. Their IDs stay.
pub fn hiding(witness: &WitnessBundle, ty: AssignmentType) -> WitnessBundle {
    let mut witness = witness.clone();
    let mut known = witness.bundle.known_transitions.to_vec();
    for right in known.iter_mut().filter_map(|known| known.transition.assignments.get_mut(&ty)) {
        *right = right.conceal();
    }
    witness.bundle.known_transitions = Confined::try_from(known).expect("as many as before");
    witness
}

/// A right that somebody has seen, and its output.
type Right = (Opout, OutPoint);

/// The transaction of an operation that has none yet.
const NO_TX: [u8; 32] = [0xee; 32];
/// A forger makes each fault once in so many times.
const FAULTS: u32 = 12;

/// Makes random files for one log, with every fault that an operation, a commitment or a transaction can have.
pub struct Forger {
    pub dice: Dice,
    contract: ContractId,
    log: OwnLog,
    rights: Vec<Right>,
    count: u64,
}

impl Forger {
    pub fn new(log: OwnLog, seed: u64) -> Self {
        Forger { dice: Dice(seed), contract: log.id(), log, rights: vec![], count: 0 }
    }

    fn fault(&mut self) -> bool {
        self.dice.one_in(FAULTS)
    }

    fn coin(&mut self) -> OutPoint {
        self.count += 1;
        OutPoint::new(Txid::from_byte_array(hash(self.count << 20)), self.dice.below(3))
    }

    /// The newest right of this type, or an old one, or one that nobody has made.
    fn right(&mut self, ty: AssignmentType) -> Right {
        let all: Vec<_> = self.rights.iter().filter(|(right, _)| right.ty == ty).copied().collect();
        if self.fault() || all.is_empty() {
            return (Opout::new(OpId::from_byte_array(hash(self.count)), ty, 0), self.coin());
        }
        let mut right = if self.fault() { self.dice.pick(&all) } else { all[all.len() - 1] };
        if self.fault() {
            right.0.no = 1;
        }
        right
    }

    fn globals(&mut self, ty: TransitionType) -> GlobalState {
        let with_length = |entry: Vec<u8>| [&(entry.len() as u16).to_le_bytes()[..], &entry].concat();
        let mut values: Vec<(GlobalStateType, Vec<u8>)> = vec![];
        if ty == APPEND && !self.fault() {
            for _ in 0..1 + self.dice.below(2) {
                let entry = entry(&[Line::Key(hash(self.dice.below(9).into()))]);
                values.push((ENTRY, if self.fault() { entry } else { with_length(entry) }));
            }
        }
        if ty == LINK && !self.fault() {
            values.push((NEXT_LOG, hash(7).to_vec()));
        }
        if self.fault() {
            let ty = self.dice.pick(&[ENTRY, NEXT_LOG, NAME, GlobalStateType::with(7)]);
            values.push((ty, with_length(vec![1, 2, 3])));
        }
        let mut globals = GlobalState::default();
        for (ty, value) in values {
            globals.add_state(ty, Confined::try_from(value).expect("a short value").into()).expect("few values");
        }
        globals
    }

    fn assignments(&mut self, ty: TransitionType) -> Assignments<GraphSeal> {
        let mut rights = match ty {
            APPEND => vec![APPEND_RIGHT],
            MOVE => vec![LINK_RIGHT],
            _ => vec![],
        };
        if self.fault() {
            rights.pop();
        }
        if self.fault() {
            rights.push(self.dice.pick(&[APPEND_RIGHT, LINK_RIGHT]));
        }
        let mut made: BTreeMap<AssignmentType, Vec<Assign<VoidState, GraphSeal>>> = BTreeMap::new();
        for ty in rights {
            let (blinding, coin) = (self.dice.wide(), self.coin());
            let seal = match self.dice.below(6) {
                0 => GraphSeal::with_blinding(TxPtr::Txid(coin.txid), coin.vout, blinding),
                1 => GraphSeal::with_blinded_vout(self.dice.below(4), blinding),
                _ => GraphSeal::with_blinded_vout(1u32, blinding),
            };
            made.entry(ty).or_default().push(Assign::revealed(seal, VoidState::default()));
        }
        let hidden = self.fault();
        let made = made.into_iter().map(|(ty, all)| {
            let all = Confined::<Vec<_>, 1, 65_535>::try_from(all).expect("one or more");
            let all = TypedAssigns::Declarative(all.into());
            (ty, if hidden { all.conceal() } else { all })
        });
        Assignments::from_inner(Confined::try_from(made.collect::<BTreeMap<_, _>>()).expect("two types"))
    }

    fn operation(&mut self) -> (Transition, Vec<Right>) {
        let ty = self.dice.pick(&[APPEND, APPEND, APPEND, APPEND, LINK, MOVE, MOVE]);
        let mut spent = vec![self.right(if ty == APPEND { APPEND_RIGHT } else { LINK_RIGHT })];
        if ty == LINK && self.dice.one_in(2) || self.fault() {
            spent.push(self.right(APPEND_RIGHT));
        }
        let (globals, assignments) = (self.globals(ty), self.assignments(ty));
        let inputs: BTreeSet<_> = spent.iter().map(|right| right.0).collect();
        let other_type = self.dice.pick(&[APPEND, LINK, MOVE, TransitionType::with(6003)]);
        let operation = Transition {
            ffv: Default::default(),
            contract_id: if self.fault() { ContractId::from_byte_array(hash(3)) } else { self.contract },
            nonce: self.dice.below(100).into(),
            transition_type: if self.fault() { other_type } else { ty },
            metadata: Default::default(),
            globals,
            inputs: Confined::try_from(inputs).expect("one or more").into(),
            assignments,
            signature: None,
        };
        (operation, spent)
    }

    /// The operations of one transaction, and the outputs of the rights that they spend.
    fn bundle(&mut self) -> (TransitionBundle, Vec<OutPoint>) {
        let (mut known, mut spent) = (vec![], vec![]);
        for _ in 0..if self.dice.one_in(4) { 2 + self.dice.below(2) } else { 1 } {
            let (operation, rights) = self.operation();
            let id = if self.fault() { OpId::from_byte_array(hash(5)) } else { operation.id() };
            spent.extend(rights.into_iter().map(|right| (right, id)));
            // an operation can spend what another one of the same transaction makes
            self.note(&operation, Txid::from_byte_array(NO_TX));
            known.push(KnownTransition::new(id, operation));
        }
        let mut input_map: BTreeMap<Opout, OpId> = spent.iter().map(|(right, id)| (right.0, *id)).collect();
        if self.fault() {
            input_map.first_entry().expect("an input").insert(OpId::from_byte_array(hash(6)));
        }
        if self.fault() && input_map.len() > 1 {
            input_map.pop_first();
        }
        if self.fault() {
            input_map.insert(self.right(LINK_RIGHT).0, OpId::from_byte_array(hash(8)));
        }
        if known.len() > 1 && self.fault() {
            known.swap(0, 1);
        }
        if known.len() > 1 && self.fault() {
            known.pop();
        }
        if self.fault() {
            known.push(known[0].clone());
        }
        let bundle = TransitionBundle {
            input_map: NonEmptyOrdMap::try_from(input_map).expect("one or more"),
            known_transitions: Confined::try_from(known).expect("one or more"),
        };
        (bundle, spent.into_iter().map(|(right, _)| right.1).collect())
    }

    fn witness(&mut self) -> WitnessBundle {
        let (bundle, mut coins) = self.bundle();
        if self.fault() {
            coins.pop();
        }
        if coins.is_empty() || self.fault() {
            coins.push(self.coin());
        }
        coins.dedup();
        let protocol = if self.fault() { ContractId::from_byte_array(hash(9)) } else { self.contract };
        let messages = [(mpc::ProtocolId::from(protocol), mpc::Message::from(bundle.bundle_id()))];
        let messages = Confined::try_from_iter(messages).expect("one message");
        let source = mpc::MultiSource { min_depth: MPC_MINIMAL_DEPTH, messages, static_entropy: Some(7) };
        let tree = mpc::MerkleTree::try_commit(&source).expect("one message fits");
        let commitment = if self.fault() { hash(1) } else { tree.commit_id().to_byte_array() };
        let address = if self.fault() { ScriptBuf::new() } else { self.log.address() };
        let output = |script_pubkey, value| TxOut { value: Amount::from_sat(value), script_pubkey };
        let mut output = vec![output(ScriptBuf::new_op_return(commitment), 0), output(address, 1_000)];
        if self.fault() {
            output.swap(0, 1);
        }
        if self.fault() {
            output.pop();
        }
        let input = coins.iter().map(|coin| TxIn { previous_output: *coin, ..Default::default() }).collect();
        let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output };
        self.rights.retain(|(_, coin)| coin.txid.to_byte_array() != NO_TX);
        for known in &bundle.known_transitions {
            self.note(&known.transition, tx.compute_txid());
        }
        let proof = mpc::MerkleBlock::from(&tree).to_merkle_proof(protocol.into()).expect("it is in the tree");
        WitnessBundle::with(tx, Anchor::new(proof, DbcProof::Opret(OpretProof::default())), bundle)
    }

    /// Remembers the rights that an operation shows.
    fn note(&mut self, operation: &Transition, tx: Txid) {
        for (ty, assigned) in operation.assignments.iter() {
            for (no, assign) in assigned.as_declarative().iter().enumerate() {
                let seal = assign.revealed_seal();
                self.rights.extend(seal.map(|seal| (Opout::new(operation.id(), *ty, no as u16), outpoint(&seal, tx))));
            }
        }
    }

    /// A file with 2 to 14 transactions.
    pub fn file(&mut self) -> Transfer {
        let genesis = &self.log.genesis;
        let right = |ty| Opout::new(genesis.id(), ty, 0);
        self.rights = vec![(right(APPEND_RIGHT), self.log.log_coin), (right(LINK_RIGHT), self.log.link_coin)];
        let mut log = Log::new(NETWORK, &RULE_SET, genesis).expect("the genesis of a log");
        let mut bundles: Vec<WitnessBundle> = vec![];
        for _ in 0..2 + self.dice.below(12) {
            let before = self.rights.clone();
            let witness = self.witness();
            // most faults do not end a file: the forger goes on with the rights that were there before
            if log.add(&witness).is_err() && !self.dice.one_in(4) {
                self.rights = before;
            }
            bundles.push(witness);
        }
        for _ in 0..self.dice.below(3) {
            let [a, b] = [0; 2].map(|_| self.dice.below(bundles.len() as u32) as usize);
            match self.dice.below(6) {
                0 => bundles.swap(a, b),
                1 => bundles.insert(a, bundles[b].clone()),
                2 => bundles[a].tx = bundles[b].tx.clone(),
                3 => bundles[a].anchor = bundles[b].anchor.clone(),
                4 => bundles[a].bundle = bundles[b].bundle.clone(),
                _ => bundles.truncate(a.max(1)),
            }
        }
        file::assemble(&self.log.genesis, bundles).expect("a short file")
    }
}
