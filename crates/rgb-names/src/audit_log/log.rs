//! One log: its genesis, and the operations behind it. Each transaction is checked alone, so a program that keeps a log
//! checks only what is new. Every byte can come from a stranger.
use std::collections::{BTreeMap, BTreeSet};

use amplify::ByteArray;
use bitcoin::absolute::LockTime;
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use rgbstd::containers::{SpvProof, Transfer, WitnessBundle};
use rgbstd::contract::{FilteredContractState, UnfilteredContractState};
use rgbstd::rgbcore::commit_verify::mpc;
use rgbstd::rgbcore::dbc::Proof;
use rgbstd::rgbcore::seals::txout::{TxPtr, Witness};
use rgbstd::validation::{ValidationConfig, Validator};
use rgbstd::vm::OrdOpRef;
use rgbstd::{
    AssignmentType, Assignments, ChainNet, ContractId, ExposedSeal, Genesis, GenesisSeal, GlobalStateType, GraphSeal,
    OpId, Operation, Opout, Transition,
};

use super::rules::{Rules, RulesError};
use super::schema::{ADDRESS, APPEND, APPEND_RIGHT, AUDIT_LOG, ENTRY, LINK, LINK_RIGHT, MOVE, NEXT_LOG};
use super::{FORMAT, Id, log_name, schema};

/// Bytes that hold the length in front of the content of a value.
const LENGTH_OF_FORMAT: usize = 1;
const LENGTH_OF_BYTES: usize = 2;

/// Why a genesis is no log of names.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LogError {
    #[error("the genesis has another schema than the one of a log")]
    Schema,
    #[error("the genesis is for the network {found:?} and not for {expected:?}")]
    Network { found: ChainNet, expected: ChainNet },
    #[error("RGB validation refuses the genesis: {0}")]
    Genesis(String),
    #[error("the format of the log is not {FORMAT}")]
    Format,
    #[error(transparent)]
    Rules(#[from] RulesError),
}

/// Why RGB refuses the operations of one transaction.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("the transaction does not commit to the operations: {0}")]
    Commitment(String),
    #[error("an operation does not have the ID that the file gives for it")]
    OperationId,
    #[error("an operation belongs to another contract")]
    OtherContract,
    #[error("the bundle names another operation as the one that spends a right")]
    InputMap,
    #[error("no accepted operation gives the right {0}, or it is spent, or the file hides its output")]
    NoRight(Opout),
    #[error("the transaction does not spend the output of a right: {0}")]
    Seal(String),
    #[error("an operation breaks the schema: {0}")]
    Schema(String),
}

/// A transaction of a copy with its block proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    id: Txid,
    tx: Transaction,
    /// It can be false.
    pub proof: Option<SpvProof>,
}

impl Tx {
    pub fn new(tx: Transaction, proof: Option<SpvProof>) -> Self {
        Tx { id: tx.compute_txid(), tx, proof }
    }

    pub fn id(&self) -> Txid {
        self.id
    }

    pub fn tx(&self) -> &Transaction {
        &self.tx
    }

    pub fn inputs(&self) -> impl Iterator<Item = OutPoint> {
        self.tx.input.iter().map(|input| input.previous_output)
    }

    pub fn spends(&self, coin: OutPoint) -> bool {
        self.inputs().any(|input| input == coin)
    }

    /// Output 1 has this script. If it is the log address, this output is a log coin.
    pub fn pays(&self, script: &ScriptBuf) -> bool {
        self.tx.output.get(1).is_some_and(|output| output.script_pubkey == *script)
    }
}

/// The lock time of a transaction, if Bitcoin enforces it as a height.
fn enforced_height(tx: &Transaction) -> Option<u32> {
    match tx.lock_time {
        LockTime::Blocks(height) if tx.input.iter().any(|input| input.sequence.enables_absolute_lock_time()) => {
            Some(height.to_consensus_u32())
        }
        _ => None,
    }
}

/// An append whose next right stands on output 1 of its transaction, at the log address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Append {
    pub operation: OpId,
    pub tx: Txid,
    /// The lock time, if Bitcoin enforces it as a height.
    pub lock: Option<u32>,
    /// In the order of the operation.
    pub entries: Vec<Vec<u8>>,
}

impl Append {
    /// The log coin behind this append.
    pub fn coin(&self) -> OutPoint {
        OutPoint::new(self.tx, 1)
    }
}

/// The operation that spends the newest link right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// The place of its transaction in the log.
    pub at: usize,
    pub next_log: ContractId,
    /// The operation whose append right the link spends.
    pub takes: Option<OpId>,
}

/// The rights of the contract that nobody has spent, with their outputs. A right with a hidden output is left out.
type Rights = BTreeMap<Opout, GenesisSeal>;

/// What the log was before the operations of a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Before {
    rights: Rights,
    appends: usize,
    moves: usize,
}

/// A checked log. It holds only what RGB accepts, in the order of its file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    id: ContractId,
    network: ChainNet,
    name: String,
    /// The states `format` and `rules`, byte for byte.
    fixed: [Vec<u8>; 2],
    rules: Rules,
    address: ScriptBuf,
    genesis: OpId,
    first_coin: Option<OutPoint>,
    appends: Vec<Append>,
    moves: Vec<Txid>,
    link: Option<Link>,
    txs: Vec<Tx>,
    rights: Rights,
    /// The place of the transaction that ends the list: no append from there on counts.
    ended: Option<usize>,
    before: Vec<Before>,
}

fn add_rights(op: OpId, tx: Option<Txid>, assignments: &Assignments<impl ExposedSeal>, rights: &mut Rights) {
    for (ty, assigned) in assignments.iter() {
        for no in 0..assigned.len_u16() {
            let seal = assigned.to_revealed_assign_at(no, tx).ok().and_then(|assign| assign.into_revealed());
            rights.extend(seal.map(|(seal, _)| (Opout::new(op, *ty, no), seal)));
        }
    }
}

/// Checks the operations of one transaction as `Validator::next_bundle` of the RGB libraries does, and gives the rights
/// behind them. The schema has no scripts, so its structure is all that it asks.
fn check(contract: ContractId, rights: &Rights, witness: &WitnessBundle, tx: Txid) -> Result<Rights, Refused> {
    let (bundle, bundle_id) = (&witness.bundle, witness.bundle.bundle_id());
    let commitment = witness.anchor.convolve(contract, mpc::Message::from(bundle_id));
    let commitment = commitment.map_err(|e| Refused::Commitment(e.to_string()))?;
    let proof = &witness.anchor.dbc_proof;
    proof.verify(&commitment, &witness.tx).map_err(|e| Refused::Commitment(e.to_string()))?;
    let closing = Witness::with(witness.tx.clone(), proof.clone());
    let mut rights = rights.clone();
    for known in &bundle.known_transitions {
        let (operation, id) = (&known.transition, known.transition.id());
        if known.opid != id {
            return Err(Refused::OperationId);
        }
        if operation.contract_id() != contract {
            return Err(Refused::OtherContract);
        }
        let mut seals = vec![];
        for input in &operation.inputs {
            if bundle.input_map.get(&input) != Some(&id) {
                return Err(Refused::InputMap);
            }
            seals.push(rights.remove(&input).ok_or(Refused::NoRight(input))?);
        }
        closing.verify_seal_outpoints_spent(&seals).map_err(|e| Refused::Seal(e.to_string()))?;
        let structure = AUDIT_LOG.validate_structure(OrdOpRef::Transition(operation, tx, bundle_id));
        structure.map_err(|e| Refused::Schema(e.to_string()))?;
        add_rights(id, Some(tx), &operation.assignments, &mut rights);
    }
    Ok(rights)
}

/// The output of the only right of this type, if the operation shows it.
fn seal(operation: &Transition, ty: AssignmentType) -> Option<GraphSeal> {
    operation.assignments.get(&ty)?.as_declarative().first()?.revealed_seal()
}

/// The file shows every operation that the transaction commits to, and the output of every right that they give.
/// RGB also accepts a file that hides one of them, and then the next operation can have no right.
pub fn is_whole(witness: &WitnessBundle) -> bool {
    let (tx, known) = (witness.tx.compute_txid(), &witness.bundle.known_transitions);
    let shown: BTreeSet<OpId> = known.iter().map(|known| known.opid).collect();
    let (mut rights, mut given) = (Rights::new(), 0);
    for known in known {
        let assignments = &known.transition.assignments;
        given += assignments.values().map(|assigned| usize::from(assigned.len_u16())).sum::<usize>();
        add_rights(known.opid, Some(tx), assignments, &mut rights);
    }
    rights.len() == given && witness.bundle.input_map.values().all(|id| shown.contains(id))
}

/// An operation of the transaction is an append.
pub fn has_append(witness: &WitnessBundle) -> bool {
    witness.bundle.known_transitions.iter().any(|known| known.transition.transition_type == APPEND)
}

fn outpoint(seal: &GenesisSeal) -> OutPoint {
    OutPoint::new(seal.txid, seal.vout.into_u32())
}

/// The first value of a state, without the length in front of it.
fn content(genesis: &Genesis, ty: GlobalStateType, length: usize) -> Option<Vec<u8>> {
    let value = genesis.globals.get(&ty).and_then(|values| values.iter().next());
    value.and_then(|value| value.as_unconfined().get(length..)).map(<[u8]>::to_vec)
}

fn text(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// The state `name` of a genesis. None: it has none.
pub fn name_of(genesis: &Genesis) -> Option<String> {
    content(genesis, schema::NAME, LENGTH_OF_FORMAT).map(|name| text(&name))
}

impl Log {
    /// Checks the genesis of a log. Its rules have to name the rule set with the hash `rule_set`.
    pub fn new(network: ChainNet, rule_set: &Id, genesis: &Genesis) -> Result<Self, LogError> {
        if genesis.schema_id != AUDIT_LOG.schema_id() {
            return Err(LogError::Schema);
        }
        if genesis.chain_net != network {
            return Err(LogError::Network { found: genesis.chain_net, expected: network });
        }
        let id = genesis.contract_id();
        let bundles = Default::default();
        let file = Transfer { version: Default::default(), transfer: true, genesis: genesis.clone(), bundles };
        let config = ValidationConfig { chain_net: network, ..Default::default() };
        let context = (AUDIT_LOG.schema(), id);
        Validator::<FilteredContractState<UnfilteredContractState>, _>::start(&file, &AUDIT_LOG, context, &config)
            .map_err(|e| LogError::Genesis(e.to_string()))?;
        let field = |ty, length: usize| {
            content(genesis, ty, length).ok_or_else(|| LogError::Genesis("a state is missing".into()))
        };
        let (name, format) = (field(schema::NAME, LENGTH_OF_FORMAT)?, field(schema::FORMAT, LENGTH_OF_FORMAT)?);
        let (rules, address) = (field(schema::RULES, LENGTH_OF_BYTES)?, field(ADDRESS, LENGTH_OF_BYTES)?);
        if format != FORMAT.as_bytes() {
            return Err(LogError::Format);
        }
        let mut rights = Rights::new();
        add_rights(genesis.id(), None, &genesis.assignments, &mut rights);
        let first_coin = rights.iter().find(|(right, _)| right.ty == APPEND_RIGHT).map(|(_, seal)| outpoint(seal));
        Ok(Log {
            id,
            network,
            name: text(&name),
            rules: Rules::read(&rules, rule_set)?,
            fixed: [format, rules],
            address: ScriptBuf::from_bytes(address),
            genesis: genesis.id(),
            first_coin,
            appends: vec![],
            moves: vec![],
            link: None,
            txs: vec![],
            rights,
            ended: None,
            before: vec![],
        })
    }

    /// Reads a whole file in its order.
    pub fn read(network: ChainNet, rule_set: &Id, file: &Transfer) -> Result<Self, LogError> {
        let mut log = Log::new(network, rule_set, &file.genesis)?;
        for witness in &file.bundles {
            let _ = log.take(witness);
        }
        Ok(log)
    }

    /// Takes the next transaction of a file. What RGB refuses is left out, and no append behind a refused one counts.
    pub fn take(&mut self, witness: &WitnessBundle) -> Result<(), Refused> {
        let added = self.add(witness);
        if added.is_err() && has_append(witness) {
            self.ended.get_or_insert(self.txs.len());
        }
        added
    }

    /// RGB accepts the operations of this transaction as the next ones.
    pub fn accepts(&self, witness: &WitnessBundle) -> Result<(), Refused> {
        check(self.id, &self.rights, witness, witness.tx.compute_txid()).map(|_| ())
    }

    /// Checks the operations of the next transaction and takes them. A refused one changes nothing.
    pub fn add(&mut self, witness: &WitnessBundle) -> Result<(), Refused> {
        let tx = Tx::new(witness.tx.clone(), witness.spv_proof.clone());
        let rights = check(self.id, &self.rights, witness, tx.id)?;
        let before = std::mem::replace(&mut self.rights, rights);
        self.before.push(Before { rights: before, appends: self.appends.len(), moves: self.moves.len() });
        let at = self.txs.len();
        for operation in witness.bundle.known_transitions.iter().map(|known| &known.transition) {
            match operation.transition_type {
                APPEND if self.ended.is_none() => {
                    let own = |seal: GraphSeal| seal.txid == TxPtr::WitnessTx && seal.vout.into_u32() == 1;
                    if !seal(operation, APPEND_RIGHT).is_some_and(own) || !tx.pays(&self.address) {
                        self.ended = Some(at);
                        continue;
                    }
                    let entries = operation.globals.get(&ENTRY).into_iter().flat_map(|values| values.iter());
                    let entries = entries.filter_map(|value| value.as_unconfined().get(LENGTH_OF_BYTES..));
                    self.appends.push(Append {
                        operation: operation.id(),
                        tx: tx.id,
                        lock: enforced_height(&witness.tx),
                        entries: entries.map(<[u8]>::to_vec).collect(),
                    });
                }
                MOVE => self.moves.push(tx.id),
                LINK => {
                    let next = operation.globals.get(&NEXT_LOG).and_then(|values| values.iter().next());
                    let next = next.and_then(|id| Id::try_from(&id.as_unconfined()[..]).ok());
                    let takes = operation.inputs.into_iter().find(|input| input.ty == APPEND_RIGHT);
                    let link = |next| Link {
                        at,
                        next_log: ContractId::from_byte_array(next),
                        takes: takes.map(|input| input.op),
                    };
                    self.link = next.map(link);
                }
                _ => {}
            }
        }
        self.txs.push(tx);
        Ok(())
    }

    /// Takes away the transactions from this place on: one was replaced, or the chain has another one.
    pub fn cut(&mut self, at: usize) {
        self.ended.take_if(|ended| *ended >= at);
        self.link.take_if(|link| link.at >= at);
        let Some(before) = self.before.drain(at.min(self.before.len())..).next() else { return };
        self.txs.truncate(at);
        self.appends.truncate(before.appends);
        self.moves.truncate(before.moves);
        self.rights = before.rights;
    }

    pub fn id(&self) -> ContractId {
        self.id
    }

    pub fn network(&self) -> ChainNet {
        self.network
    }

    /// The state `name`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The genesis says that no log stands before this one. Only such a log can be a root.
    pub fn is_first(&self) -> bool {
        self.name == log_name(None)
    }

    /// The genesis says that this log follows the log `before`. Only a link of that log can lead to it.
    pub fn follows(&self, before: ContractId) -> bool {
        self.name == log_name(Some(before))
    }

    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    /// The script of the log address.
    pub fn address(&self) -> &ScriptBuf {
        &self.address
    }

    /// A reader goes on in the log `next`: the link of this log names it, it was made to follow this log, and it has the
    /// rules of the root.
    pub fn leads_to(&self, next: &Log, root: &Log) -> bool {
        self.link().is_some_and(|link| link.next_log == next.id()) && next.follows(self.id()) && next.has_rules_of(root)
    }

    /// Both logs have the same format and the same rules, byte for byte.
    pub fn has_rules_of(&self, other: &Log) -> bool {
        self.fixed == other.fixed
    }

    /// The transactions of all operations that RGB accepts.
    pub fn txs(&self) -> &[Tx] {
        &self.txs
    }

    /// Sets the block proof of the transaction at this place.
    pub fn prove(&mut self, at: usize, proof: Option<SpvProof>) {
        if let Some(tx) = self.txs.get_mut(at) {
            tx.proof = proof;
        }
    }

    /// The appends that count as soon as their transactions stand in the chain.
    pub fn appends(&self) -> &[Append] {
        &self.appends
    }

    /// The transactions that move the link right.
    pub fn moves(&self) -> &[Txid] {
        &self.moves
    }

    pub fn link(&self) -> Option<&Link> {
        self.link.as_ref()
    }

    /// The file holds an append that does not count. No append behind it counts.
    pub fn has_ended(&self) -> bool {
        self.ended.is_some()
    }

    /// The operation that gives the append right behind this number of appends, and the log coin with this right.
    pub fn last(&self, appends: usize) -> (OpId, Option<OutPoint>) {
        match appends.checked_sub(1).and_then(|n| self.appends.get(n)) {
            Some(append) => (append.operation, Some(append.coin())),
            None => (self.genesis, self.first_coin),
        }
    }

    /// The genesis shows the outputs of both rights.
    pub fn shows_first_coins(&self) -> bool {
        self.before.first().map_or(&self.rights, |before| &before.rights).len() == 2
    }

    /// The coin of the newest link right. None: a link has spent it, or the file hides it.
    pub fn link_coin(&self) -> Option<OutPoint> {
        self.right(LINK_RIGHT).map(|(_, coin)| coin)
    }

    /// The coin of the newest append right, also if the append does not count. None: a link has spent the right, or the
    /// file hides the coin.
    pub fn append_coin(&self) -> Option<OutPoint> {
        self.right(APPEND_RIGHT).map(|(_, coin)| coin)
    }

    /// The newest right of this type that nobody has spent, and its coin.
    pub(super) fn right(&self, ty: AssignmentType) -> Option<(Opout, OutPoint)> {
        self.rights.iter().find(|(right, _)| right.ty == ty).map(|(right, seal)| (*right, outpoint(seal)))
    }
}
