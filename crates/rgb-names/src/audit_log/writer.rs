//! Makes the operations of a log and their unsigned transactions. The same input always gives the same bytes: the file
//! of a log shows every coin, so no random number is needed.
use std::collections::BTreeMap;

use amplify::confinement::{Confined, NonEmptyOrdMap};
use amplify::{ByteArray, Bytes32};
use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use rgbstd::containers::WitnessBundle;
use rgbstd::contract::{AllocatedState, ContractBuilder, TransitionBuilder};
use rgbstd::opret::OpretProof;
use rgbstd::rgbcore::commit_verify::mpc::{self, MPC_MINIMAL_DEPTH};
use rgbstd::rgbcore::commit_verify::{CommitId, TryCommitVerify};
use rgbstd::rgbcore::seals::txout::TxPtr;
use rgbstd::validation::DbcProof;
use rgbstd::{
    Anchor, BuilderSeal, ChainNet, ContractId, Genesis, GenesisSeal, GraphSeal, Identity, KnownTransition, Operation,
    Opout, Transition, TransitionBundle,
};

use super::log::{Log, LogError, Refused};
use super::rules::Rules;
use super::schema::{
    APPEND, APPEND_RIGHT, AUDIT_LOG, FixedRules, LINK, LINK_RIGHT, LogAddress, LogEntry, LogFormat, LogId, LogName,
    MOVE,
};
use super::{FORMAT, log_name};

/// The lock time counts, and an ordinary node takes a replacement with a higher fee.
pub const SEQUENCE: Sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
/// The output that takes the money of the coins, and a right if the operation gives one.
const OWN_OUTPUT: u32 = 1;
/// The nonce of a link and of a move, and each blinding: no value is random.
const FIXED: u8 = 0;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WriteError {
    #[error("the append right and the link right need two coins")]
    OneCoin,
    #[error("the log has no append right that a new append can spend")]
    NoAppendRight,
    #[error("the log has no link right")]
    NoLinkRight,
    #[error("a link does not count if its output 1 pays the log address of its own log")]
    LinkPaysLog,
    #[error("RGB cannot make the operation: {0}")]
    Rgb(String),
    #[error("no log has this genesis: {0}")]
    Log(#[from] LogError),
    #[error("RGB refuses the operations: {0}")]
    Refused(#[from] Refused),
}

fn rgb(e: impl std::fmt::Display) -> WriteError {
    WriteError::Rgb(e.to_string())
}

/// The genesis of a log: `log_coin` holds the first append right, `link_coin` the link right. `before` is the log whose
/// link can lead to it, or none for a root. `time` is the creation time in Unix seconds that RGB programs show.
pub fn genesis(
    network: ChainNet,
    rules: &Rules,
    before: Option<ContractId>,
    address: &ScriptBuf,
    log_coin: OutPoint,
    link_coin: OutPoint,
    time: i64,
) -> Result<Genesis, WriteError> {
    if log_coin == link_coin {
        return Err(WriteError::OneCoin);
    }
    let seal =
        |coin: OutPoint| BuilderSeal::Revealed(GenesisSeal::with_blinding(coin.txid, coin.vout, u64::from(FIXED)));
    let field = |bytes: Vec<u8>| Confined::try_from(bytes).map_err(rgb);
    let (rules_field, address) = (FixedRules(field(rules.write())?), LogAddress(field(address.to_bytes())?));
    let contract = ContractBuilder::with(Identity::default(), AUDIT_LOG.clone(), network)
        .add_global_state("name", LogName::new(log_name(before)).ok_or_else(|| rgb("the name of the log"))?)
        .and_then(|b| b.add_global_state("format", LogFormat::new(FORMAT)))
        .and_then(|b| b.add_global_state("rules", rules_field))
        .and_then(|b| b.add_global_state("address", address))
        .and_then(|b| b.add_rights("append", seal(log_coin)))
        .and_then(|b| b.add_rights("link", seal(link_coin)))
        .and_then(|b| b.issue_contract_raw(time))
        .map_err(rgb)?;
    let genesis = contract.into_consignment().genesis;
    Log::new(network, &rules.rule_set, &genesis)?;
    Ok(genesis)
}

/// One operation of a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// Appends the entries. The next append right stands on output 1.
    Append(&'a [Vec<u8>]),
    Link {
        next: ContractId,
        /// The link also spends the append right, so it keeps the last append.
        takes_append_right: bool,
    },
    /// Puts the link right on output 1, or on a coin of another transaction.
    Move(Option<OutPoint>),
}

/// The rights that the next operation can spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    pub append: Option<Opout>,
    pub link: Option<Opout>,
    /// The number of the next append of this log, counted from 0. It is the nonce of this append, so RGB programs that
    /// sort by it show the entries in their order.
    pub number: u64,
}

impl Rights {
    /// The rights behind the last operation of a log.
    pub fn of(log: &Log) -> Self {
        let right = |ty| log.right(ty).map(|(right, _)| right);
        Rights { append: right(APPEND_RIGHT), link: right(LINK_RIGHT), number: log.appends().len() as u64 }
    }

    /// The rights behind this operation.
    pub fn after(&self, operation: &Transition) -> Self {
        let new = |ty| Some(Opout::new(operation.id(), ty, 0));
        match operation.transition_type {
            APPEND => Rights { append: new(APPEND_RIGHT), number: self.number + 1, ..*self },
            MOVE => Rights { link: new(LINK_RIGHT), ..*self },
            LINK => Rights {
                append: self.append.filter(|right| operation.inputs.iter().all(|input| input != right)),
                link: None,
                ..*self
            },
            _ => *self,
        }
    }
}

/// One operation of the contract that spends the given rights.
pub fn operation(contract: ContractId, rights: &Rights, step: &Step) -> Result<Transition, WriteError> {
    let kind = match step {
        Step::Append(_) => APPEND,
        Step::Link { .. } => LINK,
        Step::Move(_) => MOVE,
    };
    let (append_right, link_right) = (rights.append.ok_or(WriteError::NoAppendRight), rights.link);
    let link_right = link_right.ok_or(WriteError::NoLinkRight);
    let blinding = u64::from(FIXED);
    let own = GraphSeal::with_blinded_vout(OWN_OUTPUT, blinding);
    let mut builder = TransitionBuilder::with(contract, AUDIT_LOG.schema().clone(), kind, AUDIT_LOG.types().clone())
        .set_nonce(if kind == APPEND { rights.number } else { FIXED.into() });
    match step {
        Step::Append(entries) => {
            builder = builder.add_input(append_right?, AllocatedState::Void).map_err(rgb)?;
            for entry in *entries {
                let entry = LogEntry(Confined::try_from(entry.clone()).map_err(rgb)?);
                builder = builder.add_global_state("entry", entry).map_err(rgb)?;
            }
            builder = builder.add_rights("append", BuilderSeal::Revealed(own)).map_err(rgb)?;
        }
        Step::Link { next, takes_append_right } => {
            builder = builder.add_global_state("nextLog", LogId(Bytes32::from(next.to_byte_array()))).map_err(rgb)?;
            builder = builder.add_input(link_right?, AllocatedState::Void).map_err(rgb)?;
            if *takes_append_right {
                builder = builder.add_input(append_right?, AllocatedState::Void).map_err(rgb)?;
            }
        }
        Step::Move(to) => {
            let coin = |coin: &OutPoint| GraphSeal::with_blinding(TxPtr::Txid(coin.txid), coin.vout, blinding);
            builder = builder.add_input(link_right?, AllocatedState::Void).map_err(rgb)?;
            let seal = BuilderSeal::Revealed(to.as_ref().map_or(own, coin));
            builder = builder.add_rights("link", seal).map_err(rgb)?;
        }
    }
    builder.complete_transition().map_err(rgb)
}

/// The operations of one contract for one transaction.
fn bundle(operations: Vec<Transition>) -> Result<TransitionBundle, WriteError> {
    let known: Vec<_> = operations.into_iter().map(|one| KnownTransition::new(one.id(), one)).collect();
    let inputs = known.iter().flat_map(|known| known.transition.inputs.into_iter().map(|input| (input, known.opid)));
    let input_map = NonEmptyOrdMap::try_from_iter(inputs).map_err(rgb)?;
    Ok(TransitionBundle { input_map, known_transitions: Confined::try_from(known).map_err(rgb)? })
}

/// The unsigned transaction of operations of one log or more, with one bundle for each log. Output 0 holds the
/// commitment, and `outputs` stand behind it.
pub fn transaction(
    operations: Vec<Transition>,
    inputs: &[OutPoint],
    outputs: Vec<TxOut>,
    lock: LockTime,
) -> Result<Vec<WitnessBundle>, WriteError> {
    let mut contracts: BTreeMap<ContractId, Vec<Transition>> = BTreeMap::new();
    for operation in operations {
        contracts.entry(operation.contract_id).or_default().push(operation);
    }
    let bundles = contracts.into_iter().map(|(contract, operations)| Ok((contract, bundle(operations)?)));
    let bundles = bundles.collect::<Result<BTreeMap<_, _>, WriteError>>()?;
    let messages = bundles.iter().map(|(id, bundle)| ((*id).into(), mpc::Message::from(bundle.bundle_id())));
    let messages = Confined::try_from_iter(messages).map_err(rgb)?;
    let source = mpc::MultiSource { min_depth: MPC_MINIMAL_DEPTH, messages, static_entropy: Some(FIXED.into()) };
    let tree = mpc::MerkleTree::try_commit(&source).map_err(rgb)?;
    let commitment = ScriptBuf::new_op_return(tree.commit_id().to_byte_array());
    let commitment = TxOut { value: Amount::ZERO, script_pubkey: commitment };
    let input = |coin: &OutPoint| TxIn { previous_output: *coin, sequence: SEQUENCE, ..Default::default() };
    let tx = Transaction {
        version: Version::TWO,
        lock_time: lock,
        input: inputs.iter().map(input).collect(),
        output: [vec![commitment], outputs].concat(),
    };
    let proofs = mpc::MerkleBlock::from(&tree);
    let witness = |(contract, bundle): (ContractId, TransitionBundle)| {
        let proof = proofs.clone().to_merkle_proof(contract.into()).map_err(rgb)?;
        let anchor = Anchor::new(proof, DbcProof::Opret(OpretProof::default()));
        Ok(WitnessBundle::with(tx.clone(), anchor, bundle))
    };
    bundles.into_iter().map(witness).collect()
}

/// One transaction with these operations of a log in their order. `inputs` are the coins of the rights that they
/// spend, and other coins. RGB accepts the result behind the operations of the log.
pub fn write(
    log: &Log,
    steps: &[Step],
    inputs: &[OutPoint],
    output: TxOut,
    lock: LockTime,
) -> Result<WitnessBundle, WriteError> {
    let (mut rights, mut operations) = (Rights::of(log), vec![]);
    for step in steps {
        let operation = operation(log.id(), &rights, step)?;
        rights = rights.after(&operation);
        operations.push(operation);
    }
    let witness = transaction(operations, inputs, vec![output], lock)?.pop();
    let witness = witness.ok_or_else(|| rgb("a transaction without an operation"))?;
    log.accepts(&witness)?;
    Ok(witness)
}

fn pays(script: &ScriptBuf, value: Amount) -> TxOut {
    TxOut { value, script_pubkey: script.clone() }
}

/// The next append. Input 0 is the last log coin, then come the refills, and output 1 is the next log coin with this
/// value. `newest_block` is the lock time, so the next block can take the transaction.
pub fn append(
    log: &Log,
    entries: &[Vec<u8>],
    refills: &[OutPoint],
    value: Amount,
    newest_block: u32,
) -> Result<WitnessBundle, WriteError> {
    let (_, coin) = log.right(APPEND_RIGHT).filter(|_| !log.has_ended()).ok_or(WriteError::NoAppendRight)?;
    let inputs = [&[coin], refills].concat();
    let lock = LockTime::from_height(newest_block).map_err(rgb)?;
    write(log, &[Step::Append(entries)], &inputs, pays(log.address(), value), lock)
}

/// The bundle of the next append. A transaction that somebody else builds can commit to it too.
pub fn append_bundle(log: &Log, entry: &[u8]) -> Result<TransitionBundle, WriteError> {
    bundle(vec![operation(log.id(), &Rights::of(log), &Step::Append(&[entry.to_vec()]))?])
}

/// The next append in a transaction that somebody else built, which commits to its bundle with this proof. RGB accepts
/// the result behind the operations of the log.
pub fn append_in(
    log: &Log,
    entry: &[u8],
    tx: Transaction,
    proof: mpc::MerkleProof,
) -> Result<WitnessBundle, WriteError> {
    let anchor = Anchor::new(proof, DbcProof::Opret(OpretProof::default()));
    let witness = WitnessBundle::with(tx, anchor, append_bundle(log, entry)?);
    log.accepts(&witness)?;
    Ok(witness)
}

/// The next append with a payment inside. Input 0 is the last log coin, and output 1 is the next one with the same
/// value, because the payer pays the whole fee. Behind them stand the coins and the outputs of the payer.
pub fn paid_append(
    log: &Log,
    entry: &[u8],
    value: Amount,
    coins: &[OutPoint],
    outputs: &[TxOut],
    newest_block: u32,
) -> Result<WitnessBundle, WriteError> {
    let coin = log.append_coin().ok_or(WriteError::NoAppendRight)?;
    let operation = operation(log.id(), &Rights::of(log), &Step::Append(&[entry.to_vec()]))?;
    let lock = LockTime::from_height(newest_block).map_err(rgb)?;
    let outputs = [&[pays(log.address(), value)], outputs].concat();
    let witness = transaction(vec![operation], &[&[coin], coins].concat(), outputs, lock)?.pop();
    let witness = witness.ok_or_else(|| rgb("a transaction without an operation"))?;
    log.accepts(&witness)?;
    Ok(witness)
}

/// The link to the next log. Input 0 is the link coin. A link with the append right keeps the last append, and `coins`
/// then holds the last log coin. Else `coins` holds output 1 of the append that the link drops, or nothing behind a
/// wrong payment. `to` is an address of the registrar. The log address of this log is refused, so it cannot be the one
/// of a next log with the same keys.
pub fn link(
    log: &Log,
    next: ContractId,
    takes_append_right: bool,
    coins: &[OutPoint],
    to: &ScriptBuf,
    value: Amount,
) -> Result<WitnessBundle, WriteError> {
    if to == log.address() {
        return Err(WriteError::LinkPaysLog);
    }
    let inputs = [&[log.link_coin().ok_or(WriteError::NoLinkRight)?], coins].concat();
    write(log, &[Step::Link { next, takes_append_right }], &inputs, pays(to, value), LockTime::ZERO)
}

/// Moves the link right to output 1, which pays the link address `to`. Input 0 is the link coin.
pub fn move_link(log: &Log, refills: &[OutPoint], to: &ScriptBuf, value: Amount) -> Result<WitnessBundle, WriteError> {
    let inputs = [&[log.link_coin().ok_or(WriteError::NoLinkRight)?], refills].concat();
    write(log, &[Step::Move(None)], &inputs, pays(to, value), LockTime::ZERO)
}
