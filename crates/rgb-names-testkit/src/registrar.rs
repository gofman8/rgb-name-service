//! A registrar on the made-up chain. It writes with the public writer; `Form` has what only an attacker or a broken
//! program does.
use std::collections::HashMap;

use amplify::confinement::Confined;
use bitcoin::absolute::LockTime;
use bitcoin::secp256k1::{All, Keypair, Secp256k1};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Txid};
use rgb_names::audit_log::schema::{APPEND_RIGHT, LINK_RIGHT};
use rgb_names::audit_log::writer::{self, Rights, Step};
use rgb_names::audit_log::{Leaf, LogKeys, Rules, Tx, file};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::{Names, Says};
use rgbstd::containers::{Transfer, WitnessBundle};
use rgbstd::rgbcore::seals::txout::TxPtr;
use rgbstd::{
    Assign, AssignmentType, ContractId, Genesis, GraphSeal, Operation, Opout, Transition, TypedAssigns, VoidState,
};

use crate::chain::{NotTaken, TestChain};
use crate::files::Files;
use crate::{NETWORK, RULE_SET};

/// The value of every output 1. The chain checks no value.
const VALUE: Amount = Amount::from_sat(10_000);

/// The key pair whose secret key repeats this byte.
pub fn key_pair(byte: u8) -> Keypair {
    Keypair::from_seckey_slice(&Secp256k1::new(), &[byte; 32]).expect("a byte above 0 gives a key")
}

/// The six test keys of a log.
#[derive(Clone, Copy, Debug)]
pub struct TestKeys {
    daily: [Keypair; 3],
    offline: [Keypair; 3],
}

impl TestKeys {
    /// Each secret key repeats one byte.
    pub fn new(daily: [u8; 3], offline: [u8; 3]) -> Self {
        TestKeys { daily: daily.map(key_pair), offline: offline.map(key_pair) }
    }

    pub fn public(&self) -> LogKeys {
        let public = |keys: [Keypair; 3]| keys.map(|key| key.x_only_public_key().0);
        LogKeys { daily: public(self.daily), offline: public(self.offline) }
    }

    /// Signs this input with the first two keys of the leaf.
    pub fn sign(&self, secp: &Secp256k1<All>, tx: &mut Transaction, spent: &[TxOut], input: usize, leaf: Leaf) {
        let (public, keys) = (self.public(), if leaf == Leaf::Daily { &self.daily } else { &self.offline });
        let hash = public.signature_hash(tx, spent, input, leaf).expect("an input");
        let signatures = [0, 1].map(|n| secp.sign_schnorr_no_aux_rand(&hash, &keys[n]));
        tx.input[input].witness = public.witness(leaf, &hash, &signatures).expect("two signatures");
    }
}

impl Default for TestKeys {
    fn default() -> Self {
        TestKeys::new([1, 2, 3], [4, 5, 6])
    }
}

/// Where the seal of the next append right stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// On this output of the own transaction. The rules want output 1.
    Own(u32),
    Coin(OutPoint),
}

/// How an operation differs from an ordinary one.
#[derive(Clone, Debug)]
pub struct Form {
    pub next: Next,
    /// None: the newest block for an append, else 0.
    pub lock: Option<LockTime>,
    /// So many inputs are final, the first ones. If all are, Bitcoin does not enforce the lock time.
    pub final_inputs: usize,
    /// The offline keys spend the log coin.
    pub offline: bool,
    /// The script of output 1. None: the log address for an append, the link address for a move, and for a link the log
    /// address of the next log, or its link address if both logs have the same log address.
    pub to: Option<ScriptBuf>,
    /// Further coins that the transaction spends.
    pub inputs: Vec<OutPoint>,
}

impl Default for Form {
    fn default() -> Self {
        Form { next: Next::Own(1), lock: None, final_inputs: 0, offline: false, to: None, inputs: vec![] }
    }
}

/// What a link does with the append right and the last log coin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takes {
    /// It spends the append right, and so its coin. It keeps the last append.
    Right,
    /// Its transaction spends output 1 of the last append, without its right. It drops this append.
    Coin,
    /// It spends neither of them, as behind a wrong payment.
    Nothing,
}

/// One log as its registrar has it.
#[derive(Clone, Debug)]
pub struct OwnLog {
    id: ContractId,
    pub genesis: Genesis,
    pub keys: TestKeys,
    /// The operations in the order of the file.
    pub bundles: Vec<WitnessBundle>,
    /// The newest rights.
    pub rights: Rights,
    /// The coin with the append right.
    pub right_coin: OutPoint,
    /// Output 1 of the newest append, or the first log coin. In a good log it is the coin with the append right.
    pub log_coin: OutPoint,
    /// The coin with the link right.
    pub link_coin: OutPoint,
}

impl OwnLog {
    /// A log that can follow the log `before`, or a first one.
    pub fn new(
        rules: &Rules,
        before: Option<ContractId>,
        keys: TestKeys,
        log_coin: OutPoint,
        link_coin: OutPoint,
        time: u32,
    ) -> Self {
        let address = keys.public().log_address();
        let genesis = writer::genesis(NETWORK, rules, before, &address, log_coin, link_coin, time.into());
        let genesis = genesis.expect("good rules");
        Self::of(genesis, keys, log_coin, link_coin)
    }

    /// The log of this genesis, which has its rights on these coins.
    pub fn of(genesis: Genesis, keys: TestKeys, log_coin: OutPoint, link_coin: OutPoint) -> Self {
        let id = genesis.contract_id();
        let right = |ty| Some(Opout::new(genesis.id(), ty, 0));
        let rights = Rights { append: right(APPEND_RIGHT), link: right(LINK_RIGHT), number: 0 };
        OwnLog { id, genesis, keys, bundles: vec![], rights, right_coin: log_coin, log_coin, link_coin }
    }

    pub fn id(&self) -> ContractId {
        self.id
    }

    pub fn address(&self) -> ScriptBuf {
        self.keys.public().log_address()
    }

    /// The next operation of this log.
    pub fn operation(&self, step: &Step) -> Transition {
        writer::operation(self.id(), &self.rights, step).expect("the log has this right")
    }

    /// Takes the operations that a transaction holds for this log.
    pub fn take(&mut self, witness: WitnessBundle) {
        let tx = witness.tx.compute_txid();
        for operation in witness.bundle.known_transitions.iter().map(|known| &known.transition) {
            self.rights = self.rights.after(operation);
            let coin = |ty| seal(operation, ty).map(|seal| outpoint(&seal, tx));
            if let Some(coin) = coin(APPEND_RIGHT) {
                (self.right_coin, self.log_coin) = (coin, OutPoint::new(tx, 1));
            }
            self.link_coin = coin(LINK_RIGHT).unwrap_or(self.link_coin);
        }
        self.bundles.push(witness);
    }

    /// The file with the block proofs of this chain.
    pub fn file(&self, chain: &TestChain) -> Transfer {
        let mut bundles = self.bundles.clone();
        bundles.iter_mut().for_each(|witness| witness.spv_proof = chain.proof(&witness.tx.compute_txid()));
        file::assemble(&self.genesis, bundles).expect("the file has room")
    }
}

/// The output that an operation of this transaction names.
pub fn outpoint(seal: &GraphSeal, tx: Txid) -> OutPoint {
    let txid = if let TxPtr::Txid(txid) = seal.txid { txid } else { tx };
    OutPoint::new(txid, seal.vout.into_u32())
}

/// The first seal of an operation with this right. None: there is none, or it is hidden.
pub fn seal(operation: &Transition, ty: AssignmentType) -> Option<GraphSeal> {
    operation.assignments.get(&ty)?.as_declarative().first()?.revealed_seal()
}

/// Puts the next append right of an operation on another output.
pub fn put_next_right(operation: &mut Transition, next: Next) {
    let seal = match next {
        Next::Own(output) => GraphSeal::with_blinded_vout(output, 0),
        Next::Coin(coin) => GraphSeal::with_blinding(TxPtr::Txid(coin.txid), coin.vout, 0),
    };
    let right = Confined::<Vec<_>, 1, 65_535>::with(Assign::revealed(seal, VoidState::default()));
    *operation.assignments.get_mut(&APPEND_RIGHT).expect("an append") = TypedAssigns::Declarative(right.into());
}

/// The name service of the checks: a chain, the logs in the order of their links, and every other transaction that
/// spent a log coin.
#[derive(Clone, Debug)]
pub struct Registrar {
    pub chain: TestChain,
    pub rules: Rules,
    /// The keys of the next new log.
    pub keys: TestKeys,
    pub logs: Vec<OwnLog>,
    pub others: Vec<Transaction>,
    /// False: the transactions have no signatures, which saves time. The chain does not check them.
    pub signs: bool,
    /// Every output that the registrar can spend.
    outputs: HashMap<OutPoint, TxOut>,
    secp: Secp256k1<All>,
}

impl Registrar {
    /// A registrar with one log without an append. The newest block has this height.
    pub fn new(rules: Rules, height: u32) -> Self {
        let mut registrar = Registrar {
            chain: TestChain::new(height),
            rules,
            keys: TestKeys::default(),
            logs: vec![],
            others: vec![],
            signs: true,
            outputs: HashMap::new(),
            secp: Secp256k1::new(),
        };
        let first = registrar.new_log_behind(None, &rules);
        registrar.logs.push(first);
        registrar
    }

    pub fn root(&self) -> ContractId {
        self.logs[0].id()
    }

    /// The last log.
    pub fn log(&self) -> &OwnLog {
        self.logs.last().expect("a registrar has a log")
    }

    /// The last log.
    pub fn log_mut(&mut self) -> &mut OwnLog {
        self.logs.last_mut().expect("a registrar has a log")
    }

    /// A new output in the chain that pays this script.
    pub fn coin(&mut self, script: ScriptBuf) -> OutPoint {
        let output = TxOut { value: VALUE, script_pubkey: script };
        let coin = self.chain.coin(output.clone());
        self.outputs.insert(coin, output);
        coin
    }

    /// A new output in the chain that pays the link address of the last log.
    pub fn link_coin(&mut self) -> OutPoint {
        self.coin(self.log().keys.public().link_address())
    }

    /// A log with the newest keys on two new coins that can follow the last log. It is no log of the registrar yet.
    pub fn new_log(&mut self, rules: &Rules) -> OwnLog {
        self.new_log_behind(Some(self.log().id()), rules)
    }

    /// The same for a log that can follow the log `before`, or for a first one.
    pub fn new_log_behind(&mut self, before: Option<ContractId>, rules: &Rules) -> OwnLog {
        let keys = self.keys.public();
        let (log_coin, link_coin) = (self.coin(keys.log_address()), self.coin(keys.link_address()));
        let time = self.chain.time();
        OwnLog::new(rules, before, self.keys, log_coin, link_coin, time)
    }

    /// One transaction with these operations of one log or more. Each log takes its operations. The transaction does
    /// not wait yet.
    pub fn commit(
        &mut self,
        operations: Vec<Transition>,
        inputs: &[OutPoint],
        to: &ScriptBuf,
        form: &Form,
    ) -> Transaction {
        let output = TxOut { value: VALUE, script_pubkey: form.to.clone().unwrap_or_else(|| to.clone()) };
        let inputs = [inputs, &form.inputs].concat();
        let lock = form.lock.unwrap_or(LockTime::ZERO);
        let mut bundles = writer::transaction(operations, &inputs, vec![output], lock).expect("operations of a log");
        let mut tx = bundles[0].tx.clone();
        tx.input.iter_mut().take(form.final_inputs).for_each(|input| input.sequence = Sequence::MAX);
        self.sign(&mut tx, form.offline);
        for mut witness in bundles.drain(..) {
            witness.tx = tx.clone();
            let contract = witness.bundle.known_transitions[0].transition.contract_id;
            let log = self.logs.iter_mut().find(|log| log.id() == contract).expect("a log of the registrar");
            log.take(witness);
        }
        tx
    }

    /// Signs each input that pays an address of a log, and remembers the outputs.
    fn sign(&mut self, tx: &mut Transaction, offline: bool) {
        let spent = tx.input.iter().map(|input| self.outputs.get(&input.previous_output).cloned());
        if let Some(spent) = spent.collect::<Option<Vec<_>>>().filter(|_| self.signs) {
            for (n, output) in spent.iter().enumerate() {
                for keys in self.logs.iter().map(|log| log.keys) {
                    let leaf = match (keys.public(), &output.script_pubkey) {
                        (public, script) if *script == public.link_address() => Leaf::Link,
                        (public, script) if *script != public.log_address() => continue,
                        _ => [Leaf::Daily, Leaf::Offline][usize::from(offline)],
                    };
                    keys.sign(&self.secp, tx, &spent, n, leaf);
                    break;
                }
            }
        }
        let id = tx.compute_txid();
        self.outputs.extend(tx.output.iter().zip(0..).map(|(output, n)| (OutPoint::new(id, n), output.clone())));
    }

    /// The lock time of an append: the newest block.
    pub fn lock(&self) -> LockTime {
        LockTime::from_height(self.chain.height()).expect("a height")
    }

    /// The transaction of the next append of the last log. It does not wait yet.
    pub fn write(&mut self, entries: &[Vec<u8>], form: &Form) -> Transaction {
        self.write_in(self.logs.len() - 1, entries, form)
    }

    /// The transaction of the next append of the log at this place.
    pub fn write_in(&mut self, log: usize, entries: &[Vec<u8>], form: &Form) -> Transaction {
        let own = &self.logs[log];
        let mut operation = own.operation(&Step::Append(entries));
        put_next_right(&mut operation, form.next);
        let form = Form { lock: form.lock.or(Some(self.lock())), ..form.clone() };
        let (coin, address) = (own.right_coin, own.address());
        self.commit(vec![operation], &[coin], &address, &form)
    }

    /// The transaction of a link from the last log to `next`, which is the last log then.
    pub fn write_link(&mut self, next: OwnLog, takes: Takes, form: &Form) -> Transaction {
        let (own, to) = (self.log(), next.address());
        let to = if to == own.address() { next.keys.public().link_address() } else { to };
        let takes_append_right = takes == Takes::Right;
        let operation = own.operation(&Step::Link { next: next.id(), takes_append_right });
        let coins = match takes {
            Takes::Right => vec![own.link_coin, own.right_coin],
            Takes::Coin => vec![own.link_coin, own.log_coin],
            Takes::Nothing => vec![own.link_coin],
        };
        let tx = self.commit(vec![operation], &coins, &to, form);
        self.logs.push(next);
        tx
    }

    /// The transaction that puts the link right of the last log on its output 1, or on another coin.
    pub fn write_move(&mut self, to: Option<OutPoint>, form: &Form) -> Transaction {
        let (own, address) = (self.log(), self.log().keys.public().link_address());
        let (operation, coin) = (own.operation(&Step::Move(to)), own.link_coin);
        self.commit(vec![operation], &[coin], &address, form)
    }

    /// One transaction with these operations of the last log. Each one spends the rights that the one before it gives.
    pub fn write_steps(&mut self, steps: &[Step], inputs: &[OutPoint], to: &ScriptBuf, form: &Form) -> Transaction {
        let (contract, mut rights, mut operations) = (self.log().id(), self.log().rights, vec![]);
        for step in steps {
            let operation = writer::operation(contract, &rights, step).expect("the log has this right");
            rights = rights.after(&operation);
            operations.push(operation);
        }
        self.commit(operations, inputs, to, form)
    }

    /// A transaction without an operation that spends these coins. Its output 1 pays `to`.
    pub fn pay(&mut self, coins: &[OutPoint], to: &ScriptBuf) -> Transaction {
        let output = |value, script_pubkey| TxOut { value, script_pubkey };
        let input = |coin: &OutPoint| bitcoin::TxIn { previous_output: *coin, ..Default::default() };
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: coins.iter().map(input).collect(),
            output: vec![output(Amount::ZERO, ScriptBuf::new_op_return([0; 32])), output(VALUE, to.clone())],
        };
        self.sign(&mut tx, false);
        self.others.push(tx.clone());
        tx
    }

    /// The transaction waits for a block.
    pub fn send(&mut self, tx: &Transaction) {
        self.chain.send(tx).expect("the chain takes the transaction");
    }

    /// The next block has this transaction and all waiting ones. Gives its height.
    pub fn mine(&mut self, tx: &Transaction) -> u32 {
        self.send(tx);
        self.chain.mine()
    }

    /// The next block has so many unknown transactions and behind them this one. Gives its height.
    pub fn mine_behind(&mut self, unknown: usize, tx: &Transaction) -> u32 {
        for _ in 0..unknown {
            let coin = self.coin(ScriptBuf::new());
            let other = self.pay(&[coin], &ScriptBuf::new());
            self.others.pop();
            self.send(&other);
        }
        self.mine(tx)
    }

    /// Writes an append with these entries into the next block. Its height r is the height of this block.
    pub fn append(&mut self, entries: &[Vec<u8>]) -> Txid {
        let tx = self.write(entries, &Form::default());
        self.mine(&tx);
        tx.compute_txid()
    }

    /// The same in the block with this height.
    pub fn append_at(&mut self, height: u32, entries: &[Vec<u8>]) -> Txid {
        self.chain.mine_to(height - 1);
        self.append(entries)
    }

    /// Writes a link to a new log into the next block.
    pub fn link(&mut self, takes: Takes) -> Txid {
        let next = self.new_log(&{ self.rules });
        let tx = self.write_link(next, takes, &Form::default());
        self.mine(&tx);
        tx.compute_txid()
    }

    /// The file of the last log loses its newest transaction. The transaction stays in the chain.
    pub fn lose(&mut self) -> WitnessBundle {
        self.log_mut().bundles.pop().expect("the log has an operation")
    }

    /// Every transaction of the logs as one that no log shows.
    pub fn transactions(&self) -> Vec<Tx> {
        let bundles = self.logs.iter().flat_map(|log| &log.bundles);
        bundles.map(|witness| Tx::new(witness.tx.clone(), self.chain.proof(&witness.tx.compute_txid()))).collect()
    }

    /// Everything that there is.
    pub fn files(&self) -> Files {
        let others = self.others.iter().map(|tx| Tx::new(tx.clone(), self.chain.proof(&tx.compute_txid())));
        Files {
            network: NETWORK,
            rule_set: RULE_SET,
            root: self.root(),
            logs: self.logs.iter().map(|log| log.file(&self.chain)).collect(),
            others: others.collect(),
            depth: 0,
        }
    }

    /// Everything that there is, as a program keeps it.
    pub fn log_files(&self) -> LogFiles {
        let files = self.files();
        let mut kept = LogFiles::new(files.network, self.rules.rule_set, files.root, 1);
        files.logs.iter().for_each(|log| assert_eq!(kept.add_part(log).expect("a log"), log.bundles.len()));
        files.others.into_iter().for_each(|tx| kept.add_other(tx).expect("a transaction beside the logs"));
        kept
    }

    /// The names with everything that there is.
    pub fn names(&self) -> Names {
        self.files().read(None, &self.chain).expect("the first log is a root")
    }

    /// The answer for a name with everything that there is.
    pub fn says(&self, name: &str) -> Says {
        self.names().says(name.as_bytes())
    }

    /// The answers for these names with everything that there is, each in one word.
    pub fn answers<const N: usize>(&self, names: [&str; N]) -> [String; N] {
        self.files().answers(names, &self.chain)
    }

    /// Mines until this height and gives the answer for a name.
    pub fn says_at(&mut self, height: u32, name: &str) -> Says {
        self.chain.mine_to(height);
        self.says(name)
    }

    /// The chain refuses this transaction.
    pub fn refusal(&self, tx: &Transaction) -> Option<NotTaken> {
        self.chain.clone().send(tx).err()
    }
}
