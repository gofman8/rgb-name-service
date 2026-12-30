//! A registrar with test keys on the chain of the stack: real coins, signatures and fees. It writes with the public
//! writer and keeps the files of its logs. It does not send its transactions.
use std::collections::HashMap;

use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_names::audit_log::writer::{self, SEQUENCE, WriteError};
use rgb_names::audit_log::{Leaf, Log, LogKeys, Rules, Tx};
use rgb_names_chain::block_proof;
use rgb_names_testkit::{NETWORK, TestKeys};
use rgb_names_verify::log_files::LogFiles;
use rgbstd::containers::{SpvProof, WitnessBundle};
use rgbstd::{ContractId, Genesis, Operation};
use serde_json::json;

use crate::stack::{Node, Stack};

/// The coins of a new log. The link coin never holds less than the log coin.
/// The creation time of each log.
const TIME: i64 = 1_800_000_000;
const LOG_COIN: Amount = Amount::from_sat(2_000_000);
const LINK_COIN: Amount = Amount::from_sat(3_000_000);
/// The fee of each transaction.
const FEE: Amount = Amount::from_sat(1_000);

/// A copy of it can write another version of the next transaction.
#[derive(Clone)]
pub struct TestRegistrar {
    /// The logs, and the transactions that no log shows. [`TestRegistrar::prove`] sets their block proofs.
    pub files: LogFiles,
    rules: Rules,
    /// The log that goes on.
    log: ContractId,
    /// The keys of each log.
    keys: HashMap<ContractId, TestKeys>,
    /// Every output that the registrar can spend.
    coins: HashMap<OutPoint, (TxOut, TestKeys)>,
    /// The height and the transactions of each block that the registrar has read.
    blocks: HashMap<BlockHash, (u64, Vec<Txid>)>,
}

/// The six keys of the log with this number, from 0 to 24. No two numbers have a key in common.
pub fn test_keys(log: u8) -> TestKeys {
    let key = |n| 10 * log + n;
    TestKeys::new([1, 2, 3].map(key), [4, 5, 6].map(key))
}

/// Pays a script and gives the new output, which waits for a block.
pub fn paid(stack: &Stack, script: &ScriptBuf, value: Amount) -> (OutPoint, TxOut) {
    let payment = stack.pay(script, value);
    // the miner has its change at the other output
    let found = (0..).zip(&payment.output).find(|(_, output)| output.script_pubkey == *script);
    let (vout, output) = found.expect("the payment");
    (OutPoint { txid: payment.compute_txid(), vout }, output.clone())
}

/// Pays the two addresses of a new log and mines until both coins have the confirmation depth.
fn new_log(
    stack: &Stack,
    rules: &Rules,
    before: Option<ContractId>,
    keys: &LogKeys,
) -> (Genesis, [(OutPoint, TxOut); 2]) {
    let address = keys.log_address();
    let coins = [paid(stack, &address, LOG_COIN), paid(stack, &keys.link_address(), LINK_COIN)];
    stack.mine(rules.smallest_depth.into());
    let genesis = writer::genesis(NETWORK, rules, before, &address, coins[0].0, coins[1].0, TIME);
    (genesis.expect("the rules field of a root"), coins)
}

impl TestRegistrar {
    /// A registrar with one log without an append. The contract ID of this log is the root ID.
    pub fn new(stack: &Stack, rules: Rules, keys: TestKeys) -> Self {
        let (genesis, coins) = new_log(stack, &rules, None, &keys.public());
        let log = genesis.contract_id();
        let files = LogFiles::new(NETWORK, rules.rule_set, log, 1);
        let (no_keys, no_coins, blocks) = Default::default();
        let mut registrar = TestRegistrar { files, rules, log, keys: no_keys, coins: no_coins, blocks };
        registrar.add_log(&genesis, coins, keys);
        registrar
    }

    /// Makes a log with the same rules and these keys that can follow the last log. It waits for a link that names it.
    pub fn next_log(&mut self, stack: &Stack, keys: TestKeys) -> ContractId {
        self.next_log_behind(self.log, stack, keys)
    }

    /// The same for a log that can follow the log `before`.
    pub fn next_log_behind(&mut self, before: ContractId, stack: &Stack, keys: TestKeys) -> ContractId {
        let (genesis, coins) = new_log(stack, &self.rules, Some(before), &keys.public());
        self.add_log(&genesis, coins, keys)
    }

    fn add_log(&mut self, genesis: &Genesis, coins: [(OutPoint, TxOut); 2], keys: TestKeys) -> ContractId {
        let log = self.files.add_log(genesis).expect("a log with the rules of the root");
        self.keys.insert(log, keys);
        self.coins.extend(coins.map(|(coin, output)| (coin, (output, keys))));
        log
    }

    pub fn root(&self) -> ContractId {
        self.files.root()
    }

    /// The log that goes on.
    pub fn log(&self) -> &Log {
        self.files.log(self.log).expect("a log of the registrar")
    }

    /// The last log coin.
    pub fn log_coin(&self) -> OutPoint {
        self.log().append_coin().expect("a log that goes on has an append right")
    }

    /// The keys of the log that goes on.
    pub fn keys(&self) -> TestKeys {
        self.keys[&self.log]
    }

    /// The next append, by the daily keys. The block behind `newest_block` can take it.
    pub fn append(&mut self, entries: &[Vec<u8>], newest_block: u32) -> Transaction {
        let value = self.value(&[self.log_coin()]);
        let witness = writer::append(self.log(), entries, &[], value, newest_block);
        self.finish(witness, Leaf::Daily, self.log)
    }

    /// Takes an append that somebody else built into the log.
    pub fn take(&mut self, witness: &WitnessBundle) {
        self.files.add(self.log, witness).expect("the log takes the operation");
        let own = OutPoint { txid: witness.tx.compute_txid(), vout: 1 };
        self.coins.insert(own, (witness.tx.output[1].clone(), self.keys[&self.log]));
    }

    /// The link to `next`, which goes on then. The offline keys sign each input. `coins` are the inputs behind the link
    /// coin, as in [`writer::link`].
    pub fn link(&mut self, next: ContractId, takes_append_right: bool, coins: &[OutPoint]) -> Transaction {
        let value = self.value(&[&[self.link_coin()], coins].concat());
        let to = self.files.log(next).expect("a log of the registrar").address().clone();
        let witness = writer::link(self.log(), next, takes_append_right, coins, &to, value);
        let tx = self.finish(witness, Leaf::Offline, next);
        self.log = next;
        tx
    }

    /// Moves the link right to a new coin at the link address.
    pub fn move_link(&mut self) -> Transaction {
        let (to, value) = (self.keys().public().link_address(), self.value(&[self.link_coin()]));
        let witness = writer::move_link(self.log(), &[], &to, value);
        self.finish(witness, Leaf::Offline, self.log)
    }

    /// A wrong payment: the daily keys spend the last log coin without an operation. Its output 1 pays `to`.
    pub fn pay(&mut self, to: &ScriptBuf) -> Transaction {
        let coin = self.log_coin();
        let input = bitcoin::TxIn { previous_output: coin, sequence: SEQUENCE, ..Default::default() };
        let output = |value, script_pubkey| TxOut { value, script_pubkey };
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![input],
            output: vec![
                output(Amount::ZERO, ScriptBuf::new_op_return([0; 32])),
                output(self.value(&[coin]), to.clone()),
            ],
        };
        self.sign(&mut tx, Leaf::Daily);
        self.files.add_other(Tx::new(tx.clone(), None)).expect("few wrong payments");
        tx
    }

    /// Gives each transaction the block proof that the node has for it now, or none.
    pub fn prove(&mut self, node: &Node) {
        let logs: Vec<_> = self.keys.keys().copied().collect();
        for log in logs {
            let txs: Vec<_> = self.files.log(log).into_iter().flat_map(Log::txs).map(Tx::id).collect();
            for (at, tx) in txs.iter().enumerate() {
                let proof = self.block_proof(node, tx);
                self.files.prove(log, at, proof);
            }
        }
        for tx in self.files.copy().others.clone() {
            let proof = self.block_proof(node, &tx.id());
            self.files.add_other(Tx::new(tx.tx().clone(), proof)).expect("few wrong payments");
        }
    }

    /// The block proof of a transaction. None: it has no block of the active chain.
    fn block_proof(&mut self, node: &Node, tx: &Txid) -> Option<SpvProof> {
        let known = match node.try_rpc("getrawtransaction", json!([tx, 1])) {
            Err(e) if e.contains("No such mempool or blockchain transaction") => return None,
            known => known.expect("the node answers"),
        };
        // a transaction of a block that left the chain has no confirmation
        known["confirmations"].as_u64().filter(|count| *count > 0)?;
        let hash = serde_json::from_value(known["blockhash"].clone()).expect("a block hash");
        let (height, ids) = self.blocks.entry(hash).or_insert_with(|| {
            let (height, block) = node.core().block(&hash).expect("a block");
            (height, block.txdata.iter().map(Transaction::compute_txid).collect())
        });
        block_proof(*height as u32, ids, tx)
    }

    fn link_coin(&self) -> OutPoint {
        self.log().link_coin().expect("a log that goes on has a link right")
    }

    /// The value of these coins less the fee.
    fn value(&self, coins: &[OutPoint]) -> Amount {
        coins.iter().map(|coin| self.coins[coin].0.value).sum::<Amount>() - FEE
    }

    /// Signs the transaction and takes it into the log that goes on. Its output 1 belongs to the keys of the log `to`.
    fn finish(&mut self, witness: Result<WitnessBundle, WriteError>, leaf: Leaf, to: ContractId) -> Transaction {
        let mut witness = witness.expect("RGB accepts the operation");
        self.sign(&mut witness.tx, leaf);
        self.files.add(self.log, &witness).expect("the log takes the operation");
        let own = OutPoint { txid: witness.tx.compute_txid(), vout: 1 };
        self.coins.insert(own, (witness.tx.output[1].clone(), self.keys[&to]));
        witness.tx
    }

    /// Signs each input. The keys of `leaf` spend the coins at a log address.
    fn sign(&self, tx: &mut Transaction, leaf: Leaf) {
        let secp = Secp256k1::new();
        let coins: Vec<_> = tx.input.iter().map(|input| &self.coins[&input.previous_output]).collect();
        let spent: Vec<_> = coins.iter().map(|(output, _)| output.clone()).collect();
        for (n, (output, keys)) in coins.into_iter().enumerate() {
            let is_link_coin = output.script_pubkey == keys.public().link_address();
            keys.sign(&secp, tx, &spent, n, if is_link_coin { Leaf::Link } else { leaf });
        }
    }
}
