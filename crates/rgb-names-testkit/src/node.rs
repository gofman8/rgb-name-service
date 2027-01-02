//! A Bitcoin Core node with made-up blocks, as its RPC interface answers. It has no index of transactions. It checks
//! that each input exists and is spent once. It checks no signature and no lock time.
use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, Block, BlockHash, OutPoint, ScriptBuf, Transaction, TxIn, TxMerkleNode, TxOut, Txid};
use rgb_names_chain::block_proof;
use rgbstd::containers::SpvProof;
use serde_json::{Value, json};

use crate::chain::header;
use crate::server::{self, Answer};

/// The node. A copy of the value is the same node.
#[derive(Clone, Debug)]
pub struct TestNode {
    /// The address of the RPC interface.
    pub url: String,
    made: Arc<Mutex<Made>>,
}

#[derive(Debug)]
pub struct Made {
    /// Every block by its height, with its hash.
    blocks: Vec<(BlockHash, Block)>,
    waiting: Vec<Transaction>,
    /// Outputs from before the first block.
    funds: HashSet<OutPoint>,
    /// The node has deleted the blocks below this height.
    pub deleted: u32,
    /// The reason that the node gives for every transaction that it does not have.
    pub refuses: Option<String>,
    /// The node holds no output of a block in memory, so it does not say that a transaction has a block.
    pub forgets: bool,
    /// The node answers every question with an error.
    pub fails: bool,
    /// The time that each answer takes.
    pub delay: Duration,
    /// The methods that were asked.
    pub calls: Vec<String>,
    count: u64,
}

fn error(code: i64, message: &str) -> Answer {
    Err(json!({ "code": code, "message": message }))
}

/// The transaction makes this output, and somebody can spend it.
fn makes(tx: &Transaction, coin: &OutPoint) -> bool {
    let output = tx.output.get(coin.vout as usize);
    tx.compute_txid() == coin.txid && output.is_some_and(|output| !output.script_pubkey.is_op_return())
}

impl TestNode {
    /// A node whose newest block has this height. All blocks are empty.
    pub fn new(height: u32) -> Self {
        let made = Made {
            blocks: vec![],
            waiting: vec![],
            funds: HashSet::new(),
            deleted: 0,
            refuses: None,
            forgets: false,
            fails: false,
            delay: Duration::ZERO,
            calls: vec![],
            count: 0,
        };
        let made = Arc::new(Mutex::new(made));
        let own = made.clone();
        let url = server::node(move |method, params| {
            let delay = own.lock().expect("no panic").delay;
            thread::sleep(delay);
            own.lock().expect("no panic").answer(method, params)
        });
        let node = TestNode { url, made };
        node.mine_empty(height + 1);
        node
    }

    pub fn made(&self) -> MutexGuard<'_, Made> {
        self.made.lock().expect("no panic")
    }

    /// The methods that were asked since the last call.
    pub fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.made().calls)
    }

    /// These outputs exist from before the first block.
    pub fn fund(&self, coins: &[OutPoint]) {
        self.made().funds.extend(coins);
    }

    pub fn height(&self) -> u32 {
        self.made().height()
    }

    /// The transaction waits for a block. What waits and spends the same coins is gone.
    pub fn send(&self, tx: &Transaction) {
        let mut made = self.made();
        made.drop_rivals(tx);
        made.waiting.push(tx.clone());
    }

    /// The next block has exactly these transactions behind its first one. Gives its height.
    pub fn mine(&self, txs: &[&Transaction]) -> u32 {
        self.made().mine(txs)
    }

    /// Empty blocks.
    pub fn mine_empty(&self, count: u32) {
        for _ in 0..count {
            self.mine(&[]);
        }
    }

    /// The last blocks leave the chain. Their transactions wait again.
    pub fn remove(&self, count: usize) {
        let mut made = self.made();
        let left = made.blocks.len() - count;
        let back: Vec<_> = made.blocks.split_off(left).into_iter().flat_map(|(_, block)| block.txdata).collect();
        made.waiting.extend(back.into_iter().filter(|tx| !tx.is_coinbase()));
    }

    /// Nothing waits for a block any more.
    pub fn forget(&self) {
        self.made().waiting.clear();
    }

    /// The block proof of a transaction. None: it has no block.
    pub fn proof(&self, tx: &Txid) -> Option<SpvProof> {
        let made = self.made();
        (0..made.blocks.len()).rev().find_map(|height| {
            let ids: Vec<_> = made.blocks[height].1.txdata.iter().map(Transaction::compute_txid).collect();
            block_proof(height as u32, &ids, tx)
        })
    }
}

impl Made {
    fn height(&self) -> u32 {
        self.blocks.len() as u32 - 1
    }

    fn mine(&mut self, txs: &[&Transaction]) -> u32 {
        self.count += 1;
        let script_sig = ScriptBuf::from_bytes(self.count.to_le_bytes().to_vec());
        let first = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn { script_sig, ..Default::default() }],
            output: vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new() }],
        };
        for (at, tx) in txs.iter().enumerate() {
            let mut coins = tx.input.iter().map(|input| input.previous_output);
            let is_new = |coin: &OutPoint| txs[..at].iter().any(|other| makes(other, coin));
            assert!(coins.all(|coin| is_new(&coin) || self.exists(&coin)), "an input of a block is missing");
            self.waiting.retain(|other| other.compute_txid() != tx.compute_txid());
            self.drop_rivals(tx);
        }
        let txdata: Vec<_> = [first].into_iter().chain(txs.iter().map(|tx| (*tx).clone())).collect();
        let before = self.blocks.last().map_or(BlockHash::all_zeros(), |(hash, _)| *hash);
        let height = self.blocks.len() as u32;
        let mut block = Block { header: header(before, TxMerkleNode::all_zeros(), height), txdata };
        let root = block.compute_merkle_root().expect("a transaction");
        block.header = header(before, root, height);
        self.blocks.push((block.block_hash(), block));
        height
    }

    /// Takes away what waits and spends a coin of this transaction, with everything behind it.
    fn drop_rivals(&mut self, tx: &Transaction) {
        let spends =
            |other: &Transaction, coin: &OutPoint| other.input.iter().any(|input| input.previous_output == *coin);
        let mut gone: HashSet<Txid> = HashSet::new();
        for other in &self.waiting {
            let is_behind = other.input.iter().any(|input| gone.contains(&input.previous_output.txid));
            if is_behind || tx.input.iter().any(|input| spends(other, &input.previous_output)) {
                gone.insert(other.compute_txid());
            }
        }
        self.waiting.retain(|other| !gone.contains(&other.compute_txid()));
    }

    /// The transactions of all blocks, the newest block first.
    fn mined(&self) -> impl Iterator<Item = &Transaction> {
        self.blocks.iter().rev().flat_map(|(_, block)| &block.txdata)
    }

    /// A transaction of the chain or one that waits made the output, or it is older.
    fn exists(&self, coin: &OutPoint) -> bool {
        self.funds.contains(coin) || self.mined().chain(&self.waiting).any(|tx| makes(tx, coin))
    }

    fn spends<'a>(mut txs: impl Iterator<Item = &'a Transaction>, coin: &OutPoint) -> bool {
        txs.any(|tx| tx.input.iter().any(|input| input.previous_output == *coin))
    }

    /// Why the node does not take the transaction.
    fn refusal(&self, tx: &Transaction) -> Option<String> {
        let id = tx.compute_txid();
        if let Some(other) = self.waiting.iter().find(|other| other.compute_txid() == id) {
            let is_same = other.compute_wtxid() == tx.compute_wtxid();
            return Some(if is_same { "txn-already-in-mempool" } else { "txn-same-nonwitness-data-in-mempool" }.into());
        }
        let is_open = |vout| {
            let coin = OutPoint::new(id, vout);
            makes(tx, &coin) && !Self::spends(self.mined(), &coin)
        };
        let is_mined = self.mined().any(|other| other.compute_txid() == id);
        if !self.forgets && is_mined && (0..tx.output.len() as u32).any(is_open) {
            return Some("txn-already-known".into());
        }
        let mut coins = tx.input.iter().map(|input| input.previous_output);
        if coins.any(|coin| !self.exists(&coin) || Self::spends(self.mined(), &coin)) {
            return Some("missing-inputs".into());
        }
        self.refuses.clone()
    }

    fn block(&self, hash: &Value) -> Option<(u32, &Block)> {
        let hash = hash.as_str()?.parse().ok()?;
        let height = self.blocks.iter().rposition(|(other, _)| *other == hash)?;
        Some((height as u32, &self.blocks[height].1))
    }

    fn answer(&mut self, method: &str, params: &Value) -> Answer {
        self.calls.push(method.into());
        if self.fails {
            return error(-28, "a test");
        }
        match method {
            "getblockchaininfo" => {
                let height = self.height();
                let (hash, block) = &self.blocks[height as usize];
                Ok(json!({
                    "chain": "regtest", "blocks": height, "headers": height, "bestblockhash": hash,
                    "time": block.header.time,
                    "initialblockdownload": false,
                }))
            }
            "getblockhash" => {
                let block = params[0].as_u64().and_then(|height| self.blocks.get(height as usize));
                block.map_or_else(|| error(-8, "Block height out of range"), |(hash, _)| Ok(json!(hash)))
            }
            "getblockheader" => match self.block(&params[0]) {
                None => error(-5, "Block not found"),
                Some((_, block)) if params[1] == false => Ok(json!(serialize_hex(&block.header))),
                Some((height, _)) => Ok(json!({ "height": height })),
            },
            "getblock" => match self.block(&params[0]) {
                None => error(-5, "Block not found"),
                Some((height, _)) if height < self.deleted => error(-1, "Block not available (pruned data)"),
                Some((_, block)) => Ok(json!(serialize_hex(block))),
            },
            "gettxout" => {
                let id = params[0].as_str().and_then(|id| id.parse().ok()).expect("a transaction ID");
                let coin = OutPoint::new(id, params[1].as_u64().expect("a number") as u32);
                let waiting: &[_] = if params[2] == true { &self.waiting } else { &[] };
                let find = |txs: &[Transaction]| txs.iter().find(|tx| makes(tx, &coin)).cloned();
                let height = self.blocks.iter().position(|(_, block)| find(&block.txdata).is_some());
                let tx = height.map_or_else(|| find(waiting), |height| find(&self.blocks[height].1.txdata));
                if (tx.is_none() && !self.funds.contains(&coin)) || Self::spends(self.mined().chain(waiting), &coin) {
                    return Ok(Value::Null);
                }
                let confirmations = height.map_or(0, |height| self.blocks.len() - height);
                let hash = self.blocks.last().map(|(hash, _)| hash);
                let mut output = json!({ "bestblock": hash, "confirmations": confirmations });
                // a coin from before the first block has no value and no script
                if let Some(made) = tx.and_then(|tx| tx.output.get(coin.vout as usize).cloned()) {
                    output["value"] = json!(made.value.to_btc());
                    output["scriptPubKey"] = json!({ "hex": made.script_pubkey });
                }
                Ok(output)
            }
            "gettxspendingprevout" => {
                let spender = |output: &Value| {
                    let coin = format!("{}:{}", output["txid"].as_str().unwrap_or_default(), output["vout"]);
                    let coin: OutPoint = coin.parse().expect("an output");
                    let spends = |tx: &&Transaction| tx.input.iter().any(|input| input.previous_output == coin);
                    self.waiting.iter().find(spends).map(Transaction::compute_txid)
                };
                let answer = |output: &Value| match spender(output) {
                    Some(id) => json!({ "txid": output["txid"], "vout": output["vout"], "spendingtxid": id }),
                    None => output.clone(),
                };
                Ok(params[0].as_array().expect("a list").iter().map(answer).collect())
            }
            "getrawtransaction" => {
                let id = params[0].as_str().and_then(|text| text.parse().ok());
                match self.waiting.iter().find(|tx| Some(tx.compute_txid()) == id) {
                    Some(tx) if params[1] == 0 => Ok(json!(serialize_hex(tx))),
                    _ => error(-5, "No such mempool transaction. Use -txindex"),
                }
            }
            "testmempoolaccept" => {
                let tx: Transaction = deserialize_hex(params[0][0].as_str().expect("a text")).expect("a transaction");
                let refusal = self.refusal(&tx);
                Ok(json!([{ "txid": tx.compute_txid(), "allowed": refusal.is_none(), "reject-reason": refusal }]))
            }
            method => error(-32_601, &format!("the test node has no method {method}")),
        }
    }
}
