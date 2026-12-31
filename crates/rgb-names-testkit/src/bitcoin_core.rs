//! A Bitcoin Core node on a made-up regtest chain, over HTTP. It checks the smallest outputs, the lock time, the fee, the
//! replacement of waiting transactions, the size of their line, and at last each input with the consensus rules. A check
//! mines the blocks.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version};
use bitcoin::consensus::encode::{deserialize_hex, serialize, serialize_hex};
use bitcoin::constants::genesis_block;
use bitcoin::hashes::Hash;
use bitcoin::merkle_tree::calculate_root;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxMerkleNode, TxOut,
    Txid, transaction,
};
use serde_json::{Value, json};

use crate::copy_folder;
use crate::server::{self, Answer};

mod electrum;
pub use electrum::Fault;

/// The time from which the blocks count, and the seconds between two of them.
const START: u32 = 1_600_000_000;
const SPACING: u32 = 600;
/// The target of regtest.
const BITS: u32 = 0x207f_ffff;
/// The most waiting transactions of a cluster.
const CLUSTER: usize = 64;
/// The estimate of a fee in satoshis for 1,000 virtual bytes, if the node does not ask for more.
const ESTIMATE: u64 = 2_000;
/// The script that everybody can spend: `OP_TRUE`.
const OPEN: u8 = 0x51;

#[derive(Clone, Default)]
struct State {
    /// From height 0 on.
    blocks: Vec<Block>,
    /// The unspent outputs of the blocks with their heights.
    coins: HashMap<OutPoint, (TxOut, u32)>,
    /// The outputs that the transactions of each block spent.
    spent: Vec<Vec<(OutPoint, (TxOut, u32))>>,
    /// The waiting transactions in the order in which they came.
    pool: Vec<Transaction>,
    /// The transactions of the blocks that left the chain, with their blocks. The index of a node still has them.
    lost: Vec<(BlockHash, Transaction)>,
    /// The transactions outside of the chain that made the coins of [`TestCore::pay_waiting`].
    nobody: Vec<Transaction>,
    count: u32,
    /// The methods that programs called.
    calls: Vec<String>,
    /// The transactions that programs tried to send.
    tried: Vec<Txid>,
    /// The node takes no transaction.
    is_shut: bool,
    /// Why the node says no to each question about a transaction.
    refuses: Option<&'static str>,
    /// The lowest fee rate of a transaction that waits alone. 0 counts as 1 sat/vB.
    rate: u64,
    /// The chain of a node that loads its blocks.
    loads: Option<String>,
    /// The transactions of the blocks that come just before the answer to the next call of a method.
    comes: Option<(String, Vec<Vec<Transaction>>)>,
    /// The folder that the next call of a method copies, and the place of the copy.
    copies: Option<(String, PathBuf, PathBuf)>,
}

/// A node. A clone is the same node.
#[derive(Clone)]
pub struct TestCore {
    /// `http://host:port`.
    pub url: String,
    state: Arc<Mutex<State>>,
}

fn outputs(tx: &Transaction) -> Vec<(OutPoint, TxOut)> {
    let id = tx.compute_txid();
    tx.output.iter().zip(0..).map(|(output, n)| (OutPoint::new(id, n), output.clone())).collect()
}

fn inputs(tx: &Transaction) -> impl Iterator<Item = OutPoint> {
    tx.input.iter().map(|input| input.previous_output)
}

fn is_spent(tx: &Transaction, spent: &[TxOut]) -> bool {
    let utxo = |output: &TxOut| bitcoinconsensus::Utxo {
        script_pubkey: output.script_pubkey.as_bytes().as_ptr(),
        script_pubkey_len: output.script_pubkey.len() as u32,
        value: output.value.to_sat() as i64,
    };
    let (raw, all) = (serialize(tx), spent.iter().map(utxo).collect::<Vec<_>>());
    let verify = |(n, output): (usize, &TxOut)| {
        bitcoinconsensus::verify(output.script_pubkey.as_bytes(), output.value.to_sat(), &raw, Some(&all), n)
    };
    spent.iter().enumerate().all(|input| verify(input).is_ok())
}

/// The fees that the best chunks of this size pay together. The last one counts with its part.
fn best_fees(chunks: &[(u64, u64)], size: u64) -> f64 {
    let (mut chunks, mut left, mut fees) = (chunks.to_vec(), size, 0.0);
    chunks.sort_by_key(|(fee, weight)| std::cmp::Reverse(u128::from(*fee) * (1 << 64) / u128::from(*weight)));
    for (fee, weight) in chunks {
        let part = weight.min(left);
        fees += fee as f64 * part as f64 / weight as f64;
        left -= part;
    }
    fees
}

/// True if a part of the new chunks pays less than a part of the old ones with the same size.
fn pays_less(new: &[(u64, u64)], old: &[(u64, u64)]) -> bool {
    let all = |chunks: &[(u64, u64)]| chunks.iter().map(|(_, weight)| weight).sum::<u64>();
    (1..=all(new).max(all(old))).any(|size| best_fees(new, size) + 0.5 < best_fees(old, size))
}

fn error(code: i32, message: &str) -> Answer {
    Err(json!({ "code": code, "message": message }))
}

fn btc(sat: u64) -> f64 {
    Amount::from_sat(sat).to_btc()
}

impl State {
    fn height(&self) -> u32 {
        self.blocks.len() as u32 - 1
    }

    fn output(&self, coin: &OutPoint) -> Option<TxOut> {
        let waiting =
            || self.pool.iter().flat_map(outputs).find(|(output, _)| output == coin).map(|(_, output)| output);
        self.coins.get(coin).map(|(output, _)| output.clone()).or_else(waiting)
    }

    fn spender(&self, coin: &OutPoint) -> Option<&Transaction> {
        self.pool.iter().find(|tx| inputs(tx).any(|input| input == *coin))
    }

    fn waiting(&self, id: &Txid) -> Option<&Transaction> {
        self.pool.iter().find(|tx| tx.compute_txid() == *id)
    }

    fn fee(&self, tx: &Transaction) -> u64 {
        let spent: u64 = inputs(tx).filter_map(|coin| self.output(&coin)).map(|output| output.value.to_sat()).sum();
        spent.saturating_sub(tx.output.iter().map(|output| output.value.to_sat()).sum())
    }

    /// The transaction and all waiting ones that it spends from, the first ones first.
    fn before(&self, tx: &Transaction) -> Vec<Transaction> {
        let mut found = vec![];
        for parent in inputs(tx).filter_map(|coin| self.waiting(&coin.txid)) {
            found.extend(self.before(parent));
        }
        found.push(tx.clone());
        let mut seen = HashSet::new();
        found.retain(|tx| seen.insert(tx.compute_txid()));
        found
    }

    /// The transaction and all waiting ones that spend from it.
    fn behind(&self, tx: &Transaction) -> Vec<Transaction> {
        let mut found = vec![tx.clone()];
        for (coin, _) in outputs(tx) {
            found.extend(self.spender(&coin).map(|child| self.behind(child)).unwrap_or_default());
        }
        let mut seen = HashSet::new();
        found.retain(|tx| seen.insert(tx.compute_txid()));
        found
    }

    /// The estimate of a fee in satoshis for 1,000 virtual bytes. It is never below what the node asks for.
    fn estimate(&self) -> u64 {
        ESTIMATE.max(self.rate * 1_000)
    }

    /// The chunks of the line with this transaction: a child with a higher rate pays for what is in front of it.
    fn chunks(&self, tx: &Transaction) -> Vec<(u64, u64)> {
        let mut line = self.before(tx);
        line.extend(self.behind(tx).into_iter().skip(1));
        self.chunks_of(&line)
    }

    fn chunks_of(&self, line: &[Transaction]) -> Vec<(u64, u64)> {
        let mut chunks: Vec<(u64, u64)> = vec![];
        for tx in line {
            let mut chunk = (self.fee(tx), tx.weight().to_wu());
            while let Some(last) = chunks.pop_if(|last| chunk.0 * last.1 > last.0 * chunk.1) {
                chunk = (chunk.0 + last.0, chunk.1 + last.1);
            }
            chunks.push(chunk);
        }
        chunks
    }

    /// The number of the waiting transactions that hang together with this one, itself counted.
    fn cluster(&self, tx: &Transaction, gone: &[Transaction]) -> usize {
        let mut rest: Vec<_> = self.pool.iter().filter(|other| *other != tx && !gone.contains(other)).collect();
        let mut found = vec![tx];
        let mut at = 0;
        while let Some(one) = found.get(at).copied() {
            let id = one.compute_txid();
            let parents: Vec<_> = inputs(one).map(|coin| coin.txid).collect();
            let is_linked = |other: &&Transaction| {
                parents.contains(&other.compute_txid()) || inputs(other).any(|coin| coin.txid == id)
            };
            let (linked, others): (Vec<_>, Vec<_>) = rest.into_iter().partition(is_linked);
            found.extend(linked);
            rest = others;
            at += 1;
        }
        found.len()
    }

    fn is_final(&self, tx: &Transaction) -> bool {
        let open = tx.input.iter().any(|input| input.sequence.enables_absolute_lock_time());
        !open
            || match tx.lock_time {
                LockTime::Blocks(lock) => lock.to_consensus_u32() <= self.height(),
                LockTime::Seconds(time) => time.to_consensus_u32() < START + self.height() * SPACING,
            }
    }

    /// The waiting transactions that this one replaces, or why it does not come in.
    fn check(&self, tx: &Transaction) -> Result<Vec<Txid>, String> {
        let id = tx.compute_txid();
        if let Some(other) = self.waiting(&id) {
            let is_same = other.compute_wtxid() == tx.compute_wtxid();
            return Err(if is_same { "txn-already-in-mempool" } else { "txn-same-nonwitness-data-in-mempool" }.into());
        }
        if outputs(tx).iter().any(|(coin, _)| self.coins.contains_key(coin)) {
            return Err("txn-already-known".into());
        }
        if tx.output.iter().any(|output| output.value < output.script_pubkey.minimal_non_dust()) {
            return Err("dust".into());
        }
        if !self.is_final(tx) {
            return Err("non-final".into());
        }
        let rivals: Vec<_> = inputs(tx).filter_map(|coin| self.spender(&coin)).cloned().collect();
        let gone: Vec<_> = rivals.iter().flat_map(|rival| self.behind(rival)).collect();
        let spent =
            inputs(tx).map(|coin| self.output(&coin).filter(|_| !gone.iter().any(|tx| tx.compute_txid() == coin.txid)));
        let spent = spent.collect::<Option<Vec<_>>>().ok_or("missing-inputs")?;
        let (fee, size) = (self.fee(tx), tx.vsize() as u64);
        let left: u64 = spent.iter().map(|output| output.value.to_sat()).sum();
        if left < tx.output.iter().map(|output| output.value.to_sat()).sum() {
            return Err("bad-txns-in-belowout".into());
        }
        if fee < size * self.rate.max(1) {
            return Err("min relay fee not met".into());
        }
        let fees: HashMap<_, _> = gone.iter().map(|tx| (tx.compute_txid(), self.fee(tx))).collect();
        if !gone.is_empty() && fee < fees.values().sum::<u64>() + size {
            return Err("insufficient fee".into());
        }
        // a line with two of the rivals counts once
        let mut lines: HashMap<_, _> = HashMap::new();
        lines.extend(rivals.iter().map(|rival| (self.before(rival)[0].compute_txid(), self.chunks(rival))));
        if pays_less(&self.chunks_of(&self.before(tx)), &lines.into_values().flatten().collect::<Vec<_>>()) {
            return Err("replacement-failed".into());
        }
        if self.cluster(tx, &gone) > CLUSTER {
            return Err("too-large-cluster".into());
        }
        if !is_spent(tx, &spent) {
            return Err("mempool-script-verify-flag-failed (a script or a signature)".into());
        }
        Ok(fees.into_keys().collect())
    }

    fn send(&mut self, tx: &Transaction) -> Result<(), String> {
        let gone = self.check(tx)?;
        self.pool.retain(|tx| !gone.contains(&tx.compute_txid()));
        self.pool.push(tx.clone());
        Ok(())
    }

    /// A transaction that makes outputs from nothing. Each one has another ID.
    fn first(&mut self, output: Vec<TxOut>) -> Transaction {
        self.count += 1;
        let script_sig = ScriptBuf::from_bytes(self.count.to_le_bytes().to_vec());
        let input = vec![TxIn { script_sig, ..Default::default() }];
        Transaction { version: transaction::Version::TWO, lock_time: LockTime::ZERO, input, output }
    }

    /// The next block has these transactions behind a first one with these outputs.
    fn mine(&mut self, made: Vec<TxOut>, txs: Vec<Transaction>) -> Txid {
        let height = self.blocks.len() as u32;
        let txdata = [vec![self.first(made)], txs].concat();
        let mut spent = vec![];
        for tx in &txdata {
            for coin in inputs(tx).filter(|coin| !coin.is_null()) {
                spent.push(self.coins.remove_entry(&coin).expect("the output of an input"));
            }
            // nobody can spend an output with data, so a node does not keep it
            let coins = outputs(tx).into_iter().filter(|(_, output)| !output.script_pubkey.is_op_return());
            self.coins.extend(coins.map(|(coin, output)| (coin, (output, height))));
        }
        let root = calculate_root(txdata.iter().map(|tx| tx.compute_txid().to_raw_hash())).expect("a transaction");
        let before = self.blocks.last().map_or(BlockHash::all_zeros(), Block::block_hash);
        let header = header(before, TxMerkleNode::from_raw_hash(root), height);
        let first = txdata[0].compute_txid();
        self.blocks.push(Block { header, txdata });
        self.spent.push(spent);
        // a waiting transaction that lost its coin or stands in the block now is gone
        for tx in std::mem::take(&mut self.pool) {
            let _ = self.send(&tx);
        }
        first
    }

    fn remove(&mut self) -> Vec<Transaction> {
        let block = self.blocks.pop().expect("a block");
        let hash = block.block_hash();
        self.lost.extend(block.txdata.iter().map(|tx| (hash, tx.clone())));
        for (coin, _) in block.txdata.iter().flat_map(outputs) {
            self.coins.remove(&coin);
        }
        let made: HashSet<_> = block.txdata.iter().map(Transaction::compute_txid).collect();
        let spent = self.spent.pop().expect("the outputs of the block");
        self.coins.extend(spent.into_iter().filter(|(coin, _)| !made.contains(&coin.txid)));
        block.txdata.into_iter().skip(1).collect()
    }

    fn answer(&mut self, method: &str, params: &Value) -> Answer {
        self.calls.push(method.into());
        if let Some((_, blocks)) = self.comes.take_if(|(at, _)| at == method) {
            blocks.into_iter().for_each(|txs| _ = self.mine(vec![], txs));
        }
        if let Some((_, from, to)) = self.copies.take_if(|(at, ..)| at == method) {
            copy_folder(&from, &to);
        }
        let coin = |txid: &Value, vout: &Value| {
            Some(OutPoint::new(txid.as_str()?.parse().ok()?, vout.as_u64()?.try_into().ok()?))
        };
        let id = |value: &Value| value.as_str().and_then(|text| text.parse::<Txid>().ok());
        let place = |hash: &Value| {
            let hash = hash.as_str().and_then(|text| text.parse::<BlockHash>().ok());
            self.blocks.iter().position(|block| Some(block.block_hash()) == hash)
        };
        let tip = self.blocks[self.blocks.len() - 1].block_hash();
        let transaction = |hex: &Value| hex.as_str().and_then(|hex| deserialize_hex::<Transaction>(hex).ok());
        match method {
            "getblockchaininfo" => Ok(json!({
                "chain": self.loads.as_deref().unwrap_or("regtest"), "blocks": self.height(),
                "headers": self.height(), "bestblockhash": tip, "time": START + self.height() * SPACING,
                "initialblockdownload": self.loads.is_some(),
            })),
            "getbestblockhash" => Ok(json!(tip)),
            "getblockhash" => match params[0].as_u64().and_then(|height| self.blocks.get(height as usize)) {
                Some(block) => Ok(json!(block.block_hash())),
                None => error(-8, "Block height out of range"),
            },
            "getblockheader" => match place(&params[0]) {
                Some(at) if params[1] == json!(false) => Ok(json!(serialize_hex(&self.blocks[at].header))),
                Some(at) => Ok(json!({ "height": at })),
                None => error(-5, "Block not found"),
            },
            "getblock" => match place(&params[0]) {
                Some(at) if params[1] == json!(1) => {
                    let ids: Vec<_> = self.blocks[at].txdata.iter().map(Transaction::compute_txid).collect();
                    Ok(json!({ "height": at, "tx": ids }))
                }
                Some(at) => Ok(json!(serialize_hex(&self.blocks[at]))),
                None => error(-5, "Block not found"),
            },
            "gettxout" => {
                let Some(coin) = coin(&params[0], &params[1]) else { return error(-8, "no output") };
                let waiting = params[2] != json!(false);
                let found = match self.coins.get(&coin) {
                    Some((output, height)) => Some((output.clone(), self.height() + 1 - height)),
                    None => self.output(&coin).filter(|_| waiting).map(|output| (output, 0)),
                };
                let found = found.filter(|_| !waiting || self.spender(&coin).is_none());
                Ok(found.map_or(Value::Null, |(output, confirmations)| {
                    json!({
                        "bestblock": tip, "confirmations": confirmations, "value": btc(output.value.to_sat()),
                        "scriptPubKey": { "hex": output.script_pubkey.to_hex_string() },
                    })
                }))
            }
            "gettxspendingprevout" => {
                let coins = params[0].as_array().cloned().unwrap_or_default();
                let answer = |output: &Value| {
                    let spender = coin(&output["txid"], &output["vout"]).and_then(|coin| self.spender(&coin));
                    let mut answer = output.clone();
                    if let Some(tx) = spender {
                        answer["spendingtxid"] = json!(tx.compute_txid());
                    }
                    answer
                };
                Ok(coins.iter().map(answer).collect())
            }
            "getrawtransaction" => {
                let lost = self.lost.iter().rev();
                let all = self.pool.iter().chain(self.blocks.iter().flat_map(|block| &block.txdata));
                let mut all = all.chain(lost.clone().map(|(_, tx)| tx));
                let found = id(&params[0]).and_then(|id| all.find(|tx| tx.compute_txid() == id));
                match (found, place(&params[2])) {
                    (None, _) => server::unknown_transaction(),
                    // with a block the node also shows the outputs that the transaction spent
                    (Some(tx), Some(at)) if params[1] == json!(2) => {
                        let spent = |coin: OutPoint| self.spent[at].iter().find(|(spent, _)| *spent == coin);
                        let input = |(coin, (output, _)): &(OutPoint, (TxOut, u32))| {
                            let script = json!({ "hex": output.script_pubkey.to_hex_string() });
                            let prevout = json!({ "value": btc(output.value.to_sat()), "scriptPubKey": script });
                            json!({ "txid": coin.txid, "vout": coin.vout, "prevout": prevout })
                        };
                        let shown = |coin| spent(coin).map_or_else(|| json!({ "coinbase": "" }), input);
                        Ok(json!({ "txid": tx.compute_txid(), "vin": inputs(tx).map(shown).collect::<Vec<_>>() }))
                    }
                    (Some(tx), _) if params[1] == json!(1) => {
                        let has_it = |block: &Block| block.txdata.contains(tx);
                        let block = |at: usize| {
                            let hash = self.blocks[at].block_hash();
                            json!({ "blockhash": hash, "confirmations": self.blocks.len() - at })
                        };
                        let mut lost = lost.filter(|(_, lost)| lost == tx && !self.pool.contains(tx));
                        let left = || Some(json!({ "blockhash": lost.next()?.0, "confirmations": 0 }));
                        Ok(self.blocks.iter().position(has_it).map(block).or_else(left).unwrap_or_else(|| json!({})))
                    }
                    (Some(tx), _) => Ok(json!(serialize_hex(tx))),
                }
            }
            "estimatesmartfee" => Ok(json!({ "feerate": btc(self.estimate()), "blocks": 2 })),
            "getindexinfo" => Ok(json!({ "txindex": { "synced": true, "best_block_height": self.height() } })),
            "getmempoolentry" => {
                let Some(tx) = id(&params[0]).and_then(|id| self.waiting(&id)) else {
                    return error(-5, "Transaction not in mempool");
                };
                let fees = |txs: &[Transaction]| btc(txs.iter().map(|tx| self.fee(tx)).sum());
                let (before, behind) = (self.before(tx), self.behind(tx));
                Ok(json!({
                    "vsize": tx.vsize(), "ancestorcount": before.len(),
                    "ancestorsize": before.iter().map(Transaction::vsize).sum::<usize>(),
                    "fees": {
                        "base": btc(self.fee(tx)), "modified": btc(self.fee(tx)), "ancestor": fees(&before),
                        "descendant": fees(&behind),
                    },
                }))
            }
            "getmempoolcluster" => {
                let Some(tx) = id(&params[0]).and_then(|id| self.waiting(&id)) else {
                    return error(-5, "Transaction not in mempool");
                };
                let chunk = |(fee, weight): &(u64, u64)| json!({ "chunkfee": btc(*fee), "chunkweight": weight });
                Ok(json!({ "chunks": self.chunks(tx).iter().map(chunk).collect::<Vec<_>>() }))
            }
            "testmempoolaccept" => {
                let Some(tx) = transaction(&params[0][0]) else { return error(-22, "TX decode failed") };
                let fees = json!({ "base": btc(self.fee(&tx)) });
                let mut answer =
                    json!({ "txid": tx.compute_txid(), "allowed": true, "vsize": tx.vsize(), "fees": fees });
                let refusal = self.refuses.map(str::to_owned).or_else(|| self.check(&tx).err());
                if let Some(reason) = refusal {
                    (answer["allowed"], answer["reject-reason"]) = (json!(false), json!(reason));
                }
                Ok(json!([answer]))
            }
            "sendrawtransaction" => {
                let Some(tx) = transaction(&params[0]) else { return error(-22, "TX decode failed") };
                self.tried.push(tx.compute_txid());
                if self.is_shut {
                    return error(-26, "the test shut the node");
                }
                // the third value of the call is the most that a transaction can burn, and without it nothing
                let most = params[2].as_f64().unwrap_or_default();
                if tx.output.iter().any(|output| output.script_pubkey.is_op_return() && output.value.to_btc() > most) {
                    return error(-25, "Unspendable output exceeds maximum configured by user (maxburnamount)");
                }
                match self.send(&tx) {
                    Err(reason) if reason == "txn-already-known" => {
                        error(-27, "Transaction outputs already in utxo set")
                    }
                    Err(reason) if !reason.ends_with("-in-mempool") => error(-26, &reason),
                    _ => Ok(json!(tx.compute_txid())),
                }
            }
            _ => error(-32601, "Method not found"),
        }
    }
}

/// A header with enough work for regtest.
fn header(prev_blockhash: BlockHash, merkle_root: TxMerkleNode, height: u32) -> Header {
    let (time, bits) = (START + height * SPACING, CompactTarget::from_consensus(BITS));
    let mut header = Header { version: Version::TWO, prev_blockhash, merkle_root, time, bits, nonce: 0 };
    while header.validate_pow(header.target()).is_err() {
        header.nonce += 1;
    }
    header
}

impl TestCore {
    /// A node with empty blocks up to this height.
    pub fn new(height: u32) -> Self {
        // a wallet compares the first block with the one of its network
        let mut state =
            State { blocks: vec![genesis_block(Network::Regtest)], spent: vec![vec![]], ..State::default() };
        while state.height() < height {
            state.mine(vec![], vec![]);
        }
        TestCore::with(state)
    }

    fn with(state: State) -> Self {
        let state = Arc::new(Mutex::new(state));
        let own = state.clone();
        let url = server::node(move |method, params| own.lock().expect("no panic").answer(method, params));
        TestCore { url, state }
    }

    /// A second node that has what this one has now. Nothing goes from one to the other later.
    pub fn second(&self) -> Self {
        TestCore::with(self.state().clone())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("no panic")
    }

    /// The time of the block at this height.
    pub fn time(&self, height: u32) -> u32 {
        START + height * SPACING
    }

    pub fn height(&self) -> u32 {
        self.state().height()
    }

    /// The node belongs to this chain and says that it still loads the blocks. On regtest this does not matter.
    pub fn load_blocks(&self, chain: &str) {
        self.state().loads = Some(chain.into());
    }

    /// The methods that programs called since the last call.
    pub fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.state().calls)
    }

    /// The transactions that programs tried to send since the last call.
    pub fn tried(&self) -> Vec<Txid> {
        std::mem::take(&mut self.state().tried)
    }

    /// The next block has a transaction with these outputs, and nothing else.
    pub fn pay(&self, outputs: &[TxOut]) -> Txid {
        self.state().mine(outputs.to_vec(), vec![])
    }

    /// A transaction with these outputs that waits for a block. It pays its fee from an output of nobody.
    pub fn pay_waiting(&self, outputs: &[TxOut]) -> Txid {
        let fee = Amount::from_sat(10_000);
        let value = outputs.iter().map(|output| output.value).sum::<Amount>() + fee;
        let open = TxOut { value, script_pubkey: ScriptBuf::from_bytes(vec![OPEN]) };
        let mut state = self.state();
        let made = state.first(vec![open.clone()]);
        let (coin, height) = (OutPoint::new(made.compute_txid(), 0), state.height());
        state.nobody.push(made);
        state.coins.insert(coin, (open, height));
        let input = vec![TxIn { previous_output: coin, ..Default::default() }];
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output: outputs.to_vec(),
        };
        state.send(&tx).expect("the node takes the payment");
        tx.compute_txid()
    }

    /// The transaction waits for a block, or the reason why not.
    pub fn send(&self, tx: &Transaction) -> Result<(), String> {
        self.state().send(tx)
    }

    /// The next block takes all waiting transactions.
    pub fn mine(&self) -> u32 {
        let mut state = self.state();
        let waiting = state.pool.clone();
        state.mine(vec![], waiting);
        state.height()
    }

    /// The next block has exactly these transactions. `tried` gives only what comes behind it.
    pub fn mine_these(&self, txs: &[Transaction]) -> u32 {
        let mut state = self.state();
        state.mine(vec![], txs.to_vec());
        state.tried.clear();
        state.height()
    }

    /// Mines blocks without the waiting transactions until this height.
    pub fn mine_to(&self, height: u32) {
        while self.height() < height {
            self.mine_these(&[]);
        }
    }

    /// The next blocks have exactly these transactions. They come just before the answer to the next call of a method.
    pub fn mine_at(&self, method: &str, blocks: Vec<Vec<Transaction>>) {
        self.state().comes = Some((method.into(), blocks));
    }

    /// The next call of a method first copies a folder, so the copy is what a program leaves that stops at this call.
    pub fn copy_at(&self, method: &str, folder: &Path, to: &Path) {
        self.state().copies = Some((method.into(), folder.into(), to.into()));
    }

    /// The block at this height and every later one leave the chain. Their transactions wait again.
    pub fn remove(&self, height: u32) {
        let mut state = self.state();
        let mut back = vec![];
        while state.height() >= height {
            back.splice(0..0, state.remove());
        }
        back.append(&mut state.pool);
        for tx in back {
            let _ = state.send(&tx);
        }
    }

    /// The same at once with blocks that come instead. The node loses every waiting transaction.
    pub fn replace(&self, height: u32, blocks: Vec<Vec<Transaction>>) {
        let mut state = self.state();
        while state.height() >= height {
            state.remove();
        }
        state.pool.clear();
        blocks.into_iter().for_each(|txs| _ = state.mine(vec![], txs));
    }

    /// The node builds its index again, so it does not know the blocks that left the chain any more.
    pub fn reindex(&self) {
        self.state().lost.clear();
    }

    /// The node loses every waiting transaction.
    pub fn forget(&self) {
        self.state().pool.clear();
    }

    /// The node takes no transaction from a program as long as it is shut.
    pub fn shut(&self, is_shut: bool) {
        self.state().is_shut = is_shut;
    }

    /// The node answers each question about a transaction with this refusal, but it takes them all the same.
    pub fn refuse(&self, reason: Option<&'static str>) {
        self.state().refuses = reason;
    }

    /// The node takes no new transaction below this fee rate in sat/vB.
    pub fn ask_rate(&self, rate: u64) {
        self.state().rate = rate;
    }

    /// The waiting transactions in the order in which they came.
    pub fn waiting(&self) -> Vec<Transaction> {
        self.state().pool.clone()
    }

    /// The block at this height.
    pub fn block(&self, height: u32) -> Block {
        self.state().blocks[height as usize].clone()
    }

    /// The height of the block with this transaction.
    pub fn place(&self, tx: &Txid) -> Option<u32> {
        let state = self.state();
        let has = |block: &Block| block.txdata.iter().any(|found| found.compute_txid() == *tx);
        state.blocks.iter().position(has).map(|at| at as u32)
    }

    /// The fee and the virtual size of a waiting transaction.
    pub fn fee(&self, tx: &Txid) -> Option<(u64, u64)> {
        let state = self.state();
        state.waiting(tx).map(|tx| (state.fee(tx), tx.vsize() as u64))
    }
}
