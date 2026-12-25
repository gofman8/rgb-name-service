//! An Electrum server on the chain of a [`TestCore`]. It finds the transactions of a script as a real one does.
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{Hash, sha256, sha256d};
use bitcoin::{Block, OutPoint, Script, Transaction, Txid};
use serde_json::{Value, json};

use super::{State, TestCore, btc, error, inputs, outputs};
use crate::server::{self, Answer};

/// The most headers of one answer.
const HEADERS: usize = 2_016;
/// The estimate of a fee in satoshis for 1,000 virtual bytes.
const ESTIMATE: u64 = 2_000;

/// What is wrong with an Electrum server.
#[derive(Default)]
pub struct Fault {
    /// It stands still at the block with this height. 0: it does not.
    pub stands_at: AtomicU32,
    /// It has an error for every question.
    pub refuses: AtomicBool,
}

/// The name of a script for an Electrum server: its hash from the last byte to the first one.
fn name_of(script: &Script) -> String {
    sha256d::Hash::from_byte_array(sha256::Hash::hash(script.as_bytes()).to_byte_array()).to_string()
}

/// The hashes beside the way from a transaction to the root of its block.
fn branch(block: &Block, position: usize) -> Vec<String> {
    let mut level: Vec<_> = block.txdata.iter().map(|tx| tx.compute_txid().to_raw_hash()).collect();
    let (mut at, mut found) = (position, vec![]);
    while level.len() > 1 {
        // a level with an odd length repeats its last node
        level.extend((level.len() % 2 == 1).then(|| level[level.len() - 1]));
        found.push(level[at ^ 1].to_string());
        let parent = |two: &[sha256d::Hash; 2]| sha256d::Hash::hash(&two.map(Hash::to_byte_array).concat());
        level = level.as_chunks::<2>().0.iter().map(parent).collect();
        at /= 2;
    }
    found
}

/// A transaction with its height, and its position in the block. A waiting one has the height 0.
type Found<'a> = (&'a Transaction, usize, usize);

impl State {
    /// The blocks in their order, and then what waits.
    fn listed(&self) -> impl Iterator<Item = Found<'_>> {
        let blocks = self.blocks.iter().enumerate();
        let mined = blocks.flat_map(|(at, block)| block.txdata.iter().enumerate().map(move |(n, tx)| (tx, at, n)));
        mined.chain(self.pool.iter().map(|tx| (tx, 0, 0)))
    }

    /// The transactions that pay to a script or spend from it, and its outputs that nothing spends.
    fn history(&self, name: &str) -> (Vec<Found<'_>>, Vec<(OutPoint, u64, usize)>) {
        let (mut found, mut own, mut spent) = (vec![], vec![], HashSet::new());
        for (tx, at, n) in self.listed() {
            let is_own = |(_, output): &(OutPoint, bitcoin::TxOut)| name_of(&output.script_pubkey) == name;
            let paid: Vec<_> = outputs(tx).into_iter().filter(is_own).collect();
            let spends: Vec<_> = inputs(tx).filter(|coin| own.iter().any(|(own, _, _)| own == coin)).collect();
            if !paid.is_empty() || !spends.is_empty() {
                found.push((tx, at, n));
            }
            own.extend(paid.into_iter().map(|(coin, output)| (coin, output.value.to_sat(), at)));
            spent.extend(spends);
        }
        own.retain(|(coin, _, _)| !spent.contains(coin));
        (found, own)
    }

    fn electrum(&self, method: &str, params: &Value) -> Answer {
        let number = |n: usize| params[n].as_u64().and_then(|number| usize::try_from(number).ok());
        let block = |n: usize| number(n).and_then(|height| self.blocks.get(height));
        let find = || {
            let id = params[0].as_str().and_then(|text| text.parse::<Txid>().ok());
            // a wallet also asks for what the made-up payments spend
            let nobody = self.nobody.iter().map(|tx| (tx, 0, 0));
            self.listed().chain(nobody).find(|(tx, _, _)| Some(tx.compute_txid()) == id)
        };
        let history = || self.history(params[0].as_str().unwrap_or_default());
        match method {
            "server.ping" => Ok(Value::Null),
            "blockchain.estimatefee" | "blockchain.relayfee" => Ok(json!(btc(ESTIMATE))),
            "blockchain.headers.subscribe" => {
                Ok(json!({ "height": self.height(), "hex": serialize_hex(&self.blocks[self.blocks.len() - 1].header) }))
            }
            "blockchain.block.header" => match block(0) {
                Some(block) => Ok(json!(serialize_hex(&block.header))),
                None => error(1, "no block at this height"),
            },
            "blockchain.block.headers" => {
                let (from, count) = (number(0).unwrap_or(usize::MAX), number(1).unwrap_or_default().min(HEADERS));
                let part: Vec<_> = self.blocks.iter().skip(from).take(count).collect();
                let hex: String = part.iter().map(|block| serialize_hex(&block.header)).collect();
                Ok(json!({ "count": part.len(), "hex": hex, "max": HEADERS }))
            }
            "blockchain.transaction.id_from_pos" => {
                let position = number(1).unwrap_or(usize::MAX);
                match block(0).and_then(|block| Some((block, block.txdata.get(position)?.compute_txid()))) {
                    Some((block, tx)) if params[2] == json!(true) => {
                        Ok(json!({ "tx_hash": tx, "merkle": branch(block, position) }))
                    }
                    Some((_, tx)) => Ok(json!(tx)),
                    None => error(1, "no transaction at this position"),
                }
            }
            "blockchain.transaction.get" => match find() {
                // no server gives out the first transaction of the chain
                Some((tx, 0, _)) if *tx == self.blocks[0].txdata[0] => error(
                    -5,
                    "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved",
                ),
                Some((tx, at, _)) if params[1] == json!(true) => {
                    let mut answer = json!({ "hex": serialize_hex(tx), "txid": tx.compute_txid() });
                    if at > 0 {
                        answer["confirmations"] = json!(self.blocks.len() - at);
                        answer["blocktime"] = json!(self.blocks[at].header.time);
                        answer["blockhash"] = json!(self.blocks[at].block_hash());
                    }
                    Ok(answer)
                }
                Some((tx, _, _)) => Ok(json!(serialize_hex(tx))),
                None => server::unknown_transaction(),
            },
            "blockchain.transaction.get_merkle" => match find() {
                Some((_, at, n)) if at > 0 && number(1) == Some(at) => {
                    Ok(json!({ "merkle": branch(&self.blocks[at], n), "pos": n, "block_height": at }))
                }
                _ => error(1, "the block does not have the transaction"),
            },
            "blockchain.scripthash.subscribe" => {
                let found = history().0;
                let text: String = found.iter().map(|(tx, at, _)| format!("{}:{at}:", tx.compute_txid())).collect();
                Ok((!found.is_empty()).then(|| sha256::Hash::hash(text.as_bytes()).to_string()).into())
            }
            "blockchain.scripthash.unsubscribe" => Ok(json!(true)),
            "blockchain.scripthash.get_history" => {
                let line = |(tx, at, _): &Found<'_>| {
                    let mut line = json!({ "tx_hash": tx.compute_txid(), "height": at });
                    if *at == 0 {
                        line["fee"] = json!(self.fee(tx));
                        // it spends from another one that waits
                        line["height"] = json!(if self.before(tx).len() > 1 { -1 } else { 0 });
                    }
                    line
                };
                Ok(history().0.iter().map(line).collect())
            }
            "blockchain.scripthash.listunspent" => {
                let coin = |(coin, value, at): &(OutPoint, u64, usize)| json!({ "tx_hash": coin.txid, "tx_pos": coin.vout, "height": at, "value": value });
                Ok(history().1.iter().map(coin).collect())
            }
            _ => error(-32601, "Method not found"),
        }
    }
}

impl TestCore {
    /// An Electrum server on this node. Gives `host:port`.
    pub fn electrum(&self) -> String {
        self.electrum_with(Arc::default())
    }

    /// The same with a fault. The node notes its questions as `electrum <method>`.
    pub fn electrum_with(&self, fault: Arc<Fault>) -> String {
        let state = self.state.clone();
        server::electrum(move |method, params| {
            let mut state = state.lock().expect("no panic");
            state.calls.push(format!("electrum {method}"));
            if fault.refuses.load(Ordering::SeqCst) {
                return error(-32603, "the server is busy");
            }
            if method == "blockchain.transaction.broadcast" {
                return state.answer("sendrawtransaction", params);
            }
            match fault.stands_at.load(Ordering::SeqCst) {
                0 => state.electrum(method, params),
                height => {
                    let mut old = state.clone();
                    while old.height() > height {
                        old.remove();
                    }
                    old.electrum(method, params)
                }
            }
        })
    }
}
