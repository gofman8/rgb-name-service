//! Small chains of a server that builds its own blocks. The program under test finds their proof of work good.
use bitcoin::block::{Header, Version};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{Hash, sha256, sha256d};
use bitcoin::{Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, Txid, absolute, transaction};
use serde_json::{Value, json};

use crate::proxy::Reply;
use crate::test_wallet::output;

/// The nonces that give two headers the proof of work of signet.
const SIGNET_NONCES: [u32; 2] = [3_862_942, 36_144];
const BLOCK_TIME: u32 = 600;

/// Answers the requests of the Electrum protocol.
pub struct TestChain {
    headers: Vec<Header>,
    /// Each transaction with its height. The coinbase transaction is the first one of its block.
    transactions: Vec<(usize, Transaction)>,
    /// The answers for one method and its parameters.
    answers: Vec<(&'static str, Value, Value)>,
}

/// A coinbase transaction with the size of an inner node of a Merkle tree.
fn coinbase(height: usize) -> Transaction {
    // the opcode that pushes the height, and an empty push
    let script_sig = ScriptBuf::from(vec![0x50 + u8::try_from(height).expect("a low height"), 0]);
    let input = TxIn { previous_output: OutPoint::null(), script_sig, sequence: Sequence::MAX, ..Default::default() };
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![input],
        output: vec![output(0, ScriptBuf::from(vec![0x51; 2]))],
    }
}

fn parent(left: TxMerkleNode, right: TxMerkleNode) -> TxMerkleNode {
    let both = [left.to_byte_array(), right.to_byte_array()].concat();
    TxMerkleNode::from_raw_hash(sha256d::Hash::hash(&both))
}

fn node(txid: Txid) -> TxMerkleNode {
    TxMerkleNode::from_raw_hash(txid.to_raw_hash())
}

impl TestChain {
    fn new(network: Network) -> Self {
        let genesis = genesis_block(network);
        let transactions = genesis.txdata.into_iter().map(|tx| (0, tx)).collect();
        TestChain { headers: vec![genesis.header], transactions, answers: vec![] }
    }

    /// Two blocks that the server made alone: a commit that spends a coin that does not exist, and its claim.
    pub fn signet(commit: &Transaction, claim: &Transaction, script_hash: &str) -> Self {
        let mut chain = Self::new(Network::Signet);
        for (tx, nonce) in [commit, claim].into_iter().zip(SIGNET_NONCES) {
            let other = node(tx.compute_txid());
            let first = chain.push(|coinbase| parent(coinbase, other), nonce);
            chain.add(tx, 1, &[first], &[other]);
        }
        chain.set_history(script_hash, claim.compute_txid());
        chain
    }

    /// The second block holds the payment two levels below the root, and its coinbase transaction one or two levels.
    pub fn with_payment(payment: &Transaction, script_hash: &str, coinbase_levels: usize) -> Self {
        let mut chain = Self::new(Network::Regtest);
        chain.push(|coinbase| coinbase, 0);
        let (txid, other) = (payment.compute_txid(), TxMerkleNode::from_byte_array([7; 32]));
        let right = parent(node(txid), other);
        let left = |coinbase| if coinbase_levels == 1 { coinbase } else { parent(coinbase, other) };
        let first = chain.push(|coinbase| parent(left(coinbase), right), 0);
        let branch = if coinbase_levels == 1 { vec![right] } else { vec![other, right] };
        chain.add(payment, 2, &[other, left(first)], &branch);
        chain.set_history(script_hash, txid);
        chain
    }

    /// Adds a transaction to the last block: its position, its branch and the branch of the coinbase transaction.
    fn add(&mut self, tx: &Transaction, position: u32, branch: &[TxMerkleNode], first: &[TxMerkleNode]) {
        let (height, txid) = (self.headers.len() - 1, tx.compute_txid());
        let proof = json!({ "block_height": height, "merkle": branch, "pos": position });
        self.answers.push(("blockchain.transaction.get_merkle", json!([txid, height]), proof));
        let coinbase = json!({ "tx_hash": self.coinbase(height), "merkle": first });
        self.answers.push(("blockchain.transaction.id_from_pos", json!([height, 0, true]), coinbase));
        self.transactions.push((height, tx.clone()));
    }

    /// The script has one transaction, which is in the last block.
    fn set_history(&mut self, script_hash: &str, txid: Txid) {
        let height = self.height();
        let status = sha256::Hash::hash(format!("{txid}:{height}:").as_bytes());
        let history = json!([{ "tx_hash": txid, "height": height }]);
        self.answers.push(("blockchain.scripthash.subscribe", json!([script_hash]), json!(status)));
        self.answers.push(("blockchain.scripthash.get_history", json!([script_hash]), history));
    }

    fn coinbase(&self, height: usize) -> Txid {
        self.transactions.iter().find(|(place, _)| *place == height).expect("a block").1.compute_txid()
    }

    /// Adds a block and gives its coinbase transaction as a node. `root` gives the Merkle root from this node,
    /// `nonce` is the first one to try.
    fn push(&mut self, root: impl Fn(TxMerkleNode) -> TxMerkleNode, nonce: u32) -> TxMerkleNode {
        let last = self.headers[self.headers.len() - 1];
        let coinbase = coinbase(self.headers.len());
        let first = node(coinbase.compute_txid());
        let mut header = Header {
            version: Version::from_consensus(0x2000_0000),
            prev_blockhash: last.block_hash(),
            merkle_root: root(first),
            time: last.time + BLOCK_TIME,
            nonce,
            ..last
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        self.transactions.push((self.headers.len(), coinbase));
        self.headers.push(header);
        first
    }

    pub fn height(&self) -> u64 {
        self.headers.len() as u64 - 1
    }

    /// The time of the last header in Unix seconds.
    pub fn time(&self) -> u64 {
        self.headers[self.headers.len() - 1].time.into()
    }

    pub fn answer(&self, method: &str, params: &Value, true_answer: Result<Value, Value>) -> Reply {
        if let Some((.., answer)) = self.answers.iter().find(|(found, with, _)| *found == method && with == params) {
            return Reply::Result(answer.clone());
        }
        let number = |n: usize| params[n].as_u64().and_then(|n| usize::try_from(n).ok()).expect("a number");
        let result = match method {
            "blockchain.headers.subscribe" => {
                json!({ "height": self.height(), "hex": serialize_hex(&self.headers[self.headers.len() - 1]) })
            }
            "blockchain.block.headers" => {
                let part: String = self.headers.iter().skip(number(0)).take(number(1)).map(serialize_hex).collect();
                json!({ "count": part.len() / 160, "hex": part, "max": 2016 })
            }
            "blockchain.transaction.id_from_pos" => json!(self.coinbase(number(0))),
            "blockchain.transaction.get" => {
                let found = self.transactions.iter().find(|(_, tx)| json!(tx.compute_txid()) == params[0]);
                let (height, hex) =
                    found.map(|(height, tx)| (*height, serialize_hex(tx))).expect("a known transaction");
                match params[1] {
                    Value::Null => json!(hex),
                    _ => json!({
                        "hex": hex,
                        "blockhash": self.headers[height].block_hash(),
                        "confirmations": self.headers.len() - height,
                    }),
                }
            }
            "blockchain.scripthash.subscribe" => Value::Null,
            "blockchain.scripthash.get_history" => json!([]),
            _ => return true_answer.into(),
        };
        Reply::Result(result)
    }
}
