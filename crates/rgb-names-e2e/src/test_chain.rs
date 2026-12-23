//! Small chains of a server that builds its own blocks. The program under test finds their proof of work good.
use bitcoin::block::{Header, Version};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::{Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, Txid, absolute, transaction};
use serde_json::{Value, json};

use crate::proxy::Reply;
use crate::test_wallet::output;

/// The nonces that give two headers the proof of work of signet.
const SIGNET_NONCES: [u32; 2] = [941_834, 4_518_679];
const BLOCK_TIME: u32 = 600;

/// Answers the requests of the Electrum protocol.
pub struct TestChain {
    headers: Vec<Header>,
    coinbases: Vec<Transaction>,
    /// The answers for one method and its parameters.
    answers: Vec<(&'static str, Value, Value)>,
}

fn coinbase(height: usize) -> Transaction {
    // the opcode that pushes the height, and an empty push
    let script_sig = ScriptBuf::from(vec![0x50 + u8::try_from(height).expect("a low height"), 0]);
    let input = TxIn { previous_output: OutPoint::null(), script_sig, sequence: Sequence::MAX, ..Default::default() };
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![input],
        output: vec![output(0, ScriptBuf::from(vec![0x51]))],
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
        TestChain { headers: vec![genesis.header], coinbases: genesis.txdata, answers: vec![] }
    }

    /// Two blocks without payments.
    pub fn signet() -> Self {
        let mut chain = Self::new(Network::Signet);
        for nonce in SIGNET_NONCES {
            chain.push(|coinbase| coinbase, nonce);
        }
        chain
    }

    /// The second block holds the payment two levels below the root, and its coinbase transaction one or two levels.
    pub fn with_payment(payment: &Transaction, script_hash: &str, coinbase_levels: usize) -> Self {
        let mut chain = Self::new(Network::Regtest);
        chain.push(|coinbase| coinbase, 0);
        let (txid, other) = (payment.compute_txid(), TxMerkleNode::from_byte_array([7; 32]));
        let right = parent(node(txid), other);
        let left = |coinbase| if coinbase_levels == 1 { coinbase } else { parent(coinbase, other) };
        chain.push(|coinbase| parent(left(coinbase), right), 0);

        let first = chain.coinbases[2].compute_txid();
        let branch = if coinbase_levels == 1 { json!([right]) } else { json!([other, right]) };
        let status = bitcoin::hashes::sha256::Hash::hash(format!("{txid}:2:").as_bytes());
        chain.answers = vec![
            ("blockchain.scripthash.subscribe", json!([script_hash]), json!(status)),
            ("blockchain.scripthash.get_history", json!([script_hash]), json!([{ "tx_hash": txid, "height": 2 }])),
            ("blockchain.transaction.get", json!([txid]), json!(serialize_hex(payment))),
            ("blockchain.transaction.get", json!([first]), json!(serialize_hex(&chain.coinbases[2]))),
            (
                "blockchain.transaction.get_merkle",
                json!([txid, 2]),
                json!({ "block_height": 2, "merkle": [other, left(node(first))], "pos": 2 }),
            ),
            ("blockchain.transaction.id_from_pos", json!([2, 0, true]), json!({ "tx_hash": first, "merkle": branch })),
        ];
        chain
    }

    /// Adds a block. `root` gives the Merkle root from the coinbase transaction, `nonce` is the first one to try.
    fn push(&mut self, root: impl Fn(TxMerkleNode) -> TxMerkleNode, nonce: u32) {
        let last = self.headers[self.headers.len() - 1];
        let coinbase = coinbase(self.headers.len());
        let mut header = Header {
            version: Version::from_consensus(0x2000_0000),
            prev_blockhash: last.block_hash(),
            merkle_root: root(node(coinbase.compute_txid())),
            time: last.time + BLOCK_TIME,
            nonce,
            ..last
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        self.headers.push(header);
        self.coinbases.push(coinbase);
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
            "blockchain.transaction.id_from_pos" => json!(self.coinbases[number(0)].compute_txid()),
            "blockchain.transaction.get" => {
                let height = self.coinbases.iter().position(|tx| json!(tx.compute_txid()) == params[0]);
                let height = height.expect("a coinbase transaction");
                json!({
                    "hex": serialize_hex(&self.coinbases[height]),
                    "blockhash": self.headers[height].block_hash(),
                    "confirmations": self.headers.len() - height,
                })
            }
            "blockchain.scripthash.subscribe" => Value::Null,
            "blockchain.scripthash.get_history" => json!([]),
            _ => return true_answer.into(),
        };
        Reply::Result(result)
    }
}
