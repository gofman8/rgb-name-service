//! Readable names whose tokens wallets of rgb-lib make, hold and move.
use bitcoin::{OutPoint, ScriptBuf, Transaction};
use rgb_names::audit_log::{FirstCoin, Line, file};
use rgb_names::text::{Body, Signed, Signer, Statement};
use rgb_names::token::{details, sale_of};
use rgb_names_testkit::chain;
use rgb_names_verify::Proof;
use rgbstd::ContractId;
use rgbstd::containers::SpvProof;
use serde_json::json;

use crate::AssetWallet;
use crate::asset_wallet::script_of;
use crate::stack::Node;

/// The most bytes of the history of a token in a scenario.
const MAX_HISTORY: usize = 1 << 20;

/// A name as the holder of its token has it.
#[derive(Clone)]
pub struct TestName {
    pub label: String,
    root: [u8; 32],
    asset_id: String,
    first: FirstCoin,
    /// The output that holds the token, and its script.
    pub coin: OutPoint,
    script: ScriptBuf,
    /// The history. None: the token never moved.
    pub consignment: Option<Vec<u8>>,
}

impl TestName {
    /// The wallet makes the token of a sale. The log does not have the sale yet.
    pub fn new(node: &Node, wallet: &AssetWallet, root: ContractId, label: &str) -> Self {
        let (root, folder) = (root.to_byte_array(), tempfile::tempdir().expect("a folder"));
        let asset_id = wallet.issue_single(&details(&root, label));
        let contract = std::fs::read(wallet.contract(&asset_id, folder.path())).expect("the contract file");
        let first = sale_of(&contract).expect("the three values of a sale");
        let coin = first.first_coin;
        let script = node.transaction(&coin.txid).output[coin.vout as usize].script_pubkey.clone();
        TestName { label: label.into(), root, asset_id, first, coin, script, consignment: None }
    }

    /// The line of the log that sells the name up to the height `end`.
    pub fn sale(&self, end: u32) -> Line {
        Line::Sale { label: self.label.clone().into(), first: self.first, end }
    }

    pub fn renewal(&self, end: u32) -> Line {
        let token: ContractId = self.asset_id.parse().expect("a contract ID");
        Line::Renewal { label: self.label.clone().into(), token: token.to_byte_array(), end }
    }

    /// A text that the output with the token signs.
    pub fn sign(&self, wallet: &AssetWallet, seq: u64, expires: u64, body: Body) -> Signed {
        let (name, signer) = (self.label.clone(), Signer::Output(self.coin));
        wallet.sign(&self.script, Statement { root: self.root, name, signer, seq, expires, body })
    }

    pub fn record(&self, wallet: &AssetWallet, seq: u64, expires: u64, uri: &str) -> String {
        self.sign(wallet, seq, expires, Body::Record { uri: uri.into() }).encode()
    }

    pub fn proof(&self, texts: &[&str]) -> Proof {
        let texts = texts.iter().map(|text| (*text).to_owned()).collect();
        Proof { root: self.root, name: self.label.clone(), consignment: self.consignment.clone(), texts }
    }

    /// The first wallet gives the token to a new output of the second one. The transaction waits for a block.
    pub fn give(&self, node: &Node, from: &mut AssetWallet, to: &mut AssetWallet) -> (Self, Transaction) {
        let invoice = to.invoice_without_proxy();
        let (txid, consignment) = from.give_token(&self.asset_id, &invoice);
        let (tx, script) = (node.transaction(&txid), script_of(&invoice));
        let vout = (0..).zip(&tx.output).find(|(_, output)| output.script_pubkey == script).expect("the receiver").0;
        let coin = OutPoint { txid, vout };
        (TestName { coin, script, consignment: Some(consignment), ..self.clone() }, tx)
    }

    /// The history gets the block proof of each transaction. The node has an index.
    pub fn prove(&mut self, node: &Node) {
        let Some(consignment) = &mut self.consignment else { return };
        let mut history = file::load(consignment, MAX_HISTORY).expect("a transfer file");
        for witness in &mut history.bundles {
            witness.spv_proof = Some(block_proof(node, &witness.tx));
        }
        *consignment = file::save(&history).expect("a transfer file");
    }
}

/// The block proof of a transaction with a block.
fn block_proof(node: &Node, tx: &Transaction) -> SpvProof {
    let txid = tx.compute_txid();
    let known = node.rpc("getrawtransaction", json!([txid, 1]));
    let hash = serde_json::from_value(known["blockhash"].clone()).expect("a block hash");
    let (height, block) = node.core().block(&hash).expect("a block");
    let ids: Vec<_> = block.txdata.iter().map(Transaction::compute_txid).collect();
    let position = ids.iter().position(|id| *id == txid).expect("the block has the transaction");
    chain::block_proof(height as u32, &ids, position).expect("a transaction of the block")
}
