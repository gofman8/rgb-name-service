//! Readable names whose tokens wallets of rgb-lib make, hold and move.
use std::io::Cursor;

use bitcoin::{OutPoint, ScriptBuf, Transaction};
use rgb_names::audit_log::{FirstCoin, Line};
use rgb_names::clock::now;
use rgb_names::spec::RULE_SET;
use rgb_names::text::{Body, Signed, Signer, Statement};
use rgb_names::token::{details, sale_of};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::Known;
use rgb_names_verify::{Proof, check, readable};
use rgbstd::ContractId;
use rgbstd::containers::{FileContent, Transfer};

use crate::asset_wallet::script_of;
use crate::stack::Node;
use crate::{AssetWallet, Stack};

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
        let prove = |history: Vec<u8>| readable::prove(&node.core(), &history, now()).expect("the node answers");
        self.consignment = self.consignment.take().map(prove);
    }
}

/// Checks the JSON of a proof whose token moved: a node without an index needs the block proofs of the history, and an
/// Electrum server gives the same ones. From now on the second node has no index.
pub fn check_proof_of_used(stack: &Stack, files: &LogFiles, json: &[u8]) {
    let proof = Proof::from_json(json).expect("a proof");
    let history = proof.consignment.as_deref().expect("a token that moved");
    let mut unproven = Transfer::load(Cursor::new(history)).expect("a consignment");
    for witness in &mut unproven.bundles {
        witness.spv_proof = None;
    }
    let mut bare = vec![];
    unproven.save(&mut bare).expect("a consignment");
    let by_server = readable::prove(&stack.electrum(true), &bare, now()).expect("the server answers");
    assert_eq!(by_server, history);

    stack.prune_second();
    stack.wait_same_tip();
    let (network, root, known) = (files.network(), files.root(), Known::default());
    let logs = readable::Logs { network, root, rule_set: &RULE_SET, copy: files.copy(), known: &known };
    let holder = |history: &[u8]| {
        let proof = Proof { consignment: Some(history.to_vec()), ..proof.clone() };
        readable::holder(&stack.second().core(), &logs, &proof, now()).map_err(|refusal| refusal.check)
    };
    assert!(holder(history).is_ok(), "{:?}", holder(history));
    assert_eq!(holder(&bare).unwrap_err(), check::TOKEN);
}
