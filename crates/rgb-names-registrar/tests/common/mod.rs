//! What the checks of the signer, the writer and the offline program share: a log on a made-up chain, its test keys,
//! and the built program with its folders.
#![allow(dead_code)]
pub mod buyer;
pub mod door;
pub mod office;
pub mod person;
pub mod renewer;
pub mod stand;

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;

use bitcoin::absolute::LockTime;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_names::audit_log::file;
use rgb_names::audit_log::writer::{self, Step};
use rgb_names::audit_log::{Id, Leaf, Line, Log, Rules};
use rgb_names::spec::RULE_SET;
use rgb_names::token::token_genesis;
use rgb_names_registrar::journal::{Built, holds_payment};
use rgb_names_registrar::keys::{Way, complete};
use rgb_names_registrar::node::place;
use rgb_names_registrar::signer::Request;
use rgb_names_registrar::signer_http::{AnswerForm, SignForm};
use rgb_names_resolver::logs::id_text;
use rgb_names_testkit::bitcoin_core::TestCore;
use rgb_names_testkit::{NETWORK, TestKeys, TestPayer, entry, first_coin, regtest_rules};
use rgbstd::containers::WitnessBundle;
use rgbstd::{ContractId, Genesis, Operation};
use serde_json::{Value, json};
use tempfile::TempDir;

/// The first bytes of the secret keys.
pub const DAILY: [u8; 3] = [1, 2, 3];
pub const OFFLINE: [u8; 3] = [4, 5, 6];
/// The first byte of the secret key of a payer.
pub const PAYER: u8 = 21;
/// The value of each coin of a log.
pub const VALUE: u64 = 1_000_000;
/// The fee of an append of a check.
pub const FEE: u64 = 428;
/// The highest fee rate in the settings of a signer.
pub const HIGHEST: u64 = 20;

/// The rules that the programs know.
pub fn rules(depth: u8) -> Rules {
    Rules { rule_set: RULE_SET, ..regtest_rules(depth) }
}

pub fn pays(script: &ScriptBuf, value: u64) -> TxOut {
    TxOut { value: Amount::from_sat(value), script_pubkey: script.clone() }
}

/// A file that only its owner can read.
pub fn secret_file(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

pub fn key_text(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

/// Runs the built program and gives its standard output, or its error.
pub fn run(args: &[&str]) -> Result<String, String> {
    let output = Command::new(env!("CARGO_BIN_EXE_rgb-names-registrar")).args(args).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

/// One log of a check with its operations.
#[derive(Clone)]
pub struct OneLog {
    pub genesis: Genesis,
    pub keys: TestKeys,
    pub bundles: Vec<WitnessBundle>,
}

impl OneLog {
    /// A log on two new coins of the node that can follow the log `before`, or a first one.
    pub fn new(core: &TestCore, before: Option<ContractId>, keys: TestKeys, rules: &Rules, values: [u64; 2]) -> Self {
        let public = keys.public();
        let (log, link) = (public.log_address(), public.link_address());
        let payment = core.pay(&[pays(&log, values[0]), pays(&link, values[1])]);
        let [log_coin, link_coin] = [0, 1].map(|vout| OutPoint::new(payment, vout));
        // the coins stand in the newest block
        let time = core.time(core.height()).into();
        let genesis = writer::genesis(NETWORK, rules, before, &log, log_coin, link_coin, time).unwrap();
        OneLog { genesis, keys, bundles: vec![] }
    }

    pub fn id(&self) -> ContractId {
        self.genesis.contract_id()
    }

    pub fn read(&self) -> Log {
        let mut log = Log::new(NETWORK, &RULE_SET, &self.genesis).unwrap();
        self.bundles.iter().for_each(|witness| log.add(witness).unwrap());
        log
    }

    /// The part of the log with this operation alone.
    pub fn part(&self, new: &WitnessBundle) -> Vec<u8> {
        file::save(&file::assemble(&self.genesis, vec![new.clone()]).unwrap()).unwrap()
    }

    pub fn file(&self, new: Option<&WitnessBundle>) -> Vec<u8> {
        let bundles = self.bundles.iter().chain(new).cloned().collect();
        file::save(&file::assemble(&self.genesis, bundles).unwrap()).unwrap()
    }
}

/// A chain, the logs of a registrar, and the signer programs.
pub struct Lab {
    pub folder: TempDir,
    pub core: TestCore,
    pub logs: Vec<OneLog>,
    pub signers: Vec<Program>,
}

impl Lab {
    /// A log without an append on a chain with this height.
    pub fn new(height: u32, depth: u8) -> Self {
        let core = TestCore::new(height - 1);
        let log = OneLog::new(&core, None, TestKeys::new(DAILY, OFFLINE), &rules(depth), [VALUE, VALUE]);
        Lab { folder: tempfile::tempdir().unwrap(), core, logs: vec![log], signers: vec![] }
    }

    /// The same with two signer programs.
    pub fn with_signers(height: u32, depth: u8) -> Self {
        let mut lab = Lab::new(height, depth);
        lab.start_signer(1, DAILY[0]);
        lab.start_signer(2, DAILY[1]);
        lab
    }

    pub fn log(&self) -> &OneLog {
        self.logs.last().unwrap()
    }

    pub fn root(&self) -> String {
        id_text(self.logs[0].id())
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    /// Writes the folder of a signer with this secret key.
    pub fn signer_folder(&self, n: usize, key: u8) -> PathBuf {
        let folder = self.path(&format!("signer-{n}"));
        fs::create_dir_all(&folder).unwrap();
        secret_file(&folder.join("login"), "user:word");
        secret_file(&folder.join("key"), &key_text(key));
        let keys = self.log().keys.public();
        let settings = json!({
            "network": "regtest", "root": self.root(), "node": { "url": self.core.url, "loginFile": "login" },
            "keys": { "daily": keys.daily, "offline": keys.offline }, "keyFile": "key",
            "highestFeeRate": HIGHEST, "listen": "127.0.0.1:0",
        });
        fs::write(folder.join("settings.json"), settings.to_string()).unwrap();
        folder
    }

    pub fn start_signer(&mut self, n: usize, key: u8) {
        let folder = self.signer_folder(n, key);
        self.signers.push(Program::signer(&folder));
    }

    /// The last log coin, and output 0 or 1 that stands there.
    pub fn coin(&self) -> (OutPoint, TxOut) {
        let coin = self.log().read().append_coin().unwrap();
        (coin, self.output(coin))
    }

    /// An output of a transaction of the node.
    pub fn output(&self, coin: OutPoint) -> TxOut {
        let waiting = self.core.waiting();
        let block = self.core.place(&coin.txid).map(|height| self.core.block(height).txdata).unwrap_or_default();
        let mut all =
            self.logs.iter().flat_map(|log| &log.bundles).map(|witness| &witness.tx).chain(&waiting).chain(&block);
        all.find(|tx| tx.compute_txid() == coin.txid).unwrap().output[coin.vout as usize].clone()
    }

    /// The transaction with this entry as the next append. It has no signature.
    pub fn append(&self, entries: &[Vec<u8>], refills: &[OutPoint], fee: u64) -> WitnessBundle {
        let (_, output) = self.coin();
        let more: u64 = refills.iter().map(|coin| self.output(*coin).value.to_sat()).sum();
        let value = Amount::from_sat(output.value.to_sat() + more - fee);
        writer::append(&self.log().read(), entries, refills, value, self.core.height()).unwrap()
    }

    /// A coin of the payer. It has a block.
    pub fn payer_coin(&self, value: u64) -> OutPoint {
        OutPoint::new(self.core.pay(&[pays(&TestPayer::new(PAYER).script(), value)]), 0)
    }

    /// The next append with this line, these coins of the payer and these outputs of the payment. The payer has signed.
    pub fn paid(&self, line: Line, coins: &[OutPoint], outputs: &[TxOut]) -> WitnessBundle {
        let (log, (_, last)) = (self.log().read(), self.coin());
        let coins: Vec<_> = coins.iter().map(|coin| (*coin, self.output(*coin))).collect();
        TestPayer::new(PAYER).append(&log, &entry(&[line]), &last, &coins, outputs, self.core.height())
    }

    /// The append with other values.
    pub fn special(&self, entries: &[Vec<u8>], coins: &[OutPoint], output: TxOut, lock: LockTime) -> WitnessBundle {
        writer::write(&self.log().read(), &[Step::Append(entries)], coins, output, lock).unwrap()
    }

    pub fn request(&self, new: &WitnessBundle) -> Request {
        let last = self.logs.len() - 1;
        let file = |(n, log): (usize, &OneLog)| log.file((n == last).then_some(new));
        Request { logs: self.logs.iter().enumerate().map(file).collect(), others: vec![] }
    }

    /// Both signers sign the append, or the reason of the first one, which has to be the one of the second.
    pub fn signed(&self, new: &WitnessBundle) -> Result<Transaction, String> {
        let body = body(&self.request(new));
        let [first, second] = [0, 1].map(|n| self.signers[n].sign(&body));
        let spent: Vec<_> = new.tx.input.iter().map(|input| self.output(input.previous_output)).collect();
        match (first, second) {
            (Ok(first), Ok(second)) => {
                let (keys, way) = (self.log().keys.public(), way(&new.tx));
                Ok(complete(&keys, &new.tx, &spent, way, [&first, &second]).unwrap())
            }
            (Err(first), second) => {
                assert_eq!(second, Err(first.clone()));
                Err(first)
            }
            (Ok(_), Err(second)) => panic!("only one signer refuses: {second}"),
        }
    }

    /// Signs the append with the test keys of the log and mines it.
    pub fn take(&mut self, new: WitnessBundle) -> Txid {
        let witness = self.sign_with_test_keys(new);
        self.mine(witness)
    }

    pub fn sign_with_test_keys(&self, mut new: WitnessBundle) -> WitnessBundle {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let spent: Vec<_> = new.tx.input.iter().map(|input| self.output(input.previous_output)).collect();
        let own = if way(&new.tx) == Way::Paid { 1 } else { spent.len() };
        for n in 0..own {
            self.log().keys.sign(&secp, &mut new.tx, &spent, n, Leaf::Daily);
        }
        new
    }

    /// The next block has the signed append.
    pub fn mine(&mut self, mut witness: WitnessBundle) -> Txid {
        self.core.send(&witness.tx).unwrap();
        let height = self.core.mine();
        let id = witness.tx.compute_txid();
        witness.spv_proof = Some(self.proof(id, height));
        self.logs.last_mut().unwrap().bundles.push(witness);
        id
    }

    pub fn proof(&self, id: Txid, height: u32) -> rgbstd::containers::SpvProof {
        let block = self.core.block(height);
        let position = block.txdata.iter().position(|tx| tx.compute_txid() == id).unwrap();
        place(block.block_hash(), &block, height, position).unwrap().proof
    }

    /// The signers sign an append with this entry, and the next block has it. Else the reason of the signers.
    pub fn write(&mut self, entries: &[Vec<u8>]) -> Result<Txid, String> {
        let mut new = self.append(entries, &[], FEE);
        new.tx = self.signed(&new)?;
        Ok(self.mine(new))
    }

    pub fn write_line(&mut self, line: Line) -> Result<Txid, String> {
        self.write(&[entry(&[line])])
    }
}

/// Whose signatures an append needs.
fn way(tx: &Transaction) -> Way {
    if holds_payment(tx) { Way::Paid } else { Way::Daily }
}

/// The body of a request to a signer.
pub fn body(request: &Request) -> Vec<u8> {
    serde_json::to_vec(&SignForm::from(request)).unwrap()
}

/// A program of the registrar that runs until it is dropped.
pub struct Program {
    child: Child,
    pub folder: PathBuf,
    pub url: String,
    /// Keeps its connection, because the system has a limited number of ports for new ones.
    agent: ureq::Agent,
}

impl Program {
    /// Starts the signer with this folder and waits until it listens.
    #[track_caller]
    pub fn signer(folder: &Path) -> Self {
        Program::try_signer(folder).unwrap()
    }

    /// The same, or the error with which the program ends.
    pub fn try_signer(folder: &Path) -> Result<Self, String> {
        let errors = folder.join("errors");
        let mut command = Command::new(env!("CARGO_BIN_EXE_rgb-names-registrar"));
        let command = command.arg("signer").arg("--folder").arg(folder).stdout(Stdio::piped());
        let command = command.stderr(fs::File::create(&errors).unwrap());
        let mut child = command.spawn().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let Some(url) = line.split("http://").nth(1).map(str::trim) else {
            child.wait().unwrap();
            return Err(fs::read_to_string(errors).unwrap());
        };
        let url = format!("http://{url}");
        // the program must not wait for a reader of its output
        thread::spawn(move || output.read_to_end(&mut vec![]));
        Ok(Program { child, folder: folder.into(), url, agent: ureq::Agent::new() })
    }

    /// The status and the body of the answer.
    pub fn post(&self, body: &[u8]) -> (u16, Value) {
        let request = self.agent.post(&format!("{}/v1/sign", self.url)).set("Content-Type", "application/json");
        let response = match request.send_bytes(body) {
            Ok(response) | Err(ureq::Error::Status(_, response)) => response,
            Err(e) => panic!("the signer does not answer: {e}"),
        };
        (response.status(), response.into_json().unwrap())
    }

    /// The signatures, or the reason of a refusal. It begins with "later" if the signer can sign later.
    pub fn sign(&self, body: &[u8]) -> Result<Vec<Signature>, String> {
        let (status, answer) = self.post(body);
        match serde_json::from_value(answer).unwrap() {
            AnswerForm::Signatures(signatures) => Ok(signatures),
            AnswerForm::No(reason) if status == 200 => Err(reason),
            AnswerForm::No(reason) => Err(format!("{status} {reason}")),
            AnswerForm::Later(reason) => Err(format!("later: {reason}")),
        }
    }

    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Ends the program at once, as a loss of power does.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub fn start_again(&mut self) {
        self.stop();
        *self = Program::signer(&self.folder.clone());
    }

    /// The appends in the record.
    pub fn record(&self) -> Vec<Built> {
        records(&self.folder.join("signed"))
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The operations of a file of records.
pub fn records(path: &Path) -> Vec<Built> {
    use rgb_names_registrar::journal::Entry;
    use rgb_names_registrar::record::Records;
    let read = |bytes: &Vec<u8>| match serde_json::from_slice(bytes).unwrap() {
        Entry::Operation(form) => Some(form.read().unwrap()),
        _ => None,
    };
    Records::open(path).unwrap().1.iter().filter_map(read).collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.to_lower_hex_string()
}

/// The token of a sale in the root of the lab.
pub fn token(lab: &Lab, label: &str, first: u64) -> Id {
    let genesis = token_genesis(&lab.logs[0].id().to_byte_array(), NETWORK, label, &first_coin(first)).unwrap();
    genesis.contract_id().to_byte_array()
}

pub fn renewal(lab: &Lab, label: &str, first: u64, end: u32) -> Line {
    Line::Renewal { label: label.into(), token: token(lab, label, first), end }
}

/// Hides an operation in the bundle: another input belongs to an operation that the file does not show.
pub fn hide_one(lab: &Lab, new: &WitnessBundle) -> WitnessBundle {
    use amplify::ByteArray;
    use amplify::confinement::Confined;
    use bitcoin::Amount;
    use rgbstd::rgbcore::commit_verify::mpc::{self, MPC_MINIMAL_DEPTH};
    use rgbstd::rgbcore::commit_verify::{CommitId, TryCommitVerify};
    let mut hidden = new.clone();
    let (input, id) = hidden.bundle.input_map.iter().next().map(|(input, id)| (*input, *id)).unwrap();
    let other = rgbstd::Opout { no: input.no + 1, ..input };
    hidden.bundle.input_map.insert(other, id).unwrap();
    let contract = lab.log().id();
    let message = mpc::Message::from(hidden.bundle.bundle_id());
    let messages = Confined::try_from_iter([(contract.into(), message)]).unwrap();
    let source = mpc::MultiSource { min_depth: MPC_MINIMAL_DEPTH, messages, static_entropy: Some(0) };
    let tree = mpc::MerkleTree::try_commit(&source).unwrap();
    let commitment = ScriptBuf::new_op_return(tree.commit_id().to_byte_array());
    hidden.tx.output[0] = bitcoin::TxOut { value: Amount::ZERO, script_pubkey: commitment };
    hidden.anchor.mpc_proof = mpc::MerkleBlock::from(&tree).to_merkle_proof(contract.into()).unwrap();
    hidden
}
