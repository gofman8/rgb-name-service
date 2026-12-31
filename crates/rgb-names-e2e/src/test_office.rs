//! A registrar with its real programs: the folder of the registrar, two signer programs with a node each, offline
//! programs without a node, and two nameserver programs. A thief has the same test keys.
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use bitcoin::absolute::LockTime;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use rgb_names::audit_log::writer::{SEQUENCE, append};
use rgb_names::audit_log::{Held, Id, Leaf, Line, Log, file};
use rgb_names::spec::RULE_SET;
use rgb_names_chain::{SourceError, at_newest_block};
use rgb_names_registrar::sales::{Append, Paid, Sales, SalesError};
use rgb_names_registrar::settings::{LogForm, NodeForm, OfflineForm, RegistrarForm, SETTINGS, SignerForm, root_of};
use rgb_names_registrar::writer::{Step, Writer};
use rgb_names_testkit::{NETWORK, OFFER_KEY, TestKeys, entry, hash, public_key};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::{Known, Names, Says, read};
use rgbstd::ContractId;
use rgbstd::containers::WitnessBundle;
use serde::Serialize;
use serde_json::json;
use tempfile::TempDir;

use crate::nameserver_program::NameserverProgram;
use crate::program;
use crate::stack::{Node, PASSWORD, Stack, USER, now, secret_file, wait};
use crate::test_shop::SIGNER_BEHIND;

/// The confirmation depth in the numbers of a regtest root.
pub const DEPTH: u64 = 2;
/// The fee of an ordinary transaction of a thief.
pub const FEE: Amount = Amount::from_sat(1_000);
/// The log coin and the link coin of a first log.
pub const LOG_COINS: [Amount; 2] = [Amount::from_sat(1_000_000), Amount::from_sat(3_000_000)];
/// The coins of a next log. Its link coin allows the money of both logs in its log coin.
pub const NEXT_COINS: [Amount; 2] = [Amount::from_sat(1_000_000), Amount::from_sat(9_000_000)];
/// The secret offline keys of every log repeat these bytes, and two of them sign.
const OFFLINE: [u8; 3] = [4, 5, 6];
/// The satoshis for a virtual byte.
const RATE: u64 = 2;
const HIGHEST_RATE: u64 = 500;
/// The blocks until the last append block of a sale.
const TIME_FOR_APPEND: u32 = 50;
const LOGIN: &str = "login";
const KEY: &str = "key";

/// The keys of the log with this number. Each log has daily keys of its own.
pub fn keys_of(log: u8) -> TestKeys {
    TestKeys::new([1, 2, 3].map(|n| 10 * log + n), OFFLINE)
}

/// Writes the settings of a program, and its secret key if it has one.
fn write_settings(folder: &Path, settings: &impl Serialize, key: Option<u8>) {
    fs::create_dir_all(folder).expect("a folder");
    fs::write(folder.join(SETTINGS), serde_json::to_vec(settings).expect("JSON")).expect("the settings");
    if let Some(byte) = key {
        secret_file(folder.join(KEY), &format!("{byte:02x}").repeat(32));
    }
}

/// Copies the files of a folder and of the folders in it, with their modes.
fn copy(from: &Path, to: &Path) {
    fs::create_dir(to).expect("a new folder");
    for file in fs::read_dir(from).expect("a folder") {
        let file = file.expect("a file");
        let new = to.join(file.file_name());
        if file.path().is_dir() {
            copy(&file.path(), &new)
        } else {
            fs::copy(file.path(), new).map(|_| ()).expect("a copy")
        }
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a path in UTF-8")
}

/// Buyers that have paid. The registrar program without a service has none, so the library of the writer asks them.
#[derive(Default)]
struct TestBuyers {
    paid: Vec<Paid>,
    /// The offers whose payments went back.
    returned: Vec<Id>,
}

impl Sales for TestBuyers {
    fn paid(&mut self, _names: &Names) -> Result<Vec<Paid>, SalesError> {
        Ok(self.paid.clone())
    }

    fn answer(&mut self, _offer: &Id, _append: &Append) -> Result<(), SalesError> {
        Ok(())
    }

    fn give_back(&mut self, offer: &Id, _reason: &str) -> Result<(), SalesError> {
        self.returned.push(*offer);
        Ok(())
    }

    fn void(&mut self, _offer: &Id, reason: &str) -> Result<(), SalesError> {
        panic!("no buyer builds an append here: {reason}")
    }
}

/// The program `rgb-names-registrar signer` with a folder.
struct SignerProgram {
    folder: PathBuf,
    process: Option<Child>,
}

impl SignerProgram {
    fn start(&mut self) {
        let mut command = Command::new(program::path().with_file_name("rgb-names-registrar"));
        command.args(["signer", "--folder", text(&self.folder)]).stdout(Stdio::piped());
        let process = self.process.insert(command.spawn().expect("the program: use scripts/e2e.sh"));
        let mut line = String::new();
        BufReader::new(process.stdout.take().expect("the output")).read_line(&mut line).expect("a line of the signer");
        assert!(line.contains(" listens on http://"), "{line}");
    }

    fn stop(&mut self) {
        if let Some(mut process) = self.process.take() {
            process.kill().and_then(|()| process.wait()).expect("the end of the signer");
        }
    }
}

impl Drop for SignerProgram {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A request for two offline keys.
pub struct Request {
    pub path: PathBuf,
    /// What the registrar program and each offline program say about it.
    pub text: String,
    pub tx: Txid,
    /// The fee in satoshis.
    pub fee: u64,
}

pub struct TestOffice<'a> {
    pub stack: &'a Stack,
    pub root: ContractId,
    /// The log that goes on, with its number and its keys.
    pub log: ContractId,
    number: u8,
    pub keys: TestKeys,
    folder: TempDir,
    /// The rules field in hexadecimal digits.
    rules: String,
    signers: [SignerProgram; 2],
    /// The second one has the second node.
    pub nameservers: [NameserverProgram; 2],
    buyers: TestBuyers,
}

impl<'a> TestOffice<'a> {
    /// A registrar with a first log on these two coins: the log coin and the link coin.
    pub fn new(stack: &'a Stack, coins: [Amount; 2]) -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let numbers = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/regtest.json");
        let key = public_key(OFFER_KEY).to_string();
        let rules = program::registrar(&["rules", "--numbers", numbers, "--offer-key", &key]).expect("a rules field");
        fs::create_dir(folder.path().join("registrar")).expect("a folder");
        secret_file(folder.path().join("registrar").join(LOGIN), &format!("{USER}:{PASSWORD}"));
        let root = new_log(stack, folder.path(), None, &rules, 0, coins);
        for key in OFFLINE {
            let form = OfflineForm {
                confirmation_depth: None,
                network: "regtest".into(),
                root: id(root),
                key_file: KEY.into(),
            };
            write_settings(&folder.path().join(format!("offline-{key}")), &form, Some(key));
        }
        stack.wait_same_tip();
        let nameservers = [&**stack, stack.second()].map(|node| {
            let mut nameserver = NameserverProgram::new(stack, node, root, None, &json!({}));
            nameserver.start();
            nameserver.follow(node);
            nameserver
        });
        let signers = [0, 1].map(|_| SignerProgram { folder: PathBuf::new(), process: None });
        let (keys, buyers) = (keys_of(0), TestBuyers::default());
        let mut office =
            TestOffice { stack, root, log: root, number: 0, keys, folder, rules, signers, nameservers, buyers };
        office.go_on(root, 0);
        office
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    /// True if a command of the registrar program wrote this file.
    pub fn has_file(&self, name: &str) -> bool {
        self.path(name).exists()
    }

    /// The folder of the registrar.
    pub fn folder(&self) -> PathBuf {
        self.path("registrar")
    }

    /// Makes the next log with this number and daily keys of its own. It waits for a link.
    pub fn next_log(&self, number: u8, coins: [Amount; 2]) -> ContractId {
        let log = new_log(self.stack, self.folder.path(), Some(self.log), &self.rules, number, coins);
        self.settle();
        log
    }

    /// The log with this number goes on: two signer programs get its daily keys, and the registrar their addresses.
    pub fn go_on(&mut self, log: ContractId, number: u8) {
        (self.log, self.number, self.keys) = (log, number, keys_of(number));
        let listen = [(); 2].map(|()| SocketAddr::from((Ipv4Addr::LOCALHOST, self.stack.port())));
        for (n, node) in [&**self.stack, self.stack.second()].into_iter().enumerate() {
            let folder = self.path(&format!("signer-{number}-{n}"));
            let form = SignerForm {
                confirmation_depth: None,
                network: "regtest".into(),
                root: id(self.root),
                node: node_form(node),
                keys: self.keys.public().into(),
                key_file: KEY.into(),
                highest_fee_rate: HIGHEST_RATE,
                listen: listen[n],
            };
            write_settings(&folder, &form, Some(10 * number + n as u8 + 1));
            secret_file(folder.join(LOGIN), &format!("{USER}:{PASSWORD}"));
            self.signers[n] = SignerProgram { folder, process: None };
            self.signers[n].start();
        }
        let log = LogForm {
            confirmation_depth: None,
            network: "regtest".into(),
            root: id(self.root),
            node: node_form(self.stack),
            signers: listen.map(|listen| format!("http://{listen}")),
            nameservers: self.nameservers.iter().map(|nameserver| nameserver.address().to_string()).collect(),
            fee_rate: RATE,
            copy: None,
        };
        write_settings(&self.folder(), &RegistrarForm { log, sales: None, names: None }, None);
    }

    pub fn start_signer(&mut self, n: usize) {
        self.signers[n].start();
    }

    pub fn stop_signer(&mut self, n: usize) {
        self.signers[n].stop();
    }

    /// The folder with the settings, the record and the secret key of a signer is lost.
    pub fn lose_signer(&mut self, n: usize) {
        self.signers[n].stop();
        fs::remove_dir_all(&self.signers[n].folder).expect("the folder of the signer");
    }

    /// Keeps a copy of the folder of the registrar.
    pub fn save_folder(&self, name: &str) {
        copy(&self.folder(), &self.path(name));
    }

    /// The folder of the registrar gets the state of a copy.
    pub fn load_folder(&self, name: &str) {
        fs::remove_dir_all(self.folder()).expect("the folder of the registrar");
        copy(&self.path(name), &self.folder());
    }

    /// Runs a command of the registrar program on the folder of the registrar.
    pub fn run(&self, command: &[&str], more: &[&str]) -> Result<String, String> {
        program::registrar(&[&command[..1], &["--folder", text(&self.folder())], &command[1..], more].concat())
    }

    /// The registrar program goes on until it has nothing more to do. Gives one line for each step.
    pub fn step(&self) -> String {
        self.run(&["step"], &[]).expect("the steps of the registrar")
    }

    /// The transactions that the registrar program sends until it has nothing more to do.
    pub fn sent(&self) -> Vec<Txid> {
        let mut steps = String::new();
        // a line about a nameserver can stand behind the last step
        let last = |steps: &str| steps.lines().rfind(|line| !line.starts_with("the nameserver at ")).map(str::to_owned);
        wait("both signers have the newest append", || {
            steps.extend([&self.step(), "\n"]);
            !last(&steps).is_some_and(|line| line.contains(SIGNER_BEHIND))
        });
        let sent = |line: &str| line.strip_prefix("the transaction ")?.split(' ').next()?.parse().ok();
        assert_eq!(last(&steps).as_deref(), Some("nothing to do"), "{steps}");
        steps.lines().filter_map(sent).collect()
    }

    /// A person orders a line with this offer key.
    pub fn order_key(&self, key: u8) {
        self.run(&["line"], &["key", &public_key(key).to_string()]).expect("an order");
    }

    /// A person allows this line at a signer.
    pub fn allow_key(&self, signer: usize, key: u8) {
        let folder = text(&self.signers[signer].folder);
        program::registrar(&["allow", "--folder", folder, "key", &public_key(key).to_string()]).expect("a permission");
    }

    /// A person orders a line with this offer key and allows it at both signers.
    pub fn key_line(&self, key: u8) {
        self.order_key(key);
        [0, 1].iter().for_each(|signer| self.allow_key(*signer, key));
    }

    /// A buyer has paid for this line, and the writer sends its append.
    pub fn sell(&mut self, line: Line) -> Txid {
        let (number, until) = (self.buyers.paid.len() as u64 + 1, self.stack.height() as u32 + TIME_FOR_APPEND);
        self.buyers.paid.push(Paid { offer: hash(number), line, append_until: until, ready: None });
        let mut sent = None;
        wait("both signers have the newest append", || {
            match self.step_for_buyers() {
                Step::Sent { tx, .. } => sent = Some(tx),
                Step::Waits(why) if why.contains(SIGNER_BEHIND) => {}
                other => panic!("the registrar sends nothing: {other}"),
            }
            sent.is_some()
        });
        sent.expect("an append")
    }

    /// One step of the writer that knows the buyers.
    pub fn step_for_buyers(&mut self) -> Step {
        let mut writer = Writer::open(&self.folder()).expect("the folder of the registrar");
        writer.step(&mut self.buyers).expect("a step of the registrar")
    }

    /// The numbers of the sales whose payments went back.
    pub fn returned(&self) -> Vec<usize> {
        let number = |offer: &Id| self.buyers.paid.iter().position(|paid| paid.offer == *offer);
        self.buyers.returned.iter().filter_map(number).collect()
    }

    /// The registrar program makes a request for a link, with this fee or the one that it computes.
    pub fn make_link(&self, name: &str, fee: Option<u64>) -> Result<Request, String> {
        let (path, fee) = (self.path(name), fee.map(|fee| fee.to_string()));
        let fee: Vec<_> = fee.iter().flat_map(|fee| ["--fee", fee]).collect();
        let text = self.run(&["link"], &[&fee[..], &["--out", text(&path)]].concat())?;
        let word = |start: &str| text.lines().find_map(|line| line.strip_prefix(start)?.split([' ', '.']).next());
        let tx = word("The transaction is ").expect("the transaction ID").parse().expect("an ID");
        let fee = word("The fee is ").expect("the fee").parse().expect("a number");
        Ok(Request { path, tx, fee, text })
    }

    /// Two offline programs show the request and sign it, and the registrar program sends it.
    pub fn finish(&self, request: &Request) -> Result<String, String> {
        let signatures = [OFFLINE[0], OFFLINE[1]].map(|key| {
            let (folder, out) = (self.path(&format!("offline-{key}")), format!("{}.{key}", text(&request.path)));
            let show = ["offline", "--folder", text(&folder), "--request", text(&request.path)];
            let shown = program::registrar(&show).expect("a good request");
            let is_same = |line: &&str| shown.lines().any(|shown| shown == *line);
            assert!(
                request.text.lines().take_while(|line| !line.starts_with("The transaction is ")).all(|l| is_same(&l))
            );
            let yes = ["--yes", &request.tx.to_string(), "--out", &out];
            program::registrar(&[&show[..], &yes].concat()).expect("the signatures");
            out
        });
        let request = ["--request", text(&request.path), "--signatures", &signatures[0], &signatures[1]];
        self.run(&["finish"], &request)
    }

    /// The link of the registrar program with the fee that it computes. The network takes it.
    pub fn link(&self, name: &str) -> Request {
        let request = self.make_link(name, None).expect("a request for a link");
        let sent = self.finish(&request).unwrap_or_else(|e| panic!("{e}\n{}", request.text));
        let expected = format!("the transaction {} is in the network with a fee of {} sat", request.tx, request.fee);
        assert_eq!(sent, expected);
        assert!(self.stack.mempool().contains(&request.tx));
        request
    }

    /// Mines blocks with everything that waits.
    pub fn mine(&self, blocks: u64) {
        self.stack.mine(blocks);
        self.settle();
    }

    /// Waits until both nodes and both nameservers have the newest block.
    pub fn settle(&self) {
        self.stack.wait_same_tip();
        for (nameserver, node) in self.nameservers.iter().zip([&**self.stack, self.stack.second()]) {
            nameserver.follow(node);
        }
    }

    /// The logs, as a new client gets them from a nameserver.
    pub fn files(&self, nameserver: usize) -> LogFiles {
        self.nameservers[nameserver].logs(&LogFiles::new(NETWORK, RULE_SET, self.root, 1))
    }

    /// The operations of a log at both nameservers.
    pub fn operations(&self, log: ContractId) -> [Vec<Txid>; 2] {
        [0, 1].map(|n| {
            let files = self.files(n);
            let bundles = files.file(log).map(|file| &file.bundles[..]).unwrap_or_default();
            bundles.iter().map(WitnessBundle::witness_id).collect()
        })
    }

    /// The log that goes on. The first nameserver has no log before its first operation.
    pub fn read_log(&self) -> Log {
        let bytes = fs::read(self.path(&format!("log-{}", self.number))).expect("the file of the log");
        let own = file::load(&bytes, file::MAX_FILE).expect("a log without an operation");
        let mut files = self.files(0);
        files.add_log(&own.genesis).expect("a log of the registrar");
        files.log(self.log).expect("the log").clone()
    }

    /// The names in the logs of a nameserver at the newest block.
    pub fn names(&self, nameserver: usize) -> Names {
        let files = self.files(nameserver);
        let read = at_newest_block(&self.stack.core(), now(), |chain| {
            Ok::<_, SourceError>(read(NETWORK, self.root, &RULE_SET, files.copy(), None, &Known::default(), chain))
        });
        read.expect("the chain").expect("the logs")
    }

    /// The token and the end of a name, if a token has it.
    pub fn held(&self, name: &str) -> Option<Held> {
        let answers = [0, 1].map(|n| self.names(n).says(name.as_bytes()));
        assert_eq!(answers[0], answers[1], "{name} at both nameservers");
        if let Says::Held(held) = answers[0] { Some(held) } else { None }
    }

    /// An output of a transaction that the node knows.
    pub fn output(&self, coin: OutPoint) -> TxOut {
        self.stack.transaction(&coin.txid).output[coin.vout as usize].clone()
    }

    /// The last log coin and its value.
    pub fn log_coin(&self) -> (OutPoint, TxOut) {
        let coin = self.read_log().append_coin().expect("a log that goes on has an append right");
        (coin, self.output(coin))
    }

    /// A transaction of a thief with two keys of this leaf.
    pub fn steal(&self, (coin, spent): (OutPoint, TxOut), output: Vec<TxOut>, leaf: Leaf) -> Transaction {
        let input = TxIn { previous_output: coin, sequence: SEQUENCE, ..Default::default() };
        let mut tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input], output };
        self.keys.sign(&Secp256k1::new(), &mut tx, &[spent], 0, leaf);
        tx
    }

    /// A thief writes this line behind the last append. The network and both nameservers have it.
    pub fn foreign_append(&self, line: Line, fee: Amount) -> Transaction {
        let (_, spent) = self.log_coin();
        let mut files = self.files(0);
        let (value, height) = (spent.value - fee, self.stack.height() as u32);
        let made = append(files.log(self.log).expect("the log"), &[entry(&[line])], &[], value, height);
        let mut witness = made.expect("an append");
        self.keys.sign(&Secp256k1::new(), &mut witness.tx, &[spent], 0, Leaf::Daily);
        files.add(self.log, &witness).expect("the log takes the append");
        self.stack.send(&witness.tx);
        self.nameservers.iter().for_each(|nameserver| assert_eq!(nameserver.add_logs(&files), 1));
        witness.tx
    }

    /// It looks like an append and holds no operation. The rest of the coin stays at the log address.
    pub fn unreadable(&self, coin: (OutPoint, TxOut), fee: Amount) -> Transaction {
        let rest = TxOut { value: coin.1.value - fee, script_pubkey: self.keys.public().log_address() };
        self.steal(coin, vec![no_commitment(), rest], Leaf::Daily)
    }
}

/// An output of the form of a commitment, which commits to nothing.
pub fn no_commitment() -> TxOut {
    TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([0; 32]) }
}

/// Output 1 of a transaction.
pub fn output_1(tx: &Transaction) -> (OutPoint, TxOut) {
    (OutPoint::new(tx.compute_txid(), 1), tx.output[1].clone())
}

/// The contract ID as the settings files have it.
fn id(log: ContractId) -> String {
    rgb_names_resolver::logs::id_text(log)
}

fn node_form(node: &Node) -> NodeForm {
    NodeForm { url: node.core_url().into(), login_file: LOGIN.into() }
}

/// The registrar program makes a log from one payment to the two addresses that it prints.
fn new_log(
    stack: &Stack,
    folder: &Path,
    before: Option<ContractId>,
    rules: &str,
    number: u8,
    coins: [Amount; 2],
) -> ContractId {
    let keys = keys_of(number).public();
    let words = |name: &str, keys: [bitcoin::XOnlyPublicKey; 3]| {
        [vec![name.to_owned()], keys.map(|key| key.to_string()).to_vec()].concat()
    };
    let keys_of_log = [words("--daily", keys.daily), words("--offline", keys.offline)].concat();
    let key_words: Vec<_> = keys_of_log.iter().map(String::as_str).collect();
    let run = |command: &[&str]| program::registrar(&[command, &["--network", "regtest"], &key_words].concat());
    let printed = run(&["addresses"]).expect("the addresses");
    let address = |name: &str| crate::servers::script(program::field(&printed, name).expect("an address"));
    let (log, link) = (address("log address"), address("link address"));
    let payment = stack.pay_all(&[(&log, coins[0]), (&link, coins[1])]).compute_txid().to_string();
    stack.mine(DEPTH);
    let (registrar, out) = (folder.join("registrar"), folder.join(format!("log-{number}")));
    let login = registrar.join(LOGIN);
    let command = ["new-log", "--rules", rules, "--payment", &payment, "--node", stack.core_url()];
    let files = ["--node-login", text(&login), "--out", text(&out), "--folder", text(&registrar)];
    let before = before.map(id);
    let after = before.iter().flat_map(|id| ["--after", id]).collect::<Vec<_>>();
    let made = run(&[&command[..], &files, &after].concat()).expect("a new log");
    root_of(program::field(&made, "contract ID").expect("a contract ID")).expect("a contract ID")
}
