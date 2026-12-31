//! The writer of the registrar program with its signers and offline keys gives each operation to two nameserver
//! programs, which have a node each.
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::thread;
use std::time::Duration;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use rgb_names::audit_log::writer::{SEQUENCE, append};
use rgb_names::audit_log::{Id, Leaf, Rules};
use rgb_names::spec::RULE_SET;
use rgb_names_e2e::stack::{Node, PASSWORD, USER, now, secret_file, wait};
use rgb_names_e2e::test_registrar::test_keys;
use rgb_names_e2e::{NameserverProgram, Stack};
use rgb_names_registrar::journal::OwnLog;
use rgb_names_registrar::nameservers::Nameservers;
use rgb_names_registrar::new_log::{coins, genesis};
use rgb_names_registrar::offline::Offline;
use rgb_names_registrar::sales::{Append, Paid, Sales, SalesError};
use rgb_names_registrar::settings::{LogForm, NodeForm, OfflineForm, RegistrarForm, SETTINGS, SignerForm};
use rgb_names_registrar::signer::Signer;
use rgb_names_registrar::signer_http::serve;
use rgb_names_registrar::writer::{Step, Writer, add_log};
use rgb_names_resolver::http::{Address, Client};
use rgb_names_resolver::logs::id_text;
use rgb_names_testkit::{NETWORK, TestKeys, entry, hash, regtest_rules, sale};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::Names;
use rgbstd::ContractId;
use rgbstd::containers::WitnessBundle;
use serde::Serialize;
use serde_json::json;

const DEPTH: u8 = 2;
/// The two coins of a log. A link takes the money of the old log to the log address of the next one.
const LOG_COIN: Amount = Amount::from_sat(1_000_000);
const LINK_COIN: Amount = Amount::from_sat(9_000_000);
/// The blocks until the end of each name.
const TERM: u32 = 50;
/// The fee rates of the registrar in satoshis for a virtual byte.
const RATE: u64 = 2;
const HIGHER: u64 = 10;
const HIGHEST: u64 = 500;
/// The fee of a payment that the registrar replaces only with the highest rate.
const FEE_OF_RIVAL: Amount = Amount::from_sat(20_000);
/// The secret keys of the first log by the numbers of `test_keys`.
const DAILY: [u8; 2] = [1, 2];
const OFFLINE: [u8; 2] = [4, 5];
const LOGIN: &str = "login";
const KEY: &str = "key";

/// Buyers that have paid for a name each.
#[derive(Default)]
struct Buyers(Vec<Paid>);

impl Sales for Buyers {
    fn paid(&mut self, _names: &Names) -> Result<Vec<Paid>, SalesError> {
        Ok(self.0.clone())
    }

    fn answer(&mut self, _offer: &Id, _append: &Append) -> Result<(), SalesError> {
        Ok(())
    }

    fn give_back(&mut self, _offer: &Id, reason: &str) -> Result<(), SalesError> {
        panic!("a payment goes back: {reason}")
    }

    fn void(&mut self, _offer: &Id, reason: &str) -> Result<(), SalesError> {
        panic!("no buyer builds an append here: {reason}")
    }
}

struct Test {
    stack: Stack,
    folder: tempfile::TempDir,
    root: ContractId,
    keys: TestKeys,
    signers: [SocketAddr; 2],
    /// The second one has the second node.
    nameservers: [NameserverProgram; 2],
    client: Client,
    buyers: Buyers,
}

fn main() {
    let mut test = Test::new();
    new_version(&mut test);
    refused_by_a_node(&mut test);
    link(&mut test);
    test.nameservers.iter_mut().for_each(NameserverProgram::stop);
}

/// Writes the settings and the secrets of a program of the registrar.
fn write(folder: &Path, settings: &impl Serialize, key: Option<u8>) {
    fs::create_dir_all(folder).expect("a folder");
    fs::write(folder.join(SETTINGS), serde_json::to_vec(settings).expect("JSON")).expect("the settings");
    secret_file(folder.join(LOGIN), &format!("{USER}:{PASSWORD}"));
    if let Some(byte) = key {
        secret_file(folder.join(KEY), &format!("{byte:02x}").repeat(32));
    }
}

fn node_form(node: &Node) -> NodeForm {
    NodeForm { url: node.core_url().into(), login_file: LOGIN.into() }
}

/// A log on the two outputs of one payment, in the journal of the registrar.
fn new_log(stack: &Stack, folder: &Path, before: Option<ContractId>, keys: &TestKeys) -> ContractId {
    let public = keys.public();
    let payment = stack.pay_all(&[(&public.log_address(), LOG_COIN), (&public.link_address(), LINK_COIN)]);
    stack.mine(DEPTH.into());
    let coins = coins(&stack.core(), &public, DEPTH, payment.compute_txid(), now()).expect("the coins of a log");
    let rules = Rules { rule_set: RULE_SET, ..regtest_rules(DEPTH) };
    let genesis = genesis(NETWORK, &rules, before, &public, &coins).expect("the genesis of a log");
    let log = OwnLog::new(genesis, public, &coins, payment);
    fs::create_dir_all(folder).expect("a folder");
    add_log(folder, &log, true).expect("the journal takes the log");
    log.id()
}

/// Runs a signer until the end of the scenario.
fn start_signer(folder: &Path, form: &SignerForm) {
    let signer = Signer::open(folder, form).expect("a signer");
    let listener = std::net::TcpListener::bind(form.listen).expect("a port");
    listener.set_nonblocking(true).expect("a port");
    thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        runtime.block_on(async { serve(signer, tokio::net::TcpListener::from_std(listener)?).await })
    });
}

impl Test {
    fn new() -> Self {
        let (stack, folder, keys) = (Stack::from_env(), tempfile::tempdir().expect("a folder"), test_keys(0));
        let root = new_log(&stack, &folder.path().join("registrar"), None, &keys);
        stack.wait_same_tip();
        let signers = DAILY.map(|key| {
            let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, stack.port()));
            let form = SignerForm {
                confirmation_depth: None,
                network: "regtest".into(),
                root: id_text(root),
                node: node_form(&stack),
                keys: keys.public().into(),
                key_file: KEY.into(),
                highest_fee_rate: HIGHEST,
                listen,
            };
            let folder = folder.path().join(format!("signer-{key}"));
            write(&folder, &form, Some(key));
            start_signer(&folder, &form);
            listen
        });
        let nameservers = [&*stack, stack.second()].map(|node| {
            let mut nameserver = NameserverProgram::new(&stack, node, root, None, &json!({}));
            nameserver.start();
            nameserver.follow(node);
            nameserver
        });
        let client = Client::new(Duration::from_secs(30));
        Test { stack, folder, root, keys, signers, nameservers, client, buyers: Buyers::default() }
    }

    /// The program of the registrar, started new with this fee rate and these nameservers.
    fn writer(&self, fee_rate: u64, nameservers: &[Address]) -> Writer {
        let log = LogForm {
            confirmation_depth: None,
            network: "regtest".into(),
            root: id_text(self.root),
            node: node_form(&self.stack),
            signers: self.signers.map(|signer| format!("http://{signer}")),
            nameservers: nameservers.iter().map(Address::to_string).collect(),
            fee_rate,
            copy: None,
        };
        let folder = self.folder.path().join("registrar");
        write(&folder, &RegistrarForm { log, sales: None, names: None }, None);
        Writer::open(&folder).expect("the folder of the registrar")
    }

    /// A step of the program with both nameservers.
    fn step(&mut self, fee_rate: u64) -> Step {
        let addresses = self.nameservers.each_ref().map(NameserverProgram::address);
        self.step_with(fee_rate, &addresses)
    }

    fn step_with(&mut self, fee_rate: u64, nameservers: &[Address]) -> Step {
        let mut writer = self.writer(fee_rate, nameservers);
        let step = writer.step(&mut self.buyers).expect("a step of the registrar");
        writer.close();
        step
    }

    /// The transaction that a step sends.
    fn sent(&mut self, fee_rate: u64) -> Txid {
        match self.step(fee_rate) {
            Step::Sent { tx, .. } => tx,
            other => panic!("the registrar sends nothing: {other}"),
        }
    }

    /// A buyer pays for this name.
    fn sell(&mut self, label: &str) {
        let (number, end) = (self.buyers.0.len() as u64 + 1, self.stack.height() as u32 + TERM);
        let line = sale(label, number, end);
        self.buyers.0.push(Paid { offer: hash(number), line, append_until: end, ready: None });
    }

    /// The operations of a log at both nameservers.
    fn logs(&self, log: ContractId) -> [Vec<Txid>; 2] {
        self.nameservers.each_ref().map(|nameserver| {
            let part = self.client.log_part(&nameserver.address(), log, None).expect("an answer");
            part.expect("the log").bundles.iter().map(WitnessBundle::witness_id).collect()
        })
    }

    /// The operations of a log as soon as both nameservers have the same ones. The registrar waits only for one of them.
    fn both(&self, log: ContractId) -> Vec<Txid> {
        let mut found = self.logs(log);
        wait("both nameservers have the same", || {
            found = self.logs(log);
            found[0] == found[1]
        });
        found[0].clone()
    }

    /// The logs as the first nameserver has them.
    fn files(&self) -> LogFiles {
        self.nameservers[0].logs(&LogFiles::new(NETWORK, RULE_SET, self.root, 1))
    }

    /// Mines blocks with everything that waits.
    fn mine(&self, blocks: u64) {
        self.stack.mine(blocks);
        self.stack.wait_same_tip();
        for (nameserver, node) in self.nameservers.iter().zip([&*self.stack, self.stack.second()]) {
            nameserver.follow(node);
        }
    }

    /// The first output at the log address behind this operation.
    fn coin(&self, tx: Txid) -> (OutPoint, TxOut) {
        (OutPoint { txid: tx, vout: 1 }, self.stack.transaction(&tx).output[1].clone())
    }
}

/// The nameservers take an append before the network has it, and a version with a higher fee in its place.
fn new_version(test: &mut Test) {
    test.sell("alice");
    let first = test.sent(RATE);
    assert_eq!(test.both(test.root), [first]);
    test.mine(1);
    test.sell("bob");
    let old = test.sent(RATE);
    assert_eq!(test.both(test.root), [first, old]);
    let new = test.sent(HIGHER);
    assert_ne!(old, new);
    assert_eq!(test.both(test.root), [first, new]);
    println!("both nameservers have {new} in the place of {old}");
}

/// The node of the second nameserver has a payment with a higher fee on the log coin.
fn refused_by_a_node(test: &mut Test) {
    let before = test.logs(test.root);
    let (coin, output) = test.coin(*before[0].last().expect("an append"));
    test.stack.leave_second();
    let input = TxIn { previous_output: coin, sequence: SEQUENCE, ..Default::default() };
    let paid = TxOut { value: output.value - FEE_OF_RIVAL, script_pubkey: test.keys.public().link_address() };
    let data = TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([0; 32]) };
    let mut rival =
        Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input], output: vec![data, paid] };
    test.keys.sign(&Secp256k1::new(), &mut rival, &[output], 0, Leaf::Daily);
    test.stack.second().rpc("sendrawtransaction", json!([serialize_hex(&rival)]));

    test.sell("carol");
    // the registrar has only this nameserver
    let second = test.nameservers[1].address();
    let step = test.step_with(RATE, std::slice::from_ref(&second));
    assert!(matches!(&step, Step::Waits(why) if why.contains(&format!("{second}: "))), "{step}");
    assert_eq!(test.logs(test.root), before);
    // the other one is enough
    let refused = test.sent(RATE);
    let found = test.logs(test.root);
    assert_eq!(found, [[&before[0][..], &[refused]].concat(), before[1].clone()]);
    assert!(test.stack.mempool().contains(&refused));
    // the same question with the word of the answer
    let nameservers = Nameservers::new(vec![second.clone()], None);
    let missing = nameservers.give(&test.files(), (test.root, refused)).expect_err("it refuses");
    let found: Vec<_> = missing.iter().map(|missing| (&missing.address, missing.is_by_node())).collect();
    assert_eq!(found, [(&second, true)], "{missing:?}");

    let new = test.sent(HIGHEST);
    assert_eq!(test.both(test.root).last(), Some(&new));
    test.stack.join_second();
    test.mine(1);
    assert_eq!(test.stack.second().try_rpc("gettxout", json!([new, 1])).map(|output| output.is_null()), Ok(false));
    println!("the nameserver whose node refuses {refused} says so, and both take {new} with a higher fee");
}

/// Two waiting appends of a thief with daily keys give way to the link, and the next log comes with it.
fn link(test: &mut Test) {
    let folder = test.folder.path().join("registrar");
    let next = new_log(&test.stack, &folder, Some(test.root), &test_keys(1));
    test.mine(1);
    let before = test.logs(test.root);
    let mut files = test.files();
    for label in ["thief", "thief-again"] {
        let log = files.log(test.root).expect("the first log");
        let last = log.txs().last().expect("an append").id();
        let (_, output) = test.coin(last);
        let (value, height) = (output.value - Amount::from_sat(1_000), test.stack.height() as u32);
        let line = entry(&[sale(label, 99, height + TERM)]);
        let mut witness = append(log, &[line], &[], value, height).expect("an append");
        test.keys.sign(&Secp256k1::new(), &mut witness.tx, &[output], 0, Leaf::Daily);
        files.add(test.root, &witness).expect("an append");
        test.stack.send(&witness.tx);
    }
    test.nameservers.iter().for_each(|nameserver| assert_eq!(nameserver.add_logs(&files), 2));
    assert_eq!(test.logs(test.root).map(|log| log.len()), before.each_ref().map(|log| log.len() + 2));
    let step = test.step(RATE);
    assert!(matches!(step, Step::Alarm(_)), "{step}");

    let mut writer = test.writer(RATE, &test.nameservers.each_ref().map(NameserverProgram::address));
    let made = writer.make_link(None, false).expect("a request for a link");
    let signatures = OFFLINE.map(|key| {
        let folder = test.folder.path().join(format!("offline-{key}"));
        write(
            &folder,
            &OfflineForm {
                confirmation_depth: None,
                network: "regtest".into(),
                root: id_text(test.root),
                key_file: KEY.into(),
            },
            Some(key),
        );
        let offline = Offline::open(&folder).expect("an offline program");
        let checked = offline.read(&made.request, true).expect("a good request");
        offline.sign(&made.request, &checked, made.tx).expect("the signatures")
    });
    let step = writer.finish(&made.request, signatures.each_ref(), false).expect("the link");
    assert_eq!(step, Step::Sent { tx: made.tx, fee: made.fee });
    // before the first block of the link
    let [before, _] = before;
    assert_eq!(test.both(test.root), [before, vec![made.tx]].concat());
    writer.close();
    assert_eq!(test.logs(next), [vec![], vec![]]);
    test.mine(DEPTH.into());
    let logs = test.nameservers.each_ref().map(|nameserver| nameserver.get("/v1/root").1["logs"].clone());
    let count = logs.each_ref().map(|logs| logs.as_array().map(Vec::len));
    assert_eq!(count, [Some(2); 2], "{logs:?}");
    println!("both nameservers have the link {} in the place of two appends, and the log {}", made.tx, id_text(next));
}
