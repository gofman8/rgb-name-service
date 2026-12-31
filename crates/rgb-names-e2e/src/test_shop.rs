//! The registrar of a scenario: the real program `rgb-names-registrar`, which is a nameserver too, its two signers and a
//! nameserver of somebody else on the two nodes of the stack. The node of the registrar stands behind a proxy.
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{Amount, Block, OutPoint, Script, Transaction, TxIn, TxOut, Txid};
use rgb_lib::BitcoinNetwork;
use rgb_names::audit_log::{FirstCoin, Leaf, Line, Log, Tx, read_entry};
use rgb_names::spec::RULE_SET;
use rgb_names::token::Sale;
use rgb_names_chain::{SourceError, at_newest_block};
use rgb_names_registrar::journal::{Built, Journal};
use rgb_names_registrar::settings::root_of;
use rgb_names_resolver::http::{Address, Client};
use rgb_names_resolver::logs::id_text;
use rgb_names_testkit::{NETWORK, OFFER_KEY, TestKeys, public_key};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::{Known, Names, Says, read};
use rgb_names_wallet::rgb::new_mnemonic;
use rgbstd::ContractId;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::asset_wallet::AssetWallet;
use crate::program;
use crate::proxy::Proxy;
use crate::servers::{Servers, script};
use crate::stack::{Node, PASSWORD, Stack, USER, now, secret_file, wait};
use crate::test_registrar::paid;

/// The coins of a new log in satoshis.
pub const LOG_COIN: u64 = 1_000_000;
pub const LINK_COIN: u64 = 2_000_000;
/// The link coin of a next log holds as much as its log coin with the money of the log before.
pub const NEXT_LINK_COIN: u64 = 2 * LOG_COIN + LINK_COIN;
/// The fee rate of the registrar, and the highest one of its signers.
pub const FEE_RATE: u64 = 2;
pub const HIGHEST_RATE: u64 = 100;
/// What the registrar wants for one unit of the term.
pub const UNIT: u32 = 11;
pub const SATOSHIS: u64 = 10_000;
pub const UNITS: u64 = 20;
/// The confirmations of a payment, and the blocks of an offer.
pub const CONFIRMATIONS: u32 = 3;
pub const PAY_BLOCKS: u32 = 6;
pub const APPEND_BLOCKS: u32 = 12;
/// The confirmations of an append that counts.
pub const DEPTH: u32 = 2;
/// The satoshis for the refunds.
const RESERVE: Amount = Amount::from_sat(1_000_000);
/// The registrar asks its node only for the newest block in so many looks one after the other, if nothing is to do.
const IDLE_LOOKS: usize = 3;
/// A signer says this too as long as its node does not have the newest append. The registrar asks it again.
pub(crate) const SIGNER_BEHIND: &str = "the complete log does not end at a log coin that exists";
/// The longest wait for the signatures of one append.
const SIGNER_PATIENCE: Duration = Duration::from_secs(20);
/// The confirmations of an old coin.
const OLD: u64 = 20;
/// The satoshis of a new coin.
const NEW_COIN: Amount = Amount::from_sat(1_000);
const PATIENCE: Duration = Duration::from_secs(120);
/// The first byte of each offline key.
const OFFLINE_KEYS: [u8; 3] = [4, 5, 6];

/// A program of the registrar. It ends with this value.
pub struct Running {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.child.kill().expect("the program can be stopped");
        self.child.wait().expect("the program ends");
    }
}

impl Running {
    /// Starts a program and does not wait for it.
    fn spawn(name: &str, command: &mut Command) -> Self {
        let mut child = command.stdout(Stdio::piped()).spawn().expect("the program starts");
        let output = BufReader::new(child.stdout.take().expect("a pipe"));
        let lines = Arc::<Mutex<Vec<String>>>::default();
        let (name, kept) = (name.to_owned(), lines.clone());
        thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                eprintln!("{name}: {line}");
                kept.lock().unwrap_or_else(PoisonError::into_inner).push(line);
            }
        });
        Running { child, lines }
    }

    /// Starts a program and waits for the line with this text.
    fn start(name: &str, command: &mut Command, ready: &str) -> Self {
        let mut running = Running::spawn(name, command);
        wait(ready, || {
            assert!(running.is_running(), "the program ended before: {ready}");
            running.says(ready)
        });
        running
    }

    /// False: the program ended by itself.
    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().expect("a state").is_none()
    }

    /// The lines of its standard output.
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn says(&self, text: &str) -> bool {
        self.lines().iter().any(|line| line.contains(text))
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a path in UTF-8")
}

/// The command for the service of the registrar in this folder.
fn service(home: &Path) -> Command {
    let mut command = Command::new(registrar());
    command.arg("serve").arg("--folder").arg(home);
    command
}

/// Starts the service of the registrar in this folder.
pub fn serve(home: &Path) -> Running {
    Running::start("registrar", &mut service(home), "the service listens on")
}

/// The same without waiting until it listens.
pub fn launch(home: &Path) -> Running {
    Running::spawn("registrar", &mut service(home))
}

/// The file of the program, which `scripts/e2e.sh` builds beside the scenario.
fn registrar() -> PathBuf {
    env::current_exe().expect("the path of the scenario").with_file_name("rgb-names-registrar")
}

/// Runs a command of the registrar and gives its output, or its error.
pub fn run(arguments: &[&str]) -> Result<String, String> {
    let output = Command::new(registrar()).args(arguments).output().expect("scripts/e2e.sh builds the program");
    let text = |bytes| String::from_utf8(bytes).expect("text").trim_end().to_owned();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

/// The addresses of the service and of the nameservers.
#[derive(Clone)]
pub struct Doors {
    pub root: ContractId,
    /// `http://host:port` of the service.
    pub service: String,
    /// The first one is the service itself, or another program if the registrar shows nothing. The second one is the copy
    /// of somebody else.
    nameservers: [Address; 2],
}

pub struct TestShop {
    pub stack: Stack,
    pub folder: TempDir,
    pub issuer: AssetWallet,
    /// The proxy in front of the node of the registrar.
    pub node: Proxy,
    pub doors: Doors,
    /// The asset that pays, as rgb-lib writes its ID, and its contract file.
    pub asset: String,
    pub contract: PathBuf,
    pub signers: [Option<Running>; 2],
    /// The first one runs only if the registrar shows nothing.
    pub running_nameservers: [Option<Running>; 2],
    pub service: Option<Running>,
    /// The settings file of the registrar.
    pub settings: Value,
}

impl Deref for TestShop {
    type Target = Doors;

    fn deref(&self) -> &Doors {
        &self.doors
    }
}

impl Doors {
    /// Asks the service. Gives the status and the answer, which is null without a body. The status 0 means that nobody
    /// answers.
    pub fn ask_as(&self, client: &str, question: &str, body: &Value) -> (u16, Value) {
        let request = ureq::post(&format!("{}/v1/{question}", self.service)).set("x-client", client);
        match request.timeout(PATIENCE).send_json(body) {
            Ok(answer) | Err(ureq::Error::Status(_, answer)) => {
                (answer.status(), answer.into_json().unwrap_or(Value::Null))
            }
            Err(ureq::Error::Transport(_)) => (0, Value::Null),
        }
    }

    /// Asks until the service has an answer, also while somebody stops it and starts it again.
    pub fn until(&self, question: &str, body: &Value) -> Result<Value, String> {
        let mut answer = Err(String::new());
        wait("the service answers", || {
            answer = self.ask(question, body);
            !matches!(&answer, Err(why) if why == "0" || why == "503")
        });
        answer
    }

    /// The answer of the service, or its no, or the status of another answer.
    pub fn ask(&self, question: &str, body: &Value) -> Result<Value, String> {
        match self.ask_as("192.0.2.1", question, body) {
            (200, answer) => match answer["no"].as_str() {
                Some(no) => Err(no.to_owned()),
                None => Ok(answer),
            },
            (status, _) => Err(status.to_string()),
        }
    }

    /// The amounts for a term.
    pub fn price(&self, name: &str, term: u32, renewal: bool) -> Result<Value, String> {
        let question = json!({ "root": id_text(self.root), "name": name, "term": term, "renewal": renewal });
        self.ask("price", &question).map(|answer| answer["amounts"].clone())
    }

    /// The address of each nameserver.
    pub fn nameserver_urls(&self) -> [String; 2] {
        self.nameservers.each_ref().map(ToString::to_string)
    }

    /// The log as this nameserver has it.
    pub fn published(&self, n: usize) -> LogFiles {
        let empty = LogFiles::new(NETWORK, RULE_SET, self.root, 1);
        Client::new(PATIENCE).fetch_logs(&self.nameservers[n], &empty).expect("the nameserver gives the log")
    }

    /// The IDs of the operations of the first log at this nameserver.
    pub fn published_ids(&self, n: usize) -> Vec<Txid> {
        let files = self.published(n);
        files
            .file(self.root)
            .map(|file| file.bundles.iter().map(|one| one.tx.compute_txid()).collect())
            .unwrap_or_default()
    }

    /// This nameserver shows the operation of the first log. It does not if it gives no answer.
    pub fn shows(&self, n: usize, id: Txid) -> bool {
        let empty = LogFiles::new(NETWORK, RULE_SET, self.root, 1);
        let files = Client::new(PATIENCE).fetch_logs(&self.nameservers[n], &empty);
        files.is_ok_and(|files| files.log(self.root).is_some_and(|log| log.txs().iter().any(|tx| tx.id() == id)))
    }

    /// The first coin in each sale of a name in the log.
    pub fn sales_of(&self, name: &str) -> Vec<FirstCoin> {
        self.sales_in(self.root, name)
    }

    /// The same for the log with this contract ID.
    pub fn sales_in(&self, id: ContractId, name: &str) -> Vec<FirstCoin> {
        let log = self.log_with(id);
        let entries = log.appends().iter().flat_map(|append| &append.entries);
        let lines = entries.filter_map(|entry| read_entry(entry)).flatten();
        lines
            .filter_map(|line| match line {
                Line::Sale { label, first, .. } if label == name.as_bytes() => Some(first),
                _ => None,
            })
            .collect()
    }

    /// The text of each append in the first log, like `sale of alice`. Only an append with one line in one entry has such
    /// a text.
    pub fn lines(&self) -> Vec<String> {
        let of_line = |line: Line| match &line {
            Line::Sale { label, .. } => format!("sale of {}", String::from_utf8_lossy(label)),
            Line::Renewal { label, .. } => format!("renewal of {}", String::from_utf8_lossy(label)),
            _ => format!("{line:?}"),
        };
        let of_entry = |entry: &Vec<u8>| {
            let lines = read_entry(entry).unwrap_or_default();
            lines.into_iter().map(of_line).collect::<Vec<_>>().join(", ")
        };
        let log = self.log();
        let entries = log.appends().iter().map(|append| append.entries.iter().map(of_entry).collect::<Vec<_>>());
        entries.map(|texts| texts.join(" | ")).collect()
    }

    /// The first log with everything that the copy of somebody else has. It is there without the registrar too.
    pub fn log(&self) -> Log {
        self.log_with(self.root)
    }

    /// The log with this contract ID.
    pub fn log_with(&self, id: ContractId) -> Log {
        Log::read(NETWORK, &RULE_SET, self.published(1).file(id).expect("the log")).expect("a good log")
    }
}

impl TestShop {
    /// Everything runs, and the log has no append. `change` gets the settings of the registrar.
    pub fn new(change: impl FnOnce(&mut Value)) -> Self {
        Self::on(Stack::from_env(), change)
    }

    /// The registrar shows nothing itself, and two other nameservers show its log.
    pub fn with_nameservers() -> Self {
        Self::new(|settings| settings["names"] = Value::Null)
    }

    /// The same on a stack that the scenario has already used.
    pub fn on(stack: Stack, change: impl FnOnce(&mut Value)) -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let node = Proxy::core(stack.port(), stack.core_url().trim_start_matches("http://"));
        let home = folder.path().join("registrar");
        fs::create_dir_all(&home).expect("a folder");
        secret_file(home.join("login"), &format!("{USER}:{PASSWORD}"));
        let root = new_log(&stack, folder.path(), None, 0, LINK_COIN);
        stack.wait_same_tip();

        let servers = Servers::of(&stack);
        let issuer = AssetWallet::new(&stack, &servers);
        let asset = issuer.issue(&[5_000; 10]);
        let contract = issuer.contract(&asset, folder.path());
        let ports: [u16; 5] = std::array::from_fn(|_| stack.port());
        let address = |port: u16| format!("http://127.0.0.1:{port}");
        secret_file(home.join("offer.key"), &format!("{OFFER_KEY:02x}").repeat(32));
        secret_file(home.join("seed"), &new_mnemonic(BitcoinNetwork::Regtest));
        secret_file(home.join("password"), "the password of a test");
        fs::write(home.join("terms.txt"), "The terms of a test.\n").expect("a file");
        let mut settings = json!({
            "log": {
                "network": "regtest", "root": id_text(root), "feeRate": FEE_RATE, "copy": "../copy",
                "node": { "url": format!("http://{}", node.address()), "loginFile": "login" },
                "signers": [address(ports[0]), address(ports[1])], "nameservers": [address(ports[3])],
            },
            // its node has no proxy, so the proxy sees only what the seller asks
            "names": {
                "url": address(ports[4]), "freeRoot": false, "pollSeconds": 1, "limits": nameserver_limits(),
                "source": { "core": { "url": stack.core_url(), "loginFile": "login" } },
            },
            "sales": {
                "listen": format!("127.0.0.1:{}", ports[4]), "clientHeader": "x-client", "questionsPerMinute": 10_000,
                "offerKeyFile": "offer.key", "termsFile": "terms.txt", "refusedNames": ["listed"], "termUnit": UNIT,
                "bitcoin": SATOSHIS, "assets": [{ "id": asset_text(&asset), "units": UNITS, "contractFile": contract }],
                "confirmations": CONFIRMATIONS, "payBlocks": PAY_BLOCKS, "appendBlocks": APPEND_BLOCKS,
                "lowestFeeRate": 1, "copyPasswordFile": "password",
                "wallet": { "folder": "wallet", "seedFile": "seed", "electrum": stack.electrs() },
            },
        });
        change(&mut settings);
        let is_nameserver = !settings["names"].is_null();
        if !is_nameserver {
            settings["log"]["nameservers"] = json!([address(ports[2]), address(ports[3])]);
        }
        let first = if is_nameserver { ports[4] } else { ports[2] };
        let mut shop = TestShop {
            doors: Doors {
                root,
                service: address(ports[4]),
                nameservers: [first, ports[3]].map(|port| address(port).parse().expect("an address")),
            },
            signers: [None, None],
            running_nameservers: [None, None],
            service: None,
            stack,
            folder,
            issuer,
            node,
            asset,
            contract,
            settings,
        };
        for path in ["copy", "registrar/wallet"] {
            fs::create_dir_all(shop.path(path)).expect("a folder");
        }
        shop.write_settings();
        for n in [0, 1] {
            shop.write_signer(n, ports[n], 0);
            shop.start_signer(n);
        }
        for n in usize::from(is_nameserver)..2 {
            shop.write_nameserver(n, ports[n + 2]);
            shop.start_nameserver(n);
        }
        let printed = shop.run("wallet", &[]).expect("the wallet opens");
        let own = program::field(&printed, "address").expect("an address");
        shop.stack.pay(&script(own), RESERVE);
        shop.stack.mine(1);
        shop.start();
        // the outputs for refunds
        shop.settle();
        shop.mine(1);
        shop
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    /// The folder of the registrar.
    pub fn home(&self) -> PathBuf {
        self.path("registrar")
    }

    /// Writes a file of the registrar that only its owner can read.
    pub fn write_secret(&self, name: &str, text: &str) {
        secret_file(self.home().join(name), text);
    }

    /// The program of the registrar writes into the zone of this domain from now on, and nobody else has the log.
    pub(crate) fn serve_alone(&mut self, domain: &str, server: SocketAddr, key: &str) {
        self.write_secret("zone-key", key);
        self.restart(|shop| {
            shop.change(|settings| {
                settings["log"].as_object_mut().expect("an object").remove("nameservers");
                settings["names"]["domain"] = domain.into();
                settings["names"]["dns"] = json!({ "server": server, "keyFile": "zone-key" });
            });
        });
        self.running_nameservers[1] = None;
        self.doors.nameservers[1] = self.doors.nameservers[0].clone();
        self.settle();
    }

    fn write_settings(&self) {
        fs::write(self.home().join("settings.json"), self.settings.to_string()).expect("a file");
    }

    /// The node with this number: the first one has everything, and the second one follows it.
    fn node_of(&self, n: usize) -> &Node {
        if n == 0 { &self.stack } else { self.stack.second() }
    }

    fn write_signer(&self, n: usize, port: u16, log: u8) {
        let folder = self.path(&format!("signer-{n}"));
        fs::create_dir_all(&folder).expect("a folder");
        let public = keys_of(log).public();
        secret_file(folder.join("login"), &format!("{USER}:{PASSWORD}"));
        secret_file(folder.join("key"), &format!("{:02x}", 10 * usize::from(log) + n + 1).repeat(32));
        let settings = json!({
            "network": "regtest", "root": id_text(self.root), "keyFile": "key", "highestFeeRate": HIGHEST_RATE,
            "node": { "url": self.node_of(n).core_url(), "loginFile": "login" }, "listen": format!("127.0.0.1:{port}"),
            "keys": { "daily": public.daily, "offline": public.offline },
        });
        fs::write(folder.join("settings.json"), settings.to_string()).expect("a file");
    }

    fn write_nameserver(&self, n: usize, port: u16) {
        let folder = self.path(&format!("nameserver-{n}"));
        fs::create_dir_all(&folder).expect("a folder");
        fs::write(folder.join("login"), format!("{USER}:{PASSWORD}")).expect("a file");
        let config = json!({
            "network": "regtest", "url": format!("http://127.0.0.1:{port}"), "database": "store",
            "listen": format!("127.0.0.1:{port}"), "freeRoot": false, "pollSeconds": 1,
            "logRoot": { "id": id_text(self.root), "file": self.path("log-0.rgb") },
            "source": { "core": { "url": self.node_of(n).core_url(), "loginFile": "login" } },
            "limits": nameserver_limits(),
        });
        fs::write(folder.join("nameserver.json"), config.to_string()).expect("a file");
    }

    pub fn start_signer(&mut self, n: usize) {
        let mut command = Command::new(registrar());
        let command = command.arg("signer").arg("--folder").arg(self.path(&format!("signer-{n}")));
        self.signers[n] = Some(Running::start(&format!("signer {n}"), command, "listens on"));
    }

    pub fn start_nameserver(&mut self, n: usize) {
        let mut command = Command::new(program::path());
        let command = command.args(["nameserver", "run", "--config"]);
        let command = command.arg(self.path(&format!("nameserver-{n}/nameserver.json")));
        self.running_nameservers[n] = Some(Running::start(&format!("nameserver {n}"), command, "listening on"));
        self.follows(n);
    }

    /// Waits until a nameserver has the newest block of its node.
    fn follows(&self, n: usize) {
        let client = Client::new(PATIENCE);
        wait("the nameserver reaches its node", || {
            let there = client.root(&self.doors.nameservers[n]);
            there.is_ok_and(|root| root.tip.hash == self.node_of(n).best_hash().to_string())
        });
    }

    /// Starts the service that sells names.
    pub fn start(&mut self) {
        self.service = Some(serve(&self.home()));
    }

    /// Stops the service without a warning, and starts it again behind this.
    pub fn restart(&mut self, between: impl FnOnce(&mut Self)) {
        self.service = None;
        between(self);
        self.start();
    }

    /// The registrar asks this node from now on.
    pub fn use_node(&mut self, n: usize) {
        self.restart(|shop| {
            let server = shop.node_of(n).core_url().trim_start_matches("http://").to_owned();
            shop.node = Proxy::core(shop.stack.port(), &server);
            let (url, own) = (format!("http://{}", shop.node.address()), shop.node_of(n).core_url().to_owned());
            shop.change(|settings| {
                settings["log"]["node"]["url"] = url.into();
                if !settings["names"].is_null() {
                    settings["names"]["source"]["core"]["url"] = own.into();
                }
            });
        });
    }

    /// Changes the settings of the registrar, which count from its next start on.
    pub fn change(&mut self, change: impl FnOnce(&mut Value)) {
        change(&mut self.settings);
        self.write_settings();
    }

    /// Runs a command of the registrar in its folder.
    pub fn run(&self, command: &str, words: &[&str]) -> Result<String, String> {
        run(&[&[command, "--folder", text(&self.home())], words].concat())
    }

    /// A next log with keys of its own lies ready for a link.
    pub fn next_log(&self, log: u8) -> ContractId {
        let id = new_log(&self.stack, self.folder.path(), Some(self.root), log, NEXT_LINK_COIN);
        self.settle();
        id
    }

    /// The signers of the log with this number take the place of the others at the same addresses.
    pub fn use_signers_of(&mut self, log: u8) {
        for n in [0, 1] {
            self.signers[n] = None;
            fs::remove_dir_all(self.path(&format!("signer-{n}"))).expect("the folder of the signer");
            let address = self.settings["log"]["signers"][n].as_str().expect("an address");
            let port = address.rsplit(':').next().and_then(|port| port.parse().ok()).expect("a port");
            self.write_signer(n, port, log);
            self.start_signer(n);
        }
    }

    /// Two people with an offline key each end the first log with a link to the newest log that lies ready. Gives the
    /// link, which waits for a block.
    pub fn link(&self) -> Txid {
        let request = self.path("link");
        self.run("link", &["--out", text(&request)]).expect("a request");
        let signatures = [OFFLINE_KEYS[0], OFFLINE_KEYS[1]].map(|key| {
            let (folder, out) = (self.path(&format!("offline-{key}")), self.path(&format!("link.{key}")));
            fs::create_dir_all(&folder).expect("a folder");
            secret_file(folder.join("key"), &format!("{key:02x}").repeat(32));
            let settings = json!({ "network": "regtest", "root": id_text(self.root), "keyFile": "key" });
            fs::write(folder.join("settings.json"), settings.to_string()).expect("a file");
            let words = ["offline", "--folder", text(&folder), "--request", text(&request)];
            // the person says yes to the transaction that the program shows
            let shown = run(&words).expect("the text for the person");
            let (_, rest) = shown.split_once("The transaction is ").expect("the transaction");
            let id: String = rest.chars().take_while(char::is_ascii_hexdigit).collect();
            run(&[&words[..], &["--yes", &id, "--out", text(&out)]].concat()).expect("the person signs");
            out
        });
        let [first, second] = signatures.each_ref().map(|path| text(path));
        self.run("finish", &["--request", text(&request), "--signatures", first, second]).expect("a link");
        self.journal().last().expect("the link").id()
    }

    /// The output of a transaction that the node has.
    pub fn output(&self, coin: OutPoint) -> TxOut {
        self.stack.transaction(&coin.txid).output[coin.vout as usize].clone()
    }

    /// Signs every input with the keys of the first log for this leaf.
    pub fn sign(&self, tx: &mut Transaction, leaf: Leaf) {
        let spent: Vec<_> = tx.input.iter().map(|input| self.output(input.previous_output)).collect();
        (0..spent.len()).for_each(|n| keys_of(0).sign(&Secp256k1::new(), tx, &spent, n, leaf));
    }

    /// Spends a coin of the first log to a script.
    pub fn spend(&self, coin: OutPoint, to: &Script, fee: Amount, leaf: Leaf) -> Transaction {
        let output = TxOut { value: self.output(coin).value - fee, script_pubkey: to.into() };
        let input = TxIn { previous_output: coin, ..TxIn::default() };
        let mut tx =
            Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input], output: vec![output] };
        self.sign(&mut tx, leaf);
        tx
    }

    /// Both signers allow the line of a person, and the registrar gets it.
    pub fn order_line(&self, words: &[&str]) {
        for n in [0, 1] {
            let folder = self.path(&format!("signer-{n}"));
            run(&[&["allow", "--folder", text(&folder)], words].concat()).expect("the signer notes the line");
        }
        self.run("line", words).expect("the registrar notes the line");
    }

    /// Mines blocks one by one, and the registrar does at each one what it can.
    pub fn mine(&self, blocks: u32) {
        for _ in 0..blocks {
            self.stack.mine(1);
            self.settle();
        }
    }

    /// Mines a block with exactly these transactions, and the registrar does what it can. Gives the height.
    pub fn block(&self, transactions: &[&Transaction]) -> u32 {
        let height = self.stack.block(transactions);
        self.settle();
        height as u32
    }

    /// The names of the log at the copy of somebody else at the newest block.
    pub fn names(&self) -> Names {
        let files = self.published(1);
        let read = at_newest_block(&self.stack.core(), now(), |chain| {
            Ok::<_, SourceError>(read(NETWORK, files.root(), &RULE_SET, files.copy(), None, &Known::default(), chain))
        });
        read.expect("the node answers").expect("a good log")
    }

    /// The height behind the last block of the term, if a token has the name.
    pub fn end_of(&self, name: &str) -> Option<u32> {
        if let Says::Held(held) = self.names().says(name.as_bytes()) { Some(held.end) } else { None }
    }

    /// Waits until the registrar has nothing to do any more at the newest block, and each nameserver has all of it.
    pub fn settle(&self) {
        self.stack.wait_same_tip();
        let is_nameserver = self.service.is_some() && !self.settings["names"].is_null();
        let runs = [is_nameserver || self.running_nameservers[0].is_some(), self.running_nameservers[1].is_some()];
        (0..2).filter(|n| runs[*n]).for_each(|n| self.follows(n));
        self.idle();
        // the registrar goes on as soon as one of them has an append
        if runs == [true; 2] {
            let shown = |n: usize| {
                let files = self.published(n);
                let of_log =
                    |log: ContractId| files.log(log).map(|log| log.txs().iter().map(Tx::id).collect::<Vec<_>>());
                files.chain().into_iter().map(of_log).collect::<Vec<_>>()
            };
            wait("both nameservers have the same", || shown(0) == shown(1));
        }
    }

    /// Waits until the registrar has nothing to do at the newest block of its own node, which the Electrum server has.
    pub fn idle(&self) {
        let newest = |(method, _): &(String, Value)| method == "getbestblockhash" || method == "getblockheader";
        let (start, mut unsigned) = (self.node.calls().len(), None);
        // the registrar says it only once for each block, and the append stays without its signatures
        let mut is_behind = || {
            let is_told = self.service.as_ref().is_some_and(|service| service.says(SIGNER_BEHIND));
            let last = self.journal().pop().filter(|append| is_told && !append.is_signed()).map(|append| append.id());
            if unsigned.map(|(id, _)| id) != last {
                unsigned = last.map(|id| (id, Instant::now()));
            }
            unsigned.is_some_and(|(_, begin)| begin.elapsed() < SIGNER_PATIENCE)
        };
        wait("the registrar has nothing to do", || {
            let calls = self.node.calls().split_off(start);
            let looks = calls.iter().rev().take_while(|call| newest(call));
            looks.filter(|(method, _)| method == "getbestblockhash").count() >= IDLE_LOOKS && !is_behind()
        });
    }

    /// The appends of the registrar that wait for a block, in the order of the log.
    pub fn waiting(&self) -> Vec<Txid> {
        let there = self.stack.mempool();
        self.journal().iter().map(Built::id).filter(|id| there.contains(id)).collect()
    }

    /// The appends of the registrar in its journal, also the older versions.
    pub fn journal(&self) -> Vec<Built> {
        Journal::open(&self.home(), None).expect("the journal").operations.clone()
    }
}

/// The nameservers of a scenario answer each question.
fn nameserver_limits() -> Value {
    json!({ "writesPerMinute": 10_000, "readsPerMinute": 100_000 })
}

/// The keys of the log with this number: each log has daily keys of its own, and all have the same offline keys.
fn keys_of(log: u8) -> TestKeys {
    TestKeys::new([1, 2, 3].map(|n| 10 * log + n), OFFLINE_KEYS)
}

/// Pays the two addresses of a new log and lets the real program write it for the registrar.
fn new_log(stack: &Stack, folder: &Path, before: Option<ContractId>, log: u8, link_coin: u64) -> ContractId {
    let numbers = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/regtest.json");
    let key = public_key(OFFER_KEY).to_string();
    let rules = run(&["rules", "--numbers", numbers, "--offer-key", &key]).expect("the rules field");
    let public = keys_of(log).public();
    let [daily, offline] = [public.daily, public.offline].map(|keys| keys.map(|key| key.to_string()));
    let mut keys = vec!["--daily"];
    keys.extend(daily.iter().map(String::as_str));
    keys.push("--offline");
    keys.extend(offline.iter().map(String::as_str));
    let addresses = run(&[&["addresses", "--network", "regtest"], &keys[..]].concat()).expect("the addresses");
    let address = |field: &str| program::field(&addresses, field).expect("an address").to_owned();
    let btc = |satoshis: u64| Amount::from_sat(satoshis).to_btc();
    let to = json!({ address("log address"): btc(LOG_COIN), address("link address"): btc(link_coin) });
    let payment = stack.rpc("sendmany", json!(["", to]));
    stack.mine(2);
    let (home, out) = (folder.join("registrar"), folder.join(format!("log-{log}.rgb")));
    let login = home.join("login");
    let mut words = vec!["new-log", "--network", "regtest", "--rules", &rules];
    words.extend(["--payment", payment.as_str().expect("an ID"), "--node", stack.core_url()]);
    words.extend(["--node-login", text(&login), "--out", text(&out), "--folder", text(&home)]);
    words.extend(keys);
    let before = before.map(id_text);
    words.extend(before.iter().flat_map(|id| ["--after", id]));
    let printed = run(&words).expect("a new log");
    root_of(program::field(&printed, "contract ID").expect("an ID")).expect("an ID")
}

/// The first coin of a sale without a token of the buyer: a coin of the miner with many confirmations, which the miner
/// spends for nothing else.
pub fn old_coin(stack: &Stack) -> Sale {
    let coins = [stack.rpc("listlockunspent", json!([])), stack.rpc("listunspent", json!([OLD]))];
    let coin = coins.iter().flat_map(|coins| coins.as_array().expect("a list")).find_map(|coin| {
        let first_coin = read_coin(coin);
        (stack.confirmations(&first_coin.txid) >= OLD).then_some(first_coin)
    });
    let first_coin = coin.expect("an old coin of the miner");
    lock(stack, first_coin);
    Sale { first_coin, time: 0, random_number: rand::random() }
}

/// A new coin of the miner without a block, which the miner spends for nothing else.
pub fn new_coin(stack: &Stack) -> OutPoint {
    let address = stack.rpc("getnewaddress", json!([]));
    let (coin, _) = paid(stack, &script(address.as_str().expect("an address")), NEW_COIN);
    lock(stack, coin);
    coin
}

/// The transactions behind this height and in the mempool that pay the script.
pub fn paying_to(stack: &Stack, start: u64, script: &Script) -> Vec<Txid> {
    let pays = |tx: &Transaction| tx.output.iter().any(|output| *output.script_pubkey == *script);
    let blocks = (start + 1..=stack.height()).map(|height| {
        let hash = stack.rpc("getblockhash", json!([height]));
        let block = stack.rpc("getblock", json!([hash, 0]));
        deserialize_hex::<Block>(block.as_str().expect("a block")).expect("a block")
    });
    let waiting = stack.mempool().into_iter().map(|id| stack.transaction(&id)).collect::<Vec<_>>();
    let all = blocks.flat_map(|block| block.txdata).chain(waiting);
    all.filter(|tx| pays(tx)).map(|tx| tx.compute_txid()).collect()
}

/// Spends a coin of the miner. Nobody has the transaction yet.
pub fn spend(stack: &Stack, coin: OutPoint) -> Transaction {
    let value = stack.rpc("gettxout", json!([coin.txid, coin.vout]))["value"].as_f64().expect("a value");
    let address = stack.rpc("getnewaddress", json!([]));
    let to = json!({ address.as_str().expect("an address"): format!("{:.8}", value * 0.9) });
    let raw = stack.rpc("createrawtransaction", json!([[{ "txid": coin.txid, "vout": coin.vout }], to]));
    let signed = stack.rpc("signrawtransactionwithwallet", json!([raw, [], "DEFAULT"]));
    deserialize_hex(signed["hex"].as_str().expect("a transaction")).expect("a transaction")
}

fn read_coin(coin: &Value) -> OutPoint {
    let txid = coin["txid"].as_str().expect("an ID").parse().expect("an ID");
    OutPoint { txid, vout: coin["vout"].as_u64().expect("a number") as u32 }
}

/// The miner chooses this coin for no payment. A coin that is locked already stays so.
fn lock(stack: &Stack, coin: OutPoint) {
    let coin = json!({ "txid": coin.txid, "vout": coin.vout });
    let locked = stack.rpc("listlockunspent", json!([]));
    if !locked.as_array().expect("a list").contains(&coin) {
        stack.rpc("lockunspent", json!([false, [coin]]));
    }
}

/// The contract ID of an asset of rgb-lib in 64 hexadecimal digits.
pub fn asset_text(asset: &str) -> String {
    asset.parse::<ContractId>().expect("an ID").to_byte_array().to_lower_hex_string()
}
