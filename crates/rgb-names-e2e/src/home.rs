//! Wallets of the program in own folders, and a paid root for them.
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Address, Amount, OutPoint, ScriptBuf, Transaction, Txid};
use rgb_names::numbers::Numbers;
use rgb_names::root::PaidRoot;
use rgb_names_chain::{Limits, Source};
use rgb_names_wallet::transactions::BuildError;
use rgb_names_wallet::{CoreLogin, News, Report, Settings, Wallet, WalletError};
use serde_json::json;
use tempfile::TempDir;

use crate::program::path;
use crate::stack::{Stack, now, wait};
use crate::stop::{StoppingStore, WriteStop};
use crate::test_rgb::{issue_root, walk};
use crate::test_root::TestRoot;

/// The login of the regtest node in the form of its cookie file.
const LOGIN: &str = "user:default_password";

/// A paid root of the regtest network whose keys the scenario knows, and its contract file.
pub struct IssuedRoot {
    pub root: PaidRoot,
    pub contract: Vec<u8>,
    /// The same root with its secret keys.
    pub test: TestRoot,
}

impl IssuedRoot {
    pub fn new(numbers: Numbers) -> Self {
        let mut test = TestRoot::new(0, numbers);
        let (root, contract) = issue_root(&mut test);
        IssuedRoot { root, contract, test }
    }
}

/// A wallet that is open only during a call, so that every call is also a start of the program.
pub struct Home {
    files: TempDir,
    source: Option<Arc<dyn Source>>,
    stop: Option<Arc<WriteStop>>,
    publishers: Vec<String>,
}

/// The servers of a wallet as `host:port`. Without a node the Electrum server is trusted. The RGB proxy can be empty.
pub struct Servers {
    pub electrum: String,
    pub core: Option<String>,
    pub rgb_proxy: String,
}

impl Servers {
    pub fn of(stack: &Stack) -> Self {
        let core = stack.core_url().trim_start_matches("http://").to_owned();
        Servers { electrum: stack.electrs().to_owned(), core: Some(core), rgb_proxy: rgb_proxy() }
    }
}

/// `host:port` of the RGB proxy of the stack.
pub fn rgb_proxy() -> String {
    format!("127.0.0.1:{}", env::var("RNS_PROXY_PORT").expect("RNS_PROXY_PORT is set by scripts/e2e.sh"))
}

impl Home {
    pub fn new(root: &IssuedRoot, servers: &Servers) -> Self {
        Self::publishing::<&str>(root, servers, &[])
    }

    /// A new wallet that sends its records to publishers, each of which is a folder or an address.
    pub fn publishing<P: AsRef<Path>>(root: &IssuedRoot, servers: &Servers, publishers: &[P]) -> Self {
        let (home, settings) = Self::prepare(root, servers, publishers);
        Wallet::create(&home.folder(), &root.contract, &settings, None).expect("a wallet");
        home
    }

    /// The files for a new wallet, which is not created yet, and its settings.
    pub(crate) fn prepare<P: AsRef<Path>>(root: &IssuedRoot, servers: &Servers, publishers: &[P]) -> (Self, Settings) {
        let text = |publisher: &P| publisher.as_ref().to_str().expect("a path in UTF-8").to_owned();
        let publishers: Vec<String> = publishers.iter().map(text).collect();
        let files = tempfile::tempdir().expect("a folder");
        let login = files.path().join("login");
        let options = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&login);
        options.expect("a file").write_all(LOGIN.as_bytes()).expect("a login file");
        fs::write(files.path().join("root.rgb"), &root.contract).expect("a contract file");
        let settings = Settings {
            root_id: root.root.contract_id(),
            electrum: servers.electrum.clone(),
            trust_electrum: servers.core.is_none(),
            core: servers.core.as_ref().map(|core| CoreLogin { url: format!("http://{core}"), login }),
            rgb_proxy: Some(&servers.rgb_proxy).filter(|a| !a.is_empty()).map(|a| format!("rpc://{a}/json-rpc")),
            publishers: publishers.clone(),
        };
        (Home { files, source: None, stop: None, publishers }, settings)
    }

    /// The folder of the wallet.
    pub fn folder(&self) -> PathBuf {
        self.files.path().join("wallet")
    }

    /// The number of consistency checks that rgb-lib has passed in this folder, by its log.
    pub fn consistency_checks(&self) -> usize {
        let logs = walk(&self.folder().join("rgb-lib")).into_iter().filter(|file| file.ends_with("log"));
        let text = |log| fs::read_to_string(log).expect("a log");
        logs.map(|log| text(log).matches("Consistency check completed").count()).sum()
    }

    /// The publishers of the wallet at its creation.
    pub fn publishers(&self) -> &[String] {
        &self.publishers
    }

    /// A folder for other files of the scenario.
    pub fn files(&self) -> &Path {
        self.files.path()
    }

    /// Reads names from this source from now on, or from the one of the settings.
    pub fn use_source(&mut self, source: Option<Arc<dyn Source>>) {
        self.source = source;
    }

    /// Stops the wallet at a write from now on, or at none.
    pub fn stop_at(&mut self, stop: Option<Arc<WriteStop>>) {
        self.stop = stop;
    }

    pub fn open(&self) -> Wallet {
        let mut wallet = Wallet::open(&self.folder(), Limits::default()).expect("the wallet opens");
        if let Some(source) = &self.source {
            wallet.use_source(source.clone());
        }
        if let Some(stop) = &self.stop {
            let file = self.folder().join("state.json");
            wallet.use_store(Box::new(StoppingStore { file, stop: stop.clone() }));
        }
        wallet
    }

    /// Sends confirmed bitcoin to the wallet in this number of outputs.
    pub fn fund(&self, stack: &Stack, count: usize, value: u64) {
        let mut wallet = self.open();
        for _ in 0..count {
            stack.pay(&script(&wallet.address().expect("an address")), Amount::from_sat(value));
        }
        stack.mine(1);
        stack.wait_electrs();
    }

    /// Calls the wallet again until its Electrum server shows its confirmed bitcoin.
    pub fn retry<T>(&self, mut call: impl FnMut(&mut Wallet) -> Result<T, WalletError>) -> T {
        let mut result = None;
        wait("the Electrum server shows the bitcoin", || {
            match call(&mut self.open()) {
                Err(WalletError::Build(BuildError::Funds { .. })) => (),
                other => result = Some(other.expect("the wallet does it")),
            }
            result.is_some()
        });
        result.expect("a result")
    }

    /// Opens the wallet at the present tip, advances its work and closes it. A failed step ends the scenario.
    pub fn advance(&self, stack: &Stack) -> Vec<News> {
        let news = self.try_advance(stack);
        assert!(!news.iter().any(|news| matches!(news, News::Failed(_))), "{news:?}");
        news
    }

    pub fn try_advance(&self, stack: &Stack) -> Vec<News> {
        stack.wait_electrs();
        let reports = self.open().advance(now()).expect("a state on the disk");
        reports.iter().for_each(|report| println!("  height {}, {report}", stack.height()));
        reports.into_iter().map(|Report { news, .. }| news).collect()
    }

    /// Mines one block and advances until the news contain what `find` looks for.
    pub fn advance_until<T>(&self, stack: &Stack, blocks: u64, find: impl Fn(&News) -> Option<T>) -> T {
        for _ in 0..=blocks {
            if let Some(found) = self.advance(stack).iter().find_map(&find) {
                return found;
            }
            stack.mine(1);
        }
        panic!("not after {blocks} blocks")
    }
}

/// The script of an address.
pub fn script(address: &str) -> ScriptBuf {
    address.parse::<Address<_>>().expect("an address").assume_checked().script_pubkey()
}

/// The program `rgb-names` beside the running scenario.
pub fn program() -> Command {
    Command::new(path())
}

impl Stack {
    /// A transaction that the node knows.
    pub fn transaction(&self, txid: &Txid) -> Transaction {
        let raw = self.rpc("getrawtransaction", json!([txid, 0]));
        deserialize_hex(raw.as_str().expect("a transaction")).expect("a transaction")
    }

    /// The IDs in the mempool of the node.
    pub fn mempool(&self) -> Vec<Txid> {
        serde_json::from_value(self.rpc("getrawmempool", json!([]))).expect("IDs")
    }

    /// True if no transaction of the chain or the mempool spends the output.
    pub fn is_unspent(&self, outpoint: &OutPoint) -> bool {
        !self.rpc("gettxout", json!([outpoint.txid, outpoint.vout, true])).is_null()
    }

    /// The number of confirmations, which is 0 in the mempool.
    pub fn confirmations(&self, txid: &Txid) -> u64 {
        self.rpc("getrawtransaction", json!([txid, 1]))["confirmations"].as_u64().unwrap_or(0)
    }
}
