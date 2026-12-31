//! The registrar of a check: its folder, two signer programs, a nameserver, and a seller that keeps everything in
//! memory.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin::absolute::LockTime;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid};
use rgb_names::audit_log::writer::link;
use rgb_names::audit_log::{Id, Leaf, Line};
use rgb_names::spec::RULE_SET;
use rgb_names_nameserver::Nameserver;
use rgb_names_nameserver::clock::Clock;
use rgb_names_registrar::journal::{Built, Journal};
use rgb_names_registrar::sales::{Append, Paid, Sales, SalesError};
use rgb_names_registrar::writer::{Step, Writer};
use rgb_names_testkit::uploads::Uploads;
use rgb_names_testkit::{NETWORK, TestKeys, hash, sale};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::Names;
use rgbstd::containers::WitnessBundle;
use rgbstd::{ContractId, Operation};
use serde_json::{Value, json};

use super::{DAILY, Lab, OFFLINE, OneLog, VALUE, key_text, pays, run, secret_file};

/// The confirmation depth of the logs.
pub const DEPTH: u8 = 2;
/// The fee rate of the registrar.
pub const RATE: u64 = 2;

/// A seller whose buyers have paid.
#[derive(Default)]
pub struct TestSales {
    pub paid: Vec<Paid>,
    pub answers: Vec<(Id, Append)>,
    pub returned: Vec<(Id, String)>,
    /// The offers whose payment gave way together with its append.
    pub voided: Vec<(Id, String)>,
    /// It can write no answer.
    pub is_broken: bool,
    /// The buyers pay only for a final append.
    pub waits_for_final: bool,
}

impl Sales for TestSales {
    fn paid(&mut self, _names: &Names) -> Result<Vec<Paid>, SalesError> {
        let is_open = |paid: &&Paid| self.returned.iter().chain(&self.voided).all(|(offer, _)| *offer != paid.offer);
        Ok(self.paid.iter().filter(is_open).cloned().collect())
    }

    fn answer(&mut self, offer: &Id, append: &Append) -> Result<(), SalesError> {
        if self.is_broken {
            return Err(SalesError("the disk is full".into()));
        }
        self.answers.push((*offer, append.clone()));
        Ok(())
    }

    fn give_back(&mut self, offer: &Id, reason: &str) -> Result<(), SalesError> {
        self.returned.push((*offer, reason.into()));
        Ok(())
    }

    fn void(&mut self, offer: &Id, reason: &str) -> Result<(), SalesError> {
        if self.is_broken {
            return Err(SalesError("the disk is full".into()));
        }
        self.voided.push((*offer, reason.into()));
        Ok(())
    }

    fn needs_next(&mut self, _offer: &Id) -> Result<bool, SalesError> {
        Ok(self.waits_for_final)
    }
}

impl TestSales {
    /// A buyer has paid for this line. Gives the digest of the offer.
    pub fn pay(&mut self, line: Line, append_until: u32) -> Id {
        let offer = hash(1_000 + self.paid.len() as u64);
        self.paid.push(Paid { offer, line, append_until, ready: None });
        offer
    }

    /// A buyer has handed in this part of the log, whose append holds the payment for the line.
    pub fn pay_inside(&mut self, line: Line, append_until: u32, part: Vec<u8>) -> Id {
        let offer = self.pay(line, append_until);
        self.paid.last_mut().unwrap().ready = Some(part);
        offer
    }

    /// Sells the names `<word>0`, `<word>1` and so on, with a first coin of their own.
    pub fn sell(&mut self, word: &str, count: u64) {
        for n in 0..count {
            let first = self.paid.len() as u64 + 1;
            self.pay(sale(&format!("{word}{n}"), first, 150), 1_000);
        }
    }

    /// The transaction that the buyer of this offer has as the answer.
    pub fn answer_of(&self, offer: &Id) -> Option<Txid> {
        self.answers.iter().rfind(|(own, _)| own == offer).map(|(_, append)| append.txid)
    }
}

pub struct Office {
    pub lab: Lab,
    pub nameserver: Uploads,
    pub folder: PathBuf,
    pub rate: u64,
}

impl Office {
    /// The registrar with a log whose two coins hold this much.
    pub fn new(values: [u64; 2]) -> Self {
        let mut lab = Lab::new(100, DEPTH);
        let keys = TestKeys::new(DAILY, super::OFFLINE);
        lab.logs = vec![OneLog::new(&lab.core, None, keys, &super::rules(DEPTH), values)];
        lab.core.mine();
        let root = lab.logs[0].id();
        let nameserver = Uploads::new(LogFiles::new(NETWORK, RULE_SET, root, 1));
        let folder = lab.path("registrar");
        fs::create_dir_all(&folder).unwrap();
        secret_file(&folder.join("login"), "user:word");
        lab.start_signer(1, DAILY[0]);
        lab.start_signer(2, DAILY[1]);
        let office = Office { nameserver, folder, rate: RATE, lab };
        office.new_log(&office.lab.logs[0]);
        office.write_settings();
        office
    }

    pub fn usual() -> Self {
        Office::new([VALUE, 2 * VALUE])
    }

    /// The real program makes the log from its payment and writes it into the journal.
    pub fn new_log(&self, log: &OneLog) {
        assert!(self.try_new_log(log, &[]).unwrap().contains(&super::id_text(log.id())));
    }

    pub fn try_new_log(&self, log: &OneLog, more: &[&str]) -> Result<String, String> {
        self.try_new_log_in(&self.folder, log, more)
    }

    pub fn try_new_log_in(&self, folder: &Path, log: &OneLog, more: &[&str]) -> Result<String, String> {
        let (public, read) = (log.keys.public(), log.read());
        let key_words = |keys: [bitcoin::XOnlyPublicKey; 3]| keys.map(|key| key.to_string());
        let (daily, offline) = (key_words(public.daily), key_words(public.offline));
        let rules = read.rules().write().to_lower_hex_string();
        let payment = read.append_coin().unwrap().txid.to_string();
        let out = self.lab.path(&format!("{}.rgb", super::id_text(log.id())));
        let (login, out, folder) = (self.folder.join("login"), out.to_str().unwrap().to_owned(), folder.to_str());
        let mut words = vec!["new-log", "--network", "regtest", "--rules", &rules, "--payment", &payment];
        words.extend(["--node", &self.lab.core.url, "--node-login", login.to_str().unwrap(), "--out", &out]);
        words.extend(["--folder", folder.unwrap(), "--daily"]);
        words.extend(daily.iter().map(String::as_str));
        words.push("--offline");
        words.extend(offline.iter().map(String::as_str));
        // a next log has the contract ID of the log before it as its name
        if !read.is_first() {
            words.extend(["--after", read.name()]);
        }
        words.extend(more);
        run(&words)
    }

    /// A next log with other daily keys that lies ready.
    pub fn next_log(&self, daily: [u8; 3], values: [u64; 2]) -> OneLog {
        let (before, keys) = (self.lab.log().id(), TestKeys::new(daily, super::OFFLINE));
        let log = OneLog::new(&self.lab.core, Some(before), keys, &super::rules(DEPTH), values);
        self.lab.core.mine();
        self.new_log(&log);
        log
    }

    pub fn write_settings(&self) {
        let settings = json!({ "log": {
            "network": "regtest", "root": self.lab.root(), "node": { "url": self.lab.core.url, "loginFile": "login" },
            "signers": self.lab.signers.iter().map(|signer| &signer.url).collect::<Vec<_>>(),
            "nameservers": [self.nameserver.address], "feeRate": self.rate,
        } });
        fs::write(self.folder.join("settings.json"), settings.to_string()).unwrap();
    }

    /// The settings get these nameservers until the test writes them again.
    pub fn set_nameservers(&self, addresses: &[impl AsRef<str>]) {
        let addresses: Vec<_> = addresses.iter().map(AsRef::as_ref).collect();
        let path = self.folder.join("settings.json");
        let mut settings: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        settings["log"]["nameservers"] = json!(addresses);
        fs::write(&path, settings.to_string()).unwrap();
    }

    pub fn set_rate(&mut self, rate: u64) {
        self.rate = rate;
        self.write_settings();
    }

    /// The signer runs again, at another address.
    pub fn start_signer_again(&mut self, n: usize) {
        self.lab.signers[n].start_again();
        self.write_settings();
    }

    pub fn writer(&self) -> Writer {
        Writer::open(&self.folder).unwrap()
    }

    /// The writer of a program, and its own nameserver, which has not read the chain yet. The one of the test is the
    /// second one.
    pub fn writer_that_starts(&self) -> (Writer, Arc<Nameserver>) {
        let own = self.real_nameserver();
        self.set_nameservers(&["http://127.0.0.1:1", &self.nameserver.address]);
        let mut writer = self.writer();
        writer.set_own(own.clone());
        (writer, own)
    }

    /// A real nameserver with a new database and the node of the registrar. It has not looked at the chain yet.
    pub fn real_nameserver(&self) -> Arc<Nameserver> {
        let folder = self.lab.path("real-nameserver");
        fs::create_dir(&folder).unwrap();
        secret_file(&folder.join("login"), "user:word");
        let config = json!({
            "network": "regtest", "url": "http://127.0.0.1:1", "listen": "127.0.0.1:0", "freeRoot": false,
            "database": folder.join("names.db"), "logRoot": { "id": self.lab.root() }, "pollSeconds": 1,
            "source": { "core": { "url": self.lab.core.url, "loginFile": folder.join("login") } },
        });
        Nameserver::open(serde_json::from_value(config).unwrap(), Clock::default()).unwrap()
    }

    /// One step of a program that starts new. Each nameserver that takes something has all of it then.
    pub fn step(&self, sales: &mut TestSales) -> Result<Step, String> {
        let mut writer = self.writer();
        let step = writer.step(sales).map_err(|e| e.to_string());
        writer.close();
        step
    }

    /// The transaction that the next step sends.
    #[track_caller]
    pub fn sent(&self, sales: &mut TestSales) -> Txid {
        match self.step(sales) {
            Ok(Step::Sent { tx, .. }) => tx,
            other => panic!("the step sends nothing: {other:?}"),
        }
    }

    /// Steps until there is nothing to do now. Gives the last one.
    #[track_caller]
    pub fn work(&self, sales: &mut TestSales) -> Step {
        let mut writer = self.writer();
        let mut steps = (0..300).map(|_| writer.step(sales).unwrap());
        let last = steps.find(|step| !step.goes_on()).expect("the writer comes to rest");
        writer.close();
        last
    }

    /// Runs the real program with this command and the folder of the registrar.
    pub fn run(&self, command: &str, words: &[&str]) -> Result<String, String> {
        run(&[&[command, "--folder", self.folder.to_str().unwrap()], words].concat())
    }

    /// The programs with two offline keys show this request and sign it. Gives the files with the signatures.
    pub fn sign_offline(&self, request: &str) -> [String; 2] {
        [OFFLINE[0], OFFLINE[1]].map(|key| {
            let folder = self.lab.path(&format!("offline-{key}"));
            if !folder.exists() {
                fs::create_dir(&folder).unwrap();
                secret_file(&folder.join("key"), &key_text(key));
                let settings = json!({ "network": "regtest", "root": self.lab.root(), "keyFile": "key" });
                fs::write(folder.join("settings.json"), settings.to_string()).unwrap();
            }
            let show = ["offline", "--folder", folder.to_str().unwrap(), "--request", request];
            let shown = run(&show).unwrap();
            let id = shown.lines().find_map(|line| line.strip_prefix("The transaction is ")).unwrap();
            let out = format!("{request}.{key}");
            run(&[&show[..], &["--yes", id.trim_end_matches('.'), "--out", &out]].concat()).unwrap();
            out
        })
    }

    /// A person lets the program make a move or a link, signs it with two offline keys, and the program sends it.
    pub fn carry(&self, command: &str) -> String {
        let request = self.lab.path(command).to_str().unwrap().to_owned();
        self.run(command, &["--out", &request]).unwrap();
        let [first, second] = self.sign_offline(&request);
        self.run("finish", &["--request", &request, "--signatures", &first, &second]).unwrap()
    }

    /// Both signers allow the line, and the registrar gets it.
    pub fn order(&self, words: &[&str]) {
        self.allow(words);
        self.run("line", words).unwrap();
    }

    pub fn allow(&self, words: &[&str]) {
        for signer in &self.lab.signers {
            run(&[&["allow", "--folder", signer.folder.to_str().unwrap()], words].concat()).unwrap();
        }
    }

    pub fn journal(&self) -> Vec<Built> {
        Journal::open(&self.folder, None).unwrap().operations
    }

    /// The bytes of the journal.
    pub fn journal_size(&self) -> u64 {
        fs::metadata(self.folder.join("journal")).unwrap().len()
    }

    /// The program ended before it wrote the last record of this kind.
    pub fn cut_journal(&self, kind: &str) {
        let path = self.folder.join("journal");
        let bytes = fs::read(&path).unwrap();
        let word = format!("{{\"{kind}\"");
        let at = bytes.windows(word.len()).rposition(|part| part == word.as_bytes()).unwrap();
        // the length stands in front of the record
        fs::write(&path, &bytes[..at - 4]).unwrap();
    }

    /// The lab gets the operations of the last log that the nameserver has, so it can build on them.
    pub fn sync(&mut self) {
        let log = self.lab.logs.last_mut().unwrap();
        log.bundles =
            self.nameserver.file(log.genesis.contract_id()).map(|file| file.bundles.to_vec()).unwrap_or_default();
    }

    /// A thief with two daily keys spends the last log coin.
    pub fn steal(&mut self, new: impl Fn(&Lab) -> WitnessBundle) -> Transaction {
        self.sync();
        let witness = self.lab.sign_with_test_keys(new(&self.lab));
        self.lab.core.send(&witness.tx).unwrap();
        witness.tx
    }

    /// The same with a payment that no log shows. It pays its fee from the coin.
    pub fn steal_coin(&self, coin: OutPoint, output: TxOut, to: &ScriptBuf, leaf: Leaf) -> Transaction {
        let value = output.value - Amount::from_sat(1_000);
        self.steal_with_fee(coin, output, to, value, leaf)
    }

    /// The same payment with this value. The rest of the coin is the fee.
    pub fn steal_with_fee(
        &self,
        coin: OutPoint,
        output: TxOut,
        to: &ScriptBuf,
        value: Amount,
        leaf: Leaf,
    ) -> Transaction {
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: coin,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            }],
            output: vec![pays(&ScriptBuf::new_op_return([0; 32]), 0), pays(to, value.to_sat())],
        };
        self.lab.log().keys.sign(&Secp256k1::new(), &mut tx, &[output], 0, leaf);
        self.lab.core.send(&tx).unwrap();
        tx
    }

    /// The transaction of a link to this log that takes the last log coin without the append right, so that the last
    /// append never counts.
    pub fn drop_newest(&self, next: &OneLog) -> Transaction {
        let log = self.lab.log().read();
        let coins = [log.link_coin().unwrap(), log.append_coin().unwrap()];
        let spent = coins.map(|coin| self.lab.output(coin));
        let value = spent.iter().map(|output| output.value).sum::<Amount>() - Amount::from_sat(2_000);
        let mut witness = link(&log, next.id(), false, &coins[1..], next.read().address(), value).unwrap();
        let (secp, keys) = (Secp256k1::new(), &self.lab.log().keys);
        keys.sign(&secp, &mut witness.tx, &spent, 0, Leaf::Link);
        keys.sign(&secp, &mut witness.tx, &spent, 1, Leaf::Offline);
        witness.tx
    }

    /// The last log coin of the registrar with its output.
    pub fn coin(&mut self) -> (OutPoint, TxOut) {
        self.sync();
        self.lab.coin()
    }

    /// The labels of the sales in the logs of the nameserver, in their order.
    pub fn labels(&self) -> Vec<String> {
        let logs = self.lab.logs.iter().filter_map(|log| self.nameserver.file(log.id()));
        logs.flat_map(|file| labels(&file)).collect()
    }

    pub fn root(&self) -> ContractId {
        self.lab.logs[0].id()
    }
}

fn labels(file: &rgbstd::containers::Transfer) -> Vec<String> {
    let log = rgb_names::audit_log::Log::read(NETWORK, &RULE_SET, file).unwrap();
    let entries = log.appends().iter().flat_map(|append| append.entries.clone());
    let lines = entries.filter_map(|entry| rgb_names::audit_log::read_entry(&entry)).flatten();
    lines.filter_map(|line| line.label().map(|label| String::from_utf8(label.into()).unwrap())).collect()
}

/// The output that a transaction spends first.
pub fn first_input(tx: &Transaction) -> OutPoint {
    tx.input[0].previous_output
}
