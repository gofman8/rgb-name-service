//! The real service program on a made-up chain, with an Electrum server that a check can break, and a wallet of rgb-lib
//! that pays in a test asset.
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::address::NetworkUnchecked;
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::{Address, Amount, Network, Psbt, ScriptBuf, Transaction, Txid, WPubkeyHash, XOnlyPublicKey};
use rgb_lib::bdk_wallet::SignOptions;
use rgb_lib::keys::{WitnessVersion, generate_keys, restore_keys};
use rgb_lib::wallet::rust_only::{Exchange, Given};
use rgb_lib::wallet::{
    DatabaseType, IndexerConfig, Invoice, Online, OnlineOptions, Recipient, RgbWalletOpsOffline, RgbWalletOpsOnline,
    SinglesigKeys, Wallet, WalletData, WitnessData,
};
use rgb_lib::{AssetSchema, Assignment, BitcoinNetwork, ReceiveAmountPolicy};
use rgb_names::audit_log::writer::{append_bundle, append_in};
use rgb_names::audit_log::{DAILY_WITNESS, Line};
use rgb_names::clock::now;
use rgb_names::offer::SignedOffer;
use rgb_names::root::ChainNet;
use rgb_names::spec::RULE_SET;
use rgb_names_registrar::service;
use rgb_names_registrar::settings::RegistrarForm;
use rgb_names_testkit::bitcoin_core::{Fault, TestCore};
use rgb_names_testkit::{NETWORK, OFFER_KEY, TestNameserver, entry};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_wallet::rgb::new_mnemonic;
use rgbinvoice::{Beneficiary, XChainNet};
use rgbstd::ContractId;
use rgbstd::containers::WitnessBundle;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::office::Office;
use super::{Lab, key_text, pays, secret_file};

/// The satoshis and the units for one unit of the term.
pub const PRICE: u64 = 10_000;
pub const UNITS: u64 = 20;
pub const CONFIRMATIONS: u32 = 3;
pub const TERM: u32 = 11;
/// How long a check waits for the program.
const PATIENCE: Duration = Duration::from_secs(40);

/// Waits until the value is there.
#[track_caller]
pub fn wait<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = look() {
            return found;
        }
        assert!(start.elapsed() < PATIENCE, "{what} does not come");
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn script(address: &str) -> ScriptBuf {
    address.parse::<Address<NetworkUnchecked>>().unwrap().assume_checked().script_pubkey()
}

/// An address of nobody.
pub fn address(byte: u8) -> String {
    let script = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]));
    Address::from_script(&script, Network::Regtest).unwrap().to_string()
}

pub struct Stand {
    pub office: Office,
    pub fault: Arc<Fault>,
    /// What the program prints.
    lines: Arc<Mutex<Vec<String>>>,
    program: Option<Child>,
    url: String,
}

impl Stand {
    /// The program sells for bitcoin with these changes of the settings. Its wallet holds nothing.
    pub fn new(change: impl FnOnce(&mut Value)) -> Self {
        let office = Office::usual();
        let (folder, fault) = (&office.folder, Arc::<Fault>::default());
        secret_file(&folder.join("offer.key"), &key_text(OFFER_KEY));
        secret_file(&folder.join("seed"), &new_mnemonic(BitcoinNetwork::Regtest));
        fs::write(folder.join("terms.txt"), "terms").unwrap();
        fs::create_dir(folder.join("wallet")).unwrap();
        let electrum = office.lab.core.electrum_with(fault.clone());
        let stand = Stand { office, fault, lines: Arc::default(), program: None, url: String::new() };
        stand.change(|settings| {
            settings["sales"] = json!({
                "listen": "127.0.0.1:0", "questionsPerMinute": 100_000, "offerKeyFile": "offer.key",
                "termsFile": "terms.txt", "refusedNames": [], "termUnit": TERM, "bitcoin": PRICE, "assets": [],
                "confirmations": CONFIRMATIONS, "payBlocks": 6, "appendBlocks": 12, "lowestFeeRate": 1,
                "wallet": { "folder": "wallet", "seedFile": "seed", "electrum": electrum },
            });
            change(settings);
        });
        stand
    }

    /// The same, and the program runs.
    pub fn started() -> Self {
        let mut stand = Stand::new(|_| {});
        stand.start();
        stand
    }

    /// The program also sells for the asset of the payer.
    pub fn with_asset() -> (Self, Payer) {
        Stand::with_asset_and(|_| {})
    }

    /// The same with more changes of the settings.
    pub fn with_asset_and(change: impl FnOnce(&mut Value)) -> (Self, Payer) {
        let mut stand = Stand::new(change);
        let payer = Payer::new(stand.core());
        stand.change(|settings| settings["sales"]["assets"] = payer.sold());
        stand.fund(1_000_000);
        stand.start();
        let enough = |tx: &Transaction| tx.output.iter().filter(|output| output.value.to_sat() == 3_000).count() >= 5;
        wait("the outputs for refunds", || stand.core().waiting().iter().any(enough).then_some(()));
        stand.core().mine();
        (stand, payer)
    }

    /// Changes the settings of a program that does not run.
    pub fn change(&self, change: impl FnOnce(&mut Value)) {
        let path = self.office.folder.join("settings.json");
        let mut settings = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        change(&mut settings);
        fs::write(path, settings.to_string()).unwrap();
    }

    pub fn core(&self) -> &TestCore {
        &self.office.lab.core
    }

    /// The wallet of the program, which must not run, gets this much bitcoin.
    pub fn fund(&self, satoshis: u64) {
        let own = self.own_address();
        self.core().pay(&[pays(&script(&own), satoshis)]);
    }

    pub fn own_address(&self) -> String {
        let printed = self.office.run("wallet", &[]).unwrap();
        printed.lines().find_map(|line| line.strip_prefix("address: ")).unwrap().into()
    }

    pub fn start(&mut self) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rgb-names-registrar"));
        let command = command.arg("serve").arg("--folder").arg(&self.office.folder).stdout(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        self.program = Some(child);
        self.lines = Arc::default();
        let lines = self.lines.clone();
        thread::spawn(move || output.lines().map_while(Result::ok).for_each(|line| lines.lock().unwrap().push(line)));
        self.url = self.told("listens on ").rsplit(' ').next().unwrap().into();
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.program.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    /// Waits until the program prints a line with this text.
    #[track_caller]
    pub fn told(&self, text: &str) -> String {
        wait(&format!("a line with: {text}"), || self.lines().into_iter().find(|line| line.contains(text)))
    }

    /// Waits until the program tells this text once more behind an action.
    pub fn told_again(&self, text: &str, action: impl FnOnce()) {
        let count = || self.lines().iter().filter(|line| line.contains(text)).count();
        let before = count();
        action();
        wait(text, || (count() > before).then_some(()));
    }

    /// The answer, or the status of the error.
    pub fn ask(&self, path: &str, question: &Value) -> Result<Value, u16> {
        ask(&self.url, path, question)
    }

    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// An order for a name with a first coin that has its confirmations soon.
    pub fn sale(&self, name: &str, refund: &str) -> Value {
        let coin = self.core().pay(&[pays(&script(&address(200)), 1_000)]);
        json!({
            "root": self.office.lab.root(), "name": name, "term": TERM, "currency": "bitcoin", "refund": refund,
            "first": { "txid": coin, "vout": 0, "time": 1_700_000_000, "random": "1" },
        })
    }

    #[track_caller]
    pub fn offer(&self, order: &Value) -> SignedOffer {
        let answer = wait("an offer", || self.ask("order", order).ok());
        SignedOffer::parse(answer["offer"].as_str().unwrap_or_else(|| panic!("{answer}"))).unwrap()
    }

    /// The answer for a payment as soon as the program can give one.
    #[track_caller]
    pub fn pay(&self, offer: &SignedOffer, paying: &Paying) -> Value {
        wait("an answer for a payment", || self.answer(offer, paying).ok())
    }

    /// The same without a wait.
    pub fn answer(&self, offer: &SignedOffer, paying: &Paying) -> Result<Value, u16> {
        self.ask("payment", &paying.question(offer))
    }

    /// Waits for the refund in the answer for a payment, until the node has it too.
    #[track_caller]
    pub fn refund(&self, offer: &SignedOffer, paying: &Paying) -> Transaction {
        let find = || self.find(self.pay(offer, paying)["refund"]["txid"].as_str()?.parse().unwrap());
        wait("a refund", find)
    }

    /// Waits for the append in the answer for a payment.
    #[track_caller]
    pub fn append(&self, offer: &SignedOffer, paying: &Paying) -> Txid {
        let find = || self.pay(offer, paying)["append"]["txid"].as_str().map(|txid| txid.parse().unwrap());
        wait("an append", find)
    }

    pub fn transaction(&self, id: Txid) -> Transaction {
        self.find(id).unwrap()
    }

    fn find(&self, id: Txid) -> Option<Transaction> {
        let core = self.core();
        let block = core.place(&id).map(|height| core.block(height).txdata).unwrap_or_default();
        block.into_iter().chain(core.waiting()).find(|tx| tx.compute_txid() == id)
    }

    /// A transaction in bitcoin that waits for a block, with this amount for the offer.
    pub fn bitcoin(&self, offer: &SignedOffer, satoshis: u64) -> Paying {
        let id = self.core().pay_waiting(&[pays(&script(&offer.offer().pay_to), satoshis)]);
        self.transaction(id).into()
    }

    /// The payment gets its confirmations, and nothing else gets a block.
    pub fn confirm(&self, paying: &Paying) {
        self.core().mine_these(std::slice::from_ref(&paying.transaction));
        self.core().mine_to(self.core().height() + CONFIRMATIONS - 1);
    }

    /// The transactions in the chain and in the mempool that pay to this script.
    pub fn paying_to(&self, script: &ScriptBuf) -> Vec<Txid> {
        let core = self.core();
        let mined = (0..=core.height()).flat_map(|height| core.block(height).txdata);
        let all = mined.chain(core.waiting());
        let paid = all.filter(|tx| tx.output.iter().any(|output| output.script_pubkey == *script));
        paid.map(|tx| tx.compute_txid()).collect()
    }

    /// The file of an offer.
    pub fn entry_path(&self, offer: &SignedOffer) -> PathBuf {
        let name = format!("{}.json", offer.offer().digest().to_lower_hex_string());
        self.office.folder.join("offers").join(name)
    }

    pub fn entry(&self, offer: &SignedOffer) -> Value {
        serde_json::from_slice(&fs::read(self.entry_path(offer)).unwrap()).unwrap()
    }

    /// These nameservers get the logs as the first one of the registrar has them, with the block proofs. `more`:
    /// operations of the last log that a block has and that this nameserver did not get.
    pub fn publish(&self, to: &[TestNameserver], more: &[WitnessBundle]) {
        let (lab, own) = (&self.office.lab, &self.office.nameservers[0]);
        let mut files = LogFiles::new(NETWORK, RULE_SET, self.office.root(), 1);
        for (n, log) in lab.logs.iter().enumerate() {
            let mut bundles = own.file(log.id()).map(|file| file.bundles.to_vec()).unwrap_or_default();
            for witness in more.iter().filter(|_| n + 1 == lab.logs.len()) {
                let spends =
                    |other: &WitnessBundle| other.tx.input[0].previous_output == witness.tx.input[0].previous_output;
                bundles.truncate(bundles.iter().position(spends).unwrap_or(bundles.len()));
                bundles.push(witness.clone());
            }
            files.add_log(&log.genesis).unwrap();
            for mut witness in bundles {
                let id = witness.tx.compute_txid();
                witness.spv_proof = self.core().place(&id).map(|height| lab.proof(id, height));
                files.add(log.id(), &witness).unwrap();
            }
        }
        to.iter().for_each(|nameserver| *nameserver.files() = files.clone());
    }

    /// These nameservers add the block proofs of what they have.
    pub fn prove(&self, to: &[TestNameserver]) {
        for nameserver in to {
            let mut files = nameserver.files();
            for log in files.chain() {
                let ids: Vec<_> = files.file(log).unwrap().bundles.iter().map(|it| it.tx.compute_txid()).collect();
                for (at, id) in ids.into_iter().enumerate() {
                    files.prove(log, at, self.core().place(&id).map(|height| self.office.lab.proof(id, height)));
                }
            }
        }
    }

    /// The wallet of the program, which must not run.
    pub fn wallet(&self) -> rgb_names_wallet::rgb::Rgb {
        let form = RegistrarForm::load(&self.office.folder).unwrap().sales.unwrap();
        service::open_wallet(&self.office.folder, &form, ChainNet::BitcoinRegtest).unwrap()
    }
}

impl Drop for Stand {
    fn drop(&mut self) {
        self.stop();
        if thread::panicking() {
            eprintln!("the program printed: {:#?}", self.lines());
        }
    }
}

pub fn ask(url: &str, path: &str, question: &Value) -> Result<Value, u16> {
    match ureq::post(&format!("{url}/v1/{path}")).send_json(question) {
        Ok(answer) => Ok(answer.into_json().unwrap()),
        Err(ureq::Error::Status(status, _)) => Err(status),
        Err(e) => panic!("the program does not answer: {e}"),
    }
}

/// A payment that a buyer hands in.
#[derive(Clone)]
pub struct Paying {
    pub transaction: Transaction,
    pub file: Option<Vec<u8>>,
    /// The part of the log with the transaction as the append of the offer.
    pub append: Option<Vec<u8>>,
    /// The internal keys of the payer. Only an append needs them.
    pub keys: Vec<XOnlyPublicKey>,
}

impl From<Transaction> for Paying {
    fn from(transaction: Transaction) -> Self {
        Paying { transaction, file: None, append: None, keys: vec![] }
    }
}

impl Paying {
    fn question(&self, offer: &SignedOffer) -> Value {
        let mut question = json!({
            "offer": offer.offer().digest().to_lower_hex_string(), "transaction": serialize_hex(&self.transaction),
        });
        if let Some(file) = &self.file {
            question["consignment"] = BASE64_STANDARD.encode(file).into();
        }
        if let Some(append) = &self.append {
            (question["append"], question["keys"]) = (BASE64_STANDARD.encode(append).into(), json!(self.keys));
        }
        question
    }

    pub fn txid(&self) -> Txid {
        self.transaction.compute_txid()
    }
}

/// A wallet of rgb-lib that knows no names. It issues the test asset.
pub struct Payer {
    wallet: Wallet,
    online: Online,
    asset: String,
    folder: TempDir,
    /// The last append of a log that the wallet has begun. It keeps the log coin until it ends.
    begun: Option<i32>,
}

/// What a payment gives to an invoice.
#[derive(Clone, Copy)]
pub struct Part<'a> {
    pub invoice: &'a str,
    pub units: u64,
    /// The payment names the script of the invoice in another way, so it can pay it twice.
    pub is_other: bool,
}

impl<'a> Part<'a> {
    pub fn new(offer: &'a SignedOffer, units: u64) -> Self {
        Part { invoice: &offer.offer().pay_to, units, is_other: false }
    }
}

impl Payer {
    pub fn new(core: &TestCore) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let data = WalletData {
            data_dir: folder.path().to_str().unwrap().into(),
            bitcoin_network: BitcoinNetwork::Regtest,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: 1,
            supported_schemas: vec![AssetSchema::Nia],
            allow_reckless_schemas: false,
            address_reuse_vanilla: false,
            address_reuse_colored_auto: false,
        };
        let mnemonic = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot).mnemonic;
        let keys = restore_keys(BitcoinNetwork::Regtest, mnemonic, WitnessVersion::Taproot).unwrap();
        let mut wallet = Wallet::new(data, SinglesigKeys::from_keys(&keys, None)).unwrap();
        core.pay(&[pays(&script(&wallet.get_address().unwrap()), 1_000_000)]);
        let options = OnlineOptions {
            indexer_config: IndexerConfig::Electrum { url: format!("tcp://{}", core.electrum()) },
            skip_consistency_check: false,
            vanilla_sync_lookback: 20,
            failed_witness_receive_grace_secs: 3_600,
            proxy_auth_keys: HashMap::new(),
            evm_chains: HashMap::new(),
        };
        let online = wallet.go_online(options).unwrap();
        assert_eq!(wallet.create_utxos(online, false, Some(20), Some(3_000), 2, false).unwrap(), 20);
        core.mine();
        let asset = wallet.issue_asset_nia("TEST".into(), "Test".into(), 0, vec![1_000; 10]).unwrap().asset_id;
        core.mine_to(core.height() + CONFIRMATIONS);
        Payer { wallet, online, asset, folder, begun: None }
    }

    /// The contract ID in the form of the settings.
    pub fn id(&self) -> String {
        self.asset.parse::<ContractId>().unwrap().to_byte_array().to_lower_hex_string()
    }

    /// The contract ID in the form of rgb-lib.
    pub fn asset(&self) -> String {
        self.asset.clone()
    }

    /// The asset in the settings of a program that sells for it.
    pub fn sold(&self) -> Value {
        json!([{ "id": self.id(), "units": UNITS, "contractFile": self.contract() }])
    }

    /// The file with the contract of the asset.
    pub fn contract(&self) -> String {
        let folder = tempfile::tempdir_in(self.folder.path()).unwrap().keep();
        self.wallet.export_contract(self.asset.clone(), folder.to_str().unwrap().to_owned()).unwrap()
    }

    /// A witness invoice for a refund.
    pub fn invoice(&mut self) -> String {
        let (units, policy) = (Assignment::Fungible(UNITS), ReceiveAmountPolicy::Whatever);
        let (asset, end) = (Some(self.asset.clone()), now() + 60 * 24 * 60 * 60);
        self.wallet.witness_receive(None, asset, units, policy, end, vec![], 1, None, None, None).unwrap().invoice
    }

    /// The wallet looks at the chain.
    pub fn follow(&mut self) {
        self.wallet.refresh(self.online, None, vec![], false).unwrap();
    }

    /// One signed transaction with units for these invoices. Nobody else has it, and each one spends other coins.
    pub fn give(&mut self, to: &[Part<'_>]) -> Paying {
        self.sign(to, false)
    }

    /// The same, and the wallet counts it as sent. Its change is all that is left, enough for one name.
    pub fn send(&mut self, to: &[Part<'_>]) -> Paying {
        let (own, all) = (self.invoice(), self.wallet.get_asset_balance(self.asset.clone()).unwrap().spendable);
        let rest = all - to.iter().map(|part| part.units).sum::<u64>() - UNITS;
        self.sign(&[to, &[Part { invoice: &own, units: rest, is_other: false }]].concat(), true)
    }

    /// The last append has a block, so the wallet does not give it up.
    pub fn keep_append(&mut self) {
        self.begun = None;
    }

    /// The next append of the log with this line, which gives units to these invoices. A coin with bitcoin pays the fee.
    /// The wallet gives up the one before it.
    pub fn append(&mut self, lab: &Lab, line: Line, to: &[Part<'_>]) -> Paying {
        const COSTS: u64 = 3_000;
        if let Some(before) = self.begun.take() {
            assert!(self.wallet.fail_transfers(self.online, Some(before), false, false).unwrap());
        }
        let (log, (outpoint, output), entry) = (lab.log().read(), lab.coin(), entry(&[line]));
        let bundle_id = append_bundle(&log, &entry).unwrap().bundle_id();
        let height = lab.core.height();
        let given = Given::Operations { contract_id: log.id(), bundle_id, output: output.clone(), height };
        let back = self.wallet.list_unspents_vanilla(self.online, 1, false).unwrap().remove(0);
        let own = script(&self.wallet.get_address().unwrap());
        let part = Exchange {
            given,
            outpoint,
            output,
            witness_weight: DAILY_WITNESS.iter().map(|length| 1 + *length as u64).sum::<u64>() + 1,
            inputs: vec![back.outpoint],
            outputs: vec![pays(&own, (back.txout.value - Amount::from_sat(COSTS)).to_sat())],
        };
        let all = self.recipients(to);
        let begun = self.wallet.exchange_begin(self.online, all, part, 2, 1, now() + 3_600).unwrap();
        self.begun = begun.batch_transfer_idx;
        let inputs = begun.psbt.parse::<Psbt>().unwrap().inputs;
        // the wallet does not know the log coin
        let options = SignOptions { trust_witness_utxo: true, ..SignOptions::default() };
        let mut paying = self.end(begun.psbt, Some(options));
        paying.keys = inputs[1..].iter().map(|input| input.tap_internal_key.unwrap()).collect();
        let proof = self.wallet.exchange_proof(&paying.txid().to_string(), log.id()).unwrap();
        let new = append_in(&log, &entry, paying.transaction.clone(), proof).unwrap();
        paying.append = Some(lab.log().part(&new));
        paying
    }

    fn sign(&mut self, to: &[Part<'_>], is_sent: bool) -> Paying {
        let all = self.recipients(to);
        let begun = self.wallet.send_begin(self.online, all, is_sent, 2, 1, now() + 3_600, None, false).unwrap();
        self.end(begun.psbt, None)
    }

    /// Signs a transfer that has begun, and reads its file.
    fn end(&mut self, begun: String, options: Option<SignOptions>) -> Paying {
        let signed = self.wallet.sign_psbt(begun, options).unwrap();
        let sent = self.wallet.send_end(self.online, signed.clone()).unwrap();
        let file = fs::read(self.wallet.get_send_consignment_path(&self.asset, &sent.txid)).unwrap();
        let transaction = signed.parse::<Psbt>().unwrap().extract_tx_unchecked_fee_rate();
        Paying { transaction, file: Some(file), append: None, keys: vec![] }
    }

    fn recipients(&self, to: &[Part<'_>]) -> HashMap<String, Vec<Recipient>> {
        let recipients = to.iter().map(|part| {
            let data = Invoice::new(part.invoice.to_owned()).unwrap().invoice_data();
            Recipient {
                recipient_id: if part.is_other { other_id(&data.recipient_id) } else { data.recipient_id },
                witness_data: Some(WitnessData { amount_sat: 1_000, blinding: None }),
                assignment: Assignment::Fungible(part.units),
                transport_endpoints: vec![],
                public_key: data.public_key,
                encryption: data.encryption,
                expiration_timestamp: data.expiration_timestamp,
            }
        });
        HashMap::from([(self.asset.clone(), recipients.collect())])
    }
}

/// Another recipient ID with the same script.
fn other_id(recipient_id: &str) -> String {
    let id: XChainNet<Beneficiary> = recipient_id.parse().unwrap();
    let network = id.chain_network();
    let Beneficiary::WitnessVout(script, _) = id.into_inner() else { panic!("a witness invoice") };
    XChainNet::with(network, Beneficiary::WitnessVout(script, Some(rgb_names_testkit::public_key(9)))).to_string()
}
