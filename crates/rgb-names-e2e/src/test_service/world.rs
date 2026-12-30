//! The chain, the servers and the registrar of a scenario, and the wallets of the real program `rgb-names`. The
//! scripted registrar sells the names, a registrar with test keys writes the log, and two nameservers have it.
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, OutPoint, Transaction, Txid};
use rgb_lib::{Assignment, BitcoinNetwork, TransferStatus};
use rgb_names::audit_log::{Line, Rules, Tx, file};
use rgb_names::offer::Offer;
use rgb_names::spec::RULE_SET;
use rgb_names::token::sold_token_id;
use rgb_names_chain::at_newest_block;
use rgb_names_testkit::nameserver::problem;
use rgb_names_testkit::{NETWORK, TestNameserver, entry, regtest_rules};
use rgb_names_verify::logs::{Known, Names, read};
use rgb_names_verify::readable::{Logs, Verified, verify};
use rgb_names_verify::{Proof, Refusal};
use rgb_names_wallet::rgb::check::{SaleInvoice, asset_id};
use rgb_names_wallet::rgb::sale::{PaymentOrder, transaction_of};
use rgb_names_wallet::rgb::{Rgb, new_mnemonic};
use rgbstd::containers::Transfer;
use serde_json::json;
use tempfile::TempDir;

use super::{Asked, ORDER, PAYMENT, TestService, Word, currency_of};
use crate::asset_wallet::endpoint;
use crate::servers::script;
use crate::stack::{PASSWORD, USER, now, secret_file, wait};
use crate::test_registrar::test_keys;
use crate::{AssetWallet, Proxy, Reply, Servers, Stack, TestRegistrar, program};

pub const DEPTH: u8 = 2;
pub const BITCOIN: &str = "bitcoin";
/// The prices of the registrar.
pub const SATS: u64 = 10_000;
pub const UNITS: u64 = 20;
/// The units of a wallet at the start.
pub const STOCK: u64 = 100;
pub const TERM: u32 = 11;
/// The coins of a wallet at the start, in satoshis.
const COINS: [u64; 4] = [60_000; 4];
/// The estimate of the node in sat/vB.
pub const ESTIMATE: u64 = 4;
/// The operations of one answer of a nameserver.
const PART: usize = 1_000;
/// The limit of an order that names no other one. It is above each price of the scenarios.
const AT_MOST: &str = "1000000";
pub const BROKEN: &str = "broke its promise";
/// The password of each backup file.
const WORD: &str = "a password for a test";

/// Everything beside the wallets of the buyers.
pub struct World {
    pub stack: Stack,
    pub servers: Servers,
    pub folder: TempDir,
    pub registrar: TestRegistrar,
    pub nameservers: [TestNameserver; 2],
    pub service: TestService,
    /// Between the wallets and their node.
    pub node: Proxy,
    /// The wallet that takes the payments of the registrar.
    pub till: Rgb,
    /// The receive of its last invoice.
    receive: i32,
    pub issuer: AssetWallet,
    pub asset: String,
    /// The asset in the messages of the registrar.
    pub units: String,
}

impl World {
    #[expect(clippy::new_without_default)]
    pub fn new() -> Self {
        let stack = Stack::from_env();
        let folder = tempfile::tempdir().expect("a folder");
        let rules = Rules { rule_set: RULE_SET, ..regtest_rules(DEPTH) };
        let registrar = TestRegistrar::new(&stack, rules, test_keys(0));
        let node = Proxy::core(stack.port(), stack.core_url().trim_start_matches("http://"));
        let servers = Servers { core: Some(node.address()), ..Servers::of(&stack) };
        let issuer = AssetWallet::new(&stack, &servers);
        let asset = issuer.issue(&[1_000; 6]);
        let till_folder = folder.path().join("till");
        fs::create_dir(&till_folder).expect("a folder");
        let network = BitcoinNetwork::Regtest;
        let mut till = Rgb::open(&till_folder, network, &new_mnemonic(network), stack.electrs()).expect("a wallet");
        till.import_contract(&issuer.contract(&asset, folder.path())).expect("the asset");
        stack.pay(&script(&till.address().expect("an address")), Amount::from_sat(300_000));
        stack.mine(1);
        stack.wait_same_tip();
        till.add_outputs(3, 3_000, false, 2).expect("free outputs");
        let service = TestService::new(stack.core());
        let units = currency_of(&asset);
        service.change(|script| script.prices = [(BITCOIN.into(), SATS), (units.clone(), UNITS)].into());
        let nameservers = [(); 2].map(|_| TestNameserver::new(registrar.files.clone(), PART));
        let world = World {
            stack,
            servers,
            folder,
            registrar,
            nameservers,
            service,
            node,
            till,
            receive: 0,
            issuer,
            asset,
            units,
        };
        world.estimate(Some(ESTIMATE));
        world
    }

    /// The node behind the proxy has this estimate for the next block, or none.
    pub fn estimate(&self, rate: Option<u64>) {
        self.node.change(move |method, _, answer| match (method, rate) {
            ("estimatesmartfee", None) => Reply::Result(json!({ "errors": ["Insufficient data"], "blocks": 2 })),
            ("estimatesmartfee", Some(rate)) => {
                Reply::Result(json!({ "feerate": Amount::from_sat(rate * 1_000).to_btc(), "blocks": 2 }))
            }
            _ => answer.into(),
        });
    }

    pub fn newest(&self) -> u32 {
        self.stack.height() as u32
    }

    pub fn mine(&self, blocks: u64) {
        self.stack.mine(blocks);
        self.stack.wait_same_tip();
    }

    /// Gives both nameservers the whole log with its block proofs.
    pub fn publish(&mut self) {
        self.registrar.prove(&self.stack);
        for nameserver in &self.nameservers {
            *nameserver.files() = self.registrar.files.clone();
        }
    }

    pub fn blocks(&mut self, blocks: u64) {
        self.mine(blocks);
        self.publish();
    }

    /// Mines until this block is the newest one.
    pub fn blocks_until(&mut self, height: u32) {
        let blocks = height.checked_sub(self.newest()).expect("a later block");
        self.blocks(blocks.into());
    }

    /// Sends an append with these lines. No nameserver has it yet.
    pub fn send(&mut self, lines: &[Line]) -> Transaction {
        let tx = self.registrar.append(&[entry(lines)], self.newest());
        self.stack.send(&tx);
        tx
    }

    /// Sends an append with these lines and gives it to the nameservers.
    pub fn write(&mut self, lines: &[Line]) -> Transaction {
        let tx = self.send(lines);
        self.publish();
        tx
    }

    /// The last transaction of the log as the registrar shows it.
    pub fn last_part(&self) -> Vec<u8> {
        let log = self.registrar.files.file(self.registrar.log().id()).expect("a log");
        let before = self.registrar.log().txs().iter().rev().nth(1).map(Tx::id);
        let part: Transfer = file::part(log, before, 1).expect("the last transaction");
        file::save(&part).expect("a short file")
    }

    /// The registrar answers the next offer in this way, with a new address and a new invoice.
    pub fn next_offer(&mut self, word: Word) {
        let address = self.till.address().expect("an address");
        let mut price = 0;
        self.service.change(|script| price = script.prices[&self.units]);
        let (invoice, receive) = self.till.sale_invoice(&self.asset, price, DEPTH, now()).expect("an invoice");
        self.receive = receive;
        let pay_to = [(BITCOIN.into(), address), (self.units.clone(), invoice)].into();
        self.service.change(|script| {
            (script.word, script.pay_to, script.append, script.refund) = (word, pay_to, None, None);
        });
        self.service.forget();
    }

    /// The line that the last offer promises.
    pub fn line(&self) -> Line {
        let (order, offer) = (self.last_order(), self.service.offer());
        let (label, end) = (offer.label.into_bytes(), offer.end);
        match order.body.get("token") {
            Some(_) => Line::Renewal { label, token: offer.token, end },
            None => Line::Sale { label, first: order.first(), end },
        }
    }

    /// The newest order that the registrar has seen.
    pub fn last_order(&self) -> Asked {
        self.service.asked(ORDER).pop().expect("an order")
    }

    /// The registrar writes the line of the last offer, and the wallet sees it with the confirmation depth. Gives what
    /// the wallet printed.
    pub fn enter(&mut self, buyer: &Buyer) -> String {
        self.write(&[self.line()]);
        self.blocks(DEPTH.into());
        buyer.advance()
    }

    /// A whole purchase. Gives the first coin of the token.
    pub fn sell(&mut self, buyer: &Buyer, name: &str, currency: &str) -> OutPoint {
        self.next_offer(Word::Yes);
        buyer.buy(name, currency, &[]).expect("a purchase");
        let output = self.enter(buyer);
        assert!(output.contains(&format!("{name}: the name works until height ")), "{output}");
        self.last_order().first().first_coin
    }

    /// An order for more blocks of a name, for which the registrar has an offer. Gives what the wallet printed.
    pub fn renew(&mut self, buyer: &Buyer, name: &str, currency: &str, more: &[&str]) -> String {
        self.next_offer(Word::Yes);
        let end = self.names().later.names[name.as_bytes()].end;
        self.service.change(|script| script.old_end = end);
        buyer.ok(&Buyer::order("renew", name, currency, more))
    }

    /// The names of the whole log at the newest block.
    pub fn names(&self) -> Names {
        let (files, known) = (&self.registrar.files, Known::default());
        let (root, rule_set, copy) = (files.root(), files.rule_set(), files.copy());
        let names = at_newest_block(&self.stack.core(), now(), |chain| {
            read(NETWORK, root, rule_set, copy, None, &known, chain)
        });
        names.expect("the answer of the log")
    }

    /// Publishes the record of a name in a folder, and gives the file with its proof. The other nameservers have no
    /// record.
    pub fn publish_record(&self, of: &Buyer, name: &str) -> PathBuf {
        for nameserver in &self.nameservers {
            nameserver.set(&format!("/v1/names/{name}"), problem(404, "no-name"));
        }
        let folder = of.folder.with_extension("records");
        if !folder.exists() {
            fs::create_dir(&folder).expect("a folder");
            of.ok(&["nameservers", "add", folder.to_str().expect("a path in UTF-8")]);
        }
        let output = of.ok(&["record", "publish", name]);
        assert!(output.contains(&format!("{name}: published the record ")), "{output}");
        folder.join(format!("{name}.json"))
    }

    /// What a payer gets for the proof of a name.
    pub fn verify(&self, proof: &Proof) -> Result<Verified, Refusal> {
        let (files, known) = (&self.registrar.files, Known::default());
        let (rule_set, copy) = (files.rule_set(), files.copy());
        let logs = Logs { network: NETWORK, root: files.root(), rule_set, copy, known: &known };
        verify(&self.stack.core(), &logs, proof, now())
    }

    /// A used name moves to a buyer.
    pub fn resell(&mut self, seller: &Buyer, buyer: &Buyer, name: &str) {
        seller.resell(buyer, name, || self.blocks(1));
    }

    /// The questions about a payment for the last offer.
    pub fn payments(&self) -> Vec<Asked> {
        let digest = json!(self.service.offer().digest().to_lower_hex_string());
        self.service.asked(PAYMENT).into_iter().filter(|asked| asked.body["offer"] == digest).collect()
    }

    /// The payment for the last offer.
    pub fn payment(&self) -> Asked {
        self.payments().pop().expect("a payment")
    }

    /// The fee rate of a transaction that the node would take or has.
    pub fn rate(&self, tx: &Transaction) -> f64 {
        let txid = tx.compute_txid();
        let known = if self.stack.mempool().contains(&txid) {
            self.stack.rpc("getmempoolentry", json!([txid]))
        } else {
            self.stack.rpc("testmempoolaccept", json!([[serialize_hex(tx)]]))[0].clone()
        };
        let [fee, size] = [&known["fees"]["base"], &known["vsize"]].map(|value| value.as_f64().expect("a number"));
        fee * 100_000_000.0 / size
    }

    /// The satoshis that a transaction pays to the address of an offer.
    pub fn paid(tx: &Transaction, offer: &Offer) -> u64 {
        let script = script(&offer.pay_to);
        tx.output.iter().filter(|output| output.script_pubkey == script).map(|output| output.value.to_sat()).sum()
    }

    /// The satoshis at the address of an offer in the chain and in the mempool.
    pub fn received(&self, offer: &Offer) -> u64 {
        let found = self.stack.rpc("scantxoutset", json!(["start", [format!("addr({})", offer.pay_to)]]));
        let found = found["total_amount"].as_f64().and_then(|value| Amount::from_btc(value).ok()).expect("an amount");
        let waits =
            self.stack.mempool().iter().map(|txid| Self::paid(&self.stack.transaction(txid), offer)).sum::<u64>();
        found.to_sat() + waits
    }

    pub fn root(&self) -> [u8; 32] {
        self.registrar.root().to_byte_array()
    }

    /// The asset ID of the token of an order.
    pub fn token(&self, asked: &Asked) -> String {
        let label = asked.body["name"].as_str().expect("a name");
        asset_id(&sold_token_id(&self.root(), NETWORK, label, &asked.first()).expect("a token"))
    }

    /// A new wallet of the program with bitcoin.
    pub fn buyer(&self, name: &str) -> Buyer {
        self.buyer_with(name, &[])
    }

    /// A new wallet with more settings than the ones of every wallet.
    pub fn buyer_with(&self, name: &str, more: &[&str]) -> Buyer {
        let buyer = Buyer { folder: self.folder.path().join(name), electrum: self.stack.electrs().to_owned() };
        let more = more.iter().map(|word| word.to_string()).collect();
        buyer.ok(&[vec!["create".into()], self.settings(), more].concat());
        buyer.fund(&self.stack);
        buyer
    }

    /// A new wallet from the seed of another one, and from a backup file if there is one. Gives what it printed.
    pub fn restore(&self, from: &Buyer, name: &str, backup: Option<&str>) -> (Buyer, Result<String, String>) {
        let again = Buyer { folder: self.folder.path().join(name), electrum: from.electrum.clone() };
        let printed = again.run(&self.restore_order(from, backup));
        (again, printed)
    }

    /// The arguments for a restore. One nameserver is enough for it.
    pub fn restore_order(&self, from: &Buyer, backup: Option<&str>) -> Vec<String> {
        let seed = from.folder.join("seed").to_str().expect("a path in UTF-8").to_owned();
        let mut order = vec!["restore".into(), "--seed".into(), seed];
        if let Some(file) = backup {
            order.extend(["--backup".into(), file.to_owned(), "--password-file".into(), self.password()]);
        }
        order.extend(self.settings());
        order.truncate(order.len() - 2);
        order
    }

    /// Writes a new backup file of a wallet and gives its path.
    pub fn backup(&self, of: &Buyer, name: &str) -> String {
        let file = self.path(name);
        of.ok(&["backup", "--out", &file, "--password-file", &self.password()]);
        file
    }

    /// A file with the password of each backup file.
    fn password(&self) -> String {
        let file = self.path("password");
        secret_file(&file, WORD);
        file
    }

    /// A path in the folder of the scenario.
    pub fn path(&self, name: &str) -> String {
        self.folder.path().join(name).to_str().expect("a path in UTF-8").to_owned()
    }

    /// The root and the servers for `create` and `restore`.
    pub fn settings(&self) -> Vec<String> {
        let login = self.path("login");
        fs::write(&login, format!("{USER}:{PASSWORD}")).expect("a file");
        let [first, second] = self.nameservers.each_ref().map(|nameserver| nameserver.address.clone());
        let settings = [
            ("--network", "regtest".into()),
            ("--root-id", currency_of(&asset_id(&self.root()))),
            ("--electrum", self.servers.electrum.clone()),
            ("--core", format!("http://{}", self.node.address())),
            ("--core-login", login),
            ("--registrar", self.service.address.clone()),
            ("--rgb-proxy", endpoint(&self.servers)),
            ("--nameserver", first),
            ("--nameserver", second),
        ];
        settings.into_iter().flat_map(|(name, value)| [name.to_owned(), value]).collect()
    }

    /// Sends an asset to a wallet of the program through the RGB proxy.
    pub fn give(&mut self, buyer: &Buyer, asset: &str, what: Assignment) {
        let invoice = buyer.ok(&["receive", "--fee-rate", "2"]);
        self.issuer.send(asset, what, &invoice);
        buyer.advance();
        self.issuer.refresh();
        for _ in 0..2 {
            self.blocks(1);
            buyer.advance();
        }
        self.issuer.refresh();
    }

    /// The registrar takes the units of a payment that is in the chain, and pays them back. Gives the refund.
    pub fn pay_units_back(&mut self, asked: &Asked) -> (Txid, Option<Vec<u8>>) {
        let offer = self.service.offer();
        let receive = self.receive;
        self.till.take_transfer(&asked.consignment(), receive).expect("a good transfer file");
        wait("the registrar has the units", || {
            self.till.follow().expect("a refresh");
            self.till.status(receive).expect("a receive") == Some(TransferStatus::Settled)
        });
        let to = offer.refund.as_deref().expect("a refund");
        let order = PaymentOrder {
            asset_id: &self.asset,
            units: offer.amount,
            invoice: to,
            confirmations: DEPTH,
            fee_rate: 2,
            at_once: true,
        };
        let signed = self.till.begin_payment(&order, now()).expect("a refund");
        self.till.end_payment(&signed).expect("a refund");
        let to = SaleInvoice::parse(to).expect("an invoice").recipient_id;
        let sent = self.till.payment_to(&to).expect("the payments").expect("the refund");
        let files = self.till.payment_files(&self.asset, &sent).expect("the refund");
        (transaction_of(&signed).expect("a transaction").compute_txid(), Some(files.consignment))
    }
}

/// A wallet of the program `rgb-names`.
pub struct Buyer {
    pub folder: PathBuf,
    pub electrum: String,
}

impl Buyer {
    pub fn run<T: AsRef<str>>(&self, arguments: &[T]) -> Result<String, String> {
        let folder = self.folder.to_str().expect("a path in UTF-8");
        let arguments = arguments.iter().map(AsRef::as_ref);
        program::run(&["wallet"].into_iter().chain(arguments).chain(["--wallet", folder]).collect::<Vec<_>>())
    }

    pub fn ok<T: AsRef<str>>(&self, arguments: &[T]) -> String {
        let command = arguments.first().map(AsRef::as_ref).unwrap_or_default().to_owned();
        self.run(arguments).unwrap_or_else(|e| panic!("{command}: {e}"))
    }

    pub fn advance(&self) -> String {
        self.ok(&["advance"])
    }

    /// Pays the coins for the start to the wallet. The next block has them.
    pub fn fund(&self, stack: &Stack) {
        for value in COINS {
            stack.pay(&script(&self.ok(&["address"])), Amount::from_sat(value));
        }
    }

    /// A used name moves to a buyer with an invoice of the program. `block` mines one block.
    pub fn resell(&self, buyer: &Buyer, name: &str, mut block: impl FnMut()) {
        let invoice = buyer.ok(&["name", "invoice", name, "--fee-rate", "2"]);
        self.ok(&["name", "sell", name, &invoice, "--fee-rate", "2"]);
        buyer.advance();
        self.advance();
        for _ in 0..DEPTH {
            block();
            buyer.advance();
            self.advance();
        }
        buyer.ok(&["name", "accept", name]);
    }

    /// The proof that the wallet writes for a name, with its signed texts.
    pub fn proof(&self, name: &str) -> Proof {
        let file = self.folder.with_extension("proof");
        self.ok(&["name", "proof", name, "--out", file.to_str().expect("a path in UTF-8")]);
        Proof::from_json(&fs::read(file).expect("a proof")).expect("a proof")
    }

    /// The words to get a name by `exchange`, or to `append` a renewal with its payment. To `buy` or to `renew` a name pays
    /// before the entry.
    pub fn order(command: &str, name: &str, currency: &str, more: &[&str]) -> Vec<String> {
        let term = TERM.to_string();
        let words: &[&str] = match command {
            "exchange" => &["buy"],
            "buy" => &["buy", "--pay-first"],
            "append" => &["renew"],
            "renew" => &["renew", "--pay-first"],
            _ => &[command],
        };
        let mut order = [words, &[name, "--currency", currency], more].concat();
        for (field, value) in [("--term", &*term), ("--at-most", AT_MOST)] {
            if !more.contains(&field) {
                order.extend([field, value]);
            }
        }
        order.into_iter().map(str::to_owned).collect()
    }

    pub fn buy(&self, name: &str, currency: &str, more: &[&str]) -> Result<String, String> {
        self.run(&Self::order("buy", name, currency, more))
    }

    /// Starts a command that the scenario can stop.
    pub fn start<T: AsRef<str>>(&self, arguments: &[T]) -> Child {
        let mut command = Command::new(program::path());
        command.arg("wallet").args(arguments.iter().map(AsRef::as_ref)).arg("--wallet").arg(&self.folder);
        command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("the program starts")
    }

    /// The settled units of an asset and those that the wallet can send.
    pub fn units(&self, asset: &str) -> (u64, u64) {
        let known = self.ok(&["assets"]);
        let line = known.lines().find(|line| line.starts_with(asset)).expect("the asset");
        let number = |word: &str| {
            let (_, rest) = line.split_once(word).expect("a number");
            rest.split(',').next().and_then(|text| text.trim().parse().ok()).expect("a number")
        };
        (number("settled "), number("spendable "))
    }

    /// The line about a name that the wallet has, or nothing.
    pub fn name(&self, name: &str) -> String {
        let names = self.ok(&["names"]);
        names.lines().find(|line| line.starts_with(&format!("{name}: "))).unwrap_or_default().to_owned()
    }

    pub fn satoshis(&self) -> u64 {
        let balance = self.ok(&["balance"]);
        let confirmed = program::field(&balance, "confirmed").and_then(|text| text.strip_suffix(" sat"));
        confirmed.and_then(|text| text.parse().ok()).expect("satoshis")
    }

    /// The wallet of rgb-lib in the folder, while the program does not run.
    pub fn rgb(&self) -> Rgb {
        let seed = fs::read_to_string(self.folder.join("seed")).expect("a seed");
        Rgb::open(&self.folder.join("rgb-lib"), BitcoinNetwork::Regtest, seed.trim(), &self.electrum).expect("a wallet")
    }

    /// The line of the status about an order for a name.
    pub fn order_line(&self, name: &str) -> String {
        let status = self.ok(&["status"]);
        let mut lines = status.lines().filter(|line| line.starts_with(&format!("{name}: order ")));
        lines.next_back().unwrap_or_default().to_owned()
    }
}

/// The lines of an output that report a broken promise.
pub fn faults(output: &str) -> Vec<&str> {
    output.lines().filter(|line| line.contains(BROKEN)).collect()
}
