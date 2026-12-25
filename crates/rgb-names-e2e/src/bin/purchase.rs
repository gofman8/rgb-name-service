//! The purchase of names from an operator on regtest, with the real program `rgb-names` and its files. A scripted
//! operator sells the names, an operator with test keys writes the log, and two publishers have it.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, Transaction, Txid};
use rgb_lib::{Assignment, BitcoinNetwork, ReceiveAmountPolicy, TransferStatus};
use rgb_names::audit_log::{Line, file};
use rgb_names::offer::Offer;
use rgb_names::spec::RULE_SET;
use rgb_names::token::{details, sold_token_id};
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::asset_wallet::{endpoint, recipient};
use rgb_names_e2e::servers::script;
use rgb_names_e2e::stack::{PASSWORD, USER, now, wait};
use rgb_names_e2e::test_operator::test_keys;
use rgb_names_e2e::test_service::{Asked, ORDER, PAYMENT, PRICE, Word, currency_of};
use rgb_names_e2e::{AssetWallet, Proxy, Reply, Servers, Stack, TestOperator, TestService, program};
use rgb_names_testkit::{NETWORK, TestPublisher, entry, regtest_rules, sale};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_wallet::rgb::check::{SaleInvoice, asset_id};
use rgb_names_wallet::rgb::sale::{PaymentOrder, transaction_of};
use rgb_names_wallet::rgb::{ReceiveOrder, Rgb, Target, new_mnemonic};
use rgbstd::containers::Transfer;
use serde_json::{Value, json};
use tempfile::TempDir;

const DEPTH: u8 = 2;
const BITCOIN: &str = "bitcoin";
/// The prices of the operator.
const SATS: u64 = 10_000;
const UNITS: u64 = 20;
/// The units of a wallet at the start.
const STOCK: u64 = 100;
const TERM: u32 = 11;
/// The coins of a wallet at the start, in satoshis.
const COINS: [u64; 4] = [60_000; 4];
/// The estimate of the node and the rate that a user sets, in sat/vB.
const ESTIMATE: u64 = 4;
const SET_RATE: u64 = 7;
const HOUR: u64 = 60 * 60;
/// The operations of one answer of a publisher.
const PART: usize = 1_000;
const BROKEN: &str = "broke its promise";

/// Everything beside the wallets of the buyers.
struct World {
    stack: Stack,
    servers: Servers,
    folder: TempDir,
    operator: TestOperator,
    publishers: [TestPublisher; 2],
    service: TestService,
    /// Between the wallets and their node.
    node: Proxy,
    /// The wallet that takes the payments of the operator.
    till: Rgb,
    /// The receive of its last invoice.
    receive: i32,
    issuer: AssetWallet,
    asset: String,
    /// The asset in the messages of the operator.
    units: String,
}

impl World {
    fn new() -> Self {
        let stack = Stack::from_env();
        let folder = tempfile::tempdir().expect("a folder");
        let rules = rgb_names::audit_log::Rules { rule_set: RULE_SET, ..regtest_rules(DEPTH) };
        let operator = TestOperator::new(&stack, rules, test_keys(0));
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
        let publishers = [(); 2].map(|_| TestPublisher::new(operator.files.clone(), PART));
        let world = World {
            stack,
            servers,
            folder,
            operator,
            publishers,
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
    fn estimate(&self, rate: Option<u64>) {
        self.node.change(move |method, _, answer| match (method, rate) {
            ("estimatesmartfee", None) => Reply::Result(json!({ "errors": ["Insufficient data"], "blocks": 2 })),
            ("estimatesmartfee", Some(rate)) => {
                Reply::Result(json!({ "feerate": Amount::from_sat(rate * 1_000).to_btc(), "blocks": 2 }))
            }
            _ => answer.into(),
        });
    }

    fn newest(&self) -> u32 {
        self.stack.height() as u32
    }

    fn mine(&self, blocks: u64) {
        self.stack.mine(blocks);
        self.stack.wait_same_tip();
    }

    /// Gives both publishers the whole log with its block proofs.
    fn publish(&mut self) {
        self.operator.prove(&self.stack);
        for publisher in &self.publishers {
            *publisher.files() = self.operator.files.clone();
        }
    }

    fn blocks(&mut self, blocks: u64) {
        self.mine(blocks);
        self.publish();
    }

    /// Mines until this block is the newest one.
    fn blocks_until(&mut self, height: u32) {
        let blocks = height.checked_sub(self.newest()).expect("a later block");
        self.blocks(blocks.into());
    }

    /// Sends an append with these lines. No publisher has it yet.
    fn send(&mut self, lines: &[Line]) -> Transaction {
        let tx = self.operator.append(&[entry(lines)], self.newest());
        self.stack.send(&tx);
        tx
    }

    /// Sends an append with these lines and gives it to the publishers.
    fn write(&mut self, lines: &[Line]) -> Transaction {
        let tx = self.send(lines);
        self.publish();
        tx
    }

    /// The last transaction of the log as the operator shows it.
    fn last_part(&self) -> Vec<u8> {
        let log = self.operator.files.file(self.operator.log().id()).expect("a log");
        let before = self.operator.log().txs().iter().rev().nth(1).map(rgb_names::audit_log::Tx::id);
        let part: Transfer = file::part(log, before, 1).expect("the last transaction");
        file::save(&part).expect("a short file")
    }

    /// The operator answers the next offer in this way, with a new address and a new invoice.
    fn next_offer(&mut self, word: Word) {
        let address = self.till.address().expect("an address");
        let (invoice, receive) = self.till.sale_invoice(&self.asset, UNITS, DEPTH, now()).expect("an invoice");
        self.receive = receive;
        let pay_to = [(BITCOIN.into(), address), (self.units.clone(), invoice)].into();
        self.service.change(|script| {
            (script.word, script.pay_to, script.append, script.refund) = (word, pay_to, None, None);
        });
        self.service.forget();
    }

    /// The line that the last offer promises, for a new token.
    fn line(&self) -> Line {
        let (asked, offer) = (self.service.asked(ORDER), self.service.offer());
        let first = asked.last().expect("an order").first();
        Line::Sale { label: offer.label.into_bytes(), first, end: offer.end }
    }

    /// The newest payment that the operator has seen.
    fn payment(&self) -> Asked {
        self.service.asked(PAYMENT).pop().expect("a payment")
    }

    /// The fee rate of a transaction that the node would take or has.
    fn rate(&self, tx: &Transaction) -> f64 {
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
    fn paid(tx: &Transaction, offer: &Offer) -> u64 {
        let script = script(&offer.pay_to);
        tx.output.iter().filter(|output| output.script_pubkey == script).map(|output| output.value.to_sat()).sum()
    }

    /// The satoshis at the address of an offer in the chain and in the mempool.
    fn received(&self, offer: &Offer) -> u64 {
        let found = self.stack.rpc("scantxoutset", json!(["start", [format!("addr({})", offer.pay_to)]]));
        let found = found["total_amount"].as_f64().and_then(|value| Amount::from_btc(value).ok()).expect("an amount");
        let waits =
            self.stack.mempool().iter().map(|txid| Self::paid(&self.stack.transaction(txid), offer)).sum::<u64>();
        found.to_sat() + waits
    }

    fn root(&self) -> [u8; 32] {
        self.operator.root().to_byte_array()
    }

    /// The asset ID of the token of an order.
    fn token(&self, asked: &Asked) -> String {
        let label = asked.body["name"].as_str().expect("a name");
        asset_id(&sold_token_id(&self.root(), NETWORK, label, &asked.first()).expect("a token"))
    }

    /// A new wallet of the program with bitcoin.
    fn buyer(&self, name: &str) -> Buyer {
        let buyer = Buyer { folder: self.folder.path().join(name), electrum: self.stack.electrs().to_owned() };
        buyer.ok(&[vec!["create".into()], self.settings()].concat());
        self.fund(&buyer);
        buyer
    }

    /// The root and the servers for `create` and `restore`.
    fn settings(&self) -> Vec<String> {
        let login = self.folder.path().join("login");
        fs::write(&login, format!("{USER}:{PASSWORD}")).expect("a file");
        let [first, second] = self.publishers.each_ref().map(|publisher| publisher.address.clone());
        let settings = [
            ("--network", "regtest".into()),
            ("--root-id", currency_of(&asset_id(&self.root()))),
            ("--electrum", self.servers.electrum.clone()),
            ("--core", format!("http://{}", self.node.address())),
            ("--core-login", login.to_str().expect("a path in UTF-8").to_owned()),
            ("--operator", self.service.address.clone()),
            ("--rgb-proxy", endpoint(&self.servers)),
            ("--publisher", first),
            ("--publisher", second),
        ];
        settings.into_iter().flat_map(|(name, value)| [name.to_owned(), value]).collect()
    }

    /// Pays the coins for the start to a wallet. The next block has them.
    fn fund(&self, buyer: &Buyer) {
        for value in COINS {
            self.stack.pay(&script(&buyer.ok(&["address"])), Amount::from_sat(value));
        }
    }

    /// Sends an asset to a wallet of the program through the RGB proxy.
    fn give(&mut self, buyer: &Buyer, asset: &str, what: Assignment) {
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

    /// The operator takes the units of a payment that is in the chain, and pays them back. Gives the refund.
    fn pay_units_back(&mut self, asked: &Asked) -> (Txid, Option<Vec<u8>>) {
        let offer = self.service.offer();
        let receive = self.receive;
        self.till.take_transfer(&asked.consignment(), receive).expect("a good transfer file");
        wait("the operator has the units", || {
            self.till.follow().expect("a refresh");
            self.till.status(receive).expect("a receive") == Some(TransferStatus::Settled)
        });
        let order = PaymentOrder {
            asset_id: &self.asset,
            units: UNITS,
            invoice: &offer.refund,
            confirmations: DEPTH,
            fee_rate: 2,
            at_once: true,
        };
        let signed = self.till.begin_payment(&order, now()).expect("a refund");
        self.till.end_payment(&signed).expect("a refund");
        let to = SaleInvoice::parse(&offer.refund).expect("an invoice").recipient_id;
        let sent = self.till.payment_to(&to).expect("the payments").expect("the refund");
        let files = self.till.payment_files(&self.asset, &sent).expect("the refund");
        (transaction_of(&signed).expect("a transaction").compute_txid(), Some(files.consignment))
    }
}

/// A wallet of the program `rgb-names`.
struct Buyer {
    folder: PathBuf,
    electrum: String,
}

impl Buyer {
    fn run<T: AsRef<str>>(&self, arguments: &[T]) -> Result<String, String> {
        let folder = self.folder.to_str().expect("a path in UTF-8");
        let arguments = arguments.iter().map(AsRef::as_ref);
        program::run(&["wallet"].into_iter().chain(arguments).chain(["--wallet", folder]).collect::<Vec<_>>())
    }

    fn ok<T: AsRef<str>>(&self, arguments: &[T]) -> String {
        let command = arguments.first().map(AsRef::as_ref).unwrap_or_default().to_owned();
        self.run(arguments).unwrap_or_else(|e| panic!("{command}: {e}"))
    }

    fn advance(&self) -> String {
        self.ok(&["advance"])
    }

    fn order(name: &str, currency: &str, more: &[&str]) -> Vec<String> {
        let term = TERM.to_string();
        let order = [&["buy", name, "--term", &term, "--currency", currency], more].concat();
        order.into_iter().map(str::to_owned).collect()
    }

    fn buy(&self, name: &str, currency: &str, more: &[&str]) -> Result<String, String> {
        self.run(&Self::order(name, currency, more))
    }

    /// Starts a purchase that the scenario can stop.
    fn start(&self, name: &str, currency: &str) -> Child {
        let mut command = Command::new(program::path());
        command.arg("wallet").args(Self::order(name, currency, &[])).arg("--wallet").arg(&self.folder);
        command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("the program starts")
    }

    /// The settled units of an asset and those that the wallet can send.
    fn units(&self, asset: &str) -> (u64, u64) {
        let known = self.ok(&["assets"]);
        let line = known.lines().find(|line| line.starts_with(asset)).expect("the asset");
        let number = |word: &str| {
            let (_, rest) = line.split_once(word).expect("a number");
            rest.split(',').next().and_then(|text| text.trim().parse().ok()).expect("a number")
        };
        (number("settled "), number("spendable "))
    }

    fn satoshis(&self) -> u64 {
        let balance = self.ok(&["balance"]);
        let confirmed = program::field(&balance, "confirmed").and_then(|text| text.strip_suffix(" sat"));
        confirmed.and_then(|text| text.parse().ok()).expect("satoshis")
    }

    /// The wallet of rgb-lib in the folder, while the program does not run.
    fn rgb(&self) -> Rgb {
        let seed = fs::read_to_string(self.folder.join("seed")).expect("a seed");
        Rgb::open(&self.folder.join("rgb-lib"), BitcoinNetwork::Regtest, seed.trim(), &self.electrum).expect("a wallet")
    }

    /// The line of the status about an order for a name.
    fn order_line(&self, name: &str) -> String {
        let status = self.ok(&["status"]);
        let mut lines = status.lines().filter(|line| line.starts_with(&format!("{name}: order ")));
        lines.next_back().unwrap_or_default().to_owned()
    }
}

/// The lines of an output that report a broken promise.
fn faults(output: &str) -> Vec<&str> {
    output.lines().filter(|line| line.contains(BROKEN)).collect()
}

/// A free name, its price, its entry and the next append.
fn good_purchase(w: &mut World, alice: &Buyer) {
    // the first publisher has an older log, which is longer with appends that no node has
    let mut liar = w.operator.clone();
    w.write(&[sale("taken", 1, w.newest() + 40)]);
    w.blocks(2);
    for n in 0..3 {
        liar.append(&[entry(&[sale("alice", 70 + n, w.newest() + 40)])], w.newest());
    }
    liar.prove(&w.stack);
    *w.publishers[0].files() = liar.files.clone();
    let count = |files: &LogFiles| files.log(files.root()).expect("a log").txs().len();
    let counts = [count(&liar.files), count(&w.operator.files)];

    w.next_offer(Word::Yes);
    w.estimate(None);
    let refusal = alice.buy("alice", BITCOIN, &[]);
    assert!(w.service.asked(PRICE).is_empty() && alice.order_line("alice").is_empty());
    refused("REQ-103", "no-estimate-no-payment", refusal, "the source has no fee estimate");

    w.estimate(Some(ESTIMATE));
    let mut said = vec![alice.buy("alice", BITCOIN, &[]).expect("a purchase")];
    let asked: Vec<Value> =
        w.node.calls().into_iter().filter(|(m, _)| m == "estimatesmartfee").map(|(_, p)| p).collect();
    let (payment, offer) = (w.service.asked(PAYMENT).swap_remove(0), w.service.offer());
    let tx = payment.transaction();
    let txid = tx.compute_txid();
    let fact = format!("the node had {txid} neither at the question nor before it");
    holds("REQ-71", "nothing-sent-before-the-yes", !payment.is_sent, fact);
    let fact = format!("{txid} waits in the mempool");
    holds("REQ-71", "payment-sent-after-the-yes", w.stack.mempool().contains(&txid), fact);
    let (rate, wanted) = (w.rate(&tx), ESTIMATE as f64);
    let fact = format!("{rate:.2} sat/vB with the estimate {ESTIMATE} for the parameters {}", asked[0]);
    let is_next = asked.iter().all(|params| params[0] == json!(1));
    holds("REQ-103", "fee-from-next-block-estimate", is_next && (wanted..wanted + 1.0).contains(&rate), fact);
    let paid = World::paid(&tx, &offer);
    assert_eq!(w.received(&offer), SATS);
    equal("REQ-101", "free-name-paid", paid, SATS, format!("{paid} sat to {}", offer.pay_to));
    let is_longer = counts[0] > counts[1];
    let fact = format!("{} appends of a false log against {} of the chain, and {paid} sat paid", counts[0], counts[1]);
    let case = "longer-false-log-of-one-publisher-does-not-count";
    holds("REQ-101", case, is_longer && paid == SATS, fact);
    // the same copy decides about a name whose sale only the true log has
    let taken = alice.buy("taken", BITCOIN, &[]).expect_err("a name with a token");
    assert!(taken.contains("the log says held"), "{taken}");

    let append = w.write(&[w.line()]).compute_txid();
    let part = w.last_part();
    w.service.change(|script| script.append = Some((append, part)));
    said.push(alice.advance());
    w.blocks(u64::from(DEPTH) - 1);
    said.push(alice.advance());
    let before = (alice.ok(&["names"]), w.stack.confirmations(&append));
    let fact = format!("no name with {} confirmation of {append}", before.1);
    equal("REQ-74", "not-one-block-earlier", before, (String::new(), u64::from(DEPTH) - 1), fact);
    w.blocks(1);
    said.push(alice.advance());
    let names = alice.ok(&["names"]);
    let works = format!("alice: until height {}, working", offer.end);
    let fact = format!("{names} with {} confirmations", w.stack.confirmations(&append));
    holds("REQ-74", "works-at-the-depth", names.starts_with(&works), fact);

    w.write(&[sale("later", 2, w.newest() + 40)]);
    w.blocks(u64::from(DEPTH) - 1);
    said.push(alice.advance());
    let early = alice.ok(&["names"]);
    w.blocks(1);
    said.push(alice.advance());
    let names = alice.ok(&["names"]);
    let is_final = |names: &str| names.starts_with(&format!("alice: until height {}, final", offer.end));
    let ended = alice.order_line("alice");
    let is_good = !is_final(&early) && is_final(&names) && ended.ends_with("is final");
    holds("REQ-74", "final-with-the-next-append", is_good, format!("before: {early}; then: {names}; {ended}"));
    let reports: Vec<&str> = said.iter().flat_map(|output| faults(output)).collect();
    let fact = format!("{} calls from the payment to the final sale report no broken promise", said.len());
    equal("REQ-104", "right-entry-not-reported", reports, vec![], fact);
}

/// The answers of the log without a payment. One name goes through all of them.
fn other_answers(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    // the wallet asks for a price only behind a good answer of the log
    let passes = |w: &World| {
        w.service.forget();
        let output = bob.buy("bella", BITCOIN, &["--at-most", "1"]).expect("a free name");
        assert!(output.contains("above your limit of 1"), "{output}");
        assert_eq!((w.service.asked(PRICE).len(), w.service.asked(ORDER).len()), (1, 0));
    };
    let refuses = |w: &World, case: &str, says: &str| {
        w.service.forget();
        let refusal = bob.buy("bella", BITCOIN, &[]);
        let asked = [PRICE, ORDER, PAYMENT].map(|path| w.service.asked(path).len());
        assert_eq!(asked, [0; 3], "{case}");
        refused("REQ-101", case, refusal, &format!("the log says {says} for this name"));
    };
    passes(w);
    // one publisher is too few
    let few = Buyer { folder: w.folder.path().join("few"), electrum: bob.electrum.clone() };
    let mut settings = w.settings();
    settings.truncate(settings.len() - 2);
    few.ok(&[vec!["create".into()], settings].concat());
    let refusal = few.buy("bella", BITCOIN, &[]).expect_err("one publisher");
    assert!(refusal.contains("from 2 publishers, and 1 gave it"), "{refusal}");

    let end = w.newest() + 6;
    w.send(&[sale("bella", 3, end)]);
    w.mine(1);
    refuses(w, "no-payment-when-not-proven", "not proven");
    w.publish();
    refuses(w, "no-payment-when-pending", "pending");
    w.blocks(1);
    refuses(w, "no-payment-when-held", "held");
    w.blocks_until(end + 1);
    refuses(w, "no-payment-when-ended", "ended");
    // the grace period of the first term
    let grace = regtest_rules(DEPTH).grace.first;
    w.blocks_until(end + grace + 1);
    passes(w);

    // the operator holds its answer until the log has another sale of the name
    w.next_offer(Word::Yes);
    w.service.change(|script| script.held = Some(ORDER));
    let program = bob.start("bruno", BITCOIN);
    wait("the order arrives", || !w.service.asked(ORDER).is_empty());
    w.write(&[sale("bruno", 4, w.newest() + 40)]);
    w.blocks(DEPTH.into());
    w.service.go_on();
    let output = program.wait_with_output().expect("the program ends");
    let output = String::from_utf8(output.stdout).expect("text");
    assert!(output.contains("the operator offers the name"), "{output}");
    let is_good = output.contains("the log says held for this name, so the wallet pays nothing");
    let is_unpaid = w.service.asked(PAYMENT).is_empty() && w.received(&w.service.offer()) == 0;
    let fact = output.lines().last().unwrap_or_default();
    holds("REQ-101", "sold-between-offer-and-payment-no-payment", is_good && is_unpaid, fact);
}

/// The tokens of refused orders, and the money of a refused payment.
fn refused_payments(w: &mut World, carol: &Buyer) {
    let root = w.root();
    let text = details(&root, "nora");
    let stranger = w.issuer.issue_single(&text);
    w.give(carol, &stranger, Assignment::NonFungible);
    let tokens = |text: &str| carol.rgb().tokens_with(text).expect("the tokens");
    assert_eq!(tokens(&text), std::slice::from_ref(&stranger));

    w.next_offer(Word::No("low-fee"));
    let before = carol.units(&w.asset);
    assert_eq!(before, (STOCK, STOCK));
    let output = carol.buy("nora", &w.units, &["--fee-rate", &SET_RATE.to_string()]).expect("an order");
    let (order, payment) = (w.service.asked(ORDER).swap_remove(0), w.payment());
    let (token, tx) = (w.token(&order), payment.transaction());
    let txid = tx.compute_txid();
    let known = tokens(&text);
    let keys = |value: &Value| {
        let mut keys: Vec<String> = value.as_object().expect("an object").keys().cloned().collect();
        keys.sort();
        keys
    };
    let at = |words: &str| output.find(words).unwrap_or_else(|| panic!("{words}: {output}"));
    let is_first = at(&format!("made the token {token}")) < at("the operator offers the name");
    let is_whole = keys(&order.body["first"]) == ["random", "time", "txid", "vout"]
        && keys(&order.body) == ["currency", "first", "name", "refund", "root", "term"];
    let fact = format!("the order has only the first coin, the time and the random number of {token}");
    holds("REQ-73", "token-made-before-the-offer", is_first && is_whole && known.contains(&token), fact);
    let is_other = token != stranger && known.len() == 2 && known.contains(&stranger);
    let fact = format!("the wallet has {stranger} with the same text and ordered with {token}");
    holds("REQ-73", "token-of-a-stranger-not-used", is_other, fact);
    let (rate, wanted) = (w.rate(&tx), SET_RATE as f64);
    let is_good = (wanted..wanted + 1.0).contains(&rate);
    holds("REQ-103", "fee-that-the-user-sets", is_good, format!("{rate:.2} sat/vB with the rate {SET_RATE}"));

    let is_nowhere = || [&*w.stack, w.stack.second()].iter().all(|node| !node.mempool().contains(&txid));
    assert!(output.contains(&format!("the operator refused the payment {txid}: low-fee")), "{output}");
    assert!(is_nowhere() && !payment.is_sent);
    let after = carol.units(&w.asset);
    // one transfer of all units spends the coins of the refused payment
    let invoice = w.issuer.invoice_for(&w.asset, STOCK, HOUR);
    carol.ok(&["send-asset", &invoice, "--fee-rate", "2"]);
    w.issuer.refresh();
    carol.advance();
    let spends = |other: &Transaction| {
        tx.input.iter().any(|input| other.input.iter().any(|found| found.previous_output == input.previous_output))
    };
    let spender = w.stack.mempool().into_iter().find(|txid| spends(&w.stack.transaction(txid)));
    let fact = format!("{after:?} units after the no, and {spender:?} sends all of them in the place of {txid}");
    holds("REQ-71", "no-leaves-all-units-free", is_nowhere() && after == before && spender.is_some(), fact);
    w.blocks(1);
    let output = carol.advance();
    assert!(output.contains("another transaction spent a coin of the refused payment"), "{output}");
    w.issuer.refresh();

    // the same name again, now for bitcoin
    w.next_offer(Word::No("late"));
    let before = carol.satoshis();
    carol.buy("nora", BITCOIN, &[]).expect("an order");
    let again = w.token(&w.service.asked(ORDER)[0]);
    let fact = format!("{again} in both orders, and the wallet made no other one");
    let is_same = again == token && tokens(&text).len() == 2;
    holds("REQ-73", "unused-token-used-again", is_same, fact);
    let (tx, after) = (w.payment().transaction(), carol.satoshis());
    let txid = tx.compute_txid();
    let is_nowhere = !w.stack.mempool().contains(&txid);
    let other = script(&w.till.address().expect("an address"));
    let address = rgb_names_e2e::stack::address(&other).to_string();
    let fee = 1_500;
    let sent = carol.ok(&["send", &address, "--amount", &(before - fee).to_string(), "--fee-rate", "2"]);
    let sent: Txid = sent.lines().next().and_then(|line| line.parse().ok()).expect("an ID");
    let spent = w.stack.transaction(&sent);
    let is_spent =
        tx.input.iter().all(|input| spent.input.iter().any(|found| found.previous_output == input.previous_output));
    let fact = format!("{after} sat are free after the no, and {sent} spends all coins of {txid}");
    holds("REQ-71", "no-leaves-all-bitcoin-free", is_nowhere && after == before && is_spent, fact);
    w.fund(carol);
    w.blocks(1);
    carol.advance();

    w.next_offer(Word::No("late"));
    carol.buy("olaf", BITCOIN, &[]).expect("an order");
    let other = w.token(&w.service.asked(ORDER)[0]);
    let made = [tokens(&text).len() - 1, tokens(&details(&root, "olaf")).len()];
    let fact = format!("two orders for nora with {token}, one for olaf with {other}");
    holds("REQ-73", "one-token-for-one-name", other != token && made == [1, 1], fact);

    // the token moves to another output of the same wallet
    let first = w.service.asked(ORDER)[0].first().first_coin;
    let mut rgb = carol.rgb();
    let order = ReceiveOrder {
        asset_id: Some(other.clone()),
        assignment: Assignment::NonFungible,
        policy: ReceiveAmountPolicy::Whatever,
        expiry: now() + 2 * HOUR,
        proxy: endpoint(&w.servers),
    };
    let (invoice, _) = rgb.receive(order, Target::New).expect("an invoice");
    let to = recipient(&invoice, Assignment::NonFungible);
    let signed = rgb.begin_transfer(other.clone(), to, now() + HOUR, endpoint(&w.servers), 2).expect("a transfer");
    rgb.end_transfer(&signed).expect("a transfer");
    let moved = transaction_of(&signed).expect("a transaction").compute_txid();
    wait("the token moves", || {
        rgb.follow().expect("a refresh");
        w.stack.mempool().contains(&moved)
    });
    w.blocks(1);
    wait("the token has moved", || {
        rgb.follow().expect("a refresh");
        rgb.token_output(&other).expect("the token").is_some_and(|output| output.txid == moved)
    });
    drop(rgb);
    w.next_offer(Word::No("late"));
    carol.buy("olaf", BITCOIN, &[]).expect("an order");
    let new = w.token(&w.service.asked(ORDER)[0]);
    let fact = format!("{other} moved from {first} to {moved}, and the next order has {new}");
    holds("REQ-73", "moved-token-not-used-again", new != other, fact);
}

/// Entries that are not what the offer promises, for payments in bitcoin.
fn wrong_entries(w: &mut World, bob: &Buyer) {
    let mut lines = vec![];
    for name in ["bernd", "berta"] {
        w.next_offer(Word::Yes);
        bob.buy(name, BITCOIN, &[]).expect("a purchase");
        lines.push(w.line());
        w.blocks(1);
    }
    let Line::Sale { end, .. } = lines[0] else { panic!("a sale") };
    let Line::Sale { label, first, end: later } = lines.remove(1) else { panic!("a sale") };
    let lines = [sale("bernd", 5, end), Line::Sale { label, first, end: later - 1 }];
    // first only the operator shows the append
    let tx = w.operator.append(&[entry(&lines)], w.newest());
    let part = w.last_part();
    w.service.change(|script| script.append = Some((tx.compute_txid(), part)));
    let output = bob.advance();
    assert_eq!(faults(&output).len(), 2, "{output}");
    assert!(faults(&output).iter().all(|line| line.contains(&format!("its append {}", tx.compute_txid()))));
    w.stack.send(&tx);
    w.publish();
    w.blocks(1);
    let output = bob.advance();
    let found = faults(&output);
    let is_good = found.len() == 2
        && found[0].starts_with("bernd: ")
        && found[0].contains("the log gives the name to the token rgb:")
        && found[1].starts_with("berta: ")
        && found[1].contains(&format!("the earlier end {}", later - 1));
    holds("REQ-104", "wrong-entry-reported", is_good, found.join("; "));
}

/// An accepted payment without an entry, and its refund in bitcoin.
fn missing_entry(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    bob.buy("bodo", BITCOIN, &[]).expect("a purchase");
    let offer = w.service.offer();
    let of_name = |output: &str| {
        output.lines().filter(|line| line.starts_with("bodo: ")).map(str::to_owned).collect::<Vec<_>>().join("; ")
    };
    w.blocks_until(offer.append_until);
    let before = of_name(&bob.advance());
    w.blocks(1);
    let after = of_name(&bob.advance());
    let is_good = before.contains("the operator has time up to block")
        && !before.contains(BROKEN)
        && after.contains(&format!("{BROKEN}: up to block {} neither the entry nor a refund", offer.append_until));
    let fact = format!("at block {}: {before}; at the next one: {after}", offer.append_until);
    holds("REQ-104", "missing-entry-reported", is_good, fact);

    let before = bob.satoshis();
    let refund = w.stack.pay(&script(&offer.refund), Amount::from_sat(SATS)).compute_txid();
    w.service.change(|script| script.refund = Some((refund, None)));
    let output = of_name(&bob.advance());
    assert!(output.contains(&format!("the refund {refund} has no confirmation")), "{output}");
    w.blocks(1);
    let output = of_name(&bob.advance());
    assert!(output.contains(&format!("the operator paid the money back with {refund}")), "{output}");
    assert_eq!(bob.satoshis(), before + SATS);
}

/// An append with the entry that the next link drops.
fn dropped_entry(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    bob.buy("bruna", BITCOIN, &[]).expect("a purchase");
    let append = w.write(&[w.line()]).compute_txid();
    w.blocks(1);
    let output = bob.advance();
    assert!(output.contains(&format!("the append {append} has the entry")), "{output}");
    let (next, coin) = (w.operator.next_log(&w.stack, test_keys(1)), w.operator.log_coin());
    w.publish();
    let link = w.operator.link(next, false, &[coin]);
    w.stack.send(&link);
    w.blocks(1);
    let output = bob.advance();
    let found: Vec<&str> = faults(&output).into_iter().filter(|line| line.starts_with("bruna: ")).collect();
    let is_good = found.len() == 1 && found[0].contains(&format!("a link dropped the append {append}"));
    holds("REQ-104", "entry-dropped-by-a-link-reported", is_good, found.join("; "));
}

/// A refused payment that somebody sends, and its refund in units.
fn sent_anyway(w: &mut World, dora: &Buyer) {
    w.next_offer(Word::No("late"));
    dora.buy("doris", &w.units, &[]).expect("an order");
    let payment = w.payment();
    let tx = payment.transaction();
    let txid = tx.compute_txid();
    assert_eq!(dora.units(&w.asset), (STOCK, STOCK));
    w.stack.send(&tx);
    w.blocks(1);
    let height = w.newest();
    w.service.forget();
    let output = dora.advance();
    let (young, asked) = (dora.units(&w.asset).1, w.service.asked(PAYMENT).len());
    w.blocks(1);
    dora.advance();
    let deep = dora.units(&w.asset).0;
    let is_good = output.contains(&format!("somebody sent the refused payment {txid}, which is in block {height}"))
        && (young, deep) == (0, STOCK - UNITS)
        && asked == 1;
    let fact = format!(
        "{output}; the wallet asked {asked} time for the refund, could send {young} units with 1 confirmation, and has \
         {deep} of {STOCK} with {DEPTH}"
    );
    holds("REQ-104", "refused-payment-sent-anyway-reported", is_good, fact);

    let refund = w.pay_units_back(&payment);
    let refund_id = refund.0;
    w.service.change(|script| script.refund = Some(refund));
    let output = dora.advance();
    assert!(output.contains(&format!("the refund {refund_id} has no confirmation")), "{output}");
    w.blocks(DEPTH.into());
    let output = dora.advance();
    assert!(output.contains(&format!("the operator paid the money back with {refund_id}")), "{output}");
    assert_eq!(dora.units(&w.asset).0, STOCK);
}

/// A payment without a clear answer.
fn no_answer(w: &mut World, dora: &Buyer) {
    w.next_offer(Word::Busy);
    let before = dora.units(&w.asset);
    let output = dora.buy("dieter", &w.units, &[]).expect("an order");
    let (offer, txid) = (w.service.offer(), w.payment().transaction().compute_txid());
    let waits = format!("the payment has no clear answer, and at height {} this counts as a no", offer.pay_until);
    assert!(output.contains(&waits), "{output}");
    w.service.change(|script| script.word = Word::Nothing);
    w.blocks_until(offer.pay_until - 1);
    let output = dora.advance();
    assert!(output.contains(&waits), "{output}");
    let held = dora.units(&w.asset);
    w.blocks(1);
    let output = dora.advance();
    let after = dora.units(&w.asset);
    let is_good = output.contains(&format!("no answer to the payment {txid} came before the last payment block"))
        && held.1 < before.1
        && after == before
        && !w.stack.mempool().contains(&txid)
        && w.service.asked(PAYMENT).iter().all(|asked| !asked.is_sent);
    let fact =
        format!("{} units can be sent at block {}, and {} at the next one", held.1, offer.pay_until - 1, after.1);
    holds("REQ-104", "no-answer-frees-the-units-after-the-last-payment-block", is_good, fact);
}

/// The program is killed while the operator has a question and gives no answer yet.
fn killed(w: &mut World, dora: &Buyer) {
    let mut facts = vec![];
    for (name, currency) in [("dirk", BITCOIN.to_owned()), ("dana", w.units.clone())] {
        w.next_offer(Word::Yes);
        let stop = |w: &World, mut program: Child, path: &'static str| {
            wait("the question arrives", || !w.service.asked(path).is_empty());
            program.kill().expect("the program is killed");
            program.wait().expect("the program ends");
        };
        w.service.change(|script| script.held = Some(ORDER));
        stop(w, dora.start(name, &currency), ORDER);
        w.service.go_on();
        w.service.change(|script| script.held = Some(PAYMENT));
        let mut advance = Command::new(program::path());
        advance.args(["wallet", "advance", "--wallet"]).arg(&dora.folder).stdout(Stdio::null());
        stop(w, advance.spawn().expect("the program starts"), PAYMENT);
        let orders = w.service.asked(ORDER);
        assert!(orders.len() == 2 && orders[0].body == orders[1].body, "{orders:?}");
        w.service.go_on();

        let again = dora.buy(name, &currency, &[]).expect_err("a paid order");
        assert!(again.contains("the wallet has paid the order"), "{again}");
        let output = dora.advance();
        assert!(output.contains("the operator accepted the payment"), "{output}");
        let offer = w.service.offer();
        let digest = json!(offer.digest().to_lower_hex_string());
        let mut asked = w.service.asked(PAYMENT);
        asked.retain(|asked| asked.body["offer"] == digest);
        let mut payments: Vec<Txid> = asked.iter().map(|asked| asked.transaction().compute_txid()).collect();
        let questions = payments.len();
        payments.dedup();
        let to = if currency == BITCOIN {
            script(&offer.pay_to)
        } else {
            SaleInvoice::parse(&offer.pay_to).expect("an invoice").script.expect("a witness invoice")
        };
        let pays = |txid: &Txid| w.stack.transaction(txid).output.iter().any(|output| output.script_pubkey == to);
        let sent = w.stack.mempool().iter().filter(|txid| pays(txid)).count();
        assert!(!asked[0].is_sent && questions > 1);
        facts.push((payments.len(), sent, format!("{questions} questions with {}", payments[0])));
        let line = w.line();
        w.write(&[line]);
        w.blocks(DEPTH.into());
        dora.advance();
        let names = dora.ok(&["names"]);
        assert!(names.contains(&format!("{name}: until height {}, working", offer.end)), "{names}");
        w.write(&[sale(&format!("after-{name}"), 6, w.newest() + 40)]);
        w.blocks(DEPTH.into());
        let output = dora.advance();
        assert!(output.contains(&format!("{name}: the term up to height {} is final", offer.end)), "{output}");
    }
    let is_good = facts.iter().all(|(payments, sent, _)| (*payments, *sent) == (1, 1));
    let fact = facts.into_iter().map(|(.., fact)| fact).collect::<Vec<_>>().join(", ");
    holds("REQ-110", "second-payment-for-an-offer-not-made", is_good, format!("one payment for each offer: {fact}"));
}

/// The own name and the name of another wallet get more blocks.
fn renewals(w: &mut World, alice: &Buyer, dora: &Buyer) {
    let end = |names: &str| -> u32 {
        let (_, rest) = names.split_once("alice: until height ").expect("the name");
        rest.split(',').next().and_then(|text| text.parse().ok()).expect("a height")
    };
    let token = alice.ok(&["names"]).rsplit(' ').next().expect("a token").to_owned();
    let term = TERM.to_string();
    let order = ["renew", "alice", "--term", &term, "--currency", BITCOIN];
    for (buyer, more) in [(alice, vec![]), (dora, vec!["--token", &token])] {
        w.next_offer(Word::Yes);
        let old = end(&alice.ok(&["names"]));
        w.service.change(|script| script.old_end = old);
        if !more.is_empty() {
            let refusal = buyer.run(&order).expect_err("a name of another wallet");
            assert!(refusal.contains(&format!("name its token, which is {token}")), "{refusal}");
        }
        buyer.ok(&[&order[..], &more].concat());
        let offer = w.service.offer();
        let line = Line::Renewal { label: b"alice".into(), token: offer.token, end: offer.end };
        w.write(&[line]);
        w.blocks(DEPTH.into());
        let output = buyer.advance();
        assert!(output.contains(&format!("the name works until height {}", old + TERM)), "{output}");
        assert_eq!(end(&alice.ok(&["names"])), old + TERM);
    }
}

/// The seed alone brings a bought name back.
fn restored(w: &World, alice: &Buyer) {
    let again = Buyer { folder: w.folder.path().join("restored"), electrum: alice.electrum.clone() };
    let seed = alice.folder.join("seed").to_str().expect("a path in UTF-8").to_owned();
    let output = again.ok(&[vec!["restore".into(), "--seed".into(), seed], w.settings()].concat());
    assert!(output.contains("the wallet has the token"), "{output}");
    assert_eq!(again.ok(&["names"]), alice.ok(&["names"]));
}

/// The token of a used name moves to a buyer. A backup file brings the bought name back.
fn resold(w: &mut World, alice: &Buyer, dora: &Buyer) {
    let held = alice.ok(&["names"]);
    let invoice = dora.ok(&["name", "invoice", "alice", "--fee-rate", "2"]);
    alice.ok(&["name", "sell", "alice", &invoice, "--fee-rate", "2"]);
    assert!(!dora.ok(&["names"]).contains("alice: "));
    dora.advance();
    alice.advance();
    for _ in 0..DEPTH {
        w.blocks(1);
        dora.advance();
        alice.advance();
    }
    dora.ok(&["name", "accept", "alice"]);
    let bought = dora.ok(&["names"]);
    assert_eq!(
        bought,
        format!("{held}\nalice: the seed alone does not bring this name back, only a new backup file does")
    );
    assert!(!alice.ok(&["names"]).contains("alice: "));

    let path = |name: &str| w.folder.path().join(name).to_str().expect("a path in UTF-8").to_owned();
    let (file, password) = (path("backup"), path("password"));
    fs::write(&password, "a password for a test").expect("a file");
    fs::set_permissions(&password, fs::Permissions::from_mode(0o600)).expect("a private file");
    dora.ok(&["backup", "--out", &file, "--password-file", &password]);
    let again = Buyer { folder: w.folder.path().join("from-backup"), electrum: dora.electrum.clone() };
    let seed = dora.folder.join("seed").to_str().expect("a path in UTF-8").to_owned();
    let from = ["restore", "--seed", &seed, "--backup", &file, "--password-file", &password].map(str::to_owned);
    again.ok(&[from.to_vec(), w.settings()].concat());
    let restored = again.ok(&["names"]);
    assert_eq!(restored.lines().next(), Some(&*held), "{restored}");
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let [alice, bob, carol, dora] = ["alice", "bob", "carol", "dora"].map(|name| w.buyer(name));
    w.blocks(1);
    good_purchase(w, &alice);
    renewals(w, &alice, &dora);
    restored(w, &alice);
    resold(w, &alice, &dora);
    let asset = w.asset.clone();
    for buyer in [&carol, &dora] {
        w.give(buyer, &asset, Assignment::Fungible(STOCK));
    }
    other_answers(w, &bob);
    refused_payments(w, &carol);
    sent_anyway(w, &dora);
    no_answer(w, &dora);
    killed(w, &dora);
    missing_entry(w, &bob);
    wrong_entries(w, &bob);
    dropped_entry(w, &bob);
}
