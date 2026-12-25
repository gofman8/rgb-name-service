//! The complete sale with the real programs: the wallet `rgb-names`, the operator, two signers and two publishers. One
//! name is sold for units of an asset and one for bitcoin.
use std::fs;

use bitcoin::{Amount, Transaction, Txid};
use rgb_lib::Assignment;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::asset_wallet::endpoint;
use rgb_names_e2e::servers::{Servers, script};
use rgb_names_e2e::stack::{PASSWORD, USER};
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, PAY_BLOCKS, SATOSHIS, UNIT, UNITS, asset_text};
use rgb_names_e2e::{TestShop, program};
use rgb_names_operator::service::open_wallet;
use rgb_names_operator::settings::{OperatorForm, network_of};
use rgb_names_resolver::logs::id_text;

const BITCOIN: &str = "bitcoin";
const FEE_RATE: &str = "5";
/// The units of the wallet at the start.
const STOCK: u64 = 100;

/// A wallet of the program `rgb-names`.
struct Wallet {
    folder: String,
}

impl Wallet {
    fn new(shop: &TestShop, name: &str) -> Self {
        let servers = Servers::of(&shop.stack);
        let login = shop.path("login");
        fs::write(&login, format!("{USER}:{PASSWORD}")).expect("a file");
        let folder = shop.path(name).to_str().expect("a path in UTF-8").to_owned();
        let wallet = Wallet { folder };
        let [first, second] = shop.publisher_urls();
        let root = id_text(shop.root);
        let (login, proxy) = (login.to_str().expect("a path in UTF-8"), endpoint(&servers));
        let words = ["create", "--network", "regtest", "--root-id", &root, "--electrum", shop.stack.electrs()];
        let node = ["--core", shop.stack.core_url(), "--core-login", login, "--operator", &shop.doors.service];
        let others = ["--rgb-proxy", &proxy, "--publisher", &first, "--publisher", &second];
        wallet.ok(&[&words[..], &node, &others].concat());
        for value in [60_000; 5] {
            shop.stack.pay(&script(&wallet.ok(&["address"])), Amount::from_sat(value));
        }
        wallet
    }

    fn run(&self, words: &[&str]) -> Result<String, String> {
        program::run(&[&["wallet"], words, &["--wallet", &self.folder]].concat())
    }

    /// Runs a command and prints what it says.
    fn ok(&self, words: &[&str]) -> String {
        let output = self.run(words).unwrap_or_else(|e| panic!("{}: {e}", words[0]));
        output.lines().for_each(|line| println!("wallet {}: {line}", words[0]));
        output
    }

    fn trade(&self, what: &str, name: &str, currency: &str) -> String {
        let term = UNIT.to_string();
        self.ok(&[what, name, "--term", &term, "--currency", currency, "--fee-rate", FEE_RATE])
    }

    /// The settled units of an asset.
    fn units(&self, asset: &str) -> u64 {
        let known = self.ok(&["assets"]);
        let line = known.lines().find(|line| line.starts_with(asset)).expect("the asset");
        let (_, rest) = line.split_once("settled ").expect("a number");
        rest.split(',').next().and_then(|text| text.trim().parse().ok()).expect("a number")
    }

    /// The line about a name that the wallet has, or nothing.
    fn name(&self, name: &str) -> String {
        let names = self.ok(&["names"]);
        names.lines().find(|line| line.starts_with(&format!("{name}: "))).unwrap_or_default().to_owned()
    }
}

fn main() {
    let mut shop = TestShop::new(|_| {});
    let wallet = Wallet::new(&shop, "wallet");
    give(&mut shop, &wallet);
    let asset = asset_text(&shop.asset);
    let first = sale(&shop, &wallet, "alice", &asset);
    let units = wallet.units(&shop.asset);
    let text = format!("{first}; the wallet has {units} units of {STOCK}");
    let is_paid = operator_units(&mut shop) == UNITS;
    holds("RUN-05", "sold-for-a-test-asset", units == STOCK - UNITS && is_paid, text);
    let second = sale(&shop, &wallet, "bob", BITCOIN);
    holds("RUN-05", "sold-for-bitcoin", true, format!("{second} for {SATOSHIS} sat"));
    renewal(&shop, &wallet);
    refund(&shop, &wallet, &asset);
    wallet_alone(&mut shop, &wallet);
}

/// The wallet gets its units through the RGB proxy.
fn give(shop: &mut TestShop, wallet: &Wallet) {
    shop.mine(1);
    let invoice = wallet.ok(&["receive", "--fee-rate", "2"]);
    shop.mine(1);
    let asset = shop.asset.clone();
    shop.issuer.send(&asset, Assignment::Fungible(STOCK), &invoice);
    wallet.ok(&["advance"]);
    shop.issuer.refresh();
    shop.mine(CONFIRMATIONS);
    wallet.ok(&["advance"]);
    shop.issuer.refresh();
    assert_eq!(wallet.units(&asset), STOCK);
}

/// The settled units in the wallet of the operator, which does not run meanwhile.
fn operator_units(shop: &mut TestShop) -> u64 {
    let mut units = 0;
    shop.restart(|shop| {
        let form = OperatorForm::load(&shop.home()).expect("the settings");
        let (chain, _) = network_of(&form.log.network).expect("a network");
        let sales = form.sales.expect("the part for the sale");
        let mut rgb = open_wallet(&shop.home(), &sales, chain).expect("the wallet of the operator");
        rgb.follow().expect("the wallet follows");
        units = rgb.units(&shop.asset).expect("a balance").0;
    });
    shop.settle();
    units
}

/// The wallet buys the name. Gives the payment that the operator accepted, which waits for a block.
fn buy(shop: &TestShop, wallet: &Wallet, name: &str, currency: &str) -> Transaction {
    let output = wallet.trade("buy", name, currency);
    let (_, id) = output.split_once("accepted the payment ").expect("a yes");
    let id: Txid = id.lines().next().unwrap_or_default().parse().expect("an ID");
    assert!(shop.stack.mempool().contains(&id));
    shop.stack.transaction(&id)
}

/// Sells a name to the wallet from the question to the final sale. Gives the facts.
fn sale(shop: &TestShop, wallet: &Wallet, name: &str, currency: &str) -> String {
    let start = shop.stack.height();
    let payment = buy(shop, wallet, name, currency).compute_txid();
    shop.mine(CONFIRMATIONS);
    wallet.ok(&["advance"]);
    let append = shop.waiting();
    assert_eq!((append.len(), wallet.name(name)), (1, String::new()), "the append has no block");
    shop.mine(DEPTH - 1);
    wallet.ok(&["advance"]);
    assert_eq!(wallet.name(name), "", "one block is too few");
    shop.mine(1);
    wallet.ok(&["advance"]);
    let works = wallet.name(name);
    let end = shop.end_of(name).expect("the log has the name");
    assert!(works.starts_with(&format!("{name}: until height {end}, working")), "{works}");

    // the next append makes the sale final
    let grace = shop.names().rules.grace.first.to_string();
    let term = shop.names().rules.term.first.to_string();
    let terms = shop.home().join("terms.txt");
    let terms = terms.to_str().expect("a path in UTF-8");
    shop.order_line(&["settings", "--term", &term, "--grace", &grace, "--terms", terms]);
    shop.mine(1 + DEPTH);
    wallet.ok(&["advance"]);
    let is_final = wallet.name(name);
    assert!(is_final.starts_with(&format!("{name}: until height {end}, final")), "{is_final}");
    assert_eq!(shop.sales_of(name).len(), 1);
    format!("{name} from block {start}: payment {payment}, append {}, {is_final}", append[0])
}

fn renewal(shop: &TestShop, wallet: &Wallet) {
    let end = shop.end_of("bob").expect("a name");
    wallet.trade("renew", "bob", BITCOIN);
    shop.mine(CONFIRMATIONS + DEPTH);
    wallet.ok(&["advance"]);
    let line = wallet.name("bob");
    println!("the renewal of bob goes from {end} to {:?}: {line}", shop.end_of("bob"));
    assert_eq!(shop.end_of("bob"), Some(end + UNIT));
    assert!(line.starts_with(&format!("bob: until height {}", end + UNIT)), "{line}");
}

/// The payment gets its block behind the last payment block, and the wallet takes the refund.
fn refund(shop: &TestShop, wallet: &Wallet, currency: &str) {
    let before = wallet.units(&shop.asset);
    let late = buy(shop, wallet, "carol", currency);
    (0..=PAY_BLOCKS).for_each(|_| assert!(shop.block(&[]) > 0));
    wallet.ok(&["advance"]);
    shop.block(&[&late]);
    shop.mine(CONFIRMATIONS - 1);
    wallet.ok(&["advance"]);
    shop.mine(CONFIRMATIONS);
    wallet.ok(&["advance"]);
    let after = wallet.units(&shop.asset);
    println!("carol was paid too late: the wallet has {before} units before it and {after} behind the refund");
    assert_eq!((after, shop.sales_of("carol").len()), (before, 0));
}

/// The node of the operator is cut off when the operator sends the payment to it.
fn wallet_alone(shop: &mut TestShop, wallet: &Wallet) {
    shop.use_node(1);
    shop.settle();
    shop.stack.leave_second();
    // the node without a connection does not have the new coin of the token
    let output = wallet.trade("buy", "dora", BITCOIN);
    assert!(output.contains("does not sell the name now: first-coin"), "{output}");
    shop.stack.join_second();
    shop.mine(1);
    shop.stack.leave_second();
    let there = buy(shop, wallet, "dora", BITCOIN).compute_txid();
    let operator = shop.stack.second().mempool();
    shop.stack.join_second();
    shop.mine(CONFIRMATIONS + 1);
    let found = (operator.contains(&there), shop.sales_of("dora").len());
    let text = format!("{there} is in the network while the node of the operator has no connection");
    equal("REQ-82", "sent-by-the-wallet-alone", found, (true, 1), text);
}
