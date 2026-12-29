//! Names that change hands with their payment in one transaction, with the real programs. The registrar writes the entry
//! first, the wallet pays behind the final entry, and the registrar signs last.
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use bitcoin::{Script, Transaction, Txid};
use rgb_names::token::details;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::shop_wallets::trade;
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, SATOSHIS, UNIT, UNITS, asset_text};
use rgb_names_e2e::{Reply, TestShop};
use rgb_names_registrar::offers::{Answer, Deal};
use rgb_names_testkit::Dice;
use rgb_names_verify::logs::Says;
use serde_json::{Value, json};

/// The units of the wallet at the start.
const STOCK: u64 = 1_000;
const PAY_BLOCKS: u32 = 8;
/// The first maximum term of the log.
const LARGEST: u32 = 5 * UNIT;
/// The most blocks from an order until its entry is final: the entry and the append behind it can have the same block.
const FINAL: u32 = 2 * DEPTH;
const EXCHANGE: &str = "exchange";
/// The least number of kills at random moments for each currency.
const KILLS: usize = 10;

fn main() {
    let mut shop = TestShop::new(|settings| {
        settings["sales"]["exchange"] =
            json!({ "openOrders": 3, "openOrdersPerClient": 3, "payBlocks": PAY_BLOCKS, "largestTerm": LARGEST });
    });
    let [wallet, other] = ["wallet", "other"].map(|name| shop.wallet(name, &[]));
    shop.mine(1);
    shop.give(&wallet, STOCK);
    let asset = asset_text(&shop.asset);
    for (case, name, currency) in [("for-units", "alice", &*asset), ("for-bitcoin", "bob", BITCOIN)] {
        sale(&shop, &wallet, case, name, currency);
    }
    let units = shop.registrar_units();
    equal("RUN-16", "registrar-has-the-units", units, UNITS, format!("the wallet of the registrar has {units} units"));
    unpaid(&shop, &wallet, &other);
    silent(&mut shop, &wallet, &asset);
    without_an_answer(&mut shop, &wallet, &asset);
    for (name, currency) in [("dora", &*asset), ("emil", BITCOIN)] {
        kills(&mut shop, &wallet, name, currency);
    }
}

fn deal(shop: &TestShop, name: &str) -> std::sync::Arc<Deal> {
    shop.deals(name).pop().expect("an offer")
}

/// The satoshis that a transaction sends to this script.
fn received(tx: &Transaction, script: &Script) -> u64 {
    tx.output.iter().filter(|output| *output.script_pubkey == *script).map(|output| output.value.to_sat()).sum()
}

/// The payment that the registrar has accepted.
fn accepted(output: &str) -> Txid {
    let (_, id) = output.split_once("accepted the payment ").unwrap_or_else(|| panic!("no yes: {output}"));
    id.lines().next().unwrap_or_default().parse().expect("an ID")
}

/// The wallet orders a name, and the entry becomes final.
fn order(shop: &TestShop, wallet: &Buyer, name: &str, currency: &str) -> String {
    let output = trade(wallet, EXCHANGE, name, currency);
    shop.settle();
    wallet.advance();
    shop.mine(FINAL);
    output
}

fn sale(shop: &TestShop, wallet: &Buyer, case: &str, name: &str, currency: &str) {
    let before = wallet.units(&shop.asset).0;
    let ordered = trade(wallet, EXCHANGE, name, currency);
    shop.settle();
    let mut early = vec![];
    while !shop.names().is_final(name.as_bytes()) {
        early.push(wallet.advance());
        assert_eq!(wallet.name(name), "", "{name} belongs to the registrar until the payment");
        assert!(early.len() <= FINAL as usize, "the entry of {name} does not become final");
        shop.mine(1);
    }
    let is_early = deal(shop, name).entry.payment.is_some() || early.iter().any(|said| said.contains("accepted"));
    let fact = format!("{name}: {ordered}; before the entry is final: {early:?}");
    holds("RUN-16", &format!("{case}-paid-behind-the-final-entry"), !early.is_empty() && !is_early, fact);
    let payment = accepted(&wallet.advance());
    let (tx, sold) = (shop.stack.transaction(&payment), deal(shop, name));
    let coin = sold.token_coin().expect("a token");
    let has_token = tx.input.iter().any(|input| input.previous_output == coin);
    shop.mine(CONFIRMATIONS);
    wallet.advance();
    let line = wallet.name(name);
    let end = shop.end_of(name).expect("the log has the name");
    let is_owner = line.starts_with(&format!("{name}: until height {end}, final"));
    let paid = if currency == BITCOIN {
        // the output of the token brings its value along
        received(&tx, &sold.script) - shop.output(coin).value.to_sat()
    } else {
        before - wallet.units(&shop.asset).0
    };
    let price = if currency == BITCOIN { SATOSHIS } else { UNITS };
    let fact = format!("{payment} spends the coin {coin} with the token and pays {paid}; the wallet has {line}");
    holds("RUN-16", &format!("{case}-in-one-transaction"), has_token && is_owner && paid == price, fact);
    let last = wallet.order_line(name);
    assert!(!last.contains("waits"), "{last}");
}

/// A wallet orders a name and never pays. Later another one buys it for a whole term.
fn unpaid(shop: &TestShop, first: &Buyer, second: &Buyer) {
    let term = LARGEST.to_string();
    let words = Buyer::order(EXCHANGE, "carol", BITCOIN, &["--term", &term, "--at-most", "1000000", "--fee-rate", "5"]);
    let ordered = first.ok(&words);
    assert!(ordered.contains("the registrar offers the name"), "{ordered}");
    shop.settle();
    let unpaid = deal(shop, "carol");
    let taken = second.run(&Buyer::order(EXCHANGE, "carol", BITCOIN, &["--fee-rate", "5"]));
    let is_taken = format!("{taken:?}").contains("taken");
    while shop.stack.height() < u64::from(unpaid.offer().pay_until) {
        shop.mine(1);
    }
    let late = first.advance();
    let is_free = unpaid.entry.payment.is_none() && !late.contains("accepted");
    let ordered = second.ok(&words);
    assert!(ordered.contains("the registrar offers the name"), "{ordered}");
    shop.settle();
    shop.mine(FINAL);
    accepted(&second.advance());
    shop.mine(CONFIRMATIONS);
    second.advance();
    let (line, sold) = (second.name("carol"), deal(shop, "carol"));
    let has_term = line.starts_with(&format!("carol: until height {}, final", sold.offer().end));
    let is_same = sold.offer().token == unpaid.offer().token && sold.id != unpaid.id;
    let fact = format!("while it waits: {taken:?}; the first wallet at the end: {late}; the second one has {line}");
    holds("RUN-16", "unpaid-name-sold-to-another", is_taken && is_free && has_term && is_same, fact);
}

/// The registrar writes the entry, and never answers the payment.
fn silent(shop: &mut TestShop, wallet: &Buyer, asset: &str) {
    let before = wallet.units(&shop.asset);
    order(shop, wallet, "frank", asset);
    shop.service = None;
    let paid = wallet.advance();
    let locked = wallet.units(&shop.asset);
    let until = u64::from(deal(shop, "frank").offer().pay_until);
    while shop.stack.height() < until {
        shop.stack.mine(1);
    }
    let given_up = wallet.advance();
    let mut said = String::new();
    for _ in 0..=CONFIRMATIONS {
        shop.stack.mine(1);
        said += &wallet.advance();
    }
    let after = wallet.units(&shop.asset);
    let is_back = given_up.contains("has no signature of the seller, so the wallet takes its money back")
        && said.contains("another transaction spent a coin of the refused payment")
        && said.contains("brought the bitcoin of a payment back");
    let is_good = !paid.contains("accepted")
        && locked.1 < before.1
        && after == before
        && is_back
        && wallet.name("frank").is_empty();
    let fact =
        format!("units before {before:?}, with the payment {locked:?}, at the end {after:?}: {given_up}; {said}");
    holds("RUN-16", "silent-registrar-gets-nothing", is_good, fact);
    shop.start();
    shop.settle();
}

/// The registrar signs and sends the transaction, and never answers the wallet.
fn without_an_answer(shop: &mut TestShop, wallet: &Buyer, asset: &str) {
    order(shop, wallet, "gina", asset);
    let before = wallet.units(&shop.asset).0;
    shop.node.change(|method, _, answer| if method == "sendrawtransaction" { Reply::Silence } else { answer.into() });
    let mut program = wallet.start(&["advance"]);
    wait("the registrar has signed", || {
        assert_eq!(program.try_wait().expect("a state"), None, "the wallet has an answer");
        let deal = deal(shop, "gina");
        let payment = deal.entry.payment.as_ref();
        payment.is_some_and(|one| one.answer == Answer::YesNotSent && shop.stack.mempool().contains(&one.txid))
    });
    program.kill().expect("the wallet can be stopped");
    program.wait().expect("the wallet ends");
    shop.service = None;
    shop.node.honest();
    let until = u64::from(deal(shop, "gina").offer().pay_until);
    while shop.stack.height() < until {
        shop.stack.mine(1);
    }
    let said = [wallet.advance(), wallet.advance()].join(" ");
    let (line, units) = (wallet.name("gina"), wallet.units(&shop.asset).0);
    let is_good = line.starts_with("gina: until height ") && before - units == UNITS;
    let fact = format!("{said}; the wallet has {line} and {units} units of {before}");
    holds("RUN-16", "sent-without-an-answer", is_good, fact);
    shop.start();
    shop.settle();
}

/// The file of the newest order for a name.
fn order_file(wallet: &Buyer, name: &str) -> Option<PathBuf> {
    let files = fs::read_dir(wallet.folder.join("orders")).into_iter().flatten().flatten().map(|file| file.path());
    let ending = format!("-{name}.json");
    files.filter(|path| path.to_string_lossy().ends_with(&ending)).max()
}

/// The last thing that the file of the order has.
fn stage(wallet: &Buyer, name: &str) -> &'static str {
    let Some(file) = order_file(wallet, name) else { return "nothing" };
    let order: Value = serde_json::from_slice(&fs::read(file).expect("a file")).expect("a whole file");
    let fields = ["end", "answer", "payment", "offer", "question"];
    fields.into_iter().find(|field| !order[*field].is_null()).unwrap_or("order")
}

/// Purchases in one currency, whose wallet is killed at random moments, and the registrar too.
fn kills(shop: &mut TestShop, wallet: &Buyer, name: &str, currency: &str) {
    let seed = Dice::seed();
    println!("RNS_SEED={seed}");
    let (mut dice, mut stages, mut facts, mut is_good) = (Dice(seed), vec![], vec![], true);
    while stages.len() < KILLS {
        let name = format!("{name}-{}", facts.len());
        let (is_right, fact) = killed(shop, wallet, &name, currency, &mut dice, &mut stages);
        is_good &= is_right;
        facts.push(fact);
    }
    let case = if currency == BITCOIN { "killed-with-bitcoin" } else { "killed-with-units" };
    let fact = format!("seed {seed}, {} kills at {stages:?}: {}", stages.len(), facts.join("; "));
    holds("RUN-16", case, is_good, fact);
}

/// One purchase with kills. The wallet has one token, one sale in the log and one payment at the end.
fn killed(
    shop: &mut TestShop,
    wallet: &Buyer,
    name: &str,
    currency: &str,
    dice: &mut Dice,
    stages: &mut Vec<&'static str>,
) -> (bool, String) {
    let before = wallet.units(&shop.asset).0;
    // each stop takes a block, and the name has to last longer
    let (term, most) = (LARGEST.to_string(), (u64::from(LARGEST / UNIT) * SATOSHIS).to_string());
    let words = Buyer::order(EXCHANGE, name, currency, &["--term", &term, "--at-most", &most, "--fee-rate", "5"]);
    let mut longest = 600;
    while stage(wallet, name) != "end" {
        let old = stage(wallet, name);
        let mut program = if old == "nothing" { wallet.start(&words) } else { wallet.start(&["advance"]) };
        thread::sleep(Duration::from_millis(dice.below(longest).into()));
        let runs = program.try_wait().expect("the program").is_none();
        program.kill().expect("the program is killed");
        program.wait().expect("the program ends");
        let new = stage(wallet, name);
        if runs && new != "nothing" {
            stages.push(new);
        }
        longest = if new == old { longest + longest / 3 } else { longest - longest / 3 };
        if matches!(new, "offer" | "answer") {
            if dice.below(3) == 0 {
                shop.restart(|_| {});
            }
            shop.mine(1);
        }
    }
    let order: Value = serde_json::from_slice(&fs::read(order_file(wallet, name).expect("an order")).expect("a file"))
        .expect("a whole file");
    shop.mine(CONFIRMATIONS);
    let said = wallet.advance();
    let (line, deals) = (wallet.name(name), shop.deals(name));
    let tokens = wallet.rgb().tokens_with(&details(&shop.root.to_byte_array(), name)).expect("the tokens");
    let (sales, end) = (shop.sales_of(name).len(), shop.end_of(name).unwrap_or_default());
    let paid: Vec<_> = deals.iter().filter_map(|deal| deal.entry.payment.as_ref()).map(|one| one.txid).collect();
    let price = if currency == BITCOIN { 0 } else { u64::from(LARGEST / UNIT) * UNITS };
    let gone = before - wallet.units(&shop.asset).0;
    let open = wallet.rgb().open_bitcoin().expect("the open payments");
    let is_good = line.starts_with(&format!("{name}: until height {end}, final"))
        && matches!(shop.names().says(name.as_bytes()), Says::Held(_))
        && (tokens.len(), sales, paid.len()) == (1, 1, 1)
        && gone == price
        && open.is_empty();
    let facts = format!("{} tokens, {sales} sale, payments {paid:?}, {gone} units paid, open {open:?}", tokens.len());
    (is_good, format!("{line}, {facts}, the order ended with {}; then {said:?}", order["end"]))
}
