//! The complete sale with the real programs: the wallet `rgb-names`, the registrar, two signers and a copy of the log.
//! One name is sold for units of an asset and one for bitcoin.
use std::sync::{Arc, Mutex};

use bitcoin::{Script, Txid};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::TestShop;
use rgb_names_e2e::shop_wallets::trade;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, PAY_BLOCKS, SATOSHIS, UNIT, UNITS, asset_text};
use rgb_names_verify::logs::Says;
use serde_json::{Value, json};

/// The units of the wallet at the start.
const STOCK: u64 = 100;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let wallet = shop.wallet("wallet", &[]);
    shop.mine(1);
    shop.give(&wallet, STOCK);
    let (start, asset) = (shop.stack.height(), asset_text(&shop.asset));
    let first = sale(&shop, &wallet, "alice", &asset, UNITS);
    let units = wallet.units(&shop.asset).0;
    let text = format!("{first}; the wallet has {units} units of {STOCK}");
    let is_paid = shop.registrar_units() == UNITS;
    holds("RUN-05", "sold-for-a-test-asset", units == STOCK - UNITS && is_paid, text);
    let second = sale(&shop, &wallet, "bob", BITCOIN, SATOSHIS);
    let deals = shop.deals("bob");
    let paid: Vec<_> = shop.payments(start, "bob").iter().map(|id| received(&shop, id, &deals[0].script)).collect();
    let text = format!("{second}; the address of the offer has {paid:?} sat");
    equal("RUN-05", "sold-for-bitcoin", (paid, deals.len()), (vec![SATOSHIS], 1), text);
    renewal(&shop, &wallet);
    refund(&shop, &wallet, &asset);
    wallet_alone(&mut shop, &wallet);
}

/// The satoshis that a transaction sends to this script.
fn received(shop: &TestShop, id: &Txid, script: &Script) -> u64 {
    let outputs = shop.stack.transaction(id).output;
    outputs.iter().filter(|output| *output.script_pubkey == *script).map(|output| output.value.to_sat()).sum()
}

/// The rest of the line behind this text, which the wallet has to print once.
fn said<'a>(output: &'a str, text: &str) -> &'a str {
    let mut found = output.lines().filter_map(|line| line.split_once(text));
    let (Some((_, rest)), None) = (found.next(), found.next()) else { panic!("{text}: {output}") };
    rest
}

/// Sells a name to the wallet from the question to the final sale. Gives the measured value of each step.
fn sale(shop: &TestShop, wallet: &Buyer, name: &str, currency: &str, amount: u64) -> String {
    let start = shop.stack.height();
    let free = shop.names().says(name.as_bytes());
    assert_eq!(free, Says::Free);
    let term = UNIT.to_string();
    let price = wallet.ok(&["price", name, "--pay-first", "--term", &term, "--currency", currency]);
    let price = price.trim_end();
    let unit = if currency == BITCOIN { "sat" } else { "units" };
    assert!(price.starts_with(&format!("price: {amount} {unit}")), "{price}");

    // the node says no to a transaction that it has already
    let answer = Arc::<Mutex<Option<Value>>>::default();
    let kept = answer.clone();
    shop.node.change(move |method, _, answer| {
        if method == "testmempoolaccept" {
            kept.lock().expect("the answer").get_or_insert_with(|| answer.clone().unwrap_or_default());
        }
        answer.into()
    });
    let output = trade(wallet, "buy", name, currency);
    shop.node.honest();
    let token = said(&output, "made the token ").split_once(' ').expect("an ID").0;
    let offer = said(&output, "the registrar offers the name ");
    assert!(offer.contains(&format!(" for {amount} {unit}")), "{offer}");
    let yes = said(&output, "the registrar accepted the payment ");
    let payment: Txid = yes.parse().expect("an ID");
    let before = answer.lock().expect("the answer").take().expect("a question to the node");
    let found = (&before[0]["txid"], &before[0]["allowed"]);
    let fact = format!("the node of the registrar does not have {payment} when the registrar checks it");
    equal("REQ-71", "nothing-sent-before-the-yes", found, (&json!(yes), &json!(true)), fact);
    let is_sent = shop.stack.mempool().contains(&payment);
    holds("REQ-71", "payment-sent-after-the-yes", is_sent, format!("{payment} waits in the mempool behind the yes"));
    shop.mine(CONFIRMATIONS);
    wallet.advance();
    let append = shop.waiting();
    assert_eq!((append.len(), wallet.name(name)), (1, String::new()), "the append has no block");
    shop.mine(DEPTH - 1);
    wallet.advance();
    assert_eq!(wallet.name(name), "", "one block is too few");
    shop.mine(1);
    wallet.advance();
    let works = wallet.name(name);
    let (end, of_token) = (shop.end_of(name).expect("the log has the name"), format!(", token {token}"));
    assert!(works.starts_with(&format!("{name}: until height {end}, working")) && works.contains(&of_token), "{works}");

    // the next append makes the sale final
    let grace = shop.names().rules.grace.first.to_string();
    let term = shop.names().rules.term.first.to_string();
    let terms = shop.home().join("terms.txt");
    let terms = terms.to_str().expect("a path in UTF-8");
    shop.order_line(&["settings", "--term", &term, "--grace", &grace, "--terms", terms]);
    shop.mine(1 + DEPTH);
    wallet.advance();
    let is_final = wallet.name(name);
    assert!(
        is_final.starts_with(&format!("{name}: until height {end}, final")) && is_final.contains(&of_token),
        "{is_final}"
    );
    assert_eq!(shop.sales_of(name).len(), 1);
    let [works, is_final] = [works, is_final].map(|line| line.split_once(", ").expect("a stage").1.to_owned());
    format!(
        "{name} is {free} at block {start}; {price}; token {token}; offer {offer}; yes to the payment {payment}; append \
         {}; until height {end}, {works}; then {is_final}",
        append[0]
    )
}

fn renewal(shop: &TestShop, wallet: &Buyer) {
    let end = shop.end_of("bob").expect("a name");
    trade(wallet, "renew", "bob", BITCOIN);
    shop.mine(CONFIRMATIONS + DEPTH);
    wallet.advance();
    let line = wallet.name("bob");
    println!("the renewal of bob goes from {end} to {:?}: {line}", shop.end_of("bob"));
    assert_eq!(shop.end_of("bob"), Some(end + UNIT));
    assert!(line.starts_with(&format!("bob: until height {}", end + UNIT)), "{line}");
}

/// The payment gets its block behind the last payment block, and the wallet takes the refund.
fn refund(shop: &TestShop, wallet: &Buyer, currency: &str) {
    let before = wallet.units(&shop.asset).0;
    let late = shop.pay(wallet, "buy", "carol", currency);
    (0..=PAY_BLOCKS).for_each(|_| assert!(shop.block(&[]) > 0));
    wallet.advance();
    shop.block(&[&late]);
    shop.mine(CONFIRMATIONS - 1);
    wallet.advance();
    shop.mine(CONFIRMATIONS);
    wallet.advance();
    let after = wallet.units(&shop.asset).0;
    println!("carol was paid too late: the wallet has {before} units before it and {after} behind the refund");
    assert_eq!((after, shop.sales_of("carol").len()), (before, 0));
}

/// The node of the registrar is cut off when the registrar sends the payment to it.
fn wallet_alone(shop: &mut TestShop, wallet: &Buyer) {
    shop.use_node(1);
    shop.settle();
    shop.stack.leave_second();
    // the node without a connection does not have the new coin of the token
    let output = trade(wallet, "buy", "dora", BITCOIN);
    assert!(output.contains("does not sell the name now: first-coin"), "{output}");
    shop.stack.join_second();
    shop.mine(1);
    shop.stack.leave_second();
    let there = shop.pay(wallet, "buy", "dora", BITCOIN).compute_txid();
    let registrar = shop.stack.second().mempool();
    shop.stack.join_second();
    shop.mine(CONFIRMATIONS + 1);
    let found = (registrar.contains(&there), shop.sales_of("dora").len());
    let text = format!("{there} is in the network while the node of the registrar has no connection");
    equal("REQ-82", "sent-by-the-wallet-alone", found, (true, 1), text);
}
