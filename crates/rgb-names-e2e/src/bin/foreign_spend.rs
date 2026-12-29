//! Somebody has the keys of the registrar and spends the coins of its log while a paid sale waits.
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::{Amount, Txid};
use rgb_names::audit_log::{Leaf, writer};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::servers::script;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, UNIT, old_coin};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_testkit::{entry, sale};
use serde_json::json;

/// The fee of the first foreign transaction, and of the one that takes its place.
const FEE: Amount = Amount::from_sat(1_000);
const HIGHER_FEE: Amount = Amount::from_sat(10_000);
const DEPTH: u32 = 2;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000], &[60]);
    let own = own_sale(&shop, &mut buyer);
    let name = "waiting";
    let order = buyer.order_with(name, UNIT, true, &old_coin(&shop.stack));
    let paying = buyer.pay(&shop.offer(&order).expect("an offer"));
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));

    let log = shop.log();
    let (coin, link) = (log.append_coin().expect("a log coin"), log.link_coin().expect("the link coin"));
    let value = shop.output(coin).value;
    let entries = [entry(&[sale("stranger", 1, shop.stack.height() as u32 + UNIT)])];
    let mut foreign =
        writer::append(&log, &entries, &[], value - FEE, shop.stack.height() as u32).expect("an append").tx;
    shop.sign(&mut foreign, Leaf::Daily);
    shop.stack.send(&foreign);
    // the registrar looks at its log at each block
    shop.stack.block(&[]);
    let said = alarm(&shop, foreign.compute_txid());
    let text = format!("the registrar says: {}", said.clone().unwrap_or_default());
    holds("REQ-92", "foreign-append-raises-an-alarm", said.is_some(), text);
    assert_eq!(shop.price("another", UNIT, false), Err("stopped".into()));

    // a payment to another address takes the place of the append
    let elsewhere = script(&buyer.rgb.address().expect("an address"));
    let payment = shop.spend(coin, &elsewhere, HIGHER_FEE, Leaf::Daily);
    shop.stack.send(&payment);
    shop.mine(CONFIRMATIONS);
    let said = alarm(&shop, payment.compute_txid());
    let text = format!("the registrar says: {}", said.clone().unwrap_or_default());
    holds("REQ-92", "wrong-payment-raises-an-alarm", said.is_some(), text);
    let written: Vec<Txid> = shop.journal().iter().map(|built| built.id()).collect();
    let confirmations = shop.stack.confirmations(&paying.txid());
    let refund = |shop: &TestShop| shop.hand_in(&paying).expect("an answer")["refund"].clone();
    let text = format!("a paid sale has {confirmations} confirmations, and the journal holds only {written:?}");
    let found = (written, refund(&shop).is_null());
    equal("REQ-92", "nothing-written-after-an-alarm", found, (vec![own], true), text);

    // without the link coin nobody can go on with the log
    let end = shop.spend(link, &elsewhere, FEE, Leaf::Link);
    shop.stack.send(&end);
    shop.mine(DEPTH);
    shop.settle();
    let refund = refund(&shop);
    let file = BASE64_STANDARD.decode(refund["consignment"].as_str().expect("a transfer file")).expect("Base64");
    let before = buyer.units();
    buyer.take_refund(&paying.offer.offer().refund, &file);
    shop.mine(1);
    let units = buyer.units() - before;
    let text = format!("{units} units come back with {}", refund["txid"]);
    let found = (units, shop.sales_of(name).len());
    equal("REQ-83", "paid-sale-of-an-ended-log-returned", found, (paying.offer.offer().amount, 0), text);
}

/// An ordinary sale raises no alarm. Gives its append.
fn own_sale(shop: &TestShop, buyer: &mut TestBuyer) -> Txid {
    let order = buyer.order_with("own", UNIT, false, &old_coin(&shop.stack));
    let paying = buyer.pay(&shop.offer(&order).expect("an offer"));
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    shop.mine(CONFIRMATIONS + 1);
    let own = shop.log().appends().last().expect("an append").tx;
    let is_quiet = !shop.service.as_ref().expect("the service runs").says("ALARM");
    let text = format!("{own} has a block, and the registrar says nothing about an alarm");
    holds("REQ-92", "own-append-raises-none", is_quiet && shop.stack.confirmations(&own) == 1, text);
    own
}

/// The alarm that names this transaction.
fn alarm(shop: &TestShop, tx: Txid) -> Option<String> {
    shop.settle();
    let lines = shop.service.as_ref().expect("the service runs").lines();
    lines.into_iter().find(|line| line.contains("ALARM") && line.contains(&tx.to_string()))
}
