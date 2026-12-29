//! A thief has the daily keys and spends the log coin. Two offline keys end the log with a link to the next one, and the
//! registrar goes on there.
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, OutPoint, Txid};
use rgb_names::audit_log::{Leaf, writer};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::test_buyer::Paying;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, UNIT, old_coin};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_testkit::{entry, sale};
use serde_json::{Value, json};

/// The fee of each transaction of the thief.
const FEE: Amount = Amount::from_sat(10_000);
/// A term with time for a link.
const TERM: u32 = 3 * UNIT;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 5], &[]);
    let next = shop.next_log(1);
    let kept = sell(&shop, &mut buyer, "kept");
    shop.mine(CONFIRMATIONS + 1);
    let before = shop.log();
    let paid = ["one", "two"].map(|name| sell(&shop, &mut buyer, name));
    shop.mine(CONFIRMATIONS);
    let dropped = shop.waiting();
    let first = before.appends()[0].tx;
    let own = [&[first], &dropped[..]].concat();
    assert_eq!((dropped.len(), shop.published_ids(0), shop.published_ids(1)), (2, own.clone(), own));

    // the thief makes an append and a payment to the log address behind it
    let coin = before.append_coin().expect("a log coin");
    let height = shop.stack.height() as u32;
    let entries = [entry(&[sale("stranger", 1, height + UNIT)])];
    let value = shop.output(coin).value - FEE;
    let mut foreign = writer::append(&before, &entries, &[], value, height).expect("an append").tx;
    shop.sign(&mut foreign, Leaf::Daily);
    shop.stack.send(&foreign);
    let behind = OutPoint::new(foreign.compute_txid(), 1);
    let second = shop.spend(behind, before.address(), FEE, Leaf::Daily);
    shop.stack.send(&second);
    shop.stack.block(&[]);
    shop.settle();
    let service = shop.service.as_ref().expect("the service runs");
    assert!(service.says("ALARM"), "a foreign append waits");
    assert_eq!(shop.price("another", UNIT, false), Err("stopped".into()));

    let link = shop.link();
    let there = shop.stack.mempool();
    let is_replaced = there.contains(&link) && !there.contains(&foreign.compute_txid());
    let is_replaced = is_replaced && !there.contains(&second.compute_txid());
    let text = format!("{link} takes the place of {} and {}", foreign.compute_txid(), second.compute_txid());
    holds("REQ-100", "link-replaces-two-waiting-appends", is_replaced, text);
    // both nameservers had two waiting appends in the place of the link, and none of them had the next log
    for n in [0, 1] {
        assert_eq!(shop.published_ids(n), [first, link], "the first log at the nameserver {n}");
        assert_eq!(shop.published(n).chain(), [shop.root, next], "the logs at the nameserver {n}");
    }

    shop.use_signers_of(1);
    shop.mine(1);
    let found = (shop.stack.confirmations(&link), shop.log().appends().len(), shop.stack.confirmations(&first) > 0);
    let text = format!("the link {link} has a block, and the first log keeps the append {first}");
    equal("REQ-97", "link-while-a-foreign-append-waits", found, (1, 1, true), text);

    let again = shop.waiting();
    let answers = paid.each_ref().map(|paying| append_of(&shop, paying));
    let text = format!("{dropped:?} are gone, and {again:?} have the lines in the next log");
    let is_new = again.iter().all(|append| !dropped.contains(append));
    let sold = ["one", "two"].map(|name| shop.sales_in(next, name).len());
    let (found, there) = ((sold, is_new, &answers[..]), again.iter().copied().map(Some).collect::<Vec<_>>());
    equal("REQ-97", "dropped-line-written-again", found, ([1, 1], true, &there[..]), text);

    let money = OutPoint::new(link, 1);
    let spends = shop.stack.transaction(&again[0]).input.iter().any(|input| input.previous_output == money);
    let text = format!("{} spends {} sat of the link", again[0], shop.output(money).value.to_sat());
    holds("REQ-97", "money-of-the-old-log-used-in-the-next", spends, text);

    shop.mine(DEPTH);
    let end = shop.end_of("kept").expect("a sold name");
    let renewal = buyer.renewal("kept", UNIT, false, &kept.offer.offer().token.to_lower_hex_string());
    hand_in(&shop, &mut buyer, &renewal);
    sell(&shop, &mut buyer, "later");
    shop.mine(CONFIRMATIONS + DEPTH);
    let ends = ["one", "two", "later"].map(|name| shop.end_of(name).is_some());
    let renewed = shop.end_of("kept");
    let appends = shop.log_with(next).appends().len();
    let text = format!("the next log has {appends} appends, and the name of the first log ends at {renewed:?}");
    let found = (ends, renewed, appends, shop.sales_in(next, "later").len());
    equal("REQ-97", "sales-go-on-in-the-next-log", found, ([true; 3], Some(end + UNIT), 4, 1), text);
}

/// The registrar accepts a payment in bitcoin for the name.
fn sell(shop: &TestShop, buyer: &mut TestBuyer, name: &str) -> Paying {
    let order = buyer.order_with(name, TERM, false, &old_coin(&shop.stack));
    hand_in(shop, buyer, &order)
}

fn hand_in(shop: &TestShop, buyer: &mut TestBuyer, order: &Value) -> Paying {
    let paying = buyer.pay(&shop.offer(order).expect("an offer"));
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    paying
}

/// The append in the answer for a buyer.
fn append_of(shop: &TestShop, paying: &Paying) -> Option<Txid> {
    let answer = shop.hand_in(paying).expect("an answer");
    answer["append"]["txid"].as_str().map(|id| id.parse().expect("an ID"))
}
