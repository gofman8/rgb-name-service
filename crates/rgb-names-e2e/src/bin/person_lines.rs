//! What a person does in a log that sells: a signer with a node behind, more money for the log coin, a new offer key and
//! new settings.
use std::fs;

use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, Txid};
use rgb_names::offer::SignedOffer;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_buyer::Paying;
use rgb_names_e2e::test_registrar::{paid, test_keys};
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, UNIT, old_coin};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_testkit::{OFFER_KEY, public_key};
use rgb_names_verify::logs::Says;
use serde_json::json;

/// What a signer says about an append.
const SIGNED: &str = "signed 1 inputs";
const NEW_KEY: u8 = OFFER_KEY + 1;
/// The maximum term and the grace period of the new settings.
const TERM: u32 = 2 * UNIT;
const GRACE: u32 = 5;
/// The grace period of the root.
const FIRST_GRACE: u32 = 8;
const REFILL: Amount = Amount::from_sat(60_000);
const UNNAMED: Amount = Amount::from_sat(50_000);
/// With this payment the log coin would hold more than the link coin.
const TOO_MUCH: Amount = Amount::from_sat(1_500_000);

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 8], &[60]);
    node_behind(&shop, &mut buyer);
    refill(&shop, &mut buyer);
    new_key(&mut shop, &mut buyer);
    new_settings(&shop, &mut buyer);
}

fn offer(shop: &TestShop, buyer: &mut TestBuyer, name: &str, term: u32, is_asset: bool) -> SignedOffer {
    let order = buyer.order_with(name, term, is_asset, &old_coin(&shop.stack));
    shop.offer(&order).expect("an offer")
}

fn sell(shop: &TestShop, buyer: &mut TestBuyer, name: &str, term: u32, is_asset: bool) -> Paying {
    let offer = offer(shop, buyer, name, term, is_asset);
    let paying = buyer.pay(&offer);
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    paying
}

/// Sells a name whose payment has the confirmations, and gives its append, which waits for a block. The other
/// transactions of the mempool wait too.
fn append(shop: &TestShop, buyer: &mut TestBuyer, name: &str) -> Transaction {
    let paying = sell(shop, buyer, name, UNIT, false);
    shop.block(&[&paying.transaction]);
    (1..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));
    let waiting = shop.waiting();
    assert_eq!(waiting.len(), 1, "one append waits");
    shop.stack.transaction(&waiting[0])
}

fn node_behind(shop: &TestShop, buyer: &mut TestBuyer) {
    let paying = sell(shop, buyer, "nodes", UNIT, false);
    shop.mine(CONFIRMATIONS - 1);
    shop.stack.leave_second();
    shop.stack.mine(1);
    let service = shop.service.as_ref().expect("the service runs");
    let mut said = None;
    wait("the second signer says later", || {
        said = service.lines().into_iter().find(|line| line.contains("signs later"));
        said.is_some()
    });
    let signer = shop.signers[1].as_ref().expect("the signer runs");
    let early = (shop.waiting(), signer.says(SIGNED));
    let heights = [shop.stack.height(), shop.stack.second().height()];
    let text = format!("the nodes have the blocks {heights:?}, and the registrar says: {}", said.unwrap_or_default());
    equal("REQ-91", "node-behind-says-later", (early, heights[0]), ((vec![], false), heights[1] + 1), text);
    shop.stack.join_second();
    wait("the append", || !shop.waiting().is_empty());
    let append = shop.waiting()[0];
    let text = format!("{append} is in the network without another block than {}", shop.stack.height());
    holds("REQ-91", "goes-on-when-the-node-has-the-block", shop.stack.height() == heights[0], text);
    let urls = [shop.stack.core_url(), shop.stack.second().core_url()];
    let both = shop.signers.iter().flatten().filter(|signer| signer.says(SIGNED)).count();
    let text = format!("{both} signers signed {append}, one with the node at {} and one at {}", urls[0], urls[1]);
    holds("REQ-91", "second-node-signs", both == 2 && urls[0] != urls[1], text);
    shop.mine(1);
    assert!(shop.hand_in(&paying).expect("an answer")["append"]["txid"].is_string());
}

fn refill(shop: &TestShop, buyer: &mut TestBuyer) {
    let address: ScriptBuf = test_keys(0).public().log_address();
    let pay = |value: Amount| paid(&shop.stack, &address, value).0;
    let refill = |coin: OutPoint| shop.run("refill", &["--coin", &coin.to_string()]).map(|_| ());
    let (unnamed, large, named) = (pay(UNNAMED), pay(TOO_MUCH), pay(REFILL));
    let too_much = refill(large);
    assert_eq!(refill(named), Ok(()));
    refused("REQ-93", "refill-above-the-link-coin-refused", too_much, "and the link coin holds only");

    let first = append(shop, buyer, "refill0");
    let is_alone = first.input.len() == 1 && shop.stack.confirmations(&named.txid) == 0;
    let text = format!("{} spends only the log coin while the named payment has no block", first.compute_txid());
    holds("REQ-93", "unconfirmed-payment-waits", is_alone, text);
    shop.mine(1);
    let second = append(shop, buyer, "refill1");
    let spent: Vec<_> = second.input.iter().map(|input| input.previous_output).collect();
    let values = [&first, &second].map(|tx| tx.output[1].value);
    let text =
        format!("{} spends it, and the log coin goes from {} to {}", second.compute_txid(), values[0], values[1]);
    let found = (spent, values[1] > values[0]);
    let expected = (vec![OutPoint::new(first.compute_txid(), 1), named], true);
    equal("REQ-93", "named-payment-in-the-next-append", found, expected, text);
    shop.mine(1);
    let left = [unnamed, large].map(|coin| shop.stack.is_unspent(&coin));
    let blocks = shop.stack.confirmations(&unnamed.txid);
    let text = format!("nothing spends the payment without a name, which has {blocks} confirmations");
    equal("REQ-93", "unnamed-payment-left-alone", left, [true; 2], text);
}

/// The line of a person gets into the log with the next blocks.
fn order_line(shop: &TestShop, words: &[&str]) -> Txid {
    shop.order_line(words);
    shop.block(&[]);
    let waiting = shop.waiting();
    assert_eq!(waiting.len(), 1, "one append waits");
    waiting[0]
}

fn new_key(shop: &mut TestShop, buyer: &mut TestBuyer) {
    let old = offer(shop, buyer, "old", UNIT, false);
    assert_eq!(old.verify(&shop.names().key), Ok(()));
    order_line(shop, &["key", &public_key(NEW_KEY).to_string()]);
    shop.mine(1);
    // the program does not sign with a key that the log does not name
    let order = buyer.order_with("new", UNIT, false, &old_coin(&shop.stack));
    assert_eq!(shop.offer(&order).err(), Some("503".into()));
    shop.write_secret("offer.key", &format!("{NEW_KEY:02x}").repeat(32));
    shop.restart(|_| {});
    shop.settle();
    // the wallet program checks the offer with the key of the log
    let wallet = shop.wallet("holder", &[]);
    shop.mine(1);
    shop.sell(&wallet, "buy", "new", BITCOIN);
    let deals = shop.deals("new");
    let [bought] = &deals[..] else { panic!("one offer and not {}", deals.len()) };
    let key = shop.names().key;
    let text = format!(
        "the wallet bought {}, and an offer of the old key gives: {:?}",
        wallet.name("new").trim_end(),
        old.verify(&key),
    );
    let found = (key, bought.signed.verify(&key).is_ok(), old.verify(&key).is_ok());
    equal("REQ-94", "new-offer-key-counts-for-buyers", found, (public_key(NEW_KEY).serialize(), true, false), text);
}

fn new_settings(shop: &TestShop, buyer: &mut TestBuyer) {
    let before = shop.price("terms", TERM + UNIT, false).map(|_| ());
    // both are paid before the new settings, and their appends come behind them
    let cut = sell(shop, buyer, "cut", TERM + UNIT, true);
    let short = sell(shop, buyer, "short", UNIT, false);
    shop.block(&[&cut.transaction, &short.transaction]);
    let terms = shop.home().join("terms.txt");
    let terms = terms.to_str().expect("a path");
    let (term, grace) = (TERM.to_string(), GRACE.to_string());
    let settings = ["settings", "--term", &term, "--grace", &grace, "--terms", terms];
    order_line(shop, &settings);
    shop.mine(1 + DEPTH);
    let sales = ["cut", "short"].map(|name| shop.sales_of(name).len());
    let (units, offer) = (buyer.units_back(shop, &cut), cut.offer.offer());
    let text = format!("{units} of {} units come back for the sale until {}", offer.amount, offer.end);
    equal("REQ-94", "paid-sale-that-new-terms-cut-returned", (units, sales[0]), (offer.amount, 0), text);
    let end = shop.end_of("short");
    let text = format!("the sale paid in the same block stands in the log until {end:?}");
    equal("REQ-94", "next-sale-goes-on-behind-it", (sales[1], end), (1, Some(short.offer.offer().end)), text);

    let after = [TERM + UNIT, TERM].map(|term| shop.price("terms", term, false).map(|_| ()));
    let later = sell(shop, buyer, "terms", TERM, false);
    shop.mine(CONFIRMATIONS + DEPTH);
    let names = shop.names();
    let Says::Held(held) = names.says(b"terms") else { panic!("a sold name") };
    let grace = held.last - u64::from(held.end);
    let text = format!("{} blocks were good before and give {:?}; the grace period is {grace}", TERM + UNIT, after[0]);
    let found = (before, after, held.end, grace);
    let expected = (Ok(()), [Err("term-maximum".into()), Ok(())], later.offer.offer().end, u64::from(GRACE));
    assert_ne!(GRACE, FIRST_GRACE);
    equal("REQ-94", "new-terms-count-for-later-sales", found, expected, text);

    let other = shop.path("other.txt");
    fs::write(&other, "Other terms.\n").expect("a file");
    let text_of = |path: &str| shop.run("terms", &["--text", path]);
    let other = text_of(other.to_str().expect("a path"));
    let own = text_of(terms);
    let text = format!("the text of the settings line: {own:?}; another one: {other:?}");
    let found = (own.is_ok(), other.is_err_and(|e| e.contains("the log has the hash")));
    equal("REQ-94", "terms-text-matches-its-hash", found, (true, true), text);

    shop.mine(3);
    let early = shop.names().is_final(b"terms");
    order_line(shop, &settings);
    shop.mine(DEPTH);
    let late = shop.names().is_final(b"terms");
    let text = format!("the last sale is final: {early} before the same settings again and {late} behind them");
    equal("REQ-94", "unchanged-settings-make-a-sale-final", (early, late), (false, true), text);
}
