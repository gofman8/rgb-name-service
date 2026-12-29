//! The payments that the registrar sends back, and those that it does not.
use bitcoin::{ScriptBuf, Txid};
use rgb_names::offer::SignedOffer;
use rgb_names::token::Sale;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::servers::script;
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_buyer::{FEE_RATE, Paying};
use rgb_names_e2e::test_shop::{APPEND_BLOCKS, CONFIRMATIONS, PAY_BLOCKS, UNIT, new_coin, old_coin, spend};
use rgb_names_e2e::{TestBuyer, TestShop};
use serde_json::{Value, json};

/// The term of the sale whose append begins and waits for a signer.
const LONG: u32 = 5 * UNIT;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 4], &[60, 60, 60, 60, 60, 120]);
    let mut other = TestBuyer::new(&mut shop, &[60_000], &[]);
    returned(&shop, &mut buyer, &mut other);
    passed(&mut shop, &mut buyer);
    begun(&mut shop, &mut buyer);
}

fn yes() -> Result<Value, String> {
    Ok(json!({ "yes": true }))
}

fn offer(shop: &TestShop, buyer: &mut TestBuyer, name: &str, is_asset: bool, first: &Sale) -> SignedOffer {
    let order = buyer.order_with(name, UNIT, is_asset, first);
    shop.offer(&order).expect("an offer")
}

/// The transaction of the refund in the answer about a payment.
fn refund(shop: &TestShop, paying: &Paying) -> Option<Txid> {
    let answer = shop.ask_as("192.0.2.1", "payment", &paying.question()).1;
    answer["refund"]["txid"].as_str().map(|id| id.parse().expect("an ID"))
}

/// The satoshis of a transaction for a script, and its fee.
fn pays(shop: &TestShop, tx: Txid, to: &ScriptBuf) -> (u64, u64) {
    let tx = shop.stack.transaction(&tx);
    let spent = tx.input.iter().map(|input| {
        let coin = input.previous_output;
        shop.stack.transaction(&coin.txid).output[coin.vout as usize].value.to_sat()
    });
    let fee = spent.sum::<u64>() - tx.output.iter().map(|output| output.value.to_sat()).sum::<u64>();
    let own = tx.output.iter().filter(|output| output.script_pubkey == *to);
    (own.map(|output| output.value.to_sat()).sum(), fee)
}

fn returned(shop: &TestShop, buyer: &mut TestBuyer, other: &mut TestBuyer) {
    let coin = old_coin(&shop.stack);
    let [late, no] = ["late", "no"].map(|name| offer(shop, buyer, name, true, &coin));
    let late_bitcoin = offer(shop, buyer, "bitcoin", false, &coin);
    let replaced = offer(shop, other, "replaced", false, &coin);
    let burnt = offer(shop, buyer, "burnt", true, &coin);
    let waiting = new_coin(&shop.stack);
    // the end of a short term comes before the last append block of the settings
    let order = buyer.order_with("bare", 2 * UNIT, true, &Sale { first_coin: waiting, ..coin });
    let bare = shop.offer(&order).expect("an offer");
    let start = shop.stack.height() as u32;
    let [late, burnt, bare] = [late, burnt, bare].map(|offer| {
        let paying = buyer.pay(&offer);
        assert_eq!(shop.hand_in(&paying), yes());
        paying
    });
    // the registrar says no, and the payment gets into the chain
    let less = no.offer().amount - 1;
    let after_no = buyer.pay_to(&no, &no.offer().pay_to.clone(), less, FEE_RATE);
    assert_eq!(shop.hand_in(&after_no), Err("amount".into()));
    let late_bitcoin = buyer.pay(&late_bitcoin);
    let paying = other.pay(&replaced);
    let instead = other.instead_of(&paying);
    let replaced = paying;
    assert_eq!(shop.hand_in(&replaced), yes());

    let spent = spend(&shop.stack, coin.first_coin);
    let first = shop.block(&[&after_no.transaction, &burnt.transaction, &bare.transaction, &spent]);
    (2..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > first));
    let early = [&after_no, &burnt].map(|paying| refund(shop, paying));
    shop.block(&[]);
    let at_three = [&after_no, &burnt].map(|paying| refund(shop, paying));
    let text = format!("no refund at {} confirmations, and {at_three:?} at {CONFIRMATIONS}", CONFIRMATIONS - 1);
    let found = (early, at_three.map(|refund| refund.is_some()));
    equal("REQ-83", "no-refund-before-the-confirmations", found, ([None, None], [true, true]), text);
    let units = buyer.units_back(shop, &after_no);
    let text = format!("{units} units come back, all that the refused payment had");
    equal("REQ-83", "payment-after-a-no-returned", units, less, text);
    let (units, sales) = (buyer.units_back(shop, &burnt), shop.sales_of("burnt").len());
    let text = format!("{units} units come back, and the log has {sales} sale of the name");
    equal("REQ-83", "spent-first-coin-returned", (units, sales), (burnt.offer.offer().amount, 0), text);

    // the last payment block passes, and then these payments get a block
    while shop.stack.height() as u32 <= start + PAY_BLOCKS {
        shop.block(&[]);
    }
    assert_eq!(shop.hand_in(&late_bitcoin), Err("late".into()));
    let elsewhere = buyer.rgb.address().expect("an address");
    let mut question = late_bitcoin.question();
    question["refund"] = elsewhere.clone().into();
    let unknown_field = shop.ask("payment", &question);
    let at = shop.block(&[&late.transaction, &late_bitcoin.transaction, &instead]);
    (1..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > at));
    let back = refund(shop, &late_bitcoin).expect("a refund");
    let paid_back = pays(shop, back, &script(&late_bitcoin.offer.offer().refund));
    let amount = late_bitcoin.offer.offer().amount;
    let text = format!("{} sat of {amount} sat come back with a fee of {} sat", paid_back.0, paid_back.1);
    let is_whole = paid_back.0 + paid_back.1 == amount && paid_back.1 > 0;
    holds("REQ-83", "late-bitcoin-payment-returned", is_whole, text);
    let to_another = pays(shop, back, &script(&elsewhere)).0;
    let text = format!("a question with another address gives {unknown_field:?}, and {back} pays it {to_another} sat");
    let found = (unknown_field, to_another);
    equal("REQ-83", "other-refund-address-not-used", found, (Err("400".into()), 0), text);
    let units = buyer.units_back(shop, &late);
    let text = format!("{units} units come back, {} blocks behind the last payment block", at - start - PAY_BLOCKS);
    let found = (units, shop.sales_of("late").len());
    equal("REQ-83", "late-asset-payment-returned", found, (late.offer.offer().amount, 0), text);

    // the first coin of this one waits for its block until the end
    let before = refund(shop, &bare);
    let last = bare.offer.offer().append_until;
    assert_eq!(last, start + APPEND_BLOCKS);
    while (shop.stack.height() as u32) < last {
        shop.block(&[]);
    }
    let after = refund(shop, &bare);
    let units = buyer.units_back(shop, &bare);
    let found = (before, after.is_some(), units, shop.sales_of("bare").len());
    let text = format!("{units} units come back at the last append block {last}");
    let expected = (None, true, bare.offer.offer().amount, 0);
    equal("REQ-83", "first-coin-without-a-block-returned", found, expected, text);
    let found = (refund(shop, &replaced), shop.sales_of("replaced").len());
    let text = format!("{} spent the coin of the payment, and nothing goes back", instead.compute_txid());
    equal("REQ-83", "replaced-late-payment-gives-no-refund", found, (None, 0), text);
}

/// The offer that the registrar gives for the same order again.
fn again(shop: &TestShop, order: &Value) -> Result<String, String> {
    shop.offer(order).map(|signed| signed.write())
}

/// The program does not run from the payment until the last append block.
fn passed(shop: &mut TestShop, buyer: &mut TestBuyer) {
    shop.mine(1);
    let coin = old_coin(&shop.stack);
    let order = buyer.order_with("passed", UNIT, true, &coin);
    let offer = shop.offer(&order).expect("an offer");
    let paying = buyer.pay(&offer);
    assert_eq!(shop.hand_in(&paying), yes());
    shop.restart(|shop| shop.stack.mine(APPEND_BLOCKS.into()));
    shop.settle();
    let tip = shop.stack.height();
    let back = refund(shop, &paying).expect("a refund");
    let text =
        format!("one offer until the refund {back} has a block, also at block {tip} behind the last payment block");
    equal("REQ-66", "same-order-same-offer", again(shop, &order), Ok(offer.write()), text);
    let units = buyer.units_back(shop, &paying);
    let text = format!("{units} units come back behind the last append block {}", paying.offer.offer().append_until);
    let found = (units, shop.sales_of("passed").len());
    equal("REQ-83", "last-append-block-passed-returned", found, (paying.offer.offer().amount, 0), text);
    let new = shop.offer(&order).expect("an offer");
    let (tip, blocks, until) = (shop.stack.height() as u32, shop.stack.confirmations(&back), new.offer().pay_until);
    let text = format!("the refund {back} has {blocks} block, and the same order gets an offer until block {until}");
    let is_new = until == tip + PAY_BLOCKS && new.offer().pay_to != offer.offer().pay_to;
    holds("REQ-66", "same-order-after-the-last-payment-block-new-offer", is_new && blocks > 0, text);
}

/// A signer is silent from the confirmations until the last append block.
fn begun(shop: &mut TestShop, buyer: &mut TestBuyer) {
    // the units of the last refund are too young for a payment
    shop.mine(CONFIRMATIONS);
    let coin = old_coin(&shop.stack);
    let order = buyer.order_with("begun", LONG, true, &coin);
    let offer = shop.offer(&order).expect("an offer");
    let paying = buyer.pay(&offer);
    assert_eq!(shop.hand_in(&paying), yes());
    shop.signers[1] = None;
    shop.mine(APPEND_BLOCKS + 1);
    let behind = shop.stack.height() as u32 - offer.offer().pay_until;
    let text = format!("an accepted payment keeps its offer {behind} blocks behind the last payment block");
    equal("REQ-66", "same-order-same-offer", again(shop, &order), Ok(offer.write()), text);
    let before = (refund(shop, &paying), shop.sales_of("begun").len());
    shop.start_signer(1);
    wait("the append of the sale", || !shop.stack.mempool().is_empty());
    shop.mine(CONFIRMATIONS);
    let after = (refund(shop, &paying), shop.sales_of("begun").len());
    let text = format!(
        "the append comes {} blocks behind the last append block, and nothing goes back",
        shop.stack.height() as u32 - CONFIRMATIONS - paying.offer.offer().append_until,
    );
    equal("REQ-83", "begun-append-not-returned", (before, after), ((None, 0), (None, 1)), text);
    assert_eq!(again(shop, &order), Err("taken".into()), "the offer has ended with the block of its append");
}
