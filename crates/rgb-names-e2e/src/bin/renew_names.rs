//! Renewals of a sold name.
use bitcoin::hex::DisplayHex;
use rgb_names::offer::SignedOffer;
use rgb_names_check::{equal, refused};
use rgb_names_e2e::test_buyer::Paying;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, UNIT, old_coin};
use rgb_names_e2e::{TestBuyer, TestShop};
use serde_json::{Value, json};

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 5], &[60; 4]);
    let yes = || Ok(json!({ "yes": true }));
    let order = buyer.order_with("alice", UNIT, true, &old_coin(&shop.stack));
    let sold = shop.offer(&order).expect("an offer");
    let token = sold.offer().token.to_lower_hex_string();
    assert_eq!(shop.hand_in(&buyer.pay(&sold)), yes());
    shop.mine(CONFIRMATIONS + DEPTH);
    let end = shop.end_of("alice").expect("a sold name");
    assert_eq!(end, sold.offer().end);

    // three offers for a term behind the same end
    let renewal = |shop: &TestShop, buyer: &mut TestBuyer, is_asset: bool| -> (Value, SignedOffer) {
        let order = buyer.renewal("alice", UNIT, is_asset, &token);
        let offer = shop.offer(&order).expect("an offer");
        (order, offer)
    };
    let (order, first) = renewal(&shop, &mut buyer, true);
    let [second, third] = [false, true].map(|is_asset| renewal(&shop, &mut buyer, is_asset).1);
    let ends = [&first, &second, &third].map(|offer| offer.offer().end);
    assert_eq!(ends, [end + UNIT; 3]);
    let [paid, at_once, later] = [&first, &second, &third].map(|offer| buyer.pay(offer));
    let answer = |shop: &TestShop, paying: &Paying| shop.hand_in(paying).map(|_| ());
    assert_eq!(shop.hand_in(&paid), yes());
    refused("REQ-80", "one-paid-renewal-at-a-time", answer(&shop, &at_once), "taken");
    shop.mine(CONFIRMATIONS + DEPTH);
    let one = shop.end_of("alice").expect("a sold name");
    refused("REQ-80", "second-offer-with-the-same-end-gets-a-no", answer(&shop, &later), "line");

    let (_, next) = renewal(&shop, &mut buyer, false);
    let text = format!("the name ends at {one}, and the next offer ends at {}", next.offer().end);
    equal("REQ-80", "next-offer-starts-at-the-new-end", (one, next.offer().end), (end + UNIT, one + UNIT), text);
    let again = shop.offer(&order).expect("an offer");
    let found = (again.offer().digest() != first.offer().digest(), again.offer().end);
    let text = format!("the same order gives an offer until {} and then one until {}", ends[0], found.1);
    equal("REQ-80", "second-renewal-with-the-same-order-new-offer", found, (true, one + UNIT), text);
    assert_eq!(shop.hand_in(&buyer.pay(&next)), yes());
    shop.mine(CONFIRMATIONS + DEPTH);
    let two = shop.end_of("alice").expect("a sold name");
    let text = format!("the ends are {end}, {one} and {two}");
    equal("REQ-80", "each-paid-renewal-lengthens-the-term", [one, two], [end + UNIT, end + 2 * UNIT], text);
    assert_eq!(shop.sales_of("alice").len(), 1);
}
