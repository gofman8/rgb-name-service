//! Payments whose units come from an earlier payment to the registrar, and the wallet of the registrar beside a
//! payment.
mod common;

use common::stand::{CONFIRMATIONS, Part, Payer, Paying, Stand, UNITS, address};
use rgb_names::offer::SignedOffer;
use rgb_names_check::equal;
use rgb_names_wallet::rgb::sale::Received;
use serde_json::json;

fn asset_sale(stand: &Stand, name: &str, payer: &mut Payer) -> SignedOffer {
    let mut order = stand.sale(name, &payer.invoice());
    order["currency"] = payer.id().into();
    stand.offer(&order)
}

fn spends(paying: &Paying, other: &Paying) -> bool {
    paying.transaction.input.iter().any(|input| input.previous_output.txid == other.txid())
}

/// What the wallet of a stopped registrar has for this offer.
fn received(stand: &Stand, offer: &SignedOffer) -> Received {
    let receive = stand.entry(offer)["receive"].as_i64().unwrap() as i32;
    stand.wallet().receive_of(receive).unwrap().unwrap()
}

/// The question about the second payment comes before the registrar looks at the first one, whose block just got its
/// depth.
#[test]
fn a_wrong_payment_goes_back_also_if_its_change_pays_the_next_name() {
    let (mut stand, mut payer) = Stand::with_asset();
    let [first, second] = ["alice", "bob"].map(|name| asset_sale(&stand, name, &mut payer));
    let wrong = payer.send(&[Part::new(&first, UNITS - 1)]);
    assert_eq!(stand.pay(&first, &wrong), json!({ "no": "amount" }));
    let blocks = |count| (0..count).for_each(|_| assert!(stand.core().mine_these(&[]) > 0));
    stand.core().mine_these(std::slice::from_ref(&wrong.transaction));
    blocks(CONFIRMATIONS - 2);
    payer.follow();
    let paying = payer.give(&[Part::new(&second, UNITS)]);
    assert!(spends(&paying, &wrong));
    blocks(1);
    assert_eq!(stand.pay(&second, &paying), json!({ "yes": true }));
    let refund = stand.refund(&first, &wrong);
    assert!(refund.input.iter().any(|input| input.previous_output.txid == wrong.txid()));
    stand.stop();
    let units = [&first, &second].map(|offer| received(&stand, offer).units);
    assert_eq!(units, [UNITS - 1, UNITS]);
}

#[test]
fn units_that_come_from_a_payment_of_a_stranger_are_good() {
    let (stand, mut payer) = Stand::with_asset();
    let [strange, offer] = ["mallory", "alice"].map(|name| asset_sale(&stand, name, &mut payer));
    // nobody hands this one in
    let parent = payer.send(&[Part::new(&strange, 1)]);
    stand.core().mine_these(std::slice::from_ref(&parent.transaction));
    (1..CONFIRMATIONS).for_each(|_| assert!(stand.core().mine_these(&[]) > 0));
    payer.follow();
    let paying = payer.give(&[Part::new(&offer, UNITS)]);
    assert!(spends(&paying, &parent));
    assert_eq!(stand.pay(&offer, &paying), json!({ "yes": true }));
    stand.confirm(&paying);
    stand.append(&offer, &paying);
}

/// A no that only names the age of the units is not the last word.
#[test]
fn units_that_moved_a_short_time_ago_are_good_later() {
    let (stand, mut payer) = Stand::with_asset();
    let [strange, offer] = ["mallory", "alice"].map(|name| asset_sale(&stand, name, &mut payer));
    let parent = payer.send(&[Part::new(&strange, 1)]);
    stand.core().mine_these(std::slice::from_ref(&parent.transaction));
    payer.follow();
    let paying = payer.give(&[Part::new(&offer, UNITS)]);
    let early = [(); 2].map(|_| stand.pay(&offer, &paying));
    assert_eq!(early, [(); 2].map(|_| json!({ "no": "young-history" })));
    (1..CONFIRMATIONS).for_each(|_| assert!(stand.core().mine_these(&[]) > 0));
    let (late, no) = (stand.pay(&offer, &paying), &early[0]);
    let fact = format!("{no}, and {late} after {CONFIRMATIONS} confirmations of the units");
    equal("REQ-77", "same-payment-taken-later", late, json!({ "yes": true }), fact);
}

/// The wallet needs outputs for refunds in an asset, and a wrong payment in bitcoin is all that it has.
#[test]
fn a_payment_that_can_go_back_pays_nothing_else() {
    let mut stand = Stand::new(|_| {});
    let payer = Payer::new(stand.core());
    stand.change(|settings| settings["sales"]["assets"] = payer.sold());
    stand.start();
    let offer = stand.offer(&stand.sale("alice", &address(1)));
    let paying = stand.bitcoin(&offer, 100_000);
    assert_eq!(stand.pay(&offer, &paying), json!({ "no": "amount" }));
    // the registrar looks for money at each block
    stand.told_again("the wallet has no outputs for refunds", || {
        stand.core().mine_these(std::slice::from_ref(&paying.transaction));
    });
    stand.core().mine_to(stand.core().height() + CONFIRMATIONS - 1);
    let refund = stand.refund(&offer, &paying);
    assert_eq!(refund.input[0].previous_output.txid, paying.txid());
}
