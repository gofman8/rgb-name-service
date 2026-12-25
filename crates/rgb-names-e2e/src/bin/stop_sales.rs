//! Kills the program of the operator at each step of two sales and of two refunds and starts it again: behind each of its
//! writes, and before and behind each of its calls.
use bitcoin::Txid;
use rgb_names::offer::SignedOffer;
use rgb_names_check::equal;
use rgb_names_e2e::shop_stops::Did::{Asks, Copied, Gives, Looked, Wrote};
use rgb_names_e2e::shop_stops::Server::{Electrum, Node, Publisher, Signer};
use rgb_names_e2e::shop_stops::Side::{Before, Behind};
use rgb_names_e2e::shop_stops::{Back, Gates, Received, Stage, Stop, Stopped, Written, back, received, stop};
use rgb_names_e2e::test_buyer::{FEE_RATE, Paying};
use rgb_names_e2e::test_shop::{CONFIRMATIONS, SATOSHIS, UNIT, UNITS, old_coin};
use rgb_names_e2e::{TestBuyer, TestShop};

/// The steps that a part of the scenario reached.
type Steps = Vec<&'static str>;

const NEWEST: &str = "getbestblockhash";

/// The steps of an offer. An address of the wallet leaves nothing to look for, so only the first offer has an invoice.
fn of_offer(is_asset: bool) -> Vec<Stop> {
    let invoice = stop("an invoice without an offer", Stage::Nothing, Wrote(Written::Offers));
    let offer = stop("the offer on the disk", Stage::Offer, Asks(Node, NEWEST));
    if is_asset { vec![invoice, offer] } else { vec![offer] }
}

fn of_yes(is_asset: bool) -> Vec<Stop> {
    let file = stop("the transfer file of the payment", Stage::Offer, Wrote(Written::Transfer));
    let taken = stop("the payment in the wallet, and no copy of it", Stage::Kept, Wrote(Written::Backup));
    let all = vec![
        file,
        stop("the good payment on the disk", Stage::Kept, Asks(Node, "gettxout")),
        taken,
        stop("the copy of the wallet", Stage::Kept, Copied),
        stop("before the payment is sent", Stage::Kept, Gives(vec![(Node, Before)])),
        stop("behind the payment is sent", Stage::Kept, Gives(vec![(Node, Behind)])),
        stop("the yes on the disk", Stage::Yes, Asks(Node, NEWEST)),
    ];
    // bitcoin has no transfer file
    all.into_iter().filter(|stop| is_asset || !matches!(stop.did, Wrote(_))).collect()
}

/// The steps of an append. The publisher with the number `first` has it before the other one.
fn of_append(first: usize) -> Vec<Stop> {
    let both = |sides: [_; 2]| Gives(vec![(Publisher(first), sides[0]), (Publisher(1 - first), sides[1])]);
    vec![
        stop("the paid line without an append", Stage::Yes, Looked),
        stop("the unsigned append in the journal, before signer 0", Stage::Begun, Gives(vec![(Signer(0), Before)])),
        stop("behind signer 0", Stage::Begun, Gives(vec![(Signer(0), Behind)])),
        stop("before signer 1", Stage::Begun, Gives(vec![(Signer(1), Before)])),
        stop("behind signer 1", Stage::Begun, Gives(vec![(Signer(1), Behind)])),
        stop("the signed append in the journal, before both publishers", Stage::Signed, both([Before, Before])),
        stop("behind one publisher and before the other one", Stage::Signed, both([Behind, Before])),
        stop("behind both publishers", Stage::Signed, both([Behind, Behind])),
        stop("the append for the buyer, and not in the journal", Stage::Append, Wrote(Written::Entry)),
        stop("the journal with the answer, before the append is sent", Stage::Answered, Gives(vec![(Node, Before)])),
        stop("behind the append is sent", Stage::Answered, Gives(vec![(Node, Behind)])),
    ]
}

fn of_block() -> Vec<Stop> {
    vec![stop("the block of the append in the journal", Stage::Placed, Asks(Node, NEWEST))]
}

fn of_refund(is_asset: bool) -> Vec<Stop> {
    let (network, decision, signed) = match is_asset {
        true => (Electrum, Asks(Node, "gettxout"), Wrote(Written::Backup)),
        false => (Node, Wrote(Written::Entry), Asks(Node, "testmempoolaccept")),
    };
    let all = vec![
        stop("the decision on the disk", Stage::GoesBack, decision),
        stop("the refund begun in the wallet", Stage::GoesBack, Wrote(Written::Offers)),
        stop("the signed refund on the disk", Stage::Refund, signed),
        stop("before the refund is sent", Stage::Refund, Gives(vec![(network, Before)])),
        stop("behind the refund is sent", Stage::Refund, Gives(vec![(network, Behind)])),
        stop("the transfer file of the refund", Stage::Refund, Wrote(Written::Refund)),
        stop("the sent refund on the disk", Stage::Sent, Asks(Node, NEWEST)),
    ];
    let is_part = |stop: &Stop| is_asset || !matches!(stop.did, Wrote(Written::Offers | Written::Refund));
    all.into_iter().filter(is_part).collect()
}

fn names(stops: &[Stop]) -> Steps {
    stops.iter().map(|stop| stop.name).collect()
}

/// The steps of the offer, of the yes and of the append.
fn of_sale() -> [Vec<Stop>; 3] {
    [of_offer(true), of_yes(true), [of_append(0), of_block()].concat()]
}

/// A sale with the steps that it reached.
struct Sold {
    name: &'static str,
    paying: Paying,
    /// The offer on the disk at the last stop around it, and the answers to the same order behind the stops.
    offers: [SignedOffer; 3],
    steps: [Steps; 3],
    versions: usize,
}

/// Runs the program without a stop for this question.
fn with<T>(shop: &mut TestShop, ask: impl FnOnce(&TestShop) -> T) -> T {
    shop.start();
    let answer = ask(shop);
    shop.service = None;
    answer
}

/// Mines blocks that the servers have at the next start.
fn mine(shop: &TestShop, blocks: u32) {
    shop.stack.mine(blocks.into());
    shop.stack.wait_same_tip();
}

fn sale(shop: &mut TestShop, buyer: &mut TestBuyer, gates: &Gates, name: &'static str, is_asset: bool) -> Sold {
    let order = buyer.order_with(name, UNIT, is_asset, &old_coin(&shop.stack));
    let mut stopped = Stopped::new(shop, gates, name);
    stopped.question = Some(("order", order.clone()));
    let offer = stopped.at(shop, &of_offer(is_asset));
    let kept = stopped.offer();
    let first = with(shop, |shop| shop.offer(&order).expect("an offer"));

    let paying = buyer.pay(&first);
    stopped.question = Some(("payment", paying.question()));
    let yes = stopped.at(shop, &of_yes(is_asset));
    stopped.question = None;
    let again = with(shop, |shop| shop.offer(&order).expect("the same offer"));

    mine(shop, CONFIRMATIONS);
    let mut append = stopped.at(shop, &of_append(usize::from(!is_asset)));
    mine(shop, 1);
    append.extend(stopped.at(shop, &of_block()));
    Sold { name, paying, offers: [kept, first, again], steps: [offer, yes, append], versions: stopped.appends().len() }
}

/// A payment behind a no goes back. Gives the payment and the steps.
fn refund(shop: &mut TestShop, buyer: &mut TestBuyer, gates: &Gates, name: &str, is_asset: bool) -> (Paying, Steps) {
    let order = buyer.order_with(name, UNIT, is_asset, &old_coin(&shop.stack));
    let paying = with(shop, |shop| {
        let offer = shop.offer(&order).expect("an offer");
        let less = offer.offer().amount - 1;
        let paying = buyer.pay_to(&offer, &offer.offer().pay_to.clone(), less, FEE_RATE);
        assert_eq!(shop.hand_in(&paying), Err("amount".into()));
        paying
    });
    shop.stack.send(&paying.transaction);
    mine(shop, CONFIRMATIONS);
    let steps = Stopped::new(shop, gates, name).at(shop, &of_refund(is_asset));
    (paying, steps)
}

/// The steps that the parts reached together, in the order of the table.
fn together<'a>(table: &[Stop], parts: impl Iterator<Item = &'a Steps> + Clone) -> Steps {
    names(table).into_iter().filter(|name| parts.clone().any(|steps| steps.contains(name))).collect()
}

/// The number of the stops and the list of the places.
fn told<'a>(parts: impl Iterator<Item = &'a Steps>, places: &Steps) -> String {
    format!("{} stops ({})", parts.map(Vec::len).sum::<usize>(), places.join("; "))
}

/// Runs one part in an asset and one in bitcoin, and others only for the writes that no part before has reached.
fn parts<T>(
    mut part: impl FnMut(&'static str, bool) -> T,
    is_complete: impl Fn(&[T]) -> bool,
    all: [&'static str; 4],
) -> Vec<T> {
    let mut done = vec![];
    for (n, name) in all.into_iter().enumerate() {
        if n < 2 || !is_complete(&done) {
            done.push(part(name, n != 1));
        }
    }
    done
}

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 2], &[60; 7]);
    let gates = Gates::new(&mut shop);
    shop.service = None;
    let start = shop.stack.height();
    let sold = parts(
        |name, is_asset| sale(&mut shop, &mut buyer, &gates, name, is_asset),
        |sold| (0..3).all(|n| together(&of_sale()[n], sold.iter().map(|sold| &sold.steps[n])) == names(&of_sale()[n])),
        ["asset", "bitcoin", "asset-1", "asset-2"],
    );
    let refused = parts(
        |name, is_asset| refund(&mut shop, &mut buyer, &gates, name, is_asset),
        |refused| together(&of_refund(true), refused.iter().map(|(_, steps)| steps)) == names(&of_refund(true)),
        ["back-asset", "back-bitcoin", "back-asset-1", "back-asset-2"],
    );
    shop.start();
    shop.settle();
    shop.mine(CONFIRMATIONS);

    refunds(&shop, &mut buyer, start, &refused);
    let payments: Vec<_> = sold.iter().map(|sold| &sold.paying).collect();
    let (got, units) = received(&mut shop, start, &payments);
    sales(&shop, &sold, &got, units);
}

/// Each sale has one offer, one payment, one append and the exact amount.
fn sales(shop: &TestShop, sold: &[Sold], got: &[Received], units: u64) {
    let [of_offer, of_yes, of_append] = of_sale();
    let reached = |n: usize| sold.iter().map(move |sold| &sold.steps[n]);
    let paid: Vec<_> = sold.iter().map(|sold| &sold.paying).collect();

    let steps = together(&of_offer, reached(0));
    let is_same = sold.iter().all(|sold| sold.offers.iter().all(|offer| *offer == sold.offers[0]));
    let text = format!("the same order has the same offer behind {}", told(reached(0), &steps));
    equal("RUN-06", "stopped-around-the-offer", (steps, is_same), (names(&of_offer), true), text);

    let steps = together(&of_yes, reached(1));
    let answers: Vec<_> = paid.iter().map(|paying| shop.hand_in(paying).expect("an answer")).collect();
    let is_yes = answers.iter().all(|answer| answer["yes"] == true);
    let sent: Vec<_> = got.iter().map(|got| got.payments.clone()).collect();
    let text = format!("the payments {sent:?} behind {}", told(reached(1), &steps));
    let expected = paid.iter().map(|paying| vec![paying.txid()]).collect();
    equal("RUN-06", "stopped-around-the-yes", (steps, is_yes, sent), (names(&of_yes), true, expected), text);

    let steps = together(&of_append, reached(2));
    let appends: Vec<Txid> = shop.log().appends().iter().map(|append| append.tx).collect();
    let named: Vec<_> = answers.iter().map(|answer| answer["append"]["txid"].as_str().unwrap_or_default()).collect();
    let is_named = appends.iter().map(Txid::to_string).eq(named);
    // the lines of the name, and the versions of its append
    let counts: Vec<_> = sold.iter().map(|sold| (shop.sales_of(sold.name).len(), sold.versions)).collect();
    let amounts: Vec<_> = got.iter().map(|got| got.amount).collect();
    let text = format!(
        "{amounts:?} units and satoshis arrived, {units} units are in the wallet, {appends:?} have {counts:?} lines and \
         versions, behind {}",
        told(reached(2), &steps)
    );
    let found = (steps, is_named, counts, amounts, units);
    let prices: Vec<_> = paid.iter().map(|paying| if paying.file.is_some() { UNITS } else { SATOSHIS }).collect();
    let all_units = paid.iter().filter(|paying| paying.file.is_some()).count() as u64 * UNITS;
    let expected = (names(&of_append), true, vec![(1, 1); sold.len()], prices, all_units);
    equal("RUN-06", "stopped-around-the-append", found, expected, text);
}

/// Each refused payment comes back once, and all of it.
fn refunds(shop: &TestShop, buyer: &mut TestBuyer, start: u64, refused: &[(Paying, Steps)]) {
    let reached = refused.iter().map(|(_, steps)| steps);
    let steps = together(&of_refund(true), reached.clone());
    let backs: Vec<_> = refused.iter().map(|(paying, _)| (paying, back(shop, buyer, start, paying))).collect();
    let sent: Vec<_> = backs.iter().map(|(_, back)| back.refunds.clone()).collect();
    let named: Vec<_> = backs.iter().map(|(_, back)| vec![back.named.expect("a refund in the answer")]).collect();
    let text = format!("{sent:?} pay the places for the refunds behind {}", told(reached.clone(), &steps));
    equal("REQ-83", "refund-sent-once", sent.clone(), named, text);
    // only the refund in bitcoin pays its fee
    let whole = |(paying, back): &(&Paying, Back)| {
        let price = if paying.file.is_some() { UNITS } else { SATOSHIS };
        back.amount + back.fee == price - 1 && (back.fee > 0) == paying.file.is_none()
    };
    let list: Vec<_> = backs.iter().map(|(_, back)| (back.amount, back.fee)).collect();
    let text = format!("{list:?} units or satoshis and fees come back, behind {}", told(reached, &steps));
    let found = (steps, sent.iter().all(|sent| sent.len() == 1), backs.iter().all(whole));
    equal("RUN-06", "stopped-around-a-refund", found, (names(&of_refund(true)), true, true), text);
}
