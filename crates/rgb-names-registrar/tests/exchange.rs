//! The registrar makes the token and writes its line. Then the token and the payment move in one transaction, which the
//! buyer builds and the registrar signs last. The real program sells on a made-up chain.
mod common;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{OutPoint, Transaction, Txid};
use common::buyer::{Begun, Buyer, Terms};
use common::stand::{CONFIRMATIONS, PRICE, Paying, Stand, TERM, UNITS, address, script, wait};
use rgb_names::offer::SignedOffer;
use serde_json::{Value, json};

const OPEN: u32 = 3;
const PAY_BLOCKS: u32 = 20;
const LARGEST: u32 = 4 * TERM;

fn exchanges(settings: &mut Value) {
    settings["sales"]["exchange"] =
        json!({ "openOrders": OPEN, "openOrdersPerClient": OPEN, "payBlocks": PAY_BLOCKS, "largestTerm": LARGEST });
}

/// The program sells for bitcoin, and its wallet has outputs for the tokens.
fn stand() -> Stand {
    let mut stand = Stand::new(exchanges);
    stand.fund(1_000_000);
    stand.start();
    stand.told("outputs for refunds and tokens");
    stand.core().mine();
    stand.core().mine_to(stand.core().height() + CONFIRMATIONS - 1);
    stand
}

fn question(stand: &Stand, name: &str, term: u32) -> Value {
    json!({ "root": stand.office.lab.root(), "name": name, "term": term, "currency": "bitcoin", "exchange": true })
}

fn price(stand: &Stand, name: &str, term: u32) -> Value {
    let question = json!({
        "root": stand.office.lab.root(), "name": name, "term": term, "renewal": false, "exchange": true,
    });
    stand.ask("price", &question).unwrap()
}

/// The block of the append of this offer. Its transaction waits before the call.
fn written(stand: &Stand, offer: &SignedOffer) -> u32 {
    let id = wait("the append", || {
        let txid: Txid = stand.entry(offer)["append"]["txid"].as_str()?.parse().ok()?;
        stand.core().waiting().iter().any(|tx| tx.compute_txid() == txid).then_some(txid)
    });
    stand.core().mine();
    stand.core().place(&id).unwrap()
}

/// The answer as soon as the program has read the block of the line.
fn paid(stand: &Stand, offer: &SignedOffer, paying: &Paying) -> Value {
    wait("an answer behind the line", || {
        stand.answer(offer, paying).ok().filter(|answer| *answer != json!({ "no": "not-written" }))
    })
}

fn whole(answer: &Value) -> Transaction {
    assert_eq!(answer["yes"], true, "{answer}");
    deserialize_hex(answer["transaction"].as_str().unwrap()).unwrap()
}

/// The buyer pays and gets the token.
fn sold(stand: &Stand, buyer: &mut Buyer, offer: &SignedOffer, begun: &Begun) -> Transaction {
    let whole = whole(&paid(stand, offer, &begun.paying));
    assert_eq!(whole.compute_txid(), begun.paying.txid());
    assert!(stand.core().waiting().contains(&whole));
    buyer.complete(begun, &whole);
    stand.core().mine_these(std::slice::from_ref(&whole));
    let held = buyer.holds(&begun.token).expect("the token");
    assert_eq!(held.txid, whole.compute_txid());
    whole
}

#[test]
fn a_name_for_bitcoin() {
    let mut stand = stand();
    let mut buyer = Buyer::new(stand.core());
    assert_eq!(price(&stand, "alice", TERM), json!({ "amounts": { "bitcoin": PRICE.to_string() } }));
    let offer = stand.offer(&question(&stand, "alice", TERM));
    assert_eq!((offer.offer().refund.as_ref(), offer.offer().amount), (None, PRICE));
    // the same order again gives the same offer
    assert_eq!(stand.offer(&question(&stand, "alice", TERM)).write(), offer.write());
    let begun = buyer.build(&stand, &offer);
    assert!(stand.core().send(&begun.paying.transaction).is_err());
    assert_eq!(stand.pay(&offer, &begun.paying), json!({ "no": "not-written" }));
    written(&stand, &offer);
    let sold = sold(&stand, &mut buyer, &offer, &begun);
    let to = script(&offer.offer().pay_to);
    let got = sold.output.iter().find(|output| output.script_pubkey == to).unwrap().value.to_sat();
    let coin = stand.transaction(sold.input[0].previous_output.txid);
    let spent: Vec<_> = coin.output.iter().map(|output| output.value.to_sat()).collect();
    assert!(spent.contains(&(got - PRICE)), "{got} of {spent:?}");
    // the same payment again has the same answer, and nobody else can pay
    assert_eq!(whole(&stand.pay(&offer, &begun.paying)), sold);
    let mut late = Buyer::new(stand.core());
    let other = late.build(&stand, &offer);
    assert_eq!(stand.pay(&offer, &other.paying), json!({ "no": "paid" }));
    assert_eq!(price(&stand, "alice", TERM), json!({ "no": "taken" }));
    stand.stop();
    assert_eq!(stand.wallet().token_output(&begun.token).unwrap(), None);
}

#[test]
fn a_name_for_an_asset() {
    let (mut stand, mut payer) = Stand::with_asset_and(exchanges);
    stand.core().mine_to(stand.core().height() + CONFIRMATIONS);
    let mut buyer = Buyer::with_units(&stand, &mut payer, 5 * UNITS);
    let mut order = question(&stand, "alice", 2 * TERM);
    order["currency"] = payer.id().into();
    let offer = stand.offer(&order);
    buyer.learn(&stand, &offer);
    let few = buyer.build_with(&stand, &offer, &Terms { amount: 2 * UNITS - 1, ..Terms::of(&stand, &offer) });
    buyer.end(&few);
    let begun = buyer.build_with(&stand, &offer, &Terms::of(&stand, &offer));
    written(&stand, &offer);
    assert_eq!(paid(&stand, &offer, &few.paying), json!({ "no": "amount" }));
    let without = Paying { file: None, ..begun.paying.clone() };
    assert_eq!(stand.pay(&offer, &without), json!({ "no": "consignment" }));
    assert_eq!(stand.pay(&offer, &Paying { file: few.paying.file, ..without }), json!({ "no": "consignment" }));
    sold(&stand, &mut buyer, &offer, &begun);
    assert_eq!(buyer.rgb.units(&payer.asset()).unwrap().0, 3 * UNITS);
    stand.core().mine_to(stand.core().height() + CONFIRMATIONS);
    stand.stop();
    let receive = stand.entry(&offer)["receive"].as_i64().unwrap() as i32;
    let mut wallet = stand.wallet();
    wallet.refresh().unwrap();
    assert_eq!(wallet.receive_of(receive).unwrap().unwrap().units, 2 * UNITS);
    assert_eq!(wallet.token_output(&begun.token).unwrap(), None);
}

/// Nobody can send a refused transaction, so nothing remembers it.
#[test]
fn wrong_payments_of_an_exchange() {
    let stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let [offer, other] = ["alice", "bob"].map(|name| stand.offer(&question(&stand, name, TERM)));
    let good = Terms::of(&stand, &offer);
    buyer.learn(&stand, &offer);
    buyer.learn(&stand, &other);
    let mut build = |terms: Terms| {
        let begun = buyer.build_with(&stand, &offer, &terms);
        buyer.end(&begun);
        begun.paying
    };
    let little = build(Terms { amount: PRICE - 1, ..good.clone() });
    let strange = build(Terms { pay_to: address(1), ..good.clone() });
    let bob = Terms { pay_to: good.pay_to.clone(), ..Terms::of(&stand, &other) };
    let bob = build(bob);
    let slow = build(Terms { fee_rate: 1, ..good });
    let mut bare = little.clone();
    bare.transaction.input.iter_mut().for_each(|input| input.witness.clear());
    written(&stand, &offer);
    assert_eq!(paid(&stand, &offer, &little), json!({ "no": "amount" }));
    assert_eq!(stand.pay(&offer, &strange), json!({ "no": "amount" }));
    assert_eq!(stand.pay(&offer, &bob), json!({ "no": "token-coin" }));
    let mut unsigned = slow.clone();
    unsigned.transaction.input.iter_mut().for_each(|input| input.witness.clear());
    let no = stand.pay(&offer, &unsigned)["no"].as_str().unwrap().to_owned();
    assert!(no.starts_with("transaction"), "{no}");
    assert_eq!(stand.entry(&offer).get("payment"), None);
    // the same offer still takes a good one
    whole(&stand.pay(&offer, &slow));
}

/// The registrar keeps the token of a name that nobody paid, and sells it with a renewal.
#[test]
fn a_name_that_nobody_paid_is_sold_later() {
    let stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let first = stand.offer(&question(&stand, "alice", LARGEST));
    written(&stand, &first);
    let small = question(&stand, "alice", TERM);
    assert_eq!(price(&stand, "alice", 2 * TERM), json!({ "no": "taken" }));
    stand.core().mine_to(first.offer().pay_until);
    let answer = wait("the end of the exchange", || {
        stand
            .ask("order", &small)
            .ok()
            .filter(|answer| *answer != json!({ "no": "taken" }) && answer.get("offer").is_none())
    });
    assert_eq!(answer, json!({ "no": format!("in-stock {}", 2 * TERM) }));
    let sale = stand.sale("alice", &address(1));
    assert_eq!(stand.ask("order", &sale).unwrap(), json!({ "no": "taken" }));
    let offer = stand.offer(&question(&stand, "alice", 2 * TERM));
    assert_eq!(offer.offer().token, first.offer().token);
    assert_eq!(stand.entry(&offer)["token"]["inStock"], true);
    let begun = buyer.build(&stand, &offer);
    assert_eq!(stand.pay(&first, &begun.paying), json!({ "no": "late" }));
    written(&stand, &offer);
    sold(&stand, &mut buyer, &offer, &begun);
}

#[test]
fn a_few_exchanges_wait_at_the_same_time() {
    let stand = stand();
    let names = ["alice", "bob", "carol"];
    let offers = names.map(|name| stand.offer(&question(&stand, name, TERM)));
    let mut coins: Vec<_> = offers.iter().map(|offer| Terms::of(&stand, offer).coin).collect();
    coins.dedup();
    assert_eq!(coins.len(), names.len());
    assert_eq!(stand.ask("order", &question(&stand, "dave", TERM)).unwrap(), json!({ "no": "open-orders" }));
    // everybody can pay an exchange that waits, with its own price
    assert_eq!(price(&stand, "bob", TERM), json!({ "amounts": { "bitcoin": PRICE.to_string() } }));
    assert_eq!(price(&stand, "bob", 2 * TERM), json!({ "no": "taken" }));
    assert_eq!(price(&stand, "dave", LARGEST + TERM), json!({ "no": "term-maximum" }));
    // a payment that comes first needs no place
    stand.offer(&stand.sale("dave", &address(1)));
}

#[test]
fn an_exchange_goes_on_behind_a_stop() {
    let mut stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let offer = stand.offer(&question(&stand, "alice", TERM));
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    stand.core().ask_rate(100);
    let no = paid(&stand, &offer, &begun.paying)["no"].as_str().unwrap().to_owned();
    assert!(no.starts_with("transaction"), "{no}");
    stand.core().ask_rate(1);
    let sent = whole(&paid(&stand, &offer, &begun.paying));
    // the program loses its last step, and the network loses the transaction
    stand.stop();
    stand.core().forget();
    let mut entry = stand.entry(&offer);
    entry["payment"]["answer"] = json!("yesNotSent");
    std::fs::write(stand.entry_path(&offer), entry.to_string()).unwrap();
    stand.start();
    wait("the transaction again", || stand.core().waiting().contains(&sent).then_some(()));
    assert_eq!(whole(&stand.pay(&offer, &begun.paying)), sent);
    // the network loses it once more
    stand.core().forget();
    stand.core().mine_these(&[]);
    wait("the transaction once more", || stand.core().waiting().contains(&sent).then_some(()));
    sold(&stand, &mut buyer, &offer, &begun);
}

/// A buyer who spends the money elsewhere behind the yes gets no token, and somebody else can buy the name.
#[test]
fn a_coin_that_is_spent_twice_ends_the_exchange() {
    let stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let offer = stand.offer(&question(&stand, "alice", TERM));
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    let sent = whole(&paid(&stand, &offer, &begun.paying));
    let coin = Terms::of(&stand, &offer).coin;
    let own = |outpoint: &OutPoint| *outpoint != coin;
    let mut thief = sent.clone();
    thief.input.retain(|input| own(&input.previous_output));
    thief.output = vec![common::pays(&script(&address(3)), 1_000)];
    stand.core().forget();
    stand.core().mine_these(std::slice::from_ref(&thief));
    stand.core().mine_to(offer.offer().pay_until);
    stand.told("the exchange has ended");
    let mut other = Buyer::new(stand.core());
    let next = stand.offer(&question(&stand, "alice", 2 * TERM));
    assert_eq!(next.offer().token, offer.offer().token);
    let begun = other.build(&stand, &next);
    written(&stand, &next);
    sold(&stand, &mut other, &next, &begun);
}

/// The program holds a name only as long as its first owner has it.
#[test]
fn a_lapsed_name_has_a_second_owner_with_a_renewal() {
    let stand = Stand::started();
    let buy = || {
        let order = stand.sale("alice", &address(1));
        let offer = stand.offer(&order);
        let paying = stand.bitcoin(&offer, PRICE);
        assert_eq!(stand.pay(&offer, &paying), json!({ "yes": true }));
        stand.confirm(&paying);
        let append = stand.append(&offer, &paying);
        wait("the append", || stand.core().waiting().iter().any(|tx| tx.compute_txid() == append).then_some(()));
        stand.core().mine();
        offer
    };
    let first = buy();
    let end = first.offer().end + stand.office.lab.log().read().rules().grace.first + 3;
    stand.core().mine_to(end);
    let second = buy();
    assert_ne!(first.offer().token, second.offer().token);
    let price = json!({ "root": stand.office.lab.root(), "name": "alice", "term": TERM, "renewal": true });
    wait("a price for a renewal", || {
        stand.ask("price", &price).ok().filter(|answer| answer["amounts"]["bitcoin"] == json!(PRICE.to_string()))
    });
}
