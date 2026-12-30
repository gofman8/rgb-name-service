//! The registrar makes the token and writes its line. Then the token and the payment move in one transaction, which the
//! buyer builds and the registrar signs last. The real program sells on a made-up chain.
mod common;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{OutPoint, Transaction, TxIn, Txid};
use common::buyer::{Begun, Buyer, Terms};
use common::stand::{CONFIRMATIONS, PRICE, Paying, Stand, TERM, UNITS, address, script, wait};
use rgb_lib::TransferStatus;
use rgb_names::offer::SignedOffer;
use rgb_names_check::{equal, holds};
use rgb_names_wallet::rgb::check::asset_id;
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
    stand_with(exchanges)
}

fn stand_with(change: impl FnOnce(&mut Value)) -> Stand {
    let mut stand = Stand::new(change);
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

/// The answer for an order as soon as the program has seen the newest block.
fn ordered(stand: &Stand, name: &str, term: u32) -> Value {
    wait("an answer for an order", || stand.ask("order", &question(stand, name, term)).ok())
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

/// The registrar gives this answer instead of its signature.
#[track_caller]
fn says_no(case: &str, answer: Value, no: &str) {
    let fact = format!("the answer is {answer}");
    equal("REQ-133", case, answer, json!({ "no": no }), fact);
}

fn whole(answer: &Value) -> Transaction {
    assert_eq!(answer["yes"], true, "{answer}");
    deserialize_hex(answer["transaction"].as_str().unwrap()).unwrap()
}

/// A block with these transactions. The program tries to send the accepted payment again that the network lost, or it
/// ends the exchange.
fn block_and_a_try(stand: &Stand, offer: &SignedOffer, txs: &[Transaction]) -> u32 {
    let payment = stand.entry(offer)["payment"]["txid"].as_str().unwrap().parse::<Txid>().unwrap();
    stand.core().tried();
    let height = stand.core().mine_these(txs);
    let is_tried = || stand.core().tried().contains(&payment);
    wait("the next step of the program", || (is_tried() || has_ended(stand, offer)).then_some(()));
    height
}

fn has_ended(stand: &Stand, offer: &SignedOffer) -> bool {
    !stand.entry(offer)["goesBack"].is_null()
}

/// Blocks come until the exchange has ended. The program can have begun to count behind the block of the other
/// transaction. Gives the newest height.
fn blocks_until_the_end(stand: &Stand, offer: &SignedOffer, confirmations: u32) -> u32 {
    let mut blocks = 0..2 * confirmations;
    while !has_ended(stand, offer) && blocks.next().is_some() {
        block_and_a_try(stand, offer, &[]);
    }
    stand.told("the exchange has ended");
    stand.core().height()
}

/// The program loses its last step.
fn forget_the_answer(stand: &Stand, offer: &SignedOffer) {
    let mut entry = stand.entry(offer);
    entry["payment"]["answer"] = json!("yesNotSent");
    std::fs::write(stand.entry_path(offer), entry.to_string()).unwrap();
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
    says_no("payment-before-the-line-refused", stand.pay(&offer, &begun.paying), "not-written");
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
    says_no("second-payment-refused", stand.pay(&offer, &other.paying), "paid");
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
    says_no("too-few-units-refused", paid(&stand, &offer, &few.paying), "amount");
    let without = Paying { file: None, ..begun.paying.clone() };
    says_no("no-transfer-file-refused", stand.pay(&offer, &without), "consignment");
    let other = Paying { file: few.paying.file, ..without };
    says_no("other-transfer-file-refused", stand.pay(&offer, &other), "consignment");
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
    written(&stand, &offer);
    says_no("one-satoshi-less-refused", paid(&stand, &offer, &little), "amount");
    says_no("other-address-refused", stand.pay(&offer, &strange), "amount");
    says_no("other-token-refused", stand.pay(&offer, &bob), "token-coin");
    let mut unsigned = slow.clone();
    unsigned.transaction.input.iter_mut().for_each(|input| input.witness.clear());
    says_no("no-signature-refused", stand.pay(&offer, &unsigned), "transaction an input has no good signature");
    let coin = |txid| TxIn { previous_output: OutPoint::new(txid, 0), ..TxIn::default() };
    let mut young = slow.clone();
    young.transaction.input.push(coin(stand.core().pay_waiting(&[common::pays(&script(&address(2)), 5_000)])));
    says_no("coin-without-a-block-refused", stand.pay(&offer, &young), "young-history");
    let mut missing = slow.clone();
    missing.transaction.input.push(coin(slow.txid()));
    says_no("missing-coin-refused", stand.pay(&offer, &missing), "transaction an input is missing or spent");
    // the program asks the node for no coin of a transaction that no node takes
    let mut large = slow.clone();
    // the token stands in the first input
    large.transaction.input.extend(vec![slow.transaction.input[1].clone(); 2_000]);
    stand.core().calls();
    says_no("too-large-transaction-refused", stand.pay(&offer, &large), "transaction tx-size");
    let asked = stand.core().calls().iter().filter(|call| *call == "gettxout").count();
    assert!(asked < large.transaction.input.len() / 100, "{asked} questions for coins");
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
    says_no("shorter-term-from-the-stock-refused", answer, &format!("in-stock {}", 2 * TERM));
    let sale = stand.sale("alice", &address(1));
    assert_eq!(stand.ask("order", &sale).unwrap(), json!({ "no": "taken" }));
    let offer = stand.offer(&question(&stand, "alice", 2 * TERM));
    assert_eq!(offer.offer().token, first.offer().token);
    assert_eq!(stand.entry(&offer)["token"]["inStock"], true);
    let begun = buyer.build(&stand, &offer);
    says_no("late-payment-refused", stand.pay(&first, &begun.paying), "late");
    written(&stand, &offer);
    sold(&stand, &mut buyer, &offer, &begun);
}

#[test]
fn a_few_exchanges_wait_at_the_same_time() {
    let stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let names = ["alice", "bob", "carol"];
    let offers = names.map(|name| stand.offer(&question(&stand, name, TERM)));
    let mut coins: Vec<_> = offers.iter().map(|offer| Terms::of(&stand, offer).coin).collect();
    coins.dedup();
    assert_eq!(coins.len(), names.len());
    let fourth = stand.ask("order", &question(&stand, "dave", TERM)).unwrap();
    says_no("too-many-open-orders-refused", fourth, "open-orders");
    // everybody can pay an exchange that waits, with its own price
    assert_eq!(price(&stand, "bob", TERM), json!({ "amounts": { "bitcoin": PRICE.to_string() } }));
    assert_eq!(price(&stand, "bob", 2 * TERM), json!({ "no": "taken" }));
    assert_eq!(price(&stand, "dave", LARGEST + TERM), json!({ "no": "term-maximum" }));
    // a payment that comes first needs no place
    stand.offer(&stand.sale("dave", &address(1)));
    // a payment takes the place until it has a block
    let begun = buyer.build(&stand, &offers[0]);
    written(&stand, &offers[0]);
    let sent = whole(&paid(&stand, &offers[0], &begun.paying));
    stand.core().mine_these(&[]);
    says_no("payment-without-a-block-keeps-its-place", ordered(&stand, "erin", TERM), "open-orders");
    stand.core().mine_these(&[sent]);
    stand.offer(&question(&stand, "erin", TERM));
}

/// A provider can give one customer every network of 64 bits in one of 56 bits.
#[test]
fn a_client_has_only_a_few_open_orders() {
    let stand = stand_with(|settings| {
        exchanges(settings);
        settings["sales"]["exchange"]["openOrdersPerClient"] = 1.into();
        settings["sales"]["clientHeader"] = "x-client".into();
    });
    let ask = |name: &str, client: &str| {
        wait("an answer for an order", || {
            let order = ureq::post(&format!("{}/v1/order", stand.url())).set("x-client", client);
            order.send_json(question(&stand, name, TERM)).ok()?.into_json::<Value>().ok()
        })
    };
    assert!(ask("alice", "2001:db8:0:1::1")["offer"].is_string());
    says_no("second-order-of-a-client-refused", ask("bob", "2001:db8:0:ff::2"), "open-orders");
    assert!(ask("bob", "2001:db8:0:100::1")["offer"].is_string());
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
    forget_the_answer(&stand, &offer);
    stand.start();
    wait("the transaction again", || stand.core().waiting().contains(&sent).then_some(()));
    assert_eq!(whole(&stand.pay(&offer, &begun.paying)), sent);
    // the network loses it once more
    stand.core().forget();
    stand.core().mine_these(&[]);
    wait("the transaction once more", || stand.core().waiting().contains(&sent).then_some(()));
    sold(&stand, &mut buyer, &offer, &begun);
    // the program loses its last step again, and starts when the payment is old
    stand.stop();
    forget_the_answer(&stand, &offer);
    stand.core().mine_to(offer.offer().pay_until + CONFIRMATIONS);
    stand.start();
    wait("the answer on the disk", || (stand.entry(&offer)["payment"]["answer"] == "yes").then_some(()));
    assert_eq!(whole(&stand.pay(&offer, &begun.paying)), sent);
    assert_eq!(price(&stand, "alice", LARGEST), json!({ "no": "taken" }));
}

/// The node refuses the transaction right behind the signature. The wallet of the registrar has given the token away and
/// sends it later, so the answer is a yes.
#[test]
fn a_signed_payment_stays_accepted() {
    let stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let offer = stand.offer(&question(&stand, "alice", TERM));
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    stand.core().shut(true);
    let answer = paid(&stand, &offer, &begun.paying);
    let fact = format!("the answer is {answer}");
    equal("REQ-133", "signed-payment-stays-accepted", &answer["yes"], &json!(true), fact);
    let sent = whole(&answer);
    assert!(!stand.core().waiting().contains(&sent));
    assert_eq!(ordered(&stand, "alice", LARGEST), json!({ "no": "taken" }));
    stand.core().shut(false);
    stand.core().mine_these(&[]);
    wait("the transaction in the network", || stand.core().waiting().contains(&sent).then_some(()));
    sold(&stand, &mut buyer, &offer, &begun);
}

/// The buyer hides the payment behind another transaction, which gets no block. The signature of the registrar still
/// counts, so nobody can buy the name again, and the payment can come back at any time.
#[test]
fn a_hidden_payment_keeps_the_name() {
    let stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let offer = stand.offer(&question(&stand, "alice", TERM));
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    let sent = whole(&paid(&stand, &offer, &begun.paying));
    stand.core().forget();
    stand.core().send(&buyer.spends_again(&stand, &begun, &offer)).unwrap();
    let mut answers = vec![];
    while stand.core().height() < offer.offer().pay_until + CONFIRMATIONS {
        block_and_a_try(&stand, &offer, &[]);
        answers.push(ordered(&stand, "alice", LARGEST));
    }
    let is_taken = answers.iter().all(|answer| *answer == json!({ "no": "taken" }));
    holds("REQ-133", "hidden-payment-keeps-the-name", is_taken, format!("{answers:?}"));
    assert!(!stand.core().waiting().contains(&sent));
    stand.core().forget();
    stand.core().mine_these(&[]);
    wait("the payment again", || stand.core().waiting().contains(&sent).then_some(()));
    sold(&stand, &mut buyer, &offer, &begun);
}

/// A buyer who spends the money elsewhere behind the yes gets no token. Somebody else can buy the name when the other
/// transaction has its confirmations.
#[test]
fn a_coin_that_is_spent_twice_ends_the_exchange() {
    let mut stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let offer = stand.offer(&question(&stand, "alice", LARGEST));
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    let sent = whole(&paid(&stand, &offer, &begun.paying));
    let thief = [buyer.spends_again(&stand, &begun, &offer)];
    // at its start the wallet of the program finds the waiting payment
    stand.stop();
    stand.start();
    stand.core().mine_to(offer.offer().pay_until);
    let spend = |blocks| {
        stand.core().forget();
        let height = block_and_a_try(&stand, &offer, &thief);
        let mut answers = vec![ordered(&stand, "alice", LARGEST)];
        for _ in 1..blocks {
            block_and_a_try(&stand, &offer, &[]);
            answers.push(ordered(&stand, "alice", LARGEST));
        }
        (height, answers)
    };
    let is_taken = |answers: &[Value]| answers.iter().all(|answer| *answer == json!({ "no": "taken" }));
    let (height, answers) = spend(CONFIRMATIONS);
    holds("REQ-133", "name-waits-for-the-other-transaction", is_taken(&answers), format!("{answers:?}"));
    // its first block leaves the chain, and the payment comes back
    stand.core().remove(height);
    stand.core().forget();
    stand.core().mine_to(height + CONFIRMATIONS);
    wait("the payment again", || stand.core().waiting().contains(&sent).then_some(()));
    let (_, answers) = spend(CONFIRMATIONS);
    assert!(is_taken(&answers), "{answers:?}");
    blocks_until_the_end(&stand, &offer, CONFIRMATIONS);
    let mut other = Buyer::new(stand.core());
    let answer = ordered(&stand, "alice", LARGEST);
    let next = SignedOffer::parse(answer["offer"].as_str().unwrap_or_default()).ok();
    let [found, token] = [&next, &Some(offer)].map(|offer| Some(asset_id(&offer.as_ref()?.offer().token)));
    let fact = format!("the next buyer gets the same token {token:?}");
    equal("REQ-133", "money-spent-elsewhere-frees-the-name", found, token, fact);
    let next = next.unwrap();
    let begun = other.build(&stand, &next);
    written(&stand, &next);
    sold(&stand, &mut other, &next, &begun);
}

/// The units of an ended exchange never come, and the wallet of the program waits for nothing any more.
#[test]
fn units_that_are_spent_twice() {
    let (mut stand, mut payer) = Stand::with_asset_and(exchanges);
    stand.core().mine_to(stand.core().height() + CONFIRMATIONS);
    let mut buyer = Buyer::with_units(&stand, &mut payer, 5 * UNITS);
    let mut order = question(&stand, "alice", TERM);
    order["currency"] = payer.id().into();
    let offer = stand.offer(&order);
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    whole(&paid(&stand, &offer, &begun.paying));
    let thief = buyer.spends_again(&stand, &begun, &offer);
    stand.core().mine_to(offer.offer().pay_until);
    stand.core().forget();
    block_and_a_try(&stand, &offer, &[thief]);
    blocks_until_the_end(&stand, &offer, CONFIRMATIONS);
    stand.stop();
    let (receive, mut wallet) = (stand.entry(&offer)["receive"].as_i64().unwrap() as i32, stand.wallet());
    let found = (wallet.receive_of(receive).unwrap().unwrap().status, wallet.units(&payer.asset()).unwrap());
    let fact = "the wallet of the program waits for no units";
    equal("REQ-133", "units-spent-elsewhere-never-come", found, (TransferStatus::Failed, (0, 0)), fact);
    assert_eq!(wallet.token_output(&begun.token).unwrap(), Some(Terms::of(&stand, &offer).coin));
}

/// Three blocks come while the program looks at the payment, and the last one has the other transaction of the buyer. The
/// name waits until this block has the confirmations.
#[test]
fn blocks_that_come_at_once_free_no_name() {
    let stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let offer = stand.offer(&question(&stand, "alice", LARGEST));
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    whole(&paid(&stand, &offer, &begun.paying));
    let thief = buyer.spends_again(&stand, &begun, &offer);
    let id = thief.compute_txid();
    stand.core().mine_to(offer.offer().pay_until);
    stand.core().mine_at("getmempoolentry", vec![vec![], vec![], vec![thief]]);
    block_and_a_try(&stand, &offer, &[]);
    let place = wait("a block with the other transaction", || stand.core().place(&id));
    while stand.core().height() < place + CONFIRMATIONS {
        // the answer comes behind the step of the program that has just begun
        let (answer, height) = (ordered(&stand, "alice", LARGEST), stand.core().height());
        let fact = format!("the other transaction has the block {place}, and at {height} the answer is {answer}");
        holds("REQ-133", "blocks-at-once-free-no-name", answer == json!({ "no": "taken" }), fact);
        block_and_a_try(&stand, &offer, &[]);
    }
    blocks_until_the_end(&stand, &offer, CONFIRMATIONS);
    let next = stand.offer(&question(&stand, "alice", LARGEST));
    assert_eq!(next.offer().token, offer.offer().token);
}

/// A reorganization takes the other transaction of the buyer out of its block and puts it into a later one, and the
/// program sees only the end of it. The count starts again.
#[test]
fn another_chain_starts_the_count_again() {
    // so many that the program can look twice before the count ends
    const LONG: u32 = 2 * CONFIRMATIONS;
    let stand = stand_with(|settings| {
        exchanges(settings);
        settings["sales"]["confirmations"] = LONG.into();
    });
    let mut buyer = Buyer::new(stand.core());
    let offer = stand.offer(&question(&stand, "alice", LARGEST));
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    whole(&paid(&stand, &offer, &begun.paying));
    let thief = buyer.spends_again(&stand, &begun, &offer);
    stand.core().mine_to(offer.offer().pay_until);
    stand.core().forget();
    let first = block_and_a_try(&stand, &offer, std::slice::from_ref(&thief));
    // the program has looked at the first block completely when it looks again
    block_and_a_try(&stand, &offer, &[]);
    let mut blocks = vec![vec![]; 2 * LONG as usize];
    blocks.push(vec![thief]);
    stand.core().replace(first, blocks);
    let place = stand.core().height();
    let end = blocks_until_the_end(&stand, &offer, LONG);
    let fact = format!("the other transaction has the block {place}, and the exchange ended at {end}");
    holds("REQ-133", "another-chain-starts-the-count-again", end >= place + LONG, fact);
}

/// The block with the coins of the buyer leaves the chain, and their transactions do not wait for a while. Nobody has
/// spent them, so the payment can still count.
#[test]
fn a_coin_that_loses_its_block_is_not_spent() {
    let stand = stand();
    let offer = stand.offer(&question(&stand, "alice", LARGEST));
    written(&stand, &offer);
    // the newest block has the coins of the buyer
    let mut buyer = Buyer::new(stand.core());
    let begun = buyer.build(&stand, &offer);
    let sent = whole(&paid(&stand, &offer, &begun.paying));
    let height = stand.core().height();
    let coins = stand.core().block(height).txdata[1..].to_vec();
    assert!(sent.input.iter().any(|input| coins.iter().any(|tx| tx.compute_txid() == input.previous_output.txid)));
    stand.core().replace(height, vec![vec![]]);
    let tries = |until: u32| {
        while stand.core().height() < until {
            block_and_a_try(&stand, &offer, &[]);
        }
    };
    let until = offer.offer().pay_until + 2 * CONFIRMATIONS;
    tries(until);
    // a new index does not have what the old one kept from the lost block
    stand.core().reindex();
    tries(until + 2 * CONFIRMATIONS);
    let has_ended = has_ended(&stand, &offer);
    stand.core().mine_these(&coins);
    let has_sent = || stand.core().waiting().contains(&sent).then_some(());
    let fact = format!("ended without a spent coin: {has_ended}");
    holds("REQ-133", "coin-that-loses-its-block-is-not-spent", !has_ended, fact);
    wait("the payment again", has_sent);
    sold(&stand, &mut buyer, &offer, &begun);
}

/// The block with the other transaction of the buyer leaves the chain, and the payment gets a block after all.
#[test]
fn a_payment_that_counts_after_all() {
    let stand = stand();
    let mut buyer = Buyer::new(stand.core());
    let offer = stand.offer(&question(&stand, "alice", LARGEST));
    let begun = buyer.build(&stand, &offer);
    written(&stand, &offer);
    let sent = whole(&paid(&stand, &offer, &begun.paying));
    let thief = buyer.spends_again(&stand, &begun, &offer);
    stand.core().forget();
    let height = block_and_a_try(&stand, &offer, &[thief]);
    block_and_a_try(&stand, &offer, &[]);
    stand.core().remove(height);
    stand.core().forget();
    stand.core().mine_to(height + CONFIRMATIONS);
    wait("the payment again", || stand.core().waiting().contains(&sent).then_some(()));
    sold(&stand, &mut buyer, &offer, &begun);
    // the wallet of the program does not have the token any more, so the lapsed name gets a new one
    let grace = stand.office.lab.log().read().rules().grace.first;
    let lapse = offer.offer().end + grace + CONFIRMATIONS;
    stand.core().mine_to(lapse);
    // the wallet takes one step at each look at a new block
    let is_taken = || ordered(&stand, "alice", LARGEST) == json!({ "no": "taken" });
    let mut blocks = 0..CONFIRMATIONS;
    while is_taken() && blocks.next().is_some() {
        stand.core().mine();
    }
    let is_taken = is_taken();
    holds("REQ-133", "payment-that-counts-after-all", !is_taken, format!("the lapsed name is taken: {is_taken}"));
    let next = stand.offer(&question(&stand, "alice", LARGEST));
    assert_ne!(next.offer().token, offer.offer().token);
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
