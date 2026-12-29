//! What the registrar refuses: wrong payments in an asset and in bitcoin, a second buyer of one name, and too many or
//! too large questions.
use std::fs;
use std::path::Path;
use std::process::Command;

use bitcoin::{OutPoint, Transaction, Witness};
use rgb_names::offer::SignedOffer;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_buyer::{FEE_RATE, Paying, first_of};
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, PAY_BLOCKS, UNIT, old_coin};
use rgb_names_e2e::{TestBuyer, TestShop, program};
use rgb_names_resolver::logs::id_text;
use rgb_names_wallet::rgb::check::SaleInvoice;
use serde_json::{Value, json};

/// The least fee rate of a payment, and one far below it, because rgb-lib adds a small rest of the coins to the fee.
const LOWEST_RATE: u64 = 5;
const LOW_RATE: u64 = 1;
const OPEN_OFFERS: usize = 30;
/// The questions of a client in a minute.
const QUESTIONS: usize = 5;

fn main() {
    let mut shop = TestShop::new(|settings| settings["sales"]["lowestFeeRate"] = LOWEST_RATE.into());
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 11], &[60; 10]);
    let mut other = TestBuyer::new(&mut shop, &[60_000], &[60]);
    asset_payments(&mut shop, &mut buyer, &mut other);
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 11], &[60; 3]);
    let mut other = TestBuyer::new(&mut shop, &[60_000], &[60]);
    bitcoin_payments(&shop, &mut buyer, &mut other);
    two_buyers(&shop, &mut buyer, &mut other);
    many_questions(&mut shop, &mut buyer);
}

fn yes() -> Result<Value, String> {
    Ok(json!({ "yes": true }))
}

/// An offer for a name whose first coin is no token of the buyer.
fn offer(shop: &TestShop, buyer: &mut TestBuyer, name: &str, is_asset: bool) -> SignedOffer {
    let order = buyer.order_with(name, UNIT, is_asset, &old_coin(&shop.stack));
    shop.offer(&order).expect("an offer")
}

fn answer(shop: &TestShop, paying: &Paying) -> Result<(), String> {
    shop.hand_in(paying).map(|_| ())
}

/// The same payment without its signatures.
fn unsigned(paying: &Paying) -> Paying {
    let mut paying = paying.clone();
    paying.transaction.input.iter_mut().for_each(|input| input.witness = Witness::new());
    paying
}

fn inputs(tx: &Transaction) -> Vec<OutPoint> {
    tx.input.iter().map(|input| input.previous_output).collect()
}

fn asset_payments(shop: &mut TestShop, buyer: &mut TestBuyer, other: &mut TestBuyer) {
    // these wait for the last payment block
    let last = ["last0", "last1", "last2"].map(|name| offer(shop, buyer, name, true));
    let last = last.map(|offer| buyer.pay(&offer));

    let [good, two] = ["right", "two"].map(|name| offer(shop, buyer, name, true));
    let right = buyer.pay(&good);
    let foreign = answer(shop, &Paying { offer: two.clone(), ..right.clone() });
    let mut question = right.question();
    question["offer"] = "ab".repeat(32).into();
    let unknown = shop.ask("payment", &question).map(|_| ());
    let (units, answered) = (good.offer().amount, shop.hand_in(&right));
    let is_there = shop.stack.mempool().contains(&right.txid());
    let text = format!("{units} units with {}, which is in the mempool then", right.txid());
    equal("REQ-77", "right-payment-ok", (answered, is_there), (yes(), true), text);
    let no_receive = older_wallet(shop, buyer);
    let text = format!(
        "a good payment gives {foreign:?} for the offer of another name, {unknown:?} for an offer that the registrar did \
         not make, and {no_receive:?} for one whose invoice the wallet of the registrar does not know"
    );
    let no = |why: &str| Err(why.to_owned());
    let expected = (no("amount"), no("no-offer"), no("no-offer"));
    equal("REQ-77", "payment-for-another-offer-refused", (foreign, unknown, no_receive), expected, text);

    let second = other.pay(&good);
    refused("REQ-77", "second-payment-refused", answer(shop, &second), "paid");
    other.forget(&second);

    let mut wrong = |name: &str, amount: u64| {
        let offer = offer(shop, buyer, name, true);
        answer(shop, &buyer.pay_to(&offer, &offer.offer().pay_to.clone(), amount, FEE_RATE))
    };
    assert_eq!(wrong("more", units + 1), Err("amount".into()));
    refused("REQ-77", "wrong-amount-refused", wrong("less", units - 1), "amount");

    // the units for the invoice stand in the file as 8 bytes
    let mut changed = buyer.pay(&two);
    let (file, bytes) = (changed.file.as_mut().expect("a transfer file"), units.to_le_bytes());
    let at = file.windows(bytes.len()).rposition(|part| part == bytes).expect("the units");
    file[at] += 1;
    refused("REQ-77", "changed-file-refused", answer(shop, &changed), "consignment");

    let three = offer(shop, buyer, "three", true);
    let bare = unsigned(&buyer.pay(&three));
    refused("REQ-77", "unsigned-payment-refused", answer(shop, &bare), "transaction ");

    // the wallet forgets the first payment before it makes the second one with the same coin
    let [first, second] = ["coin0", "coin1"].map(|name| offer(shop, other, name, true));
    let one = other.pay(&first);
    other.forget(&one);
    let again = other.pay(&second);
    let spent = inputs(&one.transaction);
    assert!(inputs(&again.transaction).iter().any(|coin| spent.contains(coin)), "both payments spend one coin");
    assert_eq!(shop.hand_in(&one), yes());
    refused("REQ-77", "coin-of-another-payment-refused", answer(shop, &again), "coin");

    at_the_last_block(shop, "REQ-77", &last);
    wrong_asset(shop, buyer);
    young_history(shop);
    low_fee(shop);
}

/// Copies a folder of the registrar with everything in it.
fn copy(from: &Path, to: &Path) {
    assert!(Command::new("cp").arg("-Rp").args([from, to]).status().expect("a copy").success());
}

/// The answer to a good payment while the registrar has its wallet from before the offer. With the newest wallet the
/// same payment gets a yes.
fn older_wallet(shop: &mut TestShop, buyer: &mut TestBuyer) -> Result<(), String> {
    let (home, older, newest) = (shop.home(), shop.path("older-wallet"), shop.path("newest"));
    let wallet = home.join("wallet");
    shop.restart(|_| copy(&wallet, &older));
    shop.idle();
    let offer = offer(shop, buyer, "before", true);
    let paying = buyer.pay(&offer);
    shop.restart(|_| {
        copy(&home, &newest);
        fs::remove_dir_all(&wallet).expect("the wallet goes");
        fs::rename(&older, &wallet).expect("the older wallet comes");
    });
    shop.idle();
    let no = answer(shop, &paying);
    shop.restart(|_| {
        fs::remove_dir_all(&home).expect("the folder goes");
        fs::rename(&newest, &home).expect("the newest folder comes");
    });
    shop.idle();
    assert_eq!(shop.hand_in(&paying), yes());
    no
}

/// Hands in the first payment one block before the last payment block, the second one at it and the third one behind it.
fn at_the_last_block(shop: &TestShop, id: &str, payments: &[Paying; 3]) {
    let last = payments[0].offer.offer().pay_until;
    shop.stack.mine_until(u64::from(last) - 1);
    shop.settle();
    assert_eq!(shop.hand_in(&payments[0]), yes(), "at block {}", shop.stack.height());
    shop.mine(1);
    refused(id, "payment-at-the-last-payment-block-refused", answer(shop, &payments[1]), "late");
    shop.mine(1);
    refused(id, "late-payment-refused", answer(shop, &payments[2]), "late");
}

fn wrong_asset(shop: &mut TestShop, buyer: &mut TestBuyer) {
    let units = 100;
    let other = shop.issuer.issue(&[units]);
    buyer.rgb.import_contract(&shop.issuer.contract(&other, shop.folder.path())).expect("the wallet takes the asset");
    let (invoice, receive) = buyer.rgb.sale_invoice(&other, units, 1, now()).expect("an invoice");
    let file = shop.issuer.give(&other, units, &invoice);
    buyer.rgb.take_transfer(&file, receive).expect("the wallet takes the units");
    shop.mine(CONFIRMATIONS);
    buyer.rgb.follow().expect("the wallet follows");

    let offer = offer(shop, buyer, "asset", true);
    let own = std::mem::replace(&mut buyer.asset, other);
    let paying = buyer.pay(&offer);
    buyer.asset = own;
    let script = SaleInvoice::parse(&offer.offer().pay_to).expect("an invoice").script;
    let has_output = |output: &bitcoin::TxOut| Some(&output.script_pubkey) == script.as_ref();
    assert!(paying.transaction.output.iter().any(has_output), "the payment has an output for the invoice");
    refused("REQ-77", "wrong-asset-refused", answer(shop, &paying), "consignment");
}

/// Units with one confirmation pay nothing now, and they pay later.
fn young_history(shop: &mut TestShop) {
    let mut buyer = TestBuyer::with(shop, &[60_000; 2], &[60; 2], 1);
    let [first, second] = ["young", "older"].map(|name| offer(shop, &mut buyer, name, true));
    let [first, second] = [first, second].map(|offer| buyer.pay(&offer));
    let at_one = answer(shop, &first);
    shop.mine(CONFIRMATIONS - 1);
    assert_eq!(shop.hand_in(&second), yes(), "the history has {CONFIRMATIONS} confirmations");
    refused("REQ-77", "young-history-refused", at_one, "young-history");
    let again = shop.hand_in(&first);
    let is_taken = again == yes() && shop.stack.mempool().contains(&first.txid());
    holds("REQ-77", "same-payment-taken-later", is_taken, format!("{} gets {again:?}", first.txid()));
}

fn low_fee(shop: &mut TestShop) {
    let mut buyer = TestBuyer::new(shop, &[60_000; 4], &[60; 2]);
    for (id, name, is_asset) in [("REQ-77", "asset-fee", true), ("REQ-78", "bitcoin-fee", false)] {
        let [enough, low] = [("a", LOWEST_RATE), ("b", LOW_RATE)].map(|(end, rate)| {
            let offer = offer(shop, &mut buyer, &format!("{name}-{end}"), is_asset);
            let (to, amount) = (offer.offer().pay_to.clone(), offer.offer().amount);
            answer(shop, &buyer.pay_to(&offer, &to, amount, rate))
        });
        assert_eq!(enough, Ok(()), "{LOWEST_RATE} sat for a virtual byte");
        refused(id, "low-fee-refused", low, "low-fee");
    }
}

fn bitcoin_payments(shop: &TestShop, buyer: &mut TestBuyer, other: &mut TestBuyer) {
    let last = ["final0", "final1", "final2"].map(|name| offer(shop, buyer, name, false));
    let last = last.map(|offer| buyer.pay(&offer));
    let good = offer(shop, buyer, "good", false);
    let right = buyer.pay(&good);
    let answered = shop.hand_in(&right);
    let is_there = shop.stack.mempool().contains(&right.txid());
    let text = format!("{} sat with {}, which is in the mempool then", good.offer().amount, right.txid());
    equal("REQ-78", "right-payment-ok", (answered, is_there), (yes(), true), text);

    let mut pay = |name: &str, change: i64, receiver: Option<&str>| {
        let offer = offer(shop, buyer, name, false);
        let amount = offer.offer().amount.checked_add_signed(change).expect("an amount");
        let to = receiver.unwrap_or(&offer.offer().pay_to).to_owned();
        buyer.pay_to(&offer, &to, amount, FEE_RATE)
    };
    assert_eq!(answer(shop, &pay("plus", 1, None)), Err("amount".into()), "one satoshi more");
    refused("REQ-78", "other-amount-refused", answer(shop, &pay("minus", -1, None)), "amount");
    let elsewhere = pay("elsewhere", 0, Some(&good.offer().pay_to));
    refused("REQ-78", "other-address-refused", answer(shop, &elsewhere), "amount");
    let bare = unsigned(&pay("unsigned", 0, None));
    refused("REQ-78", "unsigned-payment-refused", answer(shop, &bare), "transaction ");
    let second = Paying { offer: good.clone(), ..pay("second", 0, None) };
    refused("REQ-78", "second-payment-refused", answer(shop, &second), "paid");

    // one coin for the payment and for another transaction with a higher fee
    let replaced = offer(shop, other, "replaced", false);
    let paying = other.pay(&replaced);
    let instead = other.instead_of(&paying);
    assert_eq!(shop.hand_in(&paying), yes());
    shop.stack.send(&instead);
    let is_gone = !shop.stack.mempool().contains(&paying.txid());

    at_the_last_block(shop, "REQ-78", &last);
    shop.mine(replaced.offer().append_until + 1 - shop.stack.height() as u32);
    let sales = ["good", "replaced"].map(|name| shop.sales_of(name).len());
    let is_free = shop.price("replaced", UNIT, false).is_ok();
    let text =
        format!("{} took its place, and the name is free at block {}", instead.compute_txid(), shop.stack.height());
    let found = (is_gone, sales, is_free);
    equal("REQ-78", "replaced-payment-gives-no-append", found, (true, [1, 0], true), text);
}

fn two_buyers(shop: &TestShop, first: &mut TestBuyer, second: &mut TestBuyer) {
    let offers = [offer(shop, first, "fred", true), offer(shop, second, "fred", true)];
    let digests = offers.each_ref().map(|offer| offer.offer().digest());
    let labels = offers.each_ref().map(|offer| offer.offer().label.as_str());
    let text = format!("two offers until block {}", offers[0].offer().pay_until);
    holds("REQ-79", "two-offers-for-one-name", digests[0] != digests[1] && labels == ["fred"; 2], text);
    let (one, two) = (first.pay(&offers[0]), second.pay(&offers[1]));
    assert_eq!(shop.hand_in(&one), yes());
    refused("REQ-79", "second-payment-gets-a-no", answer(shop, &two), "taken");
    second.forget(&two);

    // the payment gets into no block
    let last = offers[0].offer().pay_until;
    let price_behind = |blocks: u32| {
        (0..blocks).for_each(|_| assert!(shop.stack.block(&[]) > 0));
        shop.settle();
        shop.price("fred", UNIT, false).map(|_| shop.stack.height())
    };
    let found = (price_behind(PAY_BLOCKS - 1), price_behind(1));
    let text = format!("the name is taken at block {} and free at block {last}", last - 1);
    equal("REQ-79", "held-until-the-last-payment-block", found, (Err("taken".into()), Ok(last.into())), text);

    let token = old_coin(&shop.stack);
    let order = second.order_with("fred", UNIT, true, &token);
    let new = shop.offer(&order).expect("an offer");
    assert_eq!(shop.hand_in(&second.pay(&new)), yes());
    shop.mine(CONFIRMATIONS + DEPTH);
    let sales: Vec<_> = shop.sales_of("fred").iter().map(|first| first.random_number.to_string()).collect();
    let expected = vec![first_of(&token)["random"].as_str().expect("a text").to_owned()];
    let end = shop.end_of("fred");
    let text = format!("one sale with the token of the second buyer until block {}", new.offer().end);
    equal("REQ-79", "sold-to-the-other-one-after-it", (sales, end), (expected, Some(new.offer().end)), text);
}

/// The free bitcoin of the wallet of the registrar, while the service does not run.
fn free_bitcoin(shop: &mut TestShop) -> String {
    let mut printed = String::new();
    shop.restart(|shop| printed = shop.run("wallet", &[]).expect("the wallet opens"));
    shop.idle();
    program::field(&printed, "free").expect("a balance").to_owned()
}

fn many_questions(shop: &mut TestShop, buyer: &mut TestBuyer) {
    let before = free_bitcoin(shop);
    let offers: Vec<_> = (0..OPEN_OFFERS).map(|n| offer(shop, buyer, &format!("open{n}"), n % 2 == 0)).collect();
    let after = free_bitcoin(shop);
    let text = format!("the wallet has {after} with {} open offers", offers.len());
    equal("REQ-81", "thirty-open-offers-hold-no-coin", after, before, text);

    let paying = buyer.pay(&offers[0]);
    assert_eq!(shop.hand_in(&paying), yes());
    shop.mine(CONFIRMATIONS + DEPTH);
    let end = shop.end_of("open0");
    let text = format!("the name of the first offer is sold until {end:?}");
    equal("REQ-81", "payment-to-the-first-of-them-found", end, Some(offers[0].offer().end), text);

    let usual = shop.settings["sales"]["questionsPerMinute"].clone();
    shop.restart(|shop| shop.change(|settings| settings["sales"]["questionsPerMinute"] = QUESTIONS.into()));
    shop.idle();
    let question = json!({ "root": id_text(shop.root), "name": "gina", "term": UNIT, "renewal": false });
    // a new minute can begin in between
    let statuses: Vec<_> = (0..=2 * QUESTIONS).map(|_| shop.ask_as("192.0.2.7", "price", &question).0).collect();
    let good = statuses.iter().take_while(|status| **status == 200).count();
    let order = buyer.order_with("gina", UNIT, false, &old_coin(&shop.stack));
    let (status, answer) = shop.ask_as("192.0.2.8", "order", &order);
    let is_limited = good >= QUESTIONS && statuses.get(good) == Some(&429);
    let text = format!("{good} answers, then the status {:?}", statuses.get(good));
    holds("REQ-81", "one-client-above-its-limit-refused", is_limited, text);
    let text = format!("the status {status} with an offer for another address");
    holds("REQ-81", "another-client-still-gets-an-offer", status == 200 && answer["offer"].is_string(), text);

    shop.restart(|shop| shop.change(|settings| settings["sales"]["questionsPerMinute"] = usual));
    shop.idle();
    let sized = |question: &str, size: usize| {
        let mut body = json!({ "root": id_text(shop.root), "term": UNIT, "renewal": false });
        body["name"] = "a".repeat(size).into();
        shop.ask_as("192.0.2.9", question, &body).0
    };
    // an order and a payment have other fields, so the answer below the limit is a wrong form
    let small = [sized("price", 60 << 10), sized("order", 60 << 10), sized("payment", 1 << 20)];
    let large = [sized("price", 65 << 10), sized("order", 65 << 10), sized("payment", 3 << 20)];
    let text = format!("the statuses are {small:?} below the limits and {large:?} above them");
    equal("REQ-81", "oversized-request-refused", (small, large), ([200, 400, 400], [413; 3]), text);
}
