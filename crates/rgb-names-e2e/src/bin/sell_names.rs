//! Sales in an asset and in bitcoin, with the real program of the registrar, which shows its log itself, two signers and a
//! nameserver of somebody else.
use std::sync::{Arc, Mutex};

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::key::TweakedPublicKey;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, Txid};
use rgb_names::audit_log::{Leaf, file};
use rgb_names::offer::Currency;
use rgb_names::token::Sale;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::stack::{now, reaches, wait};
use rgb_names_e2e::test_buyer::first_of;
use rgb_names_e2e::test_registrar::{paid, test_keys};
use rgb_names_e2e::test_shop::{
    APPEND_BLOCKS, CONFIRMATIONS, DEPTH, FEE_RATE, PAY_BLOCKS, SATOSHIS, UNIT, UNITS, asset_text,
};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_testkit::{OFFER_KEY, public_key};
use serde_json::{Value, json};

/// The longest term of the root.
const LONGEST: u32 = 5 * UNIT;
/// A fee rate that no log coin of the scenario can pay.
const RATE_ABOVE_THE_COIN: u64 = 10_000;

/// What stood where when the node of the registrar got an append.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sent {
    tx: Txid,
    /// The program of the registrar shows the append, and the nameserver of somebody else.
    shown: [bool; 2],
    /// The append in the answer for the buyer.
    answered: Option<String>,
}

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[200_000; 4], &[200; 5]);
    prices(&shop);
    let order = orders(&shop, &mut buyer);
    let first = sale_in_an_asset(&mut shop, &mut buyer, &order);
    let second = sale_in_bitcoin(&mut shop, &mut buyer);
    let third = silent_signer(&mut shop, &mut buyer);
    let fourth = renewal(&shop, &mut buyer);
    let written = [("sale", "alice", first), ("sale", "bob", second), ("sale", "carol", third)];
    appends(&shop, &[&written[..], &[("renewal", "carol", fourth)]].concat());
    held_names(&mut shop, &mut buyer);
}

fn amounts(shop: &TestShop, units_of_the_term: u64) -> Value {
    json!({
        "bitcoin": (SATOSHIS * units_of_the_term).to_string(),
        asset_text(&shop.asset): (UNITS * units_of_the_term).to_string(),
    })
}

/// The answers about the price of a name that nobody has.
fn prices(shop: &TestShop) {
    let price = |name: &str, term: u32| shop.price(name, term, false);
    let one = price("alice", UNIT);
    let text = format!("{one:?} for {UNIT} blocks");
    equal("REQ-65", "price-for-a-free-name", one, Ok(amounts(shop, 1)), text);
    let long = price("alice", LONGEST);
    let text = format!("{long:?} for {LONGEST} blocks");
    equal("REQ-65", "price-grows-with-the-term", long, Ok(amounts(shop, 5)), text);
    refused("REQ-65", "false-label-refused", price("Alice", UNIT), "label");
    refused("REQ-65", "term-above-the-maximum-refused", price("alice", LONGEST + UNIT), "term-maximum");
    refused("REQ-65", "term-that-is-no-multiple-refused", price("alice", UNIT + 1), &format!("term-unit {UNIT}"));
    refused("REQ-65", "listed-name-refused", price("listed", UNIT), "refused-name");
    assert_eq!(shop.price("listed", UNIT, true), Err("refused-name".into()));
    let other = json!({ "root": "ab".repeat(32), "name": "alice", "term": UNIT, "renewal": false });
    refused("REQ-65", "other-root-refused", shop.ask("price", &other), "other-root");
}

/// The answers to orders. Gives the order for the first sale, whose offer has ended.
fn orders(shop: &TestShop, buyer: &mut TestBuyer) -> Value {
    let (id, token) = buyer.token_with_id("alice");
    let order = buyer.order_with("alice", LONGEST, true, &token);
    let signed = shop.offer(&order).expect("an offer");
    let (offer, height) = (signed.offer().clone(), shop.stack.height() as u32);
    signed.verify(&public_key(OFFER_KEY).serialize()).expect("the signature of the offer key");
    let currency = asset_text(&shop.asset);
    let found = (offer.label.as_str(), offer.end, offer.currency.to_string(), offer.amount, offer.refund.as_deref());
    let refund = order["refund"].as_str().expect("a text");
    let blocks = (offer.pay_until, offer.append_until);
    equal(
        "REQ-66",
        "order-ok",
        (found, blocks),
        (
            ("alice", height + 1 + LONGEST, currency, UNITS * 5, Some(refund)),
            (height + PAY_BLOCKS, height + APPEND_BLOCKS),
        ),
        format!("{} units until block {}, the append until block {}", offer.amount, blocks.0, blocks.1),
    );
    let named = asset_name(&offer.token);
    let text = format!("the offer names {named}, and rgb-lib made {id}");
    equal("REQ-66", "token-id-computed", named, id, text);

    let with = |token: Sale| {
        let mut order = order.clone();
        order["first"] = first_of(&token);
        shop.offer(&order).map(|offer| offer.offer().digest())
    };
    // the first coin can wait for a block
    let (waiting, _) = paid(&shop.stack, &public_script(), Amount::from_sat(1_000));
    assert!(with(Sale { first_coin: waiting, ..token }).is_ok());
    let missing = OutPoint { vout: 1_000, ..token.first_coin };
    refused("REQ-66", "missing-first-coin-refused", with(Sale { first_coin: missing, ..token }), "first-coin");
    let spent = shop.stack.transaction(&token.first_coin.txid).input[0].previous_output;
    refused("REQ-66", "spent-first-coin-refused", with(Sale { first_coin: spent, ..token }), "first-coin");
    let null = with(Sale { first_coin: OutPoint::null(), ..token });
    refused("REQ-66", "null-output-refused", null, "first-coin");

    let other = shop.issuer.issue(&[1]);
    buyer.rgb.import_contract(&shop.issuer.contract(&other, shop.folder.path())).expect("the wallet takes the asset");
    let (invoice, _) = buyer.rgb.sale_invoice(&other, 1, 1, now()).expect("an invoice");
    let mut changed = order.clone();
    changed["refund"] = invoice.into();
    refused("REQ-66", "refund-of-another-asset-refused", shop.offer(&changed).map(|_| ()), "refund");

    let again = shop.offer(&order).expect("an offer");
    let text = format!("two answers with the digest {}", hex(&again.offer().digest()));
    equal("REQ-66", "same-order-same-offer", again.write(), signed.write(), text);
    shop.mine(PAY_BLOCKS - 1);
    assert_eq!(shop.offer(&order).expect("an offer").write(), signed.write());
    shop.mine(1);
    let new = shop.offer(&order).expect("an offer");
    holds(
        "REQ-66",
        "same-order-after-the-last-payment-block-new-offer",
        new.offer().pay_until == offer.pay_until + PAY_BLOCKS && new.offer().pay_to != offer.pay_to,
        format!("at block {} an offer until block {}", shop.stack.height(), new.offer().pay_until),
    );
    order
}

fn hex(bytes: &[u8]) -> String {
    bytes.to_lower_hex_string()
}

fn asset_name(id: &[u8; 32]) -> String {
    rgb_names_wallet::rgb::check::asset_id(id)
}

/// A script that nobody in the scenario spends from.
fn public_script() -> ScriptBuf {
    ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(public_key(99)))
}

/// Notes at each append that the node of the registrar gets who has it already.
fn watch(shop: &TestShop, question: &Value) -> Arc<Mutex<Vec<Sent>>> {
    let (doors, question, address) = (shop.doors.clone(), question.clone(), test_keys(0).public().log_address());
    let seen = Arc::<Mutex<Vec<Sent>>>::default();
    let kept = seen.clone();
    shop.node.change(move |method, params, answer| {
        if method == "sendrawtransaction" {
            let tx: Transaction = deserialize_hex(params[0].as_str().unwrap_or_default()).expect("a transaction");
            if tx.output.get(1).is_some_and(|output| output.script_pubkey == address) {
                let id = tx.compute_txid();
                let shown = [0, 1].map(|n| doors.shows(n, id));
                let told = doors.ask("payment", &question).ok();
                let answered = told.and_then(|answer| Some(answer["append"]["txid"].as_str()?.to_owned()));
                kept.lock().unwrap().push(Sent { tx: id, shown, answered });
            }
        }
        answer.into()
    });
    seen
}

/// The log coin that the next append spends.
fn log_coin(shop: &TestShop) -> OutPoint {
    shop.log().append_coin().expect("a log coin")
}

/// The registrar alone sends the payment and the append. The nameserver of somebody else is silent when the append could
/// go. Gives the newest block when the registrar wrote.
fn sale_in_an_asset(shop: &mut TestShop, buyer: &mut TestBuyer, order: &Value) -> u32 {
    let offer = shop.offer(order).expect("an offer");
    let paying = buyer.pay(&offer);
    assert!(!shop.stack.mempool().contains(&paying.txid()));
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    let is_sent = shop.stack.mempool().contains(&paying.txid());
    let sent = watch(shop, &paying.question());
    shop.mine(CONFIRMATIONS - 1);
    shop.running_nameservers[1] = None;
    shop.mine(1);
    let height = shop.stack.height() as u32;
    let appends = sent.lock().unwrap().clone();
    let [append] = &appends[..] else { panic!("one append and not {appends:?}") };
    let text = format!("the program of the registrar showed {} when the node got it", append.tx);
    holds("REQ-69", "nameserver-before-bitcoin", append.shown[0], text);
    let is_enough = !append.shown[1] && shop.stack.mempool().contains(&append.tx);
    let text = format!("{} went out while the nameserver of somebody else gave no answer", append.tx);
    holds("REQ-69", "one-nameserver-is-enough", is_enough, text);
    let answered = append.answered.clone();
    let text = format!("the answer about the payment named {} when the node got it", append.tx);
    equal("REQ-69", "buyer-before-bitcoin", answered, Some(append.tx.to_string()), text);
    shop.node.honest();
    shop.start_nameserver(1);
    holds(
        "REQ-82",
        "sent-by-the-registrar-alone",
        is_sent && shop.stack.confirmations(&paying.txid()) == u64::from(CONFIRMATIONS),
        format!("the payment {} is in the network, and the append {} follows", paying.txid(), append.tx),
    );
    height
}

/// The registrar and the wallet send the payment. The registrar shows nothing itself, and the only nameserver is silent
/// when the append could go. Gives the newest block when the registrar wrote.
fn sale_in_bitcoin(shop: &mut TestShop, buyer: &mut TestBuyer) -> u32 {
    let names = shop.settings["names"].clone();
    shop.restart(|shop| shop.change(|settings| settings["names"] = Value::Null));
    shop.settle();
    let order = buyer.order("bob", 2 * UNIT, false);
    let offer = shop.offer(&order).expect("an offer");
    assert_eq!((&offer.offer().currency, offer.offer().amount), (&Currency::Bitcoin, 2 * SATOSHIS));
    let paying = buyer.pay(&offer);
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    let again = shop.stack.try_rpc("sendrawtransaction", json!([paying.question()["transaction"]]));
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    shop.mine(CONFIRMATIONS - 1);
    let coin = log_coin(shop);
    shop.running_nameservers[1] = None;
    shop.mine(1);
    let height = shop.stack.height() as u32;
    let is_waiting = shop.service.as_ref().expect("the service runs").says("waits: no nameserver has the operation");
    let is_unspent = shop.stack.is_unspent(&coin);
    holds(
        "REQ-69",
        "no-nameserver-nothing-sent",
        is_unspent && is_waiting,
        format!("without a nameserver the log coin {coin} stays unspent"),
    );
    shop.start_nameserver(1);
    wait("the append of the second sale", || !shop.stack.is_unspent(&coin));
    shop.settle();
    let sales = shop.sales_of("bob").len();
    let again = again.map_or_else(|e| e, |id| id.to_string());
    let text = format!("the second sending gives {again}, and the log has {sales} sale of the name");
    equal("REQ-82", "sent-twice-is-one-payment", (sales, output_count(shop, &paying.transaction)), (1, 1), text);
    shop.restart(|shop| shop.change(|settings| settings["names"] = names));
    shop.settle();
    height
}

/// The blocks and the mempool together have the transaction so many times.
fn output_count(shop: &TestShop, tx: &Transaction) -> usize {
    let id = tx.compute_txid();
    let height = shop.stack.height() + 1 - shop.stack.confirmations(&id);
    let block = shop.stack.rpc("getblock", json!([shop.stack.rpc("getblockhash", json!([height])), 1]));
    let there = block["tx"].as_array().expect("a list").iter().filter(|other| **other == json!(id)).count();
    there + shop.stack.mempool().iter().filter(|other| **other == id).count()
}

/// One signer is silent when the append could go. Gives the newest block when the registrar wrote.
fn silent_signer(shop: &mut TestShop, buyer: &mut TestBuyer) -> u32 {
    let order = buyer.order("carol", UNIT, true);
    let offer = shop.offer(&order).expect("an offer");
    let paying = buyer.pay(&offer);
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    shop.mine(CONFIRMATIONS - 1);
    shop.signers[1] = None;
    let (coin, before) = (log_coin(shop), shop.journal().len());
    shop.mine(1);
    let height = shop.stack.height() as u32;
    let begun: Vec<_> = shop.journal()[before..].iter().map(|built| (built.id(), built.is_signed())).collect();
    let published: Vec<_> = begun.iter().map(|(id, _)| shop.published_ids(0).contains(id)).collect();
    holds(
        "REQ-70",
        "silent-signer-nothing-sent",
        shop.stack.is_unspent(&coin) && published == [false] && !begun[0].1,
        format!("with one signer the append {begun:?} has no signature, and the log coin {coin} stays unspent"),
    );
    shop.start_signer(1);
    assert!(reaches(|| !shop.stack.is_unspent(&coin)), "the registrar goes on");
    shop.settle();
    let next = shop.log().appends().last().map(|append| append.tx);
    let text = format!("the append {} goes on", begun[0].0);
    equal("REQ-70", "goes-on-when-the-signer-is-back", next, Some(begun[0].0), text);
    height
}

/// The holder pays for a longer term, and behind the append the same order gets the next term. Gives the newest block
/// when the registrar wrote.
fn renewal(shop: &TestShop, buyer: &mut TestBuyer) -> u32 {
    shop.mine(DEPTH);
    let token = hex(&shop.deals("carol")[0].offer().token);
    let order = buyer.renewal("carol", UNIT, false, &token);
    let signed = shop.offer(&order).expect("an offer");
    assert_eq!(shop.hand_in(&buyer.pay(&signed)), Ok(json!({ "yes": true })));
    shop.mine(CONFIRMATIONS);
    let height = shop.stack.height() as u32;
    let (offer, append) = (signed.offer(), shop.waiting()[0]);
    shop.mine(offer.pay_until - height);
    let new = shop.offer(&order).expect("an offer");
    let blocks = shop.stack.confirmations(&append);
    let text = format!(
        "the append {append} has {blocks} blocks, and the end of the same order goes from {} to {}",
        offer.end,
        new.offer().end,
    );
    let is_next = blocks > 0 && new.offer().end == offer.end + UNIT;
    holds("REQ-66", "same-order-after-the-last-payment-block-new-offer", is_next, text);
    height
}

/// The form of all appends in the log: the kind of each line, its name and the newest block when the registrar wrote.
fn appends(shop: &TestShop, written: &[(&str, &str, u32)]) {
    let (files, log) = (shop.published(0), shop.log());
    let keys = test_keys(0).public();
    let secp = Secp256k1::new();
    let mut before = log.appends().first().map(|_| log_start(shop)).expect("an append");
    let (mut locks, mut signed, mut coins, mut fees, mut readable) = (vec![], vec![], vec![], vec![], vec![]);
    let has = |bytes: &[u8], name: &str| bytes.windows(name.len()).any(|part| part == name.as_bytes());
    for (append, (_, name, _)) in log.appends().iter().zip(written) {
        readable.push(has(&append.entries.concat(), name));
        let tx = shop.stack.transaction(&append.tx);
        let spent = shop.stack.transaction(&before.txid).output[before.vout as usize].clone();
        locks.push(append.lock.expect("a height"));
        let hash = keys.signature_hash(&tx, std::slice::from_ref(&spent), 0, Leaf::Daily).expect("a hash");
        let signatures = tx.input[0].witness.iter().filter_map(|item| Signature::from_slice(item).ok());
        let signatures: Vec<_> = signatures.collect();
        signed.push([0, 1].map(|n| signatures.iter().any(|s| secp.verify_schnorr(s, &hash, &keys.daily[n]).is_ok())));
        let is_coin = tx.output[1].script_pubkey == keys.log_address() && tx.output[0].script_pubkey.is_op_return();
        coins.push(is_coin && tx.output.len() == 2);
        let fee = spent.value.to_sat() - tx.output[1].value.to_sat();
        fees.push((tx.input.len(), tx.input[0].previous_output == before, fee, tx.vsize() as u64));
        before = append.coin();
    }
    let found = shop.lines();
    let text = format!("{} appends: {}", found.len(), found.join(", "));
    let lines = written.iter().map(|(kind, name, _)| format!("{kind} of {name}")).collect();
    equal("REQ-68", "one-line-in-one-append", found, lines, text);
    let text = format!("the lock times are {locks:?}");
    equal("REQ-68", "lock-time-is-the-newest-block", locks, written.iter().map(|(.., block)| *block).collect(), text);
    let good = coins.iter().filter(|is_good| **is_good).count();
    let text = format!("{good} appends have only the commitment at output 0 and the log address at output 1");
    equal("REQ-68", "next-log-coin-at-output-1", coins, vec![true; written.len()], text);
    let is_paid = |(inputs, is_next, fee, size): &(usize, bool, u64, u64)| {
        *inputs == 1 && *is_next && *fee >= FEE_RATE * size && *fee < 2 * FEE_RATE * size
    };
    let text = fees.iter().map(|(_, _, fee, size)| format!("{fee} sat for {size} vB")).collect::<Vec<_>>().join(", ");
    holds("REQ-68", "log-coin-pays-the-fee", fees.iter().all(is_paid), text);
    let bytes = file::save(files.file(shop.root).expect("the log")).expect("a file");
    let found = ["alice", "bob", "carol", "dave"].map(|name| (name, has(&bytes, name)));
    let count = readable.iter().filter(|is_there| **is_there).count();
    let text = format!("{count} entries hold their label, and the file of the log holds the words {found:?}");
    let expected = [("alice", true), ("bob", true), ("carol", true), ("dave", false)];
    equal("REQ-68", "label-readable-in-the-log", (found, readable), (expected, vec![true; written.len()]), text);
    let text = format!("{} appends with a signature of each signer", signed.len());
    equal("REQ-70", "both-signatures-in-each-append", signed, vec![[true, true]; written.len()], text);
}

/// The first log coin.
fn log_start(shop: &TestShop) -> OutPoint {
    let first = shop.log().appends()[0].tx;
    shop.stack.transaction(&first).input[0].previous_output
}

/// The answers about names that somebody has, and those of a registrar whose log coin is too small.
fn held_names(shop: &mut TestShop, buyer: &mut TestBuyer) {
    refused("REQ-65", "taken-name-refused", shop.price("alice", UNIT, false), "taken");
    // the end of the longest term is some blocks nearer now
    let height = shop.stack.height() as u32;
    let end = shop.end_of("bob").expect("a held name");
    let renewal = shop.price("bob", UNIT, true);
    let text = format!("{renewal:?} for {UNIT} blocks behind block {end}, at block {height}");
    equal("REQ-65", "price-for-a-renewal", renewal, Ok(amounts(shop, 1)), text);
    assert_eq!(shop.price("dave", UNIT, true), Err("not-held".into()));

    let order = buyer.order("dave", UNIT, false);
    let usual = shop.settings["log"]["feeRate"].clone();
    shop.restart(|shop| shop.change(|settings| settings["log"]["feeRate"] = RATE_ABOVE_THE_COIN.into()));
    let mut answer = Err(String::new());
    wait("the registrar reads its log", || {
        answer = shop.price("dave", UNIT, false);
        answer != Err("503".into())
    });
    let offer = |shop: &TestShop| shop.offer(&order).map(|signed| signed.offer().label.clone());
    let at_the_high_rate = (answer, offer(shop));
    shop.restart(|shop| shop.change(|settings| settings["log"]["feeRate"] = usual.clone()));
    wait("the registrar reads its log", || shop.price("dave", UNIT, false).is_ok());
    let found = (at_the_high_rate, offer(shop));
    let text = format!("the price and the offer at {RATE_ABOVE_THE_COIN} sat/vB, and the offer at {usual}: {found:?}");
    let no = || "log-coin".to_owned();
    equal("REQ-65", "empty-log-coin-no-offer", found, ((Err(no()), Err(no())), Ok("dave".into())), text);

    // a payment needs its confirmations and one block more before the last grace block
    let grace = 8;
    let last = end + grace - CONFIRMATIONS - 1 - 1;
    shop.stack.mine_until(last.into());
    shop.settle();
    assert_eq!(shop.price("bob", UNIT, true), Ok(amounts(shop, 1)), "at block {}", shop.stack.height());
    shop.mine(1);
    let late = shop.price("bob", UNIT, true);
    refused("REQ-65", "renewal-too-late-for-an-append-refused", late, "too-late");
}
