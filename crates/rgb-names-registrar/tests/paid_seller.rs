//! A renewal whose append holds its payment, at the interface of the real program: what the program takes, and what it
//! answers until the line has a block or has given way.
mod common;

use std::fs;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use bitcoin::absolute::LockTime;
use bitcoin::ecdsa::Signature;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::key::Parity;
use bitcoin::opcodes::all::OP_CHECKMULTISIG;
use bitcoin::script::PushBytesBuf;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::SighashCache;
use bitcoin::taproot::TapNodeHash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, EcdsaSighashType, OutPoint, PrivateKey, ScriptBuf, Sequence, Transaction, TxOut, Witness};
use common::buyer::Buyer;
use common::office::{DEPTH, RATE, TestSales};
use common::stand::{CONFIRMATIONS, PRICE, Part, Payer, Paying, Stand, TERM, UNITS, address, script, wait};
use common::{OneLog, PAYER, VALUE, hide_one, pays, rules, secret_file, token};
use rgb_lib::TransferStatus;
use rgb_names::audit_log::{FirstCoin, Line};
use rgb_names::clock::now;
use rgb_names::offer::SignedOffer;
use rgb_names_check::{equal, holds};
use rgb_names_registrar::fees::MAX_WAITING;
use rgb_names_registrar::keys::paid_size;
use rgb_names_registrar::service;
use rgb_names_registrar::settings::RegistrarForm;
use rgb_names_registrar::writer::Step;
use rgb_names_testkit::{NETWORK, TestKeys, TestPayer, sale};
use rgb_names_wallet::rgb::Rgb;
use rgbstd::containers::WitnessBundle;
use serde_json::{Value, json};

/// The names in the log and the numbers of their tokens.
const NAMES: [(&str, u64); 3] = [("alice", 1), ("bob", 2), ("dave", 3)];
/// The coin of a payer and the fee that it pays.
const MONEY: u64 = 60_000;
const FEE: u64 = 1_000;
/// Longer than the program waits before it tries something again.
const RETRY: Duration = Duration::from_secs(6);

fn more_blocks(settings: &mut Value) {
    (settings["sales"]["payBlocks"], settings["sales"]["appendBlocks"]) = (20.into(), 25.into());
}

/// The program sells renewals of the names that stand in the log.
fn stand() -> Stand {
    let mut stand = Stand::new(more_blocks);
    write_names(&stand);
    stand.start();
    stand
}

/// The writer sells the names before the program runs. The last append has no line, because the program does not know
/// the offers of the others.
fn write_names(stand: &Stand) -> TestSales {
    let mut sales = TestSales { waits_for_final: true, ..TestSales::default() };
    for (name, number) in NAMES {
        sales.pay(sale(name, number, 125), 1_000);
    }
    assert_eq!(stand.office.work(&mut sales), Step::Nothing);
    stand.core().mine();
    assert_eq!(stand.office.work(&mut sales), Step::Nothing);
    sales
}

fn order(stand: &Stand, name: &str, terms: u32) -> Value {
    let number = NAMES.iter().find(|(own, _)| *own == name).unwrap().1;
    json!({
        "root": stand.office.lab.root(), "name": name, "term": terms * TERM, "currency": "bitcoin",
        "refund": address(1), "token": token(&stand.office.lab, name, number).to_lower_hex_string(),
    })
}

fn renewal(stand: &Stand, name: &str, terms: u32) -> SignedOffer {
    stand.offer(&order(stand, name, terms))
}

fn line(offer: &SignedOffer) -> Line {
    let offer = offer.offer();
    Line::Renewal { label: offer.label.clone().into(), token: offer.token, end: offer.end }
}

/// What a payer of this offer puts behind the next log coin.
fn outputs(offer: &SignedOffer, fee: u64) -> [TxOut; 2] {
    let offer = offer.offer();
    let change = pays(&TestPayer::new(PAYER).script(), MONEY - offer.amount - fee);
    [pays(&script(&offer.pay_to), offer.amount), change]
}

/// The append with the line and the payment of this offer, on the last log coin.
fn append(stand: &mut Stand, offer: &SignedOffer) -> WitnessBundle {
    let coin = stand.office.lab.payer_coin(MONEY);
    append_with(stand, offer, coin, FEE)
}

fn append_with(stand: &mut Stand, offer: &SignedOffer, coin: OutPoint, fee: u64) -> WitnessBundle {
    stand.office.sync();
    stand.office.lab.paid(line(offer), &[coin], &outputs(offer, fee))
}

/// The same append with this change and a good signature of the payer.
fn signed(stand: &Stand, mut new: WitnessBundle, change: impl FnOnce(&mut Transaction)) -> WitnessBundle {
    change(&mut new.tx);
    let spent: Vec<_> = new.tx.input.iter().map(|input| stand.office.lab.output(input.previous_output)).collect();
    TestPayer::new(PAYER).sign(&mut new.tx, &spent);
    new
}

fn paying(stand: &Stand, new: &WitnessBundle) -> Paying {
    let (append, keys) =
        (Some(stand.office.lab.log().part(new)), vec![TestPayer::new(PAYER).key(); new.tx.input.len() - 1]);
    Paying { append, keys, ..new.tx.clone().into() }
}

/// The answer has the append of the payer, and the node has it too.
#[track_caller]
fn is_written(stand: &Stand, offer: &SignedOffer, paying: &Paying) {
    assert_eq!(stand.append(offer, paying), paying.txid());
    let is_there = || stand.core().waiting().iter().any(|tx| tx.compute_txid() == paying.txid());
    wait("the append of the payer", || is_there().then_some(()));
}

fn two_blocks(stand: &Stand) {
    (0..2).for_each(|_| assert!(stand.core().mine_these(&[]) > 0));
}

/// Waits until the append of the payer has given way.
#[track_caller]
fn gives_way(stand: &Stand, offer: &SignedOffer, paying: &Paying) {
    wait("a no", || (stand.pay(offer, paying) == json!({ "no": "void" })).then_some(()));
}

#[test]
fn a_renewal_with_its_payment() {
    let mut stand = stand();
    let offer = renewal(&stand, "alice", 1);
    let [first, second] = [0; 2].map(|_| append(&mut stand, &offer)).map(|new| paying(&stand, &new));
    assert_eq!(stand.pay(&offer, &first)["yes"], true);
    // the program can stop at any place of its first step
    stand.stop();
    stand.start();
    is_written(&stand, &offer, &first);
    // the same question again gets the same answer, and another payment gets nothing
    let answer = stand.pay(&offer, &first);
    let fact = format!("the first payment is {}", first.txid());
    equal("REQ-142", "one-append-for-an-offer", stand.pay(&offer, &second), json!({ "no": "paid" }), fact);
    stand.core().mine();
    stand.told(&first.txid().to_string());
    assert_eq!(stand.pay(&offer, &first), answer);
    // the next renewal begins at the new end
    let next = renewal(&stand, "alice", 2);
    assert_eq!(next.offer().end, offer.offer().end + 2 * TERM);
    let third = append(&mut stand, &next);
    let third = paying(&stand, &third);
    assert_eq!(stand.pay(&next, &third)["yes"], true);
    is_written(&stand, &next, &third);
    assert_eq!(stand.paying_to(&script(&address(1))), []);
}

/// A refused append leaves nothing behind, so the payer can bring another one or pay in the ordinary way.
#[test]
fn an_append_that_the_program_refuses() {
    let mut stand = stand();
    // this end is above the longest term behind the last append, and not behind the newest block
    stand.core().mine_to(115);
    let [offer, longest, bob, dave] =
        [("alice", 1), ("alice", 4), ("bob", 1), ("dave", 1)].map(|(name, terms)| renewal(&stand, name, terms));
    let mut order = stand.sale("carol", &address(1));
    // a short sale could be too late already, if the program made its offer before it saw the newest blocks
    order["term"] = (4 * TERM).into();
    let sale = stand.offer(&order);
    // the coins come first, so that no block comes between the questions
    let (payer, [old, wrapped]) = (TestPayer::new(PAYER), old_scripts());
    let to = |script: &ScriptBuf| pays(script, MONEY);
    let own = payer.script();
    let and_script = ScriptBuf::new_p2tr(&Secp256k1::new(), payer.key(), Some(TapNodeHash::from_byte_array([7; 32])));
    let coins = [&own, &own, &own, &own, &script(&dave.offer().pay_to), &old, &wrapped, &own, &and_script].map(to);
    let coins = stand.core().pay(&coins);
    let [coin, other, spent, paid, registrars, old, wrapped, sent, and_script] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8].map(|n| OutPoint::new(coins, n));
    let elsewhere = payer.spend(spent, &to(&payer.script()), vec![pays(&payer.script(), MONEY - FEE)]);
    stand.core().mine_these(&[elsewhere]);
    let young = OutPoint::new(stand.core().pay_waiting(&[to(&payer.script())]), 0);
    // a waiting transaction of the payer spends this one
    stand.core().send(&payer.spend(sent, &to(&payer.script()), vec![pays(&own, MONEY - FEE)])).unwrap();
    // the ordinary payment of another offer spends this one
    let ordinary = payer.spend(paid, &to(&payer.script()), outputs(&bob, FEE).into());
    assert_eq!(stand.pay(&bob, &ordinary.into())["yes"], true);

    let good = append_with(&mut stand, &offer, coin, FEE);
    let tip = stand.core().height();
    let lab = &mut stand.office.lab;
    let of_another = lab.paid(line(&longest), &[coin], &outputs(&offer, FEE));
    let mut with_old_block = lab.paid(line(&longest), &[coin], &outputs(&longest, FEE));
    with_old_block.tx.lock_time = LockTime::from_consensus(50);
    let first = &order["first"];
    let first = FirstCoin {
        first_coin: OutPoint::new(first["txid"].as_str().unwrap().parse().unwrap(), 0),
        time: 1_700_000_000,
        random_number: 1,
    };
    let of_sale = Line::Sale { label: "carol".into(), first, end: sale.offer().end };
    let of_sale = lab.paid(of_sale, &[coin], &outputs(&sale, FEE));
    let last = lab.logs[0].bundles.pop().unwrap();
    let on_old_coin = lab.paid(line(&offer), &[coin], &outputs(&offer, FEE));
    lab.logs[0].bundles.push(last);
    let [old, wrapped] = [old, wrapped].map(|coin| {
        let mut new = lab.paid(line(&offer), &[coin], &outputs(&offer, FEE));
        sign_old(&mut new.tx, &lab.output(coin));
        new
    });
    let and_script = lab.paid(line(&offer), &[and_script], &outputs(&offer, FEE));
    let link = lab.log().keys.public().link_address();

    let changed = |change: &dyn Fn(&mut Transaction)| {
        let mut new = good.clone();
        change(&mut new.tx);
        new
    };
    let coin_of = |coin: OutPoint| changed(&|tx| tx.input[1].previous_output = coin);
    let with_change = |satoshis: u64| changed(&|tx| tx.output[3].value = Amount::from_sat(satoshis));
    let strange = OutPoint::new(good.tx.compute_txid(), 9);
    let least = RATE * paid_size(&good.tx);
    let low = MONEY - PRICE - (least - 1);
    let mut foreign = good.clone();
    TestPayer::new(PAYER + 1).sign(&mut foreign.tx, &[good.tx.output[1].clone(), to(&payer.script())]);
    let script_sig = ScriptBuf::from_bytes(vec![0]);
    let [spent_input, signature, script] = [
        "transaction an input is missing or spent",
        "transaction an input has no good signature",
        "transaction an input can hide a script",
    ];
    // the fee pays for the bytes, but a node counts each of these two outputs like 400 virtual bytes
    let key = payer.key().public_key(Parity::Even);
    let costly = ScriptBuf::builder().push_int(1).push_key(&key.into()).push_int(1).push_opcode(OP_CHECKMULTISIG);
    let costly = pays(&costly.into_script(), 1_000);
    let costs = 2 * (1_000 + RATE * costly.size() as u64);
    let costly = signed(&stand, good.clone(), |tx| {
        tx.output[3].value = Amount::from_sat(MONEY - PRICE - least - costs);
        tx.output.extend([costly.clone(), costly]);
    });
    let dust = changed(&|tx| tx.output.extend([pays(&link, 329), pays(&link, 0)]));
    let twice = stand.office.lab.paid(line(&offer), &[coin, coin], &outputs(&offer, FEE));
    let hidden = signed(&stand, hide_one(&stand.office.lab, &good), |_| {});
    let empty = signed(&stand, good.clone(), |tx| tx.output[0].script_pubkey = ScriptBuf::new_op_return([7; 32]));
    let cases = [
        ("append", twice),
        ("append", hidden),
        ("append", empty),
        ("append", of_another),
        ("append", changed(&|tx| tx.lock_time = LockTime::from_consensus(1 << 30))),
        ("append", changed(&|tx| tx.version = Version::ONE)),
        ("append", changed(&|tx| tx.input[0].sequence = Sequence::MAX)),
        ("append", changed(&|tx| tx.output[1].value += Amount::from_sat(1))),
        ("append", changed(&|tx| tx.output[1].value -= Amount::from_sat(1))),
        ("append", changed(&|tx| tx.output[1].script_pubkey = link.clone())),
        ("log-moved", on_old_coin),
        ("log-moved", changed(&|tx| tx.input.swap(0, 1))),
        ("transaction tx-size", changed(&|tx| tx.input[1].witness.push([7; 2_000]))),
        ("transaction tx-size", changed(&|tx| tx.output = [&tx.output[..], &vec![pays(&link, 330); 60]].concat())),
        ("amount", gives_offer(&good, &[PRICE - 1])),
        ("amount", gives_offer(&good, &[PRICE + 1])),
        ("amount", gives_offer(&good, &[PRICE / 2, PRICE / 2])),
        ("amount", gives_offer(&good, &[])),
        ("amount", changed(&|tx| tx.output[2].script_pubkey = link.clone())),
        ("amount", with_change(MONEY)),
        ("young-history", coin_of(young)),
        (spent_input, coin_of(spent)),
        (spent_input, coin_of(strange)),
        ("coin", coin_of(registrars)),
        ("coin", coin_of(paid)),
        ("low-fee", with_change(low)),
        ("low-fee", costly),
        ("transaction dust", signed(&stand, dust, |tx| tx.output[3].value -= Amount::from_sat(329))),
        (spent_input, signed(&stand, good.clone(), |tx| tx.input[1].previous_output = sent)),
        (signature, coin_of(other)),
        (signature, foreign),
        (signature, changed(&|tx| tx.input[1].witness = Witness::new())),
        (signature, changed(&|tx| tx.input[1].script_sig = script_sig.clone())),
        (signature, changed(&|tx| tx.input[0].script_sig = script_sig.clone())),
        (script, old),
        (script, wrapped),
        (script, and_script),
    ];
    let answers = cases.iter().map(|(why, new)| (Ok(json!({ "no": why })), stand.answer(&offer, &paying(&stand, new))));
    let wrong: Vec<_> = answers.filter(|(no, answer)| no != answer).collect();
    let fact = format!("{} other appends, other answers {wrong:?}", cases.len());
    holds("REQ-142", "bad-append-refused", wrong.is_empty(), fact);
    // the program does not have the block yet that the payer has
    let ahead = changed(&|tx| tx.lock_time = LockTime::from_consensus(tip + 1));
    assert_eq!(stand.answer(&offer, &paying(&stand, &ahead)), Err(503));
    // each key belongs to one input
    let (own_key, other_key) = (payer.key(), TestPayer::new(PAYER + 1).key());
    for keys in [vec![], vec![other_key], vec![own_key; 2]] {
        let wrong = Paying { keys, ..paying(&stand, &good) };
        assert_eq!(stand.answer(&offer, &wrong), Ok(json!({ "no": script })));
    }
    assert_eq!(stand.answer(&longest, &paying(&stand, &with_old_block)), Ok(json!({ "no": "line" })));
    assert_eq!(stand.answer(&sale, &paying(&stand, &of_sale)), Ok(json!({ "no": "append" })));
    let whole = paying(&stand, &good);
    let part_of_another = Paying { append: paying(&stand, &with_change(low)).append, ..whole.clone() };
    let another_log =
        OneLog::new(stand.core(), None, TestKeys::new([61, 62, 63], [64, 65, 66]), &rules(DEPTH), [VALUE; 2]);
    let of_another_log = Paying { append: Some(another_log.part(&good)), ..whole.clone() };
    for wrong in [part_of_another, of_another_log, Paying { append: Some(vec![]), ..whole.clone() }] {
        assert_eq!(stand.answer(&offer, &wrong), Ok(json!({ "no": "append" })));
    }
    // the program looks at the coins only at the newest block of its two servers
    stand.fault.stands_at.store(tip, Ordering::SeqCst);
    stand.core().mine_these(&[]);
    assert_eq!(stand.answer(&offer, &whole), Err(503));
    stand.fault.stands_at.store(0, Ordering::SeqCst);
    // a block shortens the line of the waiting appends
    stand.core().refuse(Some("too-large-cluster"));
    assert_eq!(stand.answer(&offer, &whole), Err(503));
    stand.core().refuse(None);
    let is_clean = stand.entry(&offer).get("payment").is_none();
    holds("REQ-142", "refused-append-leaves-nothing", is_clean, "the file of the offer has no payment");

    // the program tells the least fee rate together with the price, and this fee is enough
    let mut question = json!({ "root": stand.office.lab.root(), "name": "dave", "term": TERM, "renewal": true });
    let amounts = json!({ "bitcoin": PRICE.to_string() });
    assert_eq!(stand.ask("price", &question), Ok(json!({ "amounts": amounts })));
    question["append"] = true.into();
    assert_eq!(stand.ask("price", &question), Ok(json!({ "amounts": amounts, "feeRate": RATE })));
    question["renewal"] = false.into();
    assert_eq!(stand.ask("price", &question), Err(400));
    let least = append_with(&mut stand, &offer, coin, least);
    let least = paying(&stand, &least);
    assert_eq!(stand.pay(&offer, &least)["yes"], true);
    is_written(&stand, &offer, &least);
    let (fee, size) = stand.core().fee(&least.txid()).unwrap();
    equal("REQ-142", "least-fee-rate-told-and-enough", fee, RATE * size, format!("{fee} sat for {size} vB"));
    // another append has taken the log coin
    let moved = stand.office.lab.paid(line(&dave), &[other], &outputs(&dave, FEE));
    assert_eq!(stand.answer(&dave, &paying(&stand, &moved)), Ok(json!({ "no": "log-moved" })));
    stand.core().mine_to(dave.offer().pay_until);
    let late = append(&mut stand, &dave);
    assert_eq!(stand.pay(&dave, &paying(&stand, &late)), json!({ "no": "late" }));
    assert_eq!(stand.entry(&dave).get("payment"), None);
}

fn old_key() -> PrivateKey {
    PrivateKey::from_slice(&[PAYER; 32], bitcoin::Network::Regtest).unwrap()
}

/// Two older scripts of a payer. Its signature, or a script, stands outside of the witness.
fn old_scripts() -> [ScriptBuf; 2] {
    let key = old_key().public_key(&Secp256k1::new());
    [ScriptBuf::new_p2pkh(&key.pubkey_hash()), ScriptBuf::new_p2wpkh(&key.wpubkey_hash().unwrap()).to_p2sh()]
}

/// Signs input 1, which spends a coin at one of them. The signature is good.
fn sign_old(tx: &mut Transaction, spent: &TxOut) {
    let (secp, sighash_type) = (Secp256k1::new(), EcdsaSighashType::All);
    let (secret, key) = (old_key().inner, old_key().public_key(&secp));
    let sign = |message: Message| Signature { signature: secp.sign_ecdsa(&message, &secret), sighash_type };
    let mut cache = SighashCache::new(&*tx);
    let (script_sig, witness) = if spent.script_pubkey.is_p2sh() {
        let program = ScriptBuf::new_p2wpkh(&key.wpubkey_hash().unwrap());
        let hash = cache.p2wpkh_signature_hash(1, &program, spent.value, sighash_type).unwrap();
        let program = PushBytesBuf::try_from(program.into_bytes()).unwrap();
        (ScriptBuf::builder().push_slice(program), Witness::p2wpkh(&sign(hash.into()), &key.inner))
    } else {
        let hash = cache.legacy_signature_hash(1, &spent.script_pubkey, sighash_type.to_u32()).unwrap();
        (ScriptBuf::builder().push_slice(sign(hash.into()).serialize()).push_key(&key), Witness::new())
    };
    (tx.input[1].script_sig, tx.input[1].witness) = (script_sig.into_script(), witness);
}

/// The same append with these outputs for the offer.
fn gives_offer(good: &WitnessBundle, amounts: &[u64]) -> WitnessBundle {
    let mut new = good.clone();
    let output = new.tx.output.remove(2);
    new.tx.output.extend(amounts.iter().map(|amount| pays(&output.script_pubkey, *amount)));
    new
}

/// The answers of the nameserver get lost, so the append of the payer has begun and does not come into the network.
#[test]
fn an_append_that_gives_way() {
    let mut stand = stand();
    let [alice, bob] = ["alice", "bob"].map(|name| renewal(&stand, name, 1));
    let [first, second] = [&alice, &bob].map(|offer| append(&mut stand, offer)).map(|new| paying(&stand, &new));
    stand.office.nameserver.mute(true);
    assert_eq!(stand.pay(&alice, &first), json!({ "yes": true }));
    stand.told("no nameserver has the operation");
    assert_eq!(stand.answer(&alice, &first), Ok(json!({ "yes": true })));
    // nobody else gets the log coin or the name
    assert_eq!(stand.answer(&bob, &second), Err(503));
    assert_eq!(stand.ask("order", &order(&stand, "alice", 2)), Ok(json!({ "no": "taken" })));
    assert_eq!(renewal(&stand, "alice", 1), alice);
    two_blocks(&stand);
    gives_way(&stand, &alice, &first);
    assert_eq!(stand.entry(&bob).get("payment"), None);

    // the offer is over, and the same order gets another one
    let next = renewal(&stand, "alice", 1);
    assert_ne!(next.offer().digest(), alice.offer().digest());
    let third = append(&mut stand, &next);
    let third = paying(&stand, &third);
    stand.office.nameserver.mute(false);
    assert_eq!(stand.pay(&bob, &second)["yes"], true);
    is_written(&stand, &bob, &second);
    assert_eq!(stand.pay(&next, &third), json!({ "no": "log-moved" }));
    let fact = "a new offer for the same name is there";
    equal("REQ-142", "void-offer-stays-over", stand.pay(&alice, &first), json!({ "no": "void" }), fact);
    stand.core().mine();
    let asks = || {
        // the program answers only when it has seen the newest block
        stand.pay(&next, &third);
        stand.core().calls();
        stand.core().mine_these(&[]);
        stand.pay(&next, &third);
        stand.core().calls().iter().any(|call| call.ends_with(&first.txid().to_string()))
    };
    let early = asks();
    stand.core().mine_to(stand.core().height() + CONFIRMATIONS);
    let fact = "the program asks for its payment until another append is deep in the chain";
    equal("REQ-142", "void-offer-costs-nothing-more", [early, asks()], [true, false], fact);
    assert_eq!(stand.paying_to(&script(&address(1))), []);
}

/// All places for waiting appends but the last one are full, so the append of an accepted payer has not begun.
#[test]
fn the_next_payer_waits_for_the_first_one() {
    let mut stand = Stand::new(more_blocks);
    let mut sales = write_names(&stand);
    sales.sell("name", MAX_WAITING - 2);
    assert_eq!(stand.office.work(&mut sales), Step::Nothing);
    assert_eq!(stand.core().waiting().len() as u64, MAX_WAITING - 1);
    stand.start();
    let [alice, bob] = ["alice", "bob"].map(|name| renewal(&stand, name, 1));
    // a block with the coins alone
    let coins = [0; 2].map(|_| stand.core().pay_waiting(&[pays(&TestPayer::new(PAYER).script(), MONEY)]));
    let txs = coins.map(|coin| stand.transaction(coin));
    stand.core().mine_these(&txs);
    let [first, second] = [(&alice, coins[0]), (&bob, coins[1])].map(|(offer, coin)| {
        let new = append_with(&mut stand, offer, OutPoint::new(coin, 0), FEE);
        paying(&stand, &new)
    });
    assert_eq!(stand.pay(&alice, &first), json!({ "yes": true }));
    stand.told("64 appends wait for a block");
    assert_eq!(stand.answer(&bob, &second), Err(503));
    assert_eq!(stand.answer(&alice, &first), Ok(json!({ "yes": true })));
    stand.core().mine();
    is_written(&stand, &alice, &first);
    let fact = "the first payer has the log coin, and the second one builds again";
    equal("REQ-142", "second-payer-waits", stand.pay(&bob, &second), json!({ "no": "log-moved" }), fact);
}

/// The payment of a sale has its confirmations, and all places for appends are full. An append with a payment would go
/// before the line of the sale, again and again, so the program takes none.
#[test]
fn a_payer_waits_for_an_older_line() {
    let mut stand = Stand::new(more_blocks);
    let mut sales = write_names(&stand);
    sales.sell("name", MAX_WAITING - 1);
    assert_eq!(stand.office.work(&mut sales), Step::Nothing);
    assert_eq!(stand.core().waiting().len() as u64, MAX_WAITING);
    stand.start();
    let first = stand.core().pay_waiting(&[pays(&script(&address(200)), 1_000)]);
    let coin = stand.core().pay_waiting(&[pays(&TestPayer::new(PAYER).script(), MONEY)]);
    stand.core().mine_these(&[stand.transaction(first), stand.transaction(coin)]);
    let sale = stand.offer(&json!({
        "root": stand.office.lab.root(), "name": "carol", "term": 4 * TERM, "currency": "bitcoin", "refund": address(1),
        "first": { "txid": first, "vout": 0, "time": 1_700_000_000, "random": "1" },
    }));
    let paid = stand.bitcoin(&sale, sale.offer().amount);
    assert_eq!(stand.pay(&sale, &paid)["yes"], true);
    let alice = renewal(&stand, "alice", 1);
    stand.confirm(&paid);
    stand.told("64 appends wait for a block");
    let new = append_with(&mut stand, &alice, OutPoint::new(coin, 0), FEE);
    let new = paying(&stand, &new);
    assert_eq!(stand.answer(&alice, &new), Err(503));
    stand.core().mine();
    let append = stand.append(&sale, &paid);
    let fact = format!("the line of the sale stands in {append}");
    equal("REQ-142", "older-line-comes-first", stand.pay(&alice, &new), json!({ "no": "log-moved" }), fact);
}

/// Somebody pays for a free name whose first coin never gets a block, so its line never comes. A payer of a renewal does not
/// wait for this line.
#[test]
fn a_sale_that_cannot_go_on_stops_no_payer() {
    let mut stand = stand();
    let coin = stand.office.lab.payer_coin(MONEY);
    let first = stand.core().pay_waiting(&[pays(&script(&address(200)), 1_000)]);
    let mut order = stand.sale("carol", &address(1));
    (order["first"]["txid"], order["term"]) = (json!(first), (4 * TERM).into());
    let sale = stand.offer(&order);
    let paid = stand.bitcoin(&sale, sale.offer().amount);
    assert_eq!(stand.pay(&sale, &paid)["yes"], true);
    let alice = renewal(&stand, "alice", 1);
    stand.confirm(&paid);
    let new = append_with(&mut stand, &alice, coin, FEE);
    let new = paying(&stand, &new);
    // the program answers nobody before it has read the newest block
    let mut answers = (0..50).map(|_| {
        thread::sleep(Duration::from_millis(100));
        stand.answer(&alice, &new)
    });
    let found = answers.find(Result::is_ok);
    let fact = "the first coin of the other one waits for a block";
    equal("REQ-142", "sale-that-cannot-go-on-stops-no-payer", found, Some(Ok(json!({ "yes": true }))), fact);
    is_written(&stand, &alice, &new);
}

/// A thief with offline keys ends the log and drops the append behind its block. Then the money goes back.
#[test]
fn a_line_that_never_counts() {
    let mut stand = stand();
    let offer = renewal(&stand, "alice", 1);
    let new = append(&mut stand, &offer);
    let paying = paying(&stand, &new);
    assert_eq!(stand.pay(&offer, &paying)["yes"], true);
    is_written(&stand, &offer, &paying);
    stand.core().mine();
    drop_newest(&mut stand);
    refund_block(&stand);
    let refund = stand.refund(&offer, &paying);
    assert_eq!(refund.input[0].previous_output, OutPoint::new(paying.txid(), 2));
    assert_eq!(refund.output[0].script_pubkey, script(&address(1)));
    let (told, sent) = (stand.pay(&offer, &paying)["refund"]["txid"].clone(), refund.compute_txid());
    equal("REQ-142", "lost-line-money-goes-back", told, json!(sent.to_string()), format!("the refund is {sent}"));
}

/// The link gets the depth of the log.
fn drop_newest(stand: &mut Stand) {
    stand.office.sync();
    let before = Some(stand.office.lab.log().id());
    let next = OneLog::new(stand.core(), before, TestKeys::new([61, 62, 63], [64, 65, 66]), &rules(DEPTH), [VALUE; 2]);
    let link = stand.office.drop_newest(&next);
    stand.core().mine_these(&[link]);
    stand.core().mine_to(stand.core().height() + u32::from(DEPTH) - 1);
}

/// The seller asks for the block of a payment that goes back at the next block at the latest.
fn refund_block(stand: &Stand) {
    stand.told("a payment goes back");
    assert!(stand.core().mine_these(&[]) > 0);
}

#[test]
fn a_renewal_in_units() {
    let (mut stand, mut payer) = Stand::with_asset_and(more_blocks);
    stand.stop();
    fs::create_dir(stand.office.lab.path("copy")).unwrap();
    secret_file(&stand.office.folder.join("password"), "word");
    stand.change(|settings| {
        (settings["log"]["copy"], settings["sales"]["copyPasswordFile"]) = ("../copy".into(), "password".into());
    });
    write_names(&stand);
    stand.start();
    let mut offer = |name: &str| {
        let mut order = order(&stand, name, 1);
        (order["currency"], order["refund"]) = (payer.id().into(), payer.invoice().into());
        stand.offer(&order)
    };
    let [alice, bob] = ["alice", "bob"].map(&mut offer);
    stand.office.sync();
    let mut append = |stand: &Stand, offer: &SignedOffer, units: u64| {
        payer.append(&stand.office.lab, line(offer), &[Part::new(offer, units)])
    };
    // the program has no units and no payment behind a refused one
    let [good, less] = [UNITS, UNITS - 1].map(|units| append(&stand, &alice, units));
    assert_eq!(stand.pay(&alice, &less), json!({ "no": "amount" }));
    let without = Paying { file: None, ..good.clone() };
    let with_another = Paying { file: less.file.clone(), ..good.clone() };
    for wrong in [without, with_another] {
        assert_eq!(stand.answer(&alice, &wrong), Ok(json!({ "no": "consignment" })));
    }
    assert_eq!(stand.entry(&alice).get("payment"), None);

    // an append that gives way costs no units
    let other = append(&stand, &bob, UNITS);
    stand.office.nameserver.mute(true);
    assert_eq!(stand.pay(&bob, &other), json!({ "yes": true }));
    stand.told("no nameserver has the operation");
    two_blocks(&stand);
    gives_way(&stand, &bob, &other);
    stand.office.nameserver.mute(false);

    // the wallet takes the units behind the block, and not before
    assert_eq!(stand.pay(&alice, &good)["yes"], true);
    is_written(&stand, &alice, &good);
    stand.core().mine_these(&[]);
    thread::sleep(RETRY);
    let is_taken = |stand: &Stand| stand.entry(&alice)["payment"]["isTaken"].as_bool().unwrap_or_default();
    holds("REQ-142", "units-only-behind-the-block", !is_taken(&stand), "a block without the append takes no units");
    stand.core().mine();
    wait("the units", || is_taken(&stand).then_some(()));
    stand.stop();
    let units = |stand: &Stand, wallet: Rgb| [&alice, &bob].map(|offer| received(stand, &wallet, offer));
    assert_eq!(units(&stand, stand.wallet()), [Some(UNITS), None]);
    // the program ended before the copy got them
    let mut entry = stand.entry(&alice);
    entry["payment"]["isTaken"] = false.into();
    fs::write(stand.entry_path(&alice), entry.to_string()).unwrap();
    fs::remove_file(stand.office.lab.path("copy").join("wallet.backup")).unwrap();
    // in the meantime the append gets all its confirmations
    (0..CONFIRMATIONS).for_each(|_| assert!(stand.core().mine_these(&[]) > 0));
    stand.start();
    wait("the units", || is_taken(&stand).then_some(()));
    stand.stop();
    assert_eq!(units(&stand, wallet_of_copy(&stand)), [Some(UNITS), None]);

    // a line that never counts gives them back
    stand.start();
    drop_newest(&mut stand);
    refund_block(&stand);
    let refund = stand.refund(&alice, &good);
    assert!(refund.input.iter().any(|input| input.previous_output.txid == good.txid()));
}

/// An earlier payment gave one unit each to the invoices of two renewals, and it stands in the history of the units that
/// pay for a sale. A wallet that takes these units ends both receives.
#[test]
fn units_with_a_payment_for_a_renewal_in_their_history() {
    let (mut stand, mut payer) = Stand::with_asset_and(more_blocks);
    stand.stop();
    write_names(&stand);
    stand.start();
    let in_units = |payer: &mut Payer, mut order: Value| {
        (order["currency"], order["refund"]) = (payer.id().into(), payer.invoice().into());
        stand.offer(&order)
    };
    let mut buyer = Buyer::new(stand.core());
    buyer.rgb.import_contract(payer.contract().as_ref()).unwrap();
    let (invoice, receive) = buyer.rgb.sale_invoice(&payer.asset(), UNITS, 1, now()).unwrap();
    let [alice, bob] = ["alice", "bob"].map(|name| in_units(&mut payer, order(&stand, name, 1)));
    let to_buyer = Part { invoice: &invoice, units: UNITS, is_other: false };
    let small = payer.give(&[Part::new(&alice, 1), Part::new(&bob, 1), to_buyer]);
    buyer.rgb.take_transfer(small.file.as_ref().unwrap(), receive).unwrap();
    stand.core().mine_these(std::slice::from_ref(&small.transaction));
    (1..CONFIRMATIONS).for_each(|_| assert!(stand.core().mine_these(&[]) > 0));
    buyer.rgb.refresh().unwrap();
    let carol = in_units(&mut payer, stand.sale("carol", ""));
    let ordinary = buyer.pay(&payer.asset(), &carol);
    assert!(ordinary.transaction.input.iter().any(|input| input.previous_output.txid == small.txid()));

    let append = |payer: &mut Payer, stand: &mut Stand, offer: &SignedOffer| {
        stand.office.sync();
        payer.append(&stand.office.lab, line(offer), &[Part::new(offer, UNITS)])
    };
    let first = append(&mut payer, &mut stand, &alice);
    assert_eq!(stand.pay(&alice, &first)["yes"], true);
    is_written(&stand, &alice, &first);
    let early = stand.answer(&carol, &ordinary);
    stand.core().mine();
    payer.keep_append();
    assert_eq!(stand.pay(&carol, &ordinary), json!({ "yes": true }), "{early:?}");
    let second = append(&mut payer, &mut stand, &bob);
    let closed = stand.pay(&bob, &second);
    equal("REQ-142", "closed-receive-takes-no-append", closed, json!({ "no": "no-offer" }), "its units would be lost");
    if early.is_err() {
        wait("the units", || (stand.entry(&alice)["payment"]["isTaken"] == true).then_some(()));
    }
    stand.stop();
    let wallet = stand.wallet();
    let units = [&alice, &carol].map(|offer| received(&stand, &wallet, offer));
    let fact = "the ordinary payment waits for the block of the append";
    equal("REQ-142", "units-of-an-append-come-first", (early, units), (Err(503), [Some(UNITS); 2]), fact);
}

/// The network drops the append of a payer, and the offer is over. Then somebody brings the append into a block. The
/// file that the payer sends in the meantime takes nothing away.
#[test]
fn a_line_that_counts_behind_a_void() {
    let (mut stand, mut payer) = Stand::with_asset_and(more_blocks);
    stand.stop();
    write_names(&stand);
    stand.start();
    let mut order = order(&stand, "alice", 1);
    (order["currency"], order["refund"]) = (payer.id().into(), payer.invoice().into());
    let offer = stand.offer(&order);
    stand.office.sync();
    let good = payer.append(&stand.office.lab, line(&offer), &[Part::new(&offer, UNITS)]);
    assert_eq!(stand.pay(&offer, &good)["yes"], true);
    is_written(&stand, &offer, &good);
    let whole = stand.transaction(good.txid());
    stand.core().ask_rate(1_000);
    stand.core().forget();
    stand.core().mine_these(&[]);
    gives_way(&stand, &offer, &good);
    let another = Paying { file: Some(vec![7; 100]), ..good.clone() };
    assert_eq!(stand.pay(&offer, &another), json!({ "no": "void" }));
    stand.core().ask_rate(0);
    stand.core().mine_these(&[whole]);
    wait("the units", || stand.entry(&offer)["payment"]["isTaken"].as_bool().filter(|is_taken| *is_taken));
    let answer = stand.pay(&offer, &good);
    let is_good = answer["yes"] == true && answer["append"]["txid"] == json!(good.txid().to_string());
    holds("REQ-142", "void-line-counts-after-all", is_good, format!("the append is {}", answer["append"]["txid"]));
    // its block leaves the chain, and nobody brings the append again
    stand.core().ask_rate(1_000);
    stand.core().replace(stand.core().height(), vec![vec![], vec![]]);
    stand.core().forget();
    gives_way(&stand, &offer, &good);
}

/// The units that the wallet has got for this offer. None: it still waits for them.
fn received(stand: &Stand, wallet: &Rgb, offer: &SignedOffer) -> Option<u64> {
    let receive = stand.entry(offer)["receive"].as_i64().unwrap() as i32;
    let found = wallet.receive_of(receive).unwrap().unwrap();
    (found.status != TransferStatus::WaitingCounterparty).then_some(found.units)
}

/// The wallet of a new computer with the settings, the seed and the copy.
fn wallet_of_copy(stand: &Stand) -> Rgb {
    let new = stand.office.lab.path("new");
    fs::create_dir(&new).unwrap();
    for name in ["settings.json", "seed", "password"] {
        fs::copy(stand.office.folder.join(name), new.join(name)).unwrap();
    }
    service::take_copy(&new).unwrap();
    let form = RegistrarForm::load(&new).unwrap().sales.unwrap();
    service::open_wallet(&new, &form, NETWORK).unwrap()
}
