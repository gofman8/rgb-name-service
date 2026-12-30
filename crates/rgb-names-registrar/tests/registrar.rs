//! REQ-70, REQ-92, REQ-93, REQ-94, REQ-98: the registrar program and two signer programs with their files, two
//! nameservers, and a node whose chain the check makes. The lines are those of a person, which need no buyer.
mod common;

use std::fs;

use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use common::office::{Office, TestSales};
use common::{FEE, VALUE, pays};
use rgb_names::audit_log::Leaf;
use rgb_names_check::{equal, holds, refused};
use rgb_names_registrar::sales::LogState;
use rgb_names_registrar::writer::Step;
use rgb_names_testkit::{entry, public_key, sale};

/// The bytes of a signature in a witness.
const SIGNATURE: usize = 64;

/// A script of nobody that this check knows.
fn elsewhere() -> ScriptBuf {
    ScriptBuf::new_p2tr_tweaked(bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(public_key(77)))
}

/// Both signers allow the next offer key, and the program gets the line.
fn order_key(office: &Office, key: u8) {
    office.order(&["key", &public_key(key).to_string()]);
}

fn step(office: &Office) -> String {
    office.run("step", &[]).unwrap()
}

/// The only waiting transaction.
fn waiting(office: &Office) -> Transaction {
    let mut waiting = office.lab.core.waiting();
    assert_eq!(waiting.len(), 1);
    waiting.pop().unwrap()
}

/// The program writes the line of a person, and the next block has it.
fn write(office: &Office, key: u8) -> Transaction {
    order_key(office, key);
    let text = step(office);
    assert!(text.contains("is in the network"), "{text}");
    let tx = waiting(office);
    office.lab.core.mine();
    tx
}

#[test]
fn two_signers_sign_each_append() {
    let mut office = Office::usual();
    let txs = [write(&office, 11), write(&office, 12)];
    let signatures = |tx: &Transaction| tx.input[0].witness.iter().filter(|item| item.len() == SIGNATURE).count();
    let signed =
        |office: &Office, n: usize| office.lab.signers[n].record().iter().map(|built| built.id()).collect::<Vec<_>>();
    let ids: Vec<_> = txs.iter().map(Transaction::compute_txid).collect();
    equal(
        "REQ-70",
        "both-signatures-in-each-append",
        (txs.each_ref().map(signatures), signed(&office, 0), signed(&office, 1)),
        ([2, 2], ids.clone(), ids),
        "two appends with two signatures each, and both records hold both appends",
    );

    order_key(&office, 13);
    office.lab.signers[1].stop();
    office.lab.core.calls();
    let text = step(&office);
    let is_sent = office.lab.core.calls().contains(&"sendrawtransaction".to_owned());
    let found = (text.starts_with("waits: "), is_sent, office.lab.core.waiting().len());
    equal("REQ-70", "silent-signer-nothing-sent", found, (true, false, 0), text.trim_end());

    let begun = office.journal().pop().unwrap().id();
    office.start_signer_again(1);
    let text = step(&office);
    let found = (waiting(&office).compute_txid(), office.journal().len());
    equal("REQ-70", "goes-on-when-the-signer-is-back", found, (begun, 3), text.lines().next().unwrap_or_default());
}

/// The step says ALARM with this reason, and also later the program writes nothing.
fn alarm(office: &Office, reason: &str) -> String {
    order_key(office, 20);
    let before =
        (office.journal().len(), office.nameservers.each_ref().map(|nameserver| nameserver.txs(office.root())));
    let first = step(office);
    assert!(first.starts_with("ALARM: ") && first.contains(reason), "{first}");
    for _ in 0..3 {
        office.lab.core.mine();
        office.run("step", &[]).unwrap();
    }
    assert!(office.run("look", &[]).unwrap().contains(reason));
    let after = (office.journal().len(), office.nameservers.each_ref().map(|nameserver| nameserver.txs(office.root())));
    let is_same = before == after && office.lab.core.waiting().is_empty();
    holds("REQ-92", "nothing-written-after-an-alarm", is_same, format!("{} operations", after.0));
    first.trim_end().into()
}

#[test]
fn a_foreign_transaction_raises_an_alarm() {
    let mut office = Office::usual();
    write(&office, 11);
    write(&office, 12);
    let found = (step(&office), office.run("look", &[]).unwrap());
    let is_calm = found.0 == "nothing to do\n" && found.1.contains("is open") && !found.1.contains("ALARM");
    holds("REQ-92", "own-append-raises-none", is_calm, found.1.trim_end());

    // two stolen daily keys, one append that nobody can read
    let foreign = office.steal(|lab| lab.append(&[entry(&[sale("mallory", 1, 150)])], &[], FEE)).compute_txid();
    office.lab.core.mine();
    let text = alarm(&office, &format!("the transaction {foreign} looks like an append, and nobody can read it"));
    holds("REQ-92", "foreign-append-raises-an-alarm", true, text);
}

#[test]
fn a_wrong_payment_raises_an_alarm() {
    let mut office = Office::usual();
    write(&office, 11);
    let (coin, output) = office.coin();
    let foreign = office.steal_coin(coin, output, &elsewhere(), Leaf::Daily).compute_txid();
    let text = step(&office);
    assert!(text.contains(&format!("ALARM: the unconfirmed transaction {foreign}")), "{text}");
    office.lab.core.mine();
    let text = alarm(&office, &format!("the payment {foreign}, which is no append"));
    holds("REQ-92", "wrong-payment-raises-an-alarm", true, text);
}

#[test]
fn a_foreign_link_raises_an_alarm() {
    let mut office = Office::usual();
    write(&office, 11);
    office.sync();
    let coin = office.lab.log().read().link_coin().unwrap();
    let output = office.lab.output(coin);
    let next = common::OneLog::new(
        &office.lab.core,
        Some(office.lab.log().id()),
        rgb_names_testkit::TestKeys::new([61, 62, 63], [64, 65, 66]),
        &common::rules(common::office::DEPTH),
        [VALUE; 2],
    );
    let to = next.read().address().clone();
    let log = office.lab.log().read();
    let value = output.value - bitcoin::Amount::from_sat(1_000);
    let mut link = rgb_names::audit_log::writer::link(&log, next.id(), false, &[], &to, value).unwrap();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    office.lab.log().keys.sign(&secp, &mut link.tx, &[output], 0, Leaf::Link);
    office.lab.core.send(&link.tx).unwrap();
    let id = link.tx.compute_txid();
    assert!(step(&office).starts_with(&format!("ALARM: the unconfirmed transaction {id}")));
    office.lab.core.mine();
    order_key(&office, 12);
    let first = step(&office);
    office.lab.core.mine();
    let last = step(&office);
    let reason = format!("the transaction {id}, which this program did not make, spent the link coin\n");
    equal(
        "REQ-98",
        "foreign-link-raises-an-alarm",
        (&first, &last, office.journal().len(), office.lab.core.waiting().len()),
        (&format!("ALARM: {reason}"), &format!("the log has ended: {reason}"), 1, 0),
        first.trim_end(),
    );
}

/// An ALARM holds up no refund, and the end of the log brings every payment back whose line is not in the chain.
#[test]
fn payments_go_back_after_the_end() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    office.sent(&mut sales);
    office.lab.core.mine();
    office.step(&mut sales).unwrap();
    let begun = sales.pay(sale("begun", 2, 150), 1_000);
    let old = office.coin();
    office.sent(&mut sales);
    office.lab.core.forget();
    let height = office.lab.core.height();
    let soon = sales.pay(sale("soon", 3, 150), height + 1);
    let late = sales.pay(sale("late", 4, 150), 1_000);

    let address = office.lab.log().keys.public().log_address();
    let first = office.steal_coin(old.0, old.1, &address, Leaf::Daily);
    office.lab.core.mine();
    assert!(matches!(office.step(&mut sales), Ok(Step::GaveBack { offer, .. }) if offer == soon));
    let unreadable = office.step(&mut sales);
    assert!(matches!(&unreadable, Ok(Step::Alarm(why)) if why.contains("nobody can read it")), "{unreadable:?}");

    let coin = OutPoint::new(first.compute_txid(), 1);
    let second = office.steal_coin(coin, first.output[1].clone(), &address, Leaf::Daily).compute_txid();
    assert!(matches!(office.step(&mut sales), Ok(Step::Alarm(_))));
    office.lab.core.mine();
    // the confirmation depth of the second one
    let two = office.step(&mut sales);
    assert!(matches!(&two, Ok(Step::Alarm(why)) if why.contains(&second.to_string())), "{two:?}");
    office.lab.core.mine();
    let mut back: Vec<_> = (0..2).map(|_| office.step(&mut sales).unwrap()).collect();
    back.retain(|step| matches!(step, Step::GaveBack { reason, .. } if reason.contains("the log has ended")));
    assert_eq!(back.len(), 2);
    let ended = office.step(&mut sales);
    assert!(matches!(&ended, Ok(Step::Ended(why)) if why.contains("two unknown transactions")), "{ended:?}");
    let returned: Vec<_> = sales.returned.iter().map(|(offer, _)| *offer).collect();
    assert_eq!(returned.len(), 3);
    assert!([soon, begun, late].iter().all(|offer| returned.contains(offer)));
    let mut writer = office.writer();
    writer.step(&mut sales).unwrap();
    assert!(matches!(writer.board().status().state, LogState::Ended(_)));
    // no link repairs this
    let out = office.lab.path("request.json");
    office.next_log([7, 8, 9], [VALUE, 4 * VALUE]);
    let link = office.run("link", &["--out", out.to_str().unwrap()]);
    assert!(link.unwrap_err().contains("the log has ended"));
    let look = office.run("look", &[]).unwrap();
    assert!(look.contains(" has ended: two unknown transactions"), "{look}");
}

#[test]
fn a_person_names_a_payment_to_the_log_address() {
    let office = Office::usual();
    let address = office.lab.log().keys.public().log_address();
    let coin = |tx: Txid| format!("{tx}:0");
    let refill = |coin: &str| office.run("refill", &["--coin", coin]);
    office.lab.core.pay(&[pays(&address, 50_000)]);
    let tx = write(&office, 11);
    holds("REQ-93", "unnamed-payment-left-alone", tx.input.len() == 1, "the next append spends only the log coin");

    let payment = office.lab.core.pay_waiting(&[pays(&address, 60_000)]);
    refill(&coin(payment)).unwrap();
    order_key(&office, 12);
    step(&office);
    let of_registrar = |tx: &Transaction| tx.output[1..].iter().any(|output| output.script_pubkey == address);
    let waiting = office.lab.core.waiting();
    let append = waiting.iter().find(|tx| of_registrar(tx)).unwrap();
    let is_alone = append.input.len() == 1 && waiting.len() == 2;
    holds("REQ-93", "unconfirmed-payment-waits", is_alone, "the append before its first block does not spend it");
    office.lab.core.mine();

    let link = 2 * VALUE;
    let before = append.output[1].value.to_sat();
    let too_much = office.lab.core.pay(&[pays(&address, link - before - 60_000 + 1)]);
    let result = refill(&coin(too_much));
    refused("REQ-93", "refill-above-the-link-coin-refused", result, "and the link coin holds only");
    let most = office.lab.core.pay(&[pays(&address, link - before - 60_000)]);
    refill(&coin(most)).unwrap();
    let link_coin = office.lab.log().read().link_coin().unwrap();
    for other in [format!("{payment}:7"), link_coin.to_string()] {
        assert!(refill(&other).unwrap_err().contains("no unspent output at the log address"));
    }

    let tx = write(&office, 13);
    let coins: Vec<_> = tx.input.iter().map(|input| input.previous_output.txid).collect();
    let is_named = coins.len() == 3 && coins.contains(&payment) && coins.contains(&most);
    let more = tx.output[1].value.to_sat() - before;
    holds("REQ-93", "named-payment-in-the-next-append", is_named && more > 60_000, format!("{more} sat more"));
    assert_eq!(write(&office, 14).input.len(), 1);
}

#[test]
fn the_text_with_the_terms() {
    let office = Office::usual();
    let [first, second] = ["first", "second"].map(|name| {
        let path = office.lab.path(name);
        fs::write(&path, format!("the {name} terms\n")).unwrap();
        path.to_str().unwrap().to_owned()
    });
    let compare = |text: &str| office.run("terms", &["--text", text]);
    assert!(compare(&first).unwrap_err().contains("no settings line"));
    let settings = |terms: &str| office.order(&["settings", "--term", "30", "--grace", "5", "--terms", terms]);
    settings(&first);
    step(&office);
    office.lab.core.mine();
    assert!(compare(&first).is_ok() && compare(&second).unwrap_err().contains("the log has the hash"));
    settings(&second);
    step(&office);
    let found = (compare(&first).is_ok(), compare(&second).is_ok());
    equal("REQ-94", "terms-text-matches-its-hash", found, (false, true), "only the text of the newest settings line");
}
