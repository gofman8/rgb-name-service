//! A thief has two daily keys and spends the last log coin: with a payment, with an append that nobody can read, and
//! with an append of its own that waits. Two offline keys end the log with a link to the next one.
use bitcoin::{Amount, OutPoint, Transaction, TxOut, Txid};
use rgb_names::audit_log::{Held, Leaf};
use rgb_names_check::equal;
use rgb_names_e2e::Stack;
use rgb_names_e2e::test_office::{DEPTH, FEE, LOG_COINS, NEXT_COINS, TestOffice, keys_of, no_commitment};
use rgb_names_registrar::writer::Step;
use rgb_names_testkit::{public_key, sale};
use rgbstd::ContractId;

/// The secret offer key of the line of a person repeats this byte.
const NEW_KEY: u8 = 71;
/// The blocks until the end of each name.
const TERM: u32 = 50;

fn main() {
    let stack = Stack::from_env();
    a_wrong_payment(&stack);
    an_unreadable_append(&stack);
    a_foreign_append_waits(&stack);
}

/// A registrar with a sold name in the chain, and with a next log.
fn office(stack: &Stack) -> (TestOffice<'_>, ContractId, Option<Held>) {
    let mut office = TestOffice::new(stack, LOG_COINS);
    let next = office.next_log(1, NEXT_COINS);
    office.sell(sale("alice", 1, stack.height() as u32 + TERM));
    office.mine(DEPTH);
    let held = office.held("alice");
    assert!(held.is_some());
    (office, next, held)
}

fn alarm(office: &TestOffice, word: &str, tx: Txid) {
    let step = office.step();
    assert!(step.starts_with("ALARM: ") && step.contains(word) && step.contains(&tx.to_string()), "{step}");
}

/// The coins that the link spends.
fn inputs(stack: &Stack, link: Txid) -> Vec<OutPoint> {
    stack.transaction(&link).input.iter().map(|input| input.previous_output).collect()
}

/// A person orders a line in the next log. Gives what a reader finds then: the links, the log that goes on, the offer
/// key and the first name.
fn go_on(office: &mut TestOffice, next: ContractId) -> (usize, Option<ContractId>, bool, Option<Held>) {
    office.key_line(NEW_KEY);
    let sent = office.sent();
    office.mine(DEPTH);
    assert_eq!(sent.len(), 1);
    assert_eq!(office.operations(next).map(|log| log.last().copied()), [Some(sent[0]); 2]);
    let names = office.names(1);
    (names.links, names.log, names.key == public_key(NEW_KEY).serialize(), office.held("alice"))
}

fn a_wrong_payment(stack: &Stack) {
    let (mut office, next, held) = office(stack);
    let coin = office.log_coin();
    let rest = TxOut { value: coin.1.value - FEE, script_pubkey: keys_of(5).public().log_address() };
    let wrong = office.steal(coin, vec![no_commitment(), rest], Leaf::Daily);
    stack.send(&wrong);
    office.mine(1);
    alarm(&office, "which is no append, spent the last log coin", wrong.compute_txid());
    let link = office.link("link");
    let words = "It keeps every append, because a wrong payment spent the log coin.";
    assert!(link.text.lines().any(|line| line.starts_with(words)), "{}", link.text);
    assert_eq!(inputs(stack, link.tx).len(), 1);
    office.mine(1);
    office.go_on(next, 1);
    let found = go_on(&mut office, next);
    let text = format!("the link {} behind the payment {} keeps the append", link.tx, wrong.compute_txid());
    equal("REQ-97", "link-after-a-wrong-payment", found, (1, Some(next), true, held), text);
}

/// The transaction of the thief takes the place of two waiting appends. Their lines come into the next log.
fn an_unreadable_append(stack: &Stack) {
    let (mut office, next, held) = office(stack);
    let coin = office.log_coin();
    let sold = office.sell(sale("bob", 2, stack.height() as u32 + TERM));
    office.key_line(NEW_KEY);
    let ordered = office.sent()[0];
    let foreign = office.unreadable(coin, FEE * 10);
    stack.send(&foreign);
    let there = stack.mempool();
    assert_eq!(there, [foreign.compute_txid()], "{sold} and {ordered} are gone");
    office.mine(1);
    alarm(&office, "looks like an append, and nobody can read it", foreign.compute_txid());
    let link = office.link("link");
    let words = format!("It DROPS the transaction {}, which nobody can read.", foreign.compute_txid());
    assert!(link.text.lines().any(|line| line.starts_with(&words)), "{}", link.text);
    assert_eq!(inputs(stack, link.tx)[1..], [OutPoint::new(foreign.compute_txid(), 1)]);
    office.mine(1);
    office.go_on(next, 1);

    let again = office.step_for_buyers();
    assert!(matches!(&again, Step::Sent { tx, .. } if *tx != sold), "{again}");
    let dropped = office.step_for_buyers();
    assert!(matches!(&dropped, Step::Dropped { reason } if reason.contains("order it again")), "{dropped}");
    println!("the line of {sold} is in the next log: {again}. Of the line of {ordered} the program says: {dropped}");
    let found = go_on(&mut office, next);
    assert!(office.held("bob").is_some());
    let text = format!("the link {} drops {} and keeps the append before it", link.tx, foreign.compute_txid());
    equal("REQ-97", "link-drops-an-unreadable-append", found, (1, Some(next), true, held), text);
}

fn a_foreign_append_waits(stack: &Stack) {
    let (mut office, next, held) = office(stack);
    let foreign: Transaction = office.foreign_append(sale("stranger", 9, stack.height() as u32 + TERM), FEE);
    alarm(&office, "which this program did not make", foreign.compute_txid());
    let link = office.link("link");
    assert!(link.text.lines().any(|line| line == "It keeps every append."), "{}", link.text);
    let shared = foreign.input[0].previous_output;
    assert_eq!((stack.mempool(), inputs(stack, link.tx)[1]), (vec![link.tx], shared));
    office.mine(1);
    office.go_on(next, 1);
    let found = go_on(&mut office, next);
    assert_eq!(office.held("stranger"), None);
    let text = format!("the link {} stands in the place of the append {}", link.tx, foreign.compute_txid());
    equal("REQ-97", "link-while-a-foreign-append-waits", found, (1, Some(next), true, held), text);
    assert!(office.output(OutPoint::new(link.tx, 1)).value > Amount::ZERO);
}
