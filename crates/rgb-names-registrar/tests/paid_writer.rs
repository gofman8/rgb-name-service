//! The writer and the append of a renewal that holds its payment. The payer builds it on the last log coin, so it comes
//! before every other line, and it gives way if it cannot come into the network.
mod common;

use std::time::{Duration, Instant};
use std::{fs, thread};

use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, Txid};
use common::office::{Office, RATE, TestSales, first_input};
use common::{FEE, OneLog, PAYER, VALUE, hide_one, pays, renewal, rules};
use rgb_names::audit_log::{Id, Leaf, Line, file};
use rgb_names_check::{equal, holds};
use rgb_names_registrar::fees::MAX_WAITING;
use rgb_names_registrar::journal::{Journal, Origin};
use rgb_names_registrar::writer::Step;
use rgb_names_testkit::{TestKeys, TestPayer, entry, public_key, sale};
use rgbstd::containers::WitnessBundle;

/// The coin of a payer, what the registrar gets, and the fee.
const MONEY: u64 = 40_000;
const PRICE: u64 = 10_000;
const PAID_FEE: u64 = 1_000;
/// The first bytes of the daily keys of the next log.
const NEXT: [u8; 3] = [7, 8, 9];

/// The registrar has sold the name alice, and the sale has a block.
fn office() -> (Office, TestSales) {
    let office = Office::usual();
    let mut sales = TestSales::default();
    sales.pay(sale("alice", 1, 120), 1_000);
    office.sent(&mut sales);
    office.lab.core.mine();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    (office, sales)
}

fn alice(office: &Office, end: u32) -> Line {
    renewal(&office.lab, "alice", 1, end)
}

/// The append with this line on the last log coin that the first nameserver shows. It spends a new coin of the payer.
fn append(office: &mut Office, line: Line) -> WitnessBundle {
    let coin = office.lab.payer_coin(MONEY);
    append_with(office, line, coin)
}

fn append_with(office: &mut Office, line: Line, coin: OutPoint) -> WitnessBundle {
    office.sync();
    let change = pays(&TestPayer::new(PAYER).script(), MONEY - PRICE - PAID_FEE);
    office.lab.paid(line, &[coin], &[pays(&ScriptBuf::new_op_return([9; 32]), PRICE), change])
}

/// A payer hands in the renewal of alice until this block.
fn renew(office: &mut Office, sales: &mut TestSales, end: u32) -> (Id, WitnessBundle) {
    let line = alice(office, end);
    let new = append(office, line.clone());
    (sales.pay_inside(line, 1_000, office.lab.log().part(&new)), new)
}

/// The payer spends its coin in another transaction with this fee.
fn spend_elsewhere(office: &Office, new: &Transaction, fee: u64) -> Transaction {
    let (coin, payer) = (new.input[1].previous_output, TestPayer::new(PAYER));
    payer.spend(coin, &office.lab.output(coin), vec![pays(&payer.script(), MONEY - fee)])
}

fn has_given_way(step: &Result<Step, String>, offer: Id, why: &str) -> bool {
    matches!(step, Ok(Step::GaveWay { offer: own, reason }) if *own == offer && reason.contains(why))
}

#[track_caller]
fn gave_way(step: Result<Step, String>, offer: Id, why: &str) {
    assert!(has_given_way(&step, offer, why), "{why}: {step:?}");
}

fn is_waiting(step: &Result<Step, String>, why: &str) -> bool {
    matches!(step, Ok(Step::Waits(reason)) if reason.contains(why))
}

#[track_caller]
fn waits(step: Result<Step, String>, why: &str) {
    assert!(is_waiting(&step, why), "{step:?}");
}

fn is_busy(office: &Office) -> bool {
    let mut writer = office.writer();
    writer.refresh().unwrap();
    writer.board().status().is_busy
}

/// The transactions that wait in the node, in their order.
fn waiting(office: &Office) -> Vec<Txid> {
    office.lab.core.waiting().iter().map(Transaction::compute_txid).collect()
}

#[test]
fn it_comes_before_the_other_lines() {
    let (mut office, mut sales) = office();
    sales.sell("other", 1);
    let (offer, new) = renew(&mut office, &mut sales, 140);
    let tx = office.sent(&mut sales);
    assert_eq!((tx, sales.answer_of(&offer)), (new.tx.compute_txid(), Some(tx)));
    let sent = office.lab.core.waiting().pop().unwrap();
    assert_eq!((&sent.input[1..], &sent.output), (&new.tx.input[1..], &new.tx.output));
    let other = office.sent(&mut sales);
    assert_eq!((office.step(&mut sales), waiting(&office)), (Ok(Step::Nothing), vec![tx, other]));
    assert_eq!(first_input(&office.lab.core.waiting()[1]), OutPoint::new(tx, 1));
    office.lab.core.mine();
    assert_eq!((office.step(&mut sales), sales.voided.len(), sales.returned.len()), (Ok(Step::Nothing), 0, 0));
    let labels = office.labels().join(" ");
    equal("REQ-142", "paid-line-comes-first", &*labels, "alice alice other0", format!("the lines are {labels}"));
}

/// A payer could bring one append behind the other, so the program takes none while such a line waits.
#[test]
fn a_line_of_a_person_comes_first() {
    let (office, mut sales) = office();
    assert!(!is_busy(&office));
    office.order(&["key", &public_key(9).to_string()]);
    equal("REQ-142", "line-of-a-person-comes-first", is_busy(&office), true, "the program takes no payer now");
    office.sent(&mut sales);
    assert_eq!((office.step(&mut sales), is_busy(&office)), (Ok(Step::Nothing), false));
}

/// The payer gives a satoshi away with the fingerprint. A node sends this only if the program allows it.
#[test]
fn a_fingerprint_that_holds_a_satoshi() {
    let (mut office, mut sales) = office();
    let line = alice(&office, 140);
    let mut new = append(&mut office, line.clone());
    new.tx.output[0].value = Amount::from_sat(1);
    let spent: Vec<_> = new.tx.input.iter().map(|input| office.lab.output(input.previous_output)).collect();
    TestPayer::new(PAYER).sign(&mut new.tx, &spent);
    let offer = sales.pay_inside(line, 1_000, office.lab.log().part(&new));
    let (id, sent) = (new.tx.compute_txid(), office.step(&mut sales));
    office.lab.core.mine();
    let found = (office.step(&mut sales), sales.answer_of(&offer), office.labels().join(" "));
    let fact = format!("{sent:?}, and the lines are {}", found.2);
    let expected = (Ok(Step::Nothing), Some(id), "alice alice".into());
    equal("REQ-142", "fingerprint-with-a-satoshi-sent", found, expected, fact);
    assert!(matches!(sent, Ok(Step::Sent { tx, .. }) if tx == id));
}

/// A server that is away for a moment ends no renewal, also if its append has waited for a block for a long time.
#[test]
fn its_two_blocks_begin_with_the_first_failure() {
    let (mut office, mut sales) = office();
    let (offer, new) = renew(&mut office, &mut sales, 140);
    let mut writer = office.writer();
    let id = new.tx.compute_txid();
    assert!(matches!(writer.step(&mut sales), Ok(Step::Sent { tx, .. }) if tx == id));
    for _ in 0..5 {
        office.lab.core.mine_these(&[]);
        assert_eq!(writer.step(&mut sales).unwrap(), Step::Nothing);
    }
    office.lab.core.forget();
    office.nameserver.mute(true);
    let waits = [(); 2].map(|()| {
        let step = writer.step(&mut sales).map_err(|e| e.to_string());
        office.lab.core.mine_these(&[]);
        is_waiting(&step, "no nameserver has the operation")
    });
    office.nameserver.mute(false);
    let again = writer.step(&mut sales);
    let is_sent = matches!(again, Ok(Step::Sent { tx, .. }) if tx == id) && sales.answer_of(&offer) == Some(id);
    holds(
        "REQ-142",
        "two-blocks-from-the-first-failure",
        waits == [true; 2] && is_sent,
        format!("{waits:?} {again:?}"),
    );
}

/// The program was off for two blocks, and it starts together with the nameserver in it, whose first look at the chain
/// takes long. The other nameserver is silent, or its node refuses the append.
#[test]
fn a_new_start_ends_no_renewal() {
    for (case, is_refused) in [("new-start-ends-no-renewal", false), ("refusal-at-the-start-ends-no-renewal", true)] {
        let (mut office, mut sales) = office();
        let (offer, new) = renew(&mut office, &mut sales, 140);
        let id = new.tx.compute_txid();
        office.nameserver.shut(true);
        waits(office.step(&mut sales), "no nameserver has the operation");
        office.lab.core.mine_to(office.lab.core.height() + 2);
        if is_refused {
            office.nameserver.shut(false);
            office.nameserver.refuse(id);
        }
        let (mut writer, own) = office.writer_that_starts();
        let first = writer.step(&mut sales).map_err(|e| e.to_string());
        let _tasks = own.start().unwrap();
        let then = writer.step(&mut sales).map_err(|e| e.to_string());
        let is_sent = matches!(then, Ok(Step::Sent { tx, .. }) if tx == id) && sales.answer_of(&offer) == Some(id);
        let is_good = is_waiting(&first, "it still reads the chain") && is_sent;
        holds("REQ-142", case, is_good, format!("{first:?}, and behind the first look {then:?}"));
    }
}

/// The nameserver in the program never gets to read the chain, and no other one answers. In the second round the payer has
/// spent its coin in another transaction.
#[test]
fn a_nameserver_that_never_reads_holds_up_no_sale() {
    let mut found = vec![];
    for is_spent in [false, true] {
        let (mut office, mut sales) = office();
        let (offer, new) = renew(&mut office, &mut sales, 140);
        sales.sell("other", 1);
        office.nameserver.mute(true);
        waits(office.step(&mut sales), "no nameserver has the operation");
        if is_spent {
            office.lab.core.send(&spend_elsewhere(&office, &new.tx, 9_000)).unwrap();
        }
        office.lab.core.mine_to(office.lab.core.height() + 2);
        let (mut writer, _own) = office.writer_that_starts();
        let mut blocks = 0;
        let end = loop {
            let step = writer.step(&mut sales).map_err(|e| e.to_string());
            if blocks == 5 || !is_waiting(&step, "it still reads the chain") {
                break step;
            }
            office.lab.core.mine_these(&[]);
            blocks += 1;
        };
        office.nameserver.mute(false);
        let next = writer.step(&mut sales);
        let goes_on = has_given_way(&end, offer, "it still reads the chain") && matches!(next, Ok(Step::Sent { .. }));
        found.push((blocks, goes_on));
    }
    let fact =
        "blocks behind the start until the renewal gives way and the next sale comes, without and with a spent coin";
    equal("REQ-142", "own-nameserver-that-never-reads", found, vec![(2, true), (0, true)], fact);
}

/// The nameservers are off until the append gives way, and the payer hears that nobody has paid. So nobody may show it
/// later: it has all signatures.
#[test]
fn an_append_that_gave_way_is_not_shown_later() {
    const LATER: Duration = Duration::from_secs(5);
    let (mut office, mut sales) = office();
    let (offer, new) = renew(&mut office, &mut sales, 140);
    let mut writer = office.writer();
    office.nameserver.shut(true);
    for _ in 0..2 {
        waits(writer.step(&mut sales).map_err(|e| e.to_string()), "no nameserver has the operation");
        office.lab.core.mine_these(&[]);
    }
    gave_way(writer.step(&mut sales).map_err(|e| e.to_string()), offer, "no nameserver has the operation");
    office.nameserver.shut(false);
    let is_shown = || office.nameserver.txs(office.root()).contains(&new.tx.compute_txid());
    let start = Instant::now();
    while start.elapsed() < LATER && !is_shown() {
        thread::sleep(Duration::from_millis(50));
    }
    // the next append takes its place at the nameserver
    let (was_shown, time) = (is_shown(), start.elapsed());
    sales.sell("other", 1);
    let next = writer.step(&mut sales).map_err(|e| e.to_string());
    writer.close();
    let found = (was_shown || is_shown(), matches!(next, Ok(Step::Sent { .. })));
    let fact = format!("shown within {time:?}: {}, and behind it {next:?}", found.0);
    equal("REQ-142", "void-append-is-not-shown-later", found, (false, true), fact);
}

#[test]
fn a_stop_at_any_place_gives_the_same_transaction() {
    let (mut office, mut sales) = office();
    let (offer, new) = renew(&mut office, &mut sales, 140);
    let tx = new.tx.compute_txid();
    assert!(!is_busy(&office));
    office.lab.signers[1].stop();
    assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
    let begun = office.journal().pop().unwrap();
    assert_eq!((begun.id(), begun.is_signed(), is_busy(&office)), (tx, false, true));

    office.start_signer_again(1);
    office.nameserver.mute(true);
    waits(office.step(&mut sales), "no nameserver has the operation");
    assert!(office.journal().pop().unwrap().is_signed());
    office.nameserver.mute(false);
    sales.is_broken = true;
    assert!(office.step(&mut sales).unwrap_err().contains("the disk is full"));
    sales.is_broken = false;
    office.lab.core.shut(true);
    waits(office.step(&mut sales), "the test shut the node");
    office.lab.core.shut(false);
    assert_eq!((office.sent(&mut sales), is_busy(&office)), (tx, false));
    // the program ended before it noted the answer
    office.cut_journal("answered");
    let count = sales.answers.len();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    assert_eq!((office.journal().len(), sales.voided.len()), (2, 0));
    let found = (sales.answers.len(), sales.answer_of(&offer));
    equal("REQ-142", "same-transaction-after-each-stop", found, (count + 1, Some(tx)), tx);
}

/// The journal gets nothing that a later step cannot carry, and no signer sees it.
#[test]
fn an_append_that_is_not_the_one_of_the_offer() {
    let (mut office, mut sales) = office();
    let (line, count) = (alice(&office, 140), office.lab.signers[0].record().len());
    let good = append(&mut office, line.clone());
    let own = office.lab.core.pay(&[pays(&good.tx.output[1].script_pubkey, MONEY)]);
    let own = append_with(&mut office, line.clone(), OutPoint::new(own, 0));
    let coin = office.lab.payer_coin(MONEY);
    let long = alice(&office, office.lab.core.height() + 1 + 55 + 1);
    let cut = append_with(&mut office, long.clone(), coin);
    let plain = office.lab.append(&[entry(std::slice::from_ref(&line))], &[], FEE);
    let other = OneLog::new(&office.lab.core, None, TestKeys::new([61, 62, 63], [64, 65, 66]), &rules(2), [VALUE; 2]);
    let link = office.lab.log().keys.public().link_address();
    let part = |change: &dyn Fn(&mut Transaction)| {
        let mut new = good.clone();
        change(&mut new.tx);
        office.lab.log().part(&new)
    };
    let (last, strange) = (first_input(&good.tx), OutPoint::new(good.tx.compute_txid(), 9));
    let twice = good.tx.input[1].clone();
    let [log, offer] = ["its file does not belong to the log", "it is not the append of the offer"];
    let [coin, signature] =
        ["a coin of the payer is spent, has no block or is not its own", "no signature in its witness"];
    let cases: Vec<(&str, Vec<u8>, Line)> = vec![
        (log, vec![], line.clone()),
        (log, other.part(&good), line.clone()),
        (log, file::save(&file::assemble(&office.lab.log().genesis, vec![]).unwrap()).unwrap(), line.clone()),
        (offer, part(&|_| {}), alice(&office, 139)),
        (offer, office.lab.log().part(&plain), line.clone()),
        (offer, office.lab.log().part(&hide_one(&office.lab, &good)), line.clone()),
        (offer, part(&|tx| tx.output[1].value += Amount::from_sat(1)), line.clone()),
        (offer, part(&|tx| tx.output[1].value -= Amount::from_sat(1)), line.clone()),
        (offer, part(&|tx| tx.output[1].script_pubkey = link.clone()), line.clone()),
        (offer, part(&|tx| tx.input[0].sequence = Sequence::MAX), line.clone()),
        (offer, part(&|tx| tx.version = Version::ONE), line.clone()),
        (offer, part(&|tx| tx.output.truncate(2)), line.clone()),
        ("another append has taken its log coin", part(&|tx| tx.input.swap(0, 1)), line.clone()),
        ("its lock time is not a height", part(&|tx| tx.lock_time = LockTime::from_consensus(1 << 30)), line.clone()),
        ("RGB refuses it", part(&|tx| tx.output[0].script_pubkey = ScriptBuf::new_op_return([7; 32])), line.clone()),
        ("cut the end", office.lab.log().part(&cut), long),
        ("no room for it", part(&|tx| tx.input[1].witness.push([7; 2_000])), line.clone()),
        (signature, part(&|tx| tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0])), line.clone()),
        (signature, part(&|tx| tx.input[1].script_sig = ScriptBuf::from_bytes(vec![0])), line.clone()),
        (signature, part(&|tx| tx.input[1].witness.clear()), line.clone()),
        (coin, part(&|tx| tx.input.push(twice.clone())), line.clone()),
        (coin, part(&|tx| tx.input[1].previous_output = last), line.clone()),
        (coin, part(&|tx| tx.input[1].previous_output = strange), line.clone()),
        (coin, office.lab.log().part(&own), line.clone()),
    ];
    let (records, count) = (count, cases.len());
    for (why, part, line) in cases {
        let offer = sales.pay_inside(line, 1_000, part);
        gave_way(office.step(&mut sales), offer, why);
        assert_eq!((office.step(&mut sales), office.journal().len()), (Ok(Step::Nothing), 1), "{why}");
    }
    let full = sales.pay_inside(line.clone(), 1_000, office.lab.log().part(&good));
    let mut writer = office.writer();
    writer.reserve = file::MAX_FILE;
    gave_way(writer.step(&mut sales).map_err(|e| e.to_string()), full, "no room for it");
    drop(writer);
    assert_eq!((office.journal().len(), office.lab.signers[0].record().len()), (1, records));

    // what the payer says about the signatures of the log and about a block means nothing
    let mut strange = good.clone();
    strange.tx.input[0].witness.push([7]);
    strange.spv_proof =
        Some(office.lab.proof(office.journal()[0].id(), office.lab.core.place(&first_input(&good.tx).txid).unwrap()));
    sales.pay_inside(line, 1_000, office.lab.log().part(&strange));
    assert_eq!((office.sent(&mut sales), office.step(&mut sales)), (good.tx.compute_txid(), Ok(Step::Nothing)));
    assert_eq!(office.journal().pop().unwrap().witness.spv_proof, None);
    office.lab.core.mine();
    let found = (office.step(&mut sales), office.journal().len(), sales.returned.len());
    let fact = format!("{count} other appends gave way before the good one");
    equal("REQ-142", "other-append-gives-way", found, (Ok(Step::Nothing), 2, 0), fact);
}

/// The signers have signed an append without a payment, for example for a program whose journal is lost.
#[test]
fn a_signer_refuses_it() {
    let (mut office, mut sales) = office();
    sales.sell("other", 1);
    let (offer, _) = renew(&mut office, &mut sales, 140);
    let own = office.lab.append(&[entry(std::slice::from_ref(&sales.paid[1].line))], &[], FEE);
    office.lab.signed(&own).unwrap();
    // the log coin is free only behind the end of the offer
    sales.is_broken = true;
    assert!(office.step(&mut sales).unwrap_err().contains("the disk is full"));
    assert!(Journal::open(&office.folder, None).unwrap().void.is_empty());
    sales.is_broken = false;
    gave_way(office.step(&mut sales), offer, "has signed another append on this log coin");
    // the program ended before it wrote this down
    office.cut_journal("void");
    gave_way(office.step(&mut sales), offer, "has signed another append on this log coin");
    let mut writer = office.writer();
    writer.refresh().unwrap();
    assert_eq!(writer.board().status().append(&offer), None);
    drop(writer);
    assert_eq!((office.sent(&mut sales), office.step(&mut sales)), (own.tx.compute_txid(), Ok(Step::Nothing)));
    let found = (office.labels().join(" "), sales.voided.len(), sales.returned.len());
    let fact = format!("the lines are {}", found.0);
    equal("REQ-142", "refused-by-a-signer-gives-way", found, ("alice other0".into(), 2, 0), fact);
}

/// The node of a signer gets a waiting append later than the own node, so its answer does not end anything.
#[test]
fn a_signer_does_not_have_the_log_coin_yet() {
    let (mut office, mut sales) = office();
    let coin = office.lab.payer_coin(MONEY);
    let node = office.lab.core.second();
    let settings = office.lab.signers[1].folder.join("settings.json");
    let text = fs::read_to_string(&settings).unwrap().replace(&office.lab.core.url, &node.url);
    fs::write(&settings, text).unwrap();
    office.start_signer_again(1);
    sales.sell("name", 1);
    office.sent(&mut sales);
    let line = alice(&office, 140);
    let new = append_with(&mut office, line.clone(), coin);
    sales.pay_inside(line, 1_000, office.lab.log().part(&new));
    waits(office.step(&mut sales), "the complete log does not end at a log coin");
    node.send(&office.lab.core.waiting()[0]).unwrap();
    let (tx, sent) = (new.tx.compute_txid(), office.sent(&mut sales));
    equal("REQ-142", "slow-node-of-a-signer-waits", (sent, sales.voided.len()), (tx, 0), tx);
}

/// The payer spends its coin in another transaction before the step, before the signatures, and behind them. At last the
/// own node would take the append in the place of this transaction, but other nodes can have a third one.
#[test]
fn a_coin_of_the_payer_is_gone() {
    let mut found = vec![];
    for place in 0..4 {
        let (mut office, mut sales) = office();
        sales.sell("other", 1);
        let (offer, new) = renew(&mut office, &mut sales, 140);
        let mine = |office: &Office| office.lab.core.mine_these(&[spend_elsewhere(office, &new.tx, 500)]);
        match place {
            0 => drop(mine(&office)),
            1 => {
                office.lab.signers[1].stop();
                assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
                mine(&office);
            }
            _ => {
                office.nameserver.mute(true);
                waits(office.step(&mut sales), "no nameserver has the operation");
                office.lab.core.send(&spend_elsewhere(&office, &new.tx, [9_000, 200][place - 2])).unwrap();
            }
        }
        let missing = "no nameserver has the operation";
        let step = office.step(&mut sales);
        if !has_given_way(&step, offer, ["a coin of the payer is spent", "", missing, missing][place]) {
            found.push((format!("{step:?}"), sales.voided.len(), sales.returned.len()));
            continue;
        }
        if place == 1 {
            office.start_signer_again(1);
        }
        office.nameserver.mute(false);
        let other = office.sent(&mut sales);
        assert_eq!(first_input(&office.lab.core.waiting().pop().unwrap()), first_input(&new.tx), "{place} {other}");
        assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
        found.push((office.labels().join(" "), sales.voided.len(), sales.returned.len()));
    }
    let fact = "before the first step, before the signatures, and behind them with a high and a low fee";
    equal("REQ-142", "lost-coin-of-the-payer-gives-way", found, vec![("alice other0".into(), 1, 0); 4], fact);
}

/// Then the next line gets the log coin, and the nameserver takes the new append in the place of the old one.
#[test]
fn it_waits_two_blocks_for_a_server() {
    let mut found = vec![];
    for is_signer in [true, false] {
        let (mut office, mut sales) = office();
        sales.sell("other", 1);
        let (offer, new) = renew(&mut office, &mut sales, 140);
        match is_signer {
            true => office.lab.signers[1].stop(),
            false => office.nameserver.mute(true),
        }
        for _ in 0..2 {
            assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
            assert_eq!((office.journal().len(), sales.voided.len()), (2, 0));
            office.lab.core.mine();
        }
        gave_way(office.step(&mut sales), offer, "");
        if is_signer {
            office.start_signer_again(1);
        }
        office.nameserver.mute(false);
        office.sent(&mut sales);
        assert_eq!(first_input(&office.lab.core.waiting()[0]), first_input(&new.tx));
        assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
        found.push((office.labels().join(" "), sales.voided.len(), sales.returned.len()));
    }
    let fact = "a signer that does not answer, and a nameserver whose answers get lost";
    equal("REQ-142", "gives-way-after-two-blocks", found, vec![("alice other0".into(), 1, 0); 2], fact);
}

#[test]
fn an_append_that_comes_too_late() {
    let (mut office, mut sales) = office();
    let line = alice(&office, 140);
    let new = append(&mut office, line.clone());
    let part = office.lab.log().part(&new);
    let late = sales.pay_inside(line.clone(), office.lab.core.height(), part.clone());
    gave_way(office.step(&mut sales), late, "the last append block");
    // one of two payers gets the log coin
    let first = sales.pay_inside(line, 1_000, part);
    let (second, _) = renew(&mut office, &mut sales, 141);
    let tx = office.sent(&mut sales);
    assert_eq!((tx, sales.answer_of(&first)), (new.tx.compute_txid(), Some(tx)));
    gave_way(office.step(&mut sales), second, "another append has taken its log coin");
    let found = (office.step(&mut sales), office.journal().len(), sales.voided.len(), sales.returned.len());
    let fact = "behind the last block of its line, and behind the append of another payer";
    equal("REQ-142", "late-append-gives-way", found, (Ok(Step::Nothing), 2, 2, 0), fact);
}

/// A block takes an older version of the append in front of it. The lines behind it are written again, and its own never.
#[test]
fn its_log_coin_never_comes_into_the_chain() {
    for is_sent in [false, true] {
        let (mut office, mut sales) = office();
        sales.sell("name", 1);
        office.sent(&mut sales);
        let old = office.lab.core.waiting();
        office.set_rate(RATE + 2);
        office.sent(&mut sales);
        let (offer, new) = renew(&mut office, &mut sales, 140);
        sales.sell("behind", 2);
        if is_sent {
            assert_eq!(office.sent(&mut sales), new.tx.compute_txid());
            assert_eq!(office.work(&mut sales), Step::Nothing);
            assert_eq!(waiting(&office).len(), 4);
        } else {
            office.nameserver.mute(true);
            waits(office.step(&mut sales), "no nameserver has the operation");
            office.nameserver.mute(false);
        }
        office.lab.core.mine_these(&old);
        let step = format!("{:?}", office.step(&mut sales));
        let has_ended = step.contains("GaveWay") && step.contains("another transaction has taken its log coin");
        holds("REQ-142", "lost-log-coin-gives-way", has_ended, step);
        // the program ended before it wrote this down
        office.cut_journal("void");
        gave_way(office.step(&mut sales), offer, "another transaction has taken its log coin");
        assert_eq!(office.work(&mut sales), Step::Nothing);
        let labels = office.labels().join(" ");
        let fact = format!("the lines are {labels}, sent before {is_sent}");
        equal("REQ-142", "no-line-without-its-payment", &*labels, "alice name0 behind0 behind1", fact);
        assert_eq!(waiting(&office).len(), 2, "{is_sent}");
        assert_eq!(first_input(&office.lab.core.waiting()[0]).txid, old[0].compute_txid());
        assert_eq!(sales.returned, []);
        assert!(Journal::open(&office.folder, None).unwrap().void.contains(&new.tx.compute_txid()));
    }
}

/// The payer in front spends its coin elsewhere, so the append of the second payer can never come behind it.
#[test]
fn it_ends_with_the_payment_in_front_of_it() {
    let (mut office, mut sales) = office();
    let (first, front) = renew(&mut office, &mut sales, 140);
    office.sent(&mut sales);
    let (second, behind) = renew(&mut office, &mut sales, 141);
    assert_eq!(office.sent(&mut sales), behind.tx.compute_txid());
    office.lab.core.send(&spend_elsewhere(&office, &front.tx, 5_000)).unwrap();
    let steps = [0; 3].map(|_| office.step(&mut sales));
    let gone: Vec<_> = sales.voided.iter().map(|(offer, _)| *offer).collect();
    equal("REQ-142", "ends-with-the-payment-in-front", gone, vec![first, second], format!("{steps:?}"));
    assert_eq!(steps[2], Ok(Step::Nothing));
}

/// The payer can take its coin back until the block, and then a link behind its append ends too. A thief is worse.
#[test]
fn a_link_waits_for_the_block_of_a_payment() {
    let (mut office, mut sales) = office();
    office.next_log(NEXT, [VALUE / 2, 4 * VALUE]);
    let (_, new) = renew(&mut office, &mut sales, 140);
    office.sent(&mut sales);
    sales.sell("other", 1);
    let last = OutPoint::new(office.sent(&mut sales), 1);
    let link = |name: &str| office.run("link", &["--out", office.lab.path(name).to_str().unwrap()]);
    let early = link("early").map_err(|why| why.contains(&format!("{} holds a payment", new.tx.compute_txid())));
    office.lab.core.mine();
    let late = link("late").is_ok();
    let found = (early, fs::exists(office.lab.path("early")).unwrap(), late);
    equal("REQ-142", "link-waits-for-the-block-of-a-payment", found, (Err(true), false, true), "and then it is made");

    office.lab.core.remove(office.lab.core.height());
    let elsewhere = office.lab.log().keys.public().link_address();
    office.steal_coin(last, office.lab.output(last), &elsewhere, Leaf::Daily);
    let made = link("thief");
    holds("REQ-142", "link-against-a-thief-waits-for-nothing", made.is_ok(), format!("{made:?}"));
}

/// A payer spends its coin elsewhere, so its append gives way. Then the coin is free again. The payer can send the append,
/// which has all signatures, in the place of a link.
#[test]
fn a_link_waits_for_an_append_that_can_come_back() {
    let (mut office, mut sales) = office();
    office.next_log(NEXT, [VALUE / 2, 4 * VALUE]);
    let early = office.lab.path("early").to_str().unwrap().to_owned();
    office.run("link", &["--out", &early]).unwrap();
    let [first, second] = office.sign_offline(&early);
    let (_, new) = renew(&mut office, &mut sales, 140);
    office.sent(&mut sales);
    let elsewhere = spend_elsewhere(&office, &new.tx, 5_000);
    office.lab.core.send(&elsewhere).unwrap();
    assert!(matches!(office.step(&mut sales), Ok(Step::GaveWay { .. })));
    office.lab.core.forget();

    let link = |name: &str, more: &[&str]| {
        office.run("link", &[&["--out", office.lab.path(name).to_str().unwrap()], more].concat())
    };
    let why = format!("{} holds a payment", new.tx.compute_txid());
    let finished = office.run("finish", &["--request", &early, "--signatures", &first, &second]);
    let refused = [link("refused", &[]), finished].map(|answer| answer.is_err_and(|error| error.contains(&why)));
    equal("REQ-142", "link-waits-for-an-append-that-can-come-back", refused, [true; 2], "neither made nor sent");
    let made = link("at-once", &["--at-once"]);
    holds("REQ-142", "person-does-not-wait-with-a-link", made.is_ok(), format!("{made:?}"));
    // the coin of the payer has gone for good
    office.lab.core.mine_these(&[elsewhere]);
    let late = link("late", &[]);
    holds("REQ-142", "link-behind-the-end-of-a-payment", late.is_ok(), format!("{late:?}"));
}

/// The network loses everything that waits. The append with the payment comes again too, behind the one in front of it.
#[test]
fn a_lost_line_comes_again() {
    let (mut office, mut sales) = office();
    sales.sell("name", 1);
    let first = office.sent(&mut sales);
    renew(&mut office, &mut sales, 140);
    let second = office.sent(&mut sales);
    sales.sell("behind", 1);
    let third = office.sent(&mut sales);
    office.lab.core.forget();
    assert_eq!([0; 3].map(|_| office.sent(&mut sales)), [first, second, third]);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));

    // the same with a payment whose coin is gone in the meantime
    let elsewhere = spend_elsewhere(&office, &office.lab.core.waiting()[1], 500);
    office.lab.core.forget();
    office.lab.core.mine_these(&[elsewhere]);
    assert_eq!(office.sent(&mut sales), first);
    assert!(matches!(office.step(&mut sales), Ok(Step::GaveWay { .. })));
    let again = office.sent(&mut sales);
    assert_eq!((office.step(&mut sales), waiting(&office)), (Ok(Step::Nothing), vec![first, again]));
    let found = (office.labels().join(" "), sales.returned.len());
    let fact = "all of them, and then without the one whose payment is gone";
    equal("REQ-142", "lost-appends-sent-again", found, ("alice name0 behind0".into(), 0), fact);
}

/// A thief spends the last log coin, and no block has this. The payer does not wait for the person of the registrar.
#[test]
fn an_alarm_ends_it_after_two_blocks() {
    let (mut office, mut sales) = office();
    let (offer, new) = renew(&mut office, &mut sales, 140);
    office.nameserver.mute(true);
    waits(office.step(&mut sales), "no nameserver has the operation");
    office.nameserver.mute(false);
    let coin = first_input(&new.tx);
    let elsewhere = office.lab.log().keys.public().link_address();
    office.steal_coin(coin, office.lab.output(coin), &elsewhere, Leaf::Daily);
    for _ in 0..2 {
        assert!(matches!(office.step(&mut sales), Ok(Step::Alarm(_))));
        assert_eq!(sales.voided, []);
        office.lab.core.mine_these(&[]);
    }
    gave_way(office.step(&mut sales), offer, "another transaction has taken its log coin");
    assert!(matches!(office.step(&mut sales), Ok(Step::Alarm(_))));
    let found = (sales.voided.len(), sales.returned.len());
    equal("REQ-142", "alarm-ends-it-after-two-blocks", found, (1, 0), "the payer pays nothing");
}

/// A nameserver has shown it with all signatures, so anybody can still send it. Its line and its payment come together.
#[test]
fn a_stranger_sends_it_behind_its_end() {
    let (mut office, mut sales) = office();
    let (offer, new) = renew(&mut office, &mut sales, 140);
    office.nameserver.mute(true);
    waits(office.step(&mut sales), "no nameserver has the operation");
    let signed = office.nameserver.file(office.root()).unwrap().bundles.last().unwrap().tx.clone();
    assert_eq!(signed.compute_txid(), new.tx.compute_txid());
    office.lab.core.mine_to(office.lab.core.height() + 2);
    gave_way(office.step(&mut sales), offer, "no nameserver has the operation");
    office.nameserver.mute(false);
    sales.sell("other", 1);
    let other = office.sent(&mut sales);
    office.lab.core.forget();
    office.lab.core.send(&signed).unwrap();
    let again = office.sent(&mut sales);
    assert_ne!(again, other);
    assert_eq!(sales.answer_of(&offer), Some(signed.compute_txid()));
    assert_eq!((office.step(&mut sales), waiting(&office)), (Ok(Step::Nothing), vec![signed.compute_txid(), again]));
    office.lab.core.mine();
    let found = (office.step(&mut sales), office.labels().join(" "), sales.returned.len());
    let fact = format!("the lines are {}", found.1);
    equal("REQ-142", "line-counts-with-its-payment", found, (Ok(Step::Nothing), "alice alice other0".into(), 0), fact);
}

/// Only the payer can change it, so a new append behind it pays for the line in front of it.
#[test]
fn an_append_behind_it_pays_the_missing_fee() {
    let (mut office, mut sales) = office();
    // a low fee of the payer alone changes nothing
    office.set_rate(9);
    renew(&mut office, &mut sales, 140);
    let paid = office.sent(&mut sales);
    let fee = |office: &Office, tx| office.lab.core.fee(&tx).unwrap();
    let (own, size) = fee(&office, paid);
    assert!(own == PAID_FEE && own < 9 * size);
    assert_eq!((office.step(&mut sales), waiting(&office)), (Ok(Step::Nothing), vec![paid]));
    // the next line pays for both
    sales.sell("name", 1);
    let next = office.sent(&mut sales);
    let sum = |office: &Office| {
        let all = waiting(office).into_iter().map(|tx| fee(office, tx));
        all.fold((0, 0), |sum, (fee, size)| (sum.0 + fee, sum.1 + size))
    };
    assert_eq!((sum(&office).0, fee(&office, next).1), (9 * sum(&office).1, 214));
    office.lab.core.mine();

    office.set_rate(RATE);
    sales.sell("other", 1);
    let own = office.sent(&mut sales);
    renew(&mut office, &mut sales, 141);
    let paid = office.sent(&mut sales);
    office.set_rate(8);
    let next = office.sent(&mut sales);
    assert_eq!((waiting(&office), office.journal().pop().unwrap().origin), (vec![own, paid, next], Some(Origin::Next)));
    let (step, (paid_fee, size)) = (office.step(&mut sales), sum(&office));
    let fact = format!("{paid_fee} sat for {size} vB at 8 sat/vB");
    equal("REQ-142", "next-append-pays-the-missing-fee", (step, paid_fee), (Ok(Step::Nothing), 8 * size), fact);
    // from now on this one gets the higher versions
    office.set_rate(9);
    let higher = office.sent(&mut sales);
    assert_eq!((waiting(&office), office.step(&mut sales)), (vec![own, paid, higher], Ok(Step::Nothing)));
}

/// Another payer has hung own transactions on its append until the network takes no more of them. The next block shortens
/// this line, so the offer goes on.
#[test]
fn a_full_line_of_another_payer_ends_nothing() {
    let (mut office, mut sales) = office();
    let (_, first) = renew(&mut office, &mut sales, 140);
    office.sent(&mut sales);
    let payer = TestPayer::new(PAYER);
    let (mut coin, mut output) = (OutPoint::new(first.tx.compute_txid(), 3), first.tx.output[3].clone());
    for _ in 1..MAX_WAITING {
        let next = pays(&payer.script(), output.value.to_sat() - 200);
        let tx = payer.spend(coin, &output, vec![next.clone()]);
        office.lab.core.send(&tx).unwrap();
        (coin, output) = (OutPoint::new(tx.compute_txid(), 0), next);
    }
    let (_, second) = renew(&mut office, &mut sales, 141);
    let step = office.step(&mut sales);
    office.lab.core.mine();
    office.work(&mut sales);
    let found = (is_waiting(&step, "too-large-cluster"), waiting(&office));
    let wanted = (true, vec![second.tx.compute_txid()]);
    equal("REQ-142", "full-line-of-the-network-waits", found, wanted, "after the next block it goes on");
}

/// The last place in the waiting line stays free for the append that pays for all of them.
#[test]
fn one_place_behind_it_stays_free() {
    let (mut office, mut sales) = office();
    sales.sell("name", MAX_WAITING - 2);
    assert_eq!(office.work(&mut sales), Step::Nothing);
    let (_, first) = renew(&mut office, &mut sales, 140);
    assert_eq!(office.sent(&mut sales), first.tx.compute_txid());
    assert_eq!(waiting(&office).len() as u64, MAX_WAITING - 1);
    let (offer, _) = renew(&mut office, &mut sales, 141);
    waits(office.step(&mut sales), "64 appends wait for a block");
    office.set_rate(RATE + 2);
    office.sent(&mut sales);
    assert_eq!(waiting(&office).len() as u64, MAX_WAITING);
    // the new append has taken the log coin of the second payer
    gave_way(office.step(&mut sales), offer, "another append has taken its log coin");
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    office.lab.core.mine();
    let found = (office.step(&mut sales), office.labels().len() as u64);
    let fact = format!("{MAX_WAITING} appends in one block");
    equal("REQ-142", "one-place-stays-free", found, (Ok(Step::Nothing), MAX_WAITING), fact);
}
