//! The signer program and the append of a renewal that holds its payment. The payer builds it and signs its own inputs.
mod common;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Txid};
use common::{FEE, HIGHEST, Lab, PAYER, Program, VALUE, body, hide_one, pays, renewal, run};
use rgb_names::audit_log::writer::{Step, paid_append, write};
use rgb_names::audit_log::{Line, NO_LINE};
use rgb_names_check::{equal, holds, refused};
use rgb_names_testkit::{TestPayer, entry, public_key, sale};
use rgbstd::containers::WitnessBundle;

/// The coin of the payer, and what the registrar gets.
const MONEY: u64 = 40_000;
const PRICE: u64 = 10_000;

/// A log whose name alice has a block, and a coin of the payer.
fn lab() -> (Lab, OutPoint) {
    let mut lab = Lab::with_signers(100, 2);
    lab.write_line(sale("alice", 1, 130)).unwrap();
    let coin = lab.payer_coin(MONEY);
    (lab, coin)
}

/// The money of the registrar and the change of the payer.
fn outputs(change: u64) -> Vec<TxOut> {
    vec![pays(&ScriptBuf::new_op_return([9; 32]), PRICE), pays(&TestPayer::new(PAYER).script(), change)]
}

/// The renewal of alice until this block with its payment.
fn paid(lab: &Lab, coin: OutPoint, end: u32) -> WitnessBundle {
    lab.paid(renewal(lab, "alice", 1, end), &[coin], &outputs(MONEY - PRICE - 1_000))
}

/// The answers without this reason. Each signer has the same one after a new start too.
fn other_answers(lab: &mut Lab, new: &WitnessBundle, reason: &str) -> Vec<String> {
    let mut found = vec![];
    for _ in 0..2 {
        let answer = lab.signed(new).map_or_else(|answer| answer, |tx| format!("signed {}", tx.compute_txid()));
        if !answer.contains(reason) {
            found.push(format!("{answer} and not: {reason}"));
        }
        lab.signers.iter_mut().for_each(Program::start_again);
    }
    found
}

/// The appends in the record of each signer.
fn records(lab: &Lab) -> Vec<usize> {
    lab.signers.iter().map(|signer| signer.record().len()).collect()
}

/// Two signers sign the log coin and nothing else. The payer can pay any fee.
#[test]
fn a_renewal_with_its_payment() {
    let (mut lab, coin) = lab();
    let other = lab.payer_coin(MONEY);
    let line = renewal(&lab, "alice", 1, 140);
    let mut new = lab.paid(line, &[coin, other], &outputs(MONEY));
    let body = body(&lab.request(&new));
    let count = lab.signers.iter().map(|signer| signer.sign(&body).unwrap().len()).collect::<Vec<_>>();
    equal("REQ-141", "only-the-log-coin-signed", count, vec![1, 1], "one signature of each signer for three inputs");
    let payer = new.tx.input[1..].to_vec();
    new.tx = lab.signed(&new).unwrap();
    assert_eq!(new.tx.input[1..], payer);
    lab.core.send(&new.tx).unwrap();
    let (fee, size) = lab.core.fee(&new.tx.compute_txid()).unwrap();
    assert_eq!(fee, MONEY - PRICE);
    assert!(fee > HIGHEST * size, "{fee} sat for {size} vB");
    lab.core.forget();
    lab.mine(new);
    lab.write_line(renewal(&lab, "alice", 1, 145)).unwrap();
}

#[test]
fn only_a_renewal_that_does_what_it_says() {
    let (mut lab, coin) = lab();
    lab.write_line(sale("bob", 2, 130)).unwrap();
    let change = outputs(MONEY - PRICE - 1_000);
    let key = public_key(8);
    for signer in &lab.signers {
        run(&["allow", "--folder", signer.folder.to_str().unwrap(), "key", &key.to_string()]).unwrap();
    }
    let (highest, mut found) = (lab.core.height() + 1 + 55, vec![]);
    for (line, reason) in [
        (sale("carol", 3, 130), "only a renewal can have its payment in the append"),
        (Line::Key(key.serialize()), "only a renewal can have its payment in the append"),
        (renewal(&lab, "alice", 9, 140), "another token has the name"),
        (renewal(&lab, "alice", 1, highest + 1), "cut the end"),
    ] {
        let new = lab.paid(line, &[coin], &change);
        found.extend(other_answers(&mut lab, &new, reason));
    }
    let two = entry(&["alice", "bob"].map(|name| renewal(&lab, name, if name == "alice" { 1 } else { 2 }, 140)));
    for wrong in [NO_LINE.to_vec(), two] {
        let new = paid_append(&lab.log().read(), &wrong, lab.coin().1.value, &[coin], &change, lab.core.height());
        found.extend(other_answers(&mut lab, &new.unwrap(), "one entry with one line"));
    }
    // two entries with one line each
    let entries = ["alice", "bob"].map(|name| entry(&[renewal(&lab, name, if name == "alice" { 1 } else { 2 }, 140)]));
    let (last, output) = lab.coin();
    let lock = LockTime::from_consensus(lab.core.height());
    let mut new = write(&lab.log().read(), &[Step::Append(&entries)], &[last, coin], output, lock).unwrap();
    new.tx.output.extend(change);
    found.extend(other_answers(&mut lab, &new, "one entry with one line"));
    let is_clean = found.is_empty() && records(&lab) == [2, 2];
    holds("REQ-141", "other-lines-refused", is_clean, format!("other answers {found:?}, records {:?}", records(&lab)));
}

#[test]
fn only_the_part_of_the_log_that_the_signer_builds() {
    let (mut lab, coin) = lab();
    let good = paid(&lab, coin, 140);
    let (last, output) = lab.coin();
    let change = |change: &dyn Fn(&mut Transaction)| {
        let mut new = good.clone();
        change(&mut new.tx);
        new
    };
    let link = lab.log().keys.public().link_address();
    let (input, mut found) = (good.tx.input[1].clone(), vec![]);
    for (new, reason) in [
        (change(&|tx| tx.output[1].script_pubkey = link.clone()), "not an append that counts"),
        (change(&|tx| tx.output[1].value -= Amount::from_sat(1)), "the next log coin holds less than the last one"),
        (change(&|tx| tx.input[0].sequence = Sequence::MAX), "the version or the sequence of input 0"),
        (change(&|tx| tx.version = Version::ONE), "the version or the sequence of input 0"),
        (change(&|tx| tx.version = Version::non_standard(3)), "the version or the sequence of input 0"),
        (change(&|tx| tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0])), "a script outside of its witness"),
        (change(&|tx| tx.input[1].script_sig = ScriptBuf::from_bytes(vec![0])), "a script outside of its witness"),
        (change(&|tx| tx.input.swap(0, 1)), "input 0 is not the last log coin"),
        (change(&|tx| tx.input.push(input.clone())), "the input 2 spends the same coin as another one"),
        (change(&|tx| tx.input[1].previous_output = last), "the input 1 spends the same coin as another one"),
        (change(&|tx| tx.output[3].value += Amount::from_sat(1_001)), "the outputs hold more than the inputs"),
        (change(&|tx| tx.output[2].value = Amount::MAX_MONEY), "the outputs hold more than the inputs"),
        (change(&|tx| tx.lock_time = LockTime::from_consensus(1_600_000_000)), "the lock time is not a height"),
        (hide_one(&lab, &good), "more than the operation that the file shows"),
    ] {
        found.extend(other_answers(&mut lab, &new, reason));
    }
    // money at the log address belongs to the registrar, also if no log shows it
    let own = OutPoint::new(lab.core.pay(&[pays(&output.script_pubkey, 5_000)]), 0);
    let new = lab.paid(renewal(&lab, "alice", 1, 140), &[coin, own], &outputs(MONEY));
    found.extend(other_answers(&mut lab, &new, "a further input spends money of the log"));
    let is_clean = found.is_empty() && records(&lab) == [1, 1];
    let fact = format!("other answers {found:?}, records {:?}", records(&lab));
    holds("REQ-141", "other-transaction-refused", is_clean, fact);
    // a higher value of the log coin costs only the payer
    let mut more = change(&|tx| tx.output[1].value += Amount::from_sat(500));
    more.tx = lab.signed(&more).unwrap();
    assert!(more.tx.output[1].value.to_sat() > VALUE - 1_000);
}

/// The node of a signer can have fewer blocks than the one of the registrar.
#[test]
fn a_signer_whose_node_is_behind() {
    let (mut lab, _) = lab();
    let script = TestPayer::new(PAYER).script();
    let waiting = OutPoint::new(lab.core.pay_waiting(&[pays(&script, MONEY)]), 0);
    let new = paid(&lab, waiting, 140);
    let later = "later: the coin of the payer at the input 1 has no block at the node of this signer";
    let found = other_answers(&mut lab, &new, later);
    lab.core.mine();
    let is_signed = lab.signed(&new).is_ok();
    let fact = format!("other answers {found:?}, signed behind the block {is_signed}");
    holds("REQ-141", "coin-without-a-block-waits", found.is_empty() && is_signed, fact);

    let nobody = OutPoint::new(Txid::all_zeros(), 0);
    let line = renewal(&lab, "alice", 1, 141);
    let (log, last) = (lab.log().read(), lab.coin().1);
    let coins = [(nobody, pays(&script, MONEY))];
    let build = |tip| {
        TestPayer::new(PAYER).append(&log, &entry(std::slice::from_ref(&line)), &last, &coins, &outputs(MONEY / 2), tip)
    };
    refused_in_words(&lab, &build(lab.core.height()), later);
    refused_in_words(&lab, &build(lab.core.height() + 1), "later: the lock time");
}

/// The answer of each signer alone, because the check knows no output for the coin.
#[track_caller]
fn refused_in_words(lab: &Lab, new: &WitnessBundle, reason: &str) {
    for signer in &lab.signers {
        let answer = signer.sign(&body(&lab.request(new))).unwrap_err();
        assert!(answer.starts_with(reason), "{answer}");
    }
}

/// The line and the payment of such an append end together, so it can give way. An append without a payment never does.
#[test]
fn such_an_append_gives_way() {
    for starts_again in [false, true] {
        let (mut lab, coin) = lab();
        let again = |lab: &mut Lab| {
            if starts_again {
                lab.signers.iter_mut().for_each(Program::start_again);
            }
        };
        let [first, second, third] = [140, 141, 142].map(|end| paid(&lab, coin, end));
        let signed = lab.signed(&first).unwrap();
        again(&mut lab);
        let answer = lab.signed(&second).map(|_| "signed");
        let fact = format!("a second renewal on the same log coin, new start {starts_again}: {answer:?}");
        holds("REQ-141", "paid-append-gives-way", answer.is_ok(), fact);
        again(&mut lab);
        // in the network it does not give way
        lab.core.send(&signed).unwrap();
        let entries = [entry(&[sale("bob", 2, 130)])];
        let own = lab.append(&entries, &[], FEE);
        let answer = lab.signed(&own).unwrap_err();
        assert!(answer.contains("the complete log does not end at a log coin"), "{answer}");
        lab.core.forget();

        lab.signed(&own).unwrap();
        again(&mut lab);
        for new in [&third, &paid(&lab, lab.payer_coin(MONEY), 140)] {
            let reason = "has signed another append on this log coin";
            refused("REQ-141", "append-without-a-payment-stays", lab.signed(new), reason);
        }
        // the same request gets the same signature, and a higher fee a new one
        assert_eq!(lab.signed(&first).unwrap(), signed);
        again(&mut lab);
        let mut higher = lab.append(&entries, &[], 2 * FEE);
        higher.tx.lock_time = own.tx.lock_time;
        higher.tx = lab.signed(&higher).unwrap();
        lab.mine(higher);
        assert_eq!(lab.signers[0].record().len(), 5);
    }
}
