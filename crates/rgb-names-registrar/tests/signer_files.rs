//! REQ-89: a signer program and logs that are not complete, or that have changed bytes.
mod common;

use std::thread;

use bitcoin::Transaction;
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use common::{DAILY, FEE, Lab, Program, body, pays};
use rgb_names_check::{holds, refused};
use rgb_names_registrar::keys::{OwnKey, Way};
use rgb_names_registrar::signer::Request;
use rgb_names_testkit::{Dice, TestKeys, entry, sale};

/// The threads, each with a signer of its own, and the changed requests of each one.
const THREADS: u64 = 4;
const REQUESTS: usize = 2_900;
/// All threads together send at least so many requests with changed bytes.
const LEAST: usize = 10_000;
/// So many of them come before the signer has to have signed anything on the log coin. Each of these can ask the node.
const BEFORE: usize = REQUESTS / 8;

#[test]
fn only_the_complete_log_of_the_root() {
    let mut lab = Lab::with_signers(100, 2);
    for (n, label) in (1..).zip(["alice", "bob", "carol"]) {
        lab.write_line(sale(label, n, 130)).unwrap();
    }
    let entries = [entry(&[sale("dave", 4, 130)])];
    let good = lab.append(&entries, &[], FEE);

    // an append in the middle, and the newest one with an append on the coin before it
    let mut middle = lab.request(&good);
    let mut log = lab.log().clone();
    log.bundles.remove(1);
    middle.logs = vec![log.file(Some(&good))];
    let mut short = lab.logs[0].clone();
    let last = short.bundles.pop().unwrap();
    let mut old =
        Lab { logs: vec![short], signers: vec![], folder: tempfile::tempdir().unwrap(), core: lab.core.clone() };
    let newest = old.request(&old.append(&entries, &[], FEE));
    // the third signer has an empty record, so only its node tells it that the coin is spent
    lab.start_signer(3, DAILY[2]);
    let another = "signed another append on this log coin";
    for (request, reasons) in [(&middle, ["RGB refuses the log"; 3]), (&newest, [another, another, "nothing spends"])] {
        for (signer, reason) in lab.signers.iter().zip(reasons) {
            refused("REQ-89", "missing-append-refused", signer.sign(&body(request)).map(|_| ()), reason);
        }
    }
    old.logs[0].bundles.push(last);
    assert_eq!(old.logs[0].file(None), lab.logs[0].file(None));

    // the log of somebody with the same daily keys
    let other = Lab::new(101, 2);
    let foreign = other.append(&entries, &[], FEE);
    let own_first = Request { logs: [lab.request(&good).logs, other.request(&foreign).logs].concat(), others: vec![] };
    for (request, reason) in [(other.request(&foreign), "not the root"), (own_first, "no link of the log before it")] {
        for signer in &lab.signers {
            refused("REQ-89", "other-root-refused", signer.sign(&body(&request)).map(|_| ()), reason);
        }
    }

    let id = lab.write_line(sale("dave", 4, 130)).unwrap();
    holds("REQ-89", "complete-file-signed", lab.core.place(&id).is_some(), "the same append behind all others");

    // the append in front of the new one is signed, and the node does not have it
    let hidden = lab.append(&[entry(&[sale("erin", 5, 130)])], &[], FEE);
    let hidden = lab.sign_with_test_keys(hidden);
    let sent = hidden.tx.clone();
    lab.logs[0].bundles.push(hidden);
    let behind = lab.append(&[entry(&[sale("frank", 6, 130)])], &[], FEE);
    let reason = "does not end at a log coin that exists";
    refused("REQ-89", "append-behind-an-unknown-one-refused", lab.signed(&behind), reason);
    lab.core.send(&sent).unwrap();
    assert!(lab.signed(&behind).is_ok(), "the node has the append in front of it");
}

/// Changes bytes at a few places.
fn change(dice: &mut Dice, bytes: &mut Vec<u8>) {
    for _ in 0..=dice.below(3) {
        let at = dice.below(bytes.len() as u32) as usize;
        match dice.below(6) {
            0 => bytes.truncate(at.max(1)),
            1 => drop(bytes.remove(at)),
            2 => bytes.insert(at, dice.below(256) as u8),
            3 => bytes[at] = dice.pick(&[0, 1, 0x7f, 0xff]),
            _ => bytes[at] ^= 1 << dice.below(8),
        }
        if bytes.len() < 2 {
            return;
        }
    }
}

/// The body of a changed request: its JSON, the file of the log, or the new append at the end of the file.
fn changed(dice: &mut Dice, good: &[u8], file: &[u8], start: usize) -> Vec<u8> {
    let mut json = good.to_vec();
    let mut bytes = file.to_vec();
    match dice.below(8) {
        0 => change(dice, &mut json),
        1..4 => change(dice, &mut bytes),
        _ => {
            let mut end = bytes.split_off(start);
            change(dice, &mut end);
            bytes.extend(end);
        }
    }
    if json != good { json } else { with_file(&bytes) }
}

/// The body of a request with this file.
fn with_file(file: &[u8]) -> Vec<u8> {
    format!(r#"{{"logs":["{}"],"others":[]}}"#, BASE64_STANDARD.encode(file)).into_bytes()
}

/// Sends changed requests to a signer. Gives the number of requests whose bytes are not the good ones, and the number of
/// answers with a signature. All of them have to belong to one append of the good line, whose output 1 can only fall,
/// which is a higher fee. Before the first signature a request can also change the lock time.
fn damage(seed: u64) -> (usize, usize) {
    let mut dice = Dice(seed);
    let mut lab = Lab::new(100, 2);
    lab.start_signer(1, DAILY[0]);
    let first = lab.append(&[entry(&[sale("alice", 1, 130)])], &[], FEE);
    lab.take(first);
    let (coin, output) = lab.coin();
    let good = lab.append(&[entry(&[sale("bob", 2, 130)])], &[], FEE);
    let request = lab.request(&good);
    let (json, start) = (body(&request), lab.log().file(None).len());
    assert_eq!(with_file(&request.logs[0]), json);
    let keys = TestKeys::new(DAILY, common::OFFLINE).public();
    let key = OwnKey::read(&common::key_text(DAILY[0])).unwrap();
    let sign = |tx: &Transaction| key.sign(&keys, tx, std::slice::from_ref(&output), Way::Daily).unwrap();
    // the versions of the good append in the record, or a panic if another append stands there
    let versions = |lab: &Lab| {
        let mut found = lab.signers[0].record();
        found.retain(|built| built.first_input() == coin);
        for built in &found {
            let mut same = built.tx().clone();
            same.output[1].value = found[0].tx().output[1].value;
            assert_eq!(same, *found[0].tx(), "seed {seed}");
        }
        if let Some(first) = found.first() {
            let mut same = first.tx().clone();
            (same.output[1].value, same.lock_time) = (good.tx.output[1].value, good.tx.lock_time);
            assert_eq!(same, good.tx, "seed {seed}");
        }
        assert!(found.windows(2).all(|pair| pair[1].value() < pair[0].value()), "seed {seed}");
        found
    };

    let (mut differ, mut signed) = (0, 0);
    for n in 0..REQUESTS {
        if n == BEFORE && versions(&lab).is_empty() {
            assert_eq!(lab.signers[0].sign(&json), Ok(sign(&good.tx)));
        }
        // from time to time a good append with another content
        let body = if n > BEFORE && dice.one_in(10) {
            let entries = [entry(&[sale("carol", dice.wide(), 125 + dice.below(5))])];
            let value = output.value.to_sat() - 300 - u64::from(dice.below(3_000));
            let new = lab.special(&entries, &[coin], pays(&output.script_pubkey, value), good.tx.lock_time);
            common::body(&lab.request(&new))
        } else {
            let body = changed(&mut dice, &json, &request.logs[0], start);
            differ += usize::from(body != json);
            body
        };
        if let Ok(signatures) = lab.signers[0].sign(&body) {
            assert!(versions(&lab).iter().any(|built| sign(built.tx()) == signatures), "seed {seed}, request {n}");
            signed += 1;
        }
    }
    assert!(lab.signers[0].is_running());
    let last = versions(&lab).pop().unwrap();
    let again = lab.signers[0].sign(&common::body(&lab.request(&last.witness)));
    assert_eq!(again, Ok(sign(last.tx())), "seed {seed}");
    (differ, signed)
}

/// A record that the program cannot read is no record that it may forget.
#[test]
fn a_damaged_record_starts_no_signer() {
    let mut lab = Lab::with_signers(100, 2);
    for (n, label) in (1..).zip(["alice", "bob"]) {
        lab.write_line(sale(label, n, 130)).unwrap();
    }
    let folder = lab.signers[0].folder.clone();
    let second = Program::try_signer(&folder).err().unwrap();
    assert!(second.contains("signed: "), "another program has the record: {second}");
    lab.signers[0].stop();
    let path = folder.join("signed");
    let good = std::fs::read(&path).unwrap();
    let first = 4 + u32::from_le_bytes(good[..4].try_into().unwrap()) as usize + 4;
    // the length, the text and the check of the first record, and of the last one
    for (at, start) in [(1, 0), (9, 0), (first - 1, 0), (first + 1, first), (first + 9, first), (good.len() - 1, first)]
    {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let error = Program::try_signer(&folder).err().unwrap();
        assert!(error.contains(&format!("signed is damaged at the byte {start}")), "{at}: {error}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    std::fs::write(&path, &good[..good.len() - 9]).unwrap();
    lab.signers[0].start_again();
    assert_eq!(lab.signers[0].record().len(), 1);
}

#[test]
fn changed_bytes_give_no_new_signature() {
    let seed = Dice::seed();
    let threads: Vec<_> = (0..THREADS).map(|n| thread::spawn(move || damage(seed.wrapping_add(n)))).collect();
    let ended: Result<Vec<_>, _> =
        threads.into_iter().map(|thread| thread.join().map_err(|_| "a check ended")).collect();
    let counts = ended.as_deref().unwrap_or_default();
    let count = counts.iter().map(|(differ, _)| differ).sum::<usize>();
    let signed: Vec<_> = counts.iter().map(|(_, signed)| signed).collect();
    let fact = format!("{count} requests with changed bytes, {signed:?} answers sign the same append, seed {seed}");
    holds("REQ-89", "changed-requests-get-no-new-signature", ended.is_ok() && count >= LEAST, fact);
}
