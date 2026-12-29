//! REQ-87, REQ-88, REQ-90: the signer program with its files, and a node whose chain the check makes.
mod common;

use std::fs;

use bitcoin::absolute::LockTime;
use bitcoin::{OutPoint, ScriptBuf, Sequence};
use common::{FEE, HIGHEST, Lab, body, pays, records, run};
use rgb_names::audit_log::{FirstCoin, Id, Line, NO_LINE};
use rgb_names::token::token_genesis;
use rgb_names_check::{equal, holds, refused};
use rgb_names_testkit::{NETWORK, entry, first_coin, public_key, sale};
use rgbstd::Operation;
use rgbstd::containers::WitnessBundle;
use serde_json::json;

/// The token of a sale in the root of the lab.
fn token(lab: &Lab, label: &str, first: u64) -> Id {
    let genesis = token_genesis(&lab.logs[0].id().to_byte_array(), NETWORK, label, &first_coin(first)).unwrap();
    genesis.contract_id().to_byte_array()
}

fn renewal(lab: &Lab, label: &str, first: u64, end: u32) -> Line {
    Line::Renewal { label: label.into(), token: token(lab, label, first), end }
}

/// The highest end of a line in the next append.
fn last_end(lab: &Lab) -> u32 {
    lab.core.height() + 1 + 55
}

#[test]
fn only_a_line_that_does_what_it_says() {
    let mut lab = Lab::with_signers(100, 2);
    let alice = lab.write_line(sale("alice", 1, 130));
    holds("REQ-87", "good-sale-signed", alice.is_ok(), "two signers signed a sale, and the node took it");

    refused("REQ-87", "taken-name-refused", lab.write_line(sale("alice", 2, 130)), "the name is taken");
    lab.write_line(sale("bob", 2, 130)).unwrap();

    let end = last_end(&lab);
    refused("REQ-87", "end-that-the-rules-cut-refused", lab.write_line(sale("carol", 3, end + 1)), "cut the end");
    lab.write_line(sale("carol", 3, end)).unwrap();

    let other = renewal(&lab, "alice", 9, 140);
    refused("REQ-87", "other-token-refused", lab.write_line(other), "another token has the name");
    let good = renewal(&lab, "alice", 1, 140);
    holds("REQ-87", "good-renewal-signed", lab.write_line(good).is_ok(), "two signers signed a renewal of the token");

    let first = FirstCoin { first_coin: OutPoint::null(), ..first_coin(4) };
    let null = Line::Sale { label: b"dave".into(), first, end: 140 };
    refused("REQ-87", "null-output-refused", lab.write_line(null), "the null output");
    lab.write_line(sale("dave", 4, 140)).unwrap();

    let lines = [sale("erin", 5, 140), sale("frank", 6, 140)];
    refused("REQ-87", "two-lines-refused", lab.write(&[entry(&lines)]), "one entry with one line");
    let entries = lines.each_ref().map(|line| entry(std::slice::from_ref(line)));
    assert_eq!(lab.write(&entries), lab.write(&[entry(&lines)]), "two entries");
    let mut unknown = entries[0].clone();
    unknown[0] = 9;
    refused("REQ-87", "unknown-kind-refused", lab.write(&[unknown]), "a known kind");
    lab.write(&entries[..1]).unwrap();
}

/// An append without a line changes no name, and two signers sign it.
#[test]
fn an_append_without_a_line() {
    let mut lab = Lab::with_signers(100, 2);
    lab.write_line(sale("alice", 1, 130)).unwrap();
    let empty = NO_LINE.to_vec();
    refused("REQ-87", "two-entries-without-a-line-refused", lab.write(&[empty.clone(), empty.clone()]), "one entry");
    refused("REQ-87", "unknown-kind-without-a-line-refused", lab.write(&[vec![9]]), "a known kind");
    let done = [lab.write(std::slice::from_ref(&empty)).is_ok(), lab.write(&[empty]).is_ok()];
    holds("REQ-87", "append-without-a-line-signed", done == [true; 2], "two signers signed two appends without a line");
    let line = renewal(&lab, "alice", 1, 140);
    lab.write_line(line).unwrap();
}

#[test]
fn a_person_allows_a_key_line_and_a_settings_line() {
    let mut lab = Lab::with_signers(100, 2);
    let terms = lab.path("terms.txt");
    fs::write(&terms, "abc").unwrap();
    let key = public_key(8);
    let allow = |lab: &Lab, words: &[&str]| {
        for signer in &lab.signers {
            let folder = signer.folder.to_str().unwrap();
            run(&[&["allow", "--folder", folder], words].concat()).unwrap();
        }
    };
    let line = Line::Key(key.serialize());
    refused("REQ-87", "key-without-a-person-refused", lab.write_line(line.clone()), "only a person can allow");
    allow(&lab, &["key", &key.to_string()]);
    lab.write_line(line.clone()).unwrap();

    // SHA-256 of abc
    let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let terms_hash = <[u8; 32] as bitcoin::hex::FromHex>::from_hex(hash).unwrap();
    let settings = Line::Settings { term: 60, grace: 9, terms: terms_hash };
    let without = lab.write_line(settings.clone());
    refused("REQ-87", "settings-without-a-person-refused", without, "only a person can allow");
    allow(&lab, &["settings", "--term", "60", "--grace", "9", "--terms", terms.to_str().unwrap()]);
    // the permission holds for this line alone
    refused("REQ-87", "key-without-a-person-refused", lab.write_line(line.clone()), "only a person can allow");
    lab.write_line(settings.clone()).unwrap();

    let again = [line.clone(), settings].map(|line| lab.write_line(line).unwrap_err().contains("only a person"));
    let left = lab.signers.iter().map(|signer| fs::read_to_string(signer.folder.join("allow")).unwrap());
    let left: Vec<_> = left.collect();
    allow(&lab, &["key", &key.to_string()]);
    let next = lab.write_line(line).is_ok();
    let found = (again, left, next);
    let expected = ([true; 2], vec![String::new(); 2], true);
    equal("REQ-87", "permission-of-a-person-counts-once", found, expected, "one permission gives one signature");

    // settings outside of the bounds of the root need no person to fail
    allow(&lab, &["settings", "--term", "111", "--grace", "9", "--terms", terms.to_str().unwrap()]);
    let wrong = Line::Settings { term: 111, grace: 9, terms: terms_hash };
    assert!(lab.write_line(wrong).unwrap_err().contains("outside of the bounds"));
}

/// Hides an operation in the bundle: another input belongs to an operation that the file does not show.
fn hide_one(lab: &Lab, new: &WitnessBundle) -> WitnessBundle {
    use amplify::ByteArray;
    use amplify::confinement::Confined;
    use bitcoin::Amount;
    use rgbstd::rgbcore::commit_verify::mpc::{self, MPC_MINIMAL_DEPTH};
    use rgbstd::rgbcore::commit_verify::{CommitId, TryCommitVerify};
    let mut hidden = new.clone();
    let (input, id) = hidden.bundle.input_map.iter().next().map(|(input, id)| (*input, *id)).unwrap();
    let other = rgbstd::Opout { no: input.no + 1, ..input };
    hidden.bundle.input_map.insert(other, id).unwrap();
    let contract = lab.log().id();
    let message = mpc::Message::from(hidden.bundle.bundle_id());
    let messages = Confined::try_from_iter([(contract.into(), message)]).unwrap();
    let source = mpc::MultiSource { min_depth: MPC_MINIMAL_DEPTH, messages, static_entropy: Some(0) };
    let tree = mpc::MerkleTree::try_commit(&source).unwrap();
    let commitment = ScriptBuf::new_op_return(tree.commit_id().to_byte_array());
    hidden.tx.output[0] = bitcoin::TxOut { value: Amount::ZERO, script_pubkey: commitment };
    hidden.anchor.mpc_proof = mpc::MerkleBlock::from(&tree).to_merkle_proof(contract.into()).unwrap();
    hidden
}

#[test]
fn only_the_transaction_that_the_signer_builds() {
    let mut lab = Lab::with_signers(100, 2);
    lab.write_line(sale("alice", 1, 130)).unwrap();
    let entries = [entry(&[sale("bob", 2, 130)])];
    let good = lab.append(&entries, &[], FEE);
    let (coin, output) = lab.coin();
    let lock = good.tx.lock_time;
    let ask = |lab: &Lab, change: &dyn Fn(&mut WitnessBundle)| {
        let mut new = good.clone();
        change(&mut new);
        lab.signed(&new)
    };

    let link = lab.log().keys.public().link_address();
    let elsewhere = lab.special(&entries, &[coin], pays(&link, output.value.to_sat() - FEE), lock);
    refused("REQ-88", "other-address-at-output-1-refused", lab.signed(&elsewhere), "not an append that counts");
    let third = ask(&lab, &|new| new.tx.output.push(pays(&link, 330)));
    refused("REQ-88", "third-output-refused", third, "another number of outputs");
    let commitment = |byte| ScriptBuf::new_op_return([byte; 32]);
    let other = ask(&lab, &|new| new.tx.output[0].script_pubkey = commitment(7));
    refused("REQ-88", "other-commitment-refused", other, "does not commit to the operations");
    let hidden = hide_one(&lab, &good);
    assert!(lab.log().read().accepts(&hidden).is_ok(), "RGB alone accepts it");
    refused("REQ-88", "hidden-operation-refused", lab.signed(&hidden), "more than the operation that the file shows");
    let last = ask(&lab, &|new| new.tx.input[0].sequence = Sequence::MAX);
    refused("REQ-88", "final-sequence-refused", last, "another sequence");
    assert!(ask(&lab, &|new| new.tx.version = bitcoin::transaction::Version::ONE).unwrap_err().contains("version"));
    let time = LockTime::from_consensus(1_600_000_000);
    let timed = lab.special(&entries, &[coin], good.tx.output[1].clone(), time);
    assert!(lab.signed(&timed).unwrap_err().contains("the lock time is not a height"));
    let burns = lab.special(&entries, &[coin], pays(&output.script_pubkey, output.value.to_sat() + 1), lock);
    assert!(lab.signed(&burns).unwrap_err().contains("more than the inputs"));

    // a payment to the log address
    let address = output.script_pubkey.clone();
    let refill = OutPoint::new(lab.core.pay(&[pays(&address, 5_000)]), 0);
    let value = pays(&address, output.value.to_sat() + 5_000 - FEE);
    let swapped = lab.special(&entries, &[refill, coin], value.clone(), lock);
    refused("REQ-88", "log-coin-not-at-input-0-refused", lab.signed(&swapped), "input 0 is not the last log coin");
    let waiting = OutPoint::new(lab.core.pay_waiting(&[pays(&address, 5_000)]), 0);
    let stranger = OutPoint::new(lab.core.pay(&[pays(&link, 5_000)]), 0);
    let nobody = OutPoint::new(bitcoin::hashes::Hash::all_zeros(), 0);
    for unknown in [waiting, stranger, nobody] {
        let new = lab.special(&entries, &[coin, unknown], value.clone(), lock);
        let answers = lab.signers.iter().map(|signer| signer.sign(&body(&lab.request(&new))).map(|_| ()));
        for answer in answers {
            refused("REQ-88", "unknown-second-input-refused", answer, "the input 1 is no output at the log address");
        }
    }

    // one coin as two inputs would show more money than there is
    for coins in [vec![coin, coin], vec![coin, refill, refill]] {
        let twice = lab.signed(&lab.special(&entries, &coins, value.clone(), lock)).unwrap_err();
        assert_eq!(twice, format!("the input {} spends the same coin as another one", coins.len() - 1));
    }

    let bare = json!({ "transaction": bitcoin::consensus::encode::serialize_hex(&good.tx) }).to_string();
    let alone = json!({ "logs": [], "others": [json!({ "tx": bitcoin::consensus::encode::serialize_hex(&good.tx), "proof": null })] });
    for body in [bare, alone.to_string()] {
        for signer in &lab.signers {
            let answer = signer.sign(body.as_bytes()).map(|_| ());
            let reason = if body.contains("logs") { "the last operation" } else { "400" };
            refused("REQ-88", "bare-transaction-refused", answer, reason);
        }
    }

    // the lock time that the next block brings
    let late = lab.core.height() + 1;
    let future = lab.special(&entries, &[coin, refill], value, LockTime::from_consensus(late));
    refused("REQ-88", "lock-time-in-the-future-refused", lab.signed(&future), "later: the lock time");
    assert!(lab.signers.iter().all(|signer| signer.record().len() == 1), "no refusal stands in a record");
    lab.core.mine_to(late);
    let mut signed = future.clone();
    signed.tx = lab.signed(&future).unwrap();
    lab.mine(signed);
    let id = lab.write_line(sale("carol", 3, 130)).unwrap();
    holds("REQ-88", "good-append-signed", lab.core.place(&id).is_some(), "with a refill and without one");
}

#[test]
fn the_record_binds_the_signer() {
    let mut lab = Lab::with_signers(100, 2);
    lab.write_line(sale("alice", 1, 130)).unwrap();
    let entries = [entry(&[sale("bob", 2, 130)])];
    let good = lab.append(&entries, &[], FEE);
    let request = body(&lab.request(&good));
    let first = lab.signers.iter().map(|signer| signer.sign(&request).unwrap()).collect::<Vec<_>>();
    assert!(lab.signers.iter().all(|signer| signer.record().last().unwrap().tx() == &good.tx), "the disk has it");
    lab.signers.iter_mut().for_each(common::Program::start_again);
    let ask = |lab: &Lab, body: &[u8]| lab.signers.iter().map(|signer| signer.sign(body)).collect::<Vec<_>>();
    let second: Vec<_> = ask(&lab, &request).into_iter().map(Result::unwrap).collect();
    let count = lab.signers[0].record().len();
    equal("REQ-90", "same-request-same-signature-after-a-stop", (second, count), (first, 2), "no second record");

    // other appends on the same log coin
    lab.core.mine_to(lab.core.height() + 1);
    let other = lab.append(&[entry(&[sale("carol", 2, 130)])], &[], FEE);
    let later = lab.append(&entries, &[], FEE);
    let cheaper = lab.special(
        &entries,
        &[lab.coin().0],
        pays(&lab.coin().1.script_pubkey, good.tx.output[1].value.to_sat() + 1),
        good.tx.lock_time,
    );
    for new in [&other, &later, &cheaper] {
        let answer = lab.signed(new);
        refused("REQ-90", "other-append-on-the-coin-refused", answer, "has signed another append on this log coin");
    }

    let raised = |fee: u64| {
        let (coin, output) = lab.coin();
        lab.special(&entries, &[coin], pays(&output.script_pubkey, output.value.to_sat() - fee), good.tx.lock_time)
    };
    let high = lab.signed(&raised(214 * HIGHEST + 1)).unwrap_err();
    assert!(high.contains("more than 20 sat/vB"), "{high}");
    let new = raised(214 * HIGHEST);
    let signed = lab.signed(&new).map(|tx| lab.core.send(&tx));
    equal("REQ-90", "higher-fee-signed-again", signed, Ok(Ok(())), "20 sat/vB in the place of 2");
    // an older version gets its signature again, and one between the versions does not
    assert!(lab.signed(&good).is_ok());
    assert!(lab.signed(&raised(1_000)).unwrap_err().contains("another append"));

    // a stop during the next record
    for signer in &mut lab.signers {
        signer.stop();
        let path = signer.folder.join("signed");
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend([200, 5, 0, 0, 1, 2, 3]);
        fs::write(&path, bytes).unwrap();
        signer.start_again();
    }
    let same = lab.signed(&new).is_ok();
    let mut signed = new.clone();
    signed.tx = lab.signed(&new).unwrap();
    lab.core.forget();
    lab.mine(signed);
    let next = lab.write_line(sale("carol", 3, 130)).is_ok();
    lab.signers.iter_mut().for_each(common::Program::start_again);
    let counts = [0, 1].map(|n| records(&lab.signers[n].folder.join("signed")).len());
    equal("REQ-90", "half-a-record-ignored", (same, next, counts), (true, true, [4, 4]), "the next record is whole");
}
