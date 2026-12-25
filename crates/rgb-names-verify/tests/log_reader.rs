//! What a reader asks the chain, which list it takes from a copy, and where it stops.
use std::cell::Cell;
use std::num::NonZeroU32;

use bitcoin::{OutPoint, ScriptBuf};
use rgb_names::audit_log::schema::{APPEND_RIGHT, LINK, MOVE};
use rgb_names::audit_log::writer::{self, Rights, Step};
use rgb_names::audit_log::{Line, Log, Tx, file};
use rgb_names_chain::chain::Chain;
use rgb_names_chain::{SourceError, at_one_block};
use rgb_names_check::holds;
use rgb_names_testkit::forge::{hiding, showing};
use rgb_names_testkit::{
    Dice, Files, Form, NETWORK, Operator, Question, RULE_SET, Takes, TestChain, entry, export, hash, regtest_rules,
    sale, word,
};
use rgb_names_verify::logs::{MAX_HEIGHTS, MAX_WAITING, Names, ReadError};
use serde_json::Value;

const START: u32 = 1_000;
const END: u32 = START + 50;
/// The number of files with changed bytes.
const CHANGED: usize = 1_000;

fn operator() -> Operator {
    Operator::new(regtest_rules(2), START - 1)
}

fn sells(name: &str, number: u64) -> [Vec<u8>; 1] {
    [entry(&[sale(name, number, END)])]
}

#[test]
fn one_name_asks_for_a_log_coin_only_if_the_answer_needs_it() {
    let mut operator = operator();
    operator.append(&sells("alice", 1));
    operator.append(&sells("bob", 2));
    operator.append(&[entry(&[Line::Key([3; 32])])]);
    operator.chain.mine();
    let files = operator.files();
    let ask = |chain: &TestChain, only: Option<&str>, name: &str| {
        chain.asked();
        let says = word(files.read(only, chain).unwrap().says(name.as_bytes()));
        let coins = chain.asked().into_iter().filter(|question| matches!(question, Question::Unspent { .. }));
        (says, coins.count())
    };
    // the newest append has no line of these names
    assert_eq!(ask(&operator.chain, Some("alice"), "alice"), ("1".into(), 0));
    assert_eq!(ask(&operator.chain, Some("bob"), "bob"), ("2".into(), 0));
    // a name that is not held needs the last log coin in the chain, and with waiting transactions
    assert_eq!(ask(&operator.chain, Some("carol"), "carol"), ("free".into(), 2));
    assert_eq!(ask(&operator.chain, None, "alice"), ("1".into(), 2));
    // a read of one name proves nothing about another one
    assert_eq!(ask(&operator.chain, Some("alice"), "carol"), ("not proven".into(), 0));

    operator.append(&sells("bob", 4));
    operator.chain.mine();
    let files = operator.files();
    operator.chain.asked();
    let names = files.read(Some("bob"), &operator.chain).unwrap();
    assert_eq!(word(names.says(b"bob")), "2");
    let coin = OutPoint::new(operator.log().bundles[3].tx.compute_txid(), 1);
    let asked = operator.chain.asked();
    assert!(asked.contains(&Question::Unspent { coin, waiting: false }), "the newest append has a line of the name");

    // a source that fails gives no answer where a question is needed
    operator.chain.fault = Some(SourceError::TimeOut);
    assert_eq!(files.read(Some("alice"), &operator.chain).unwrap_err(), ReadError::Source(SourceError::TimeOut));
    operator.chain.fault = None;
    operator.chain.is_old = true;
    assert_eq!(operator.answers(["alice", "carol"]), ["unknown"; 2]);
}

#[test]
fn a_link_counts_in_three_cases() {
    // it keeps the last append
    let mut kept = operator();
    kept.append(&sells("alice", 1));
    kept.link(Takes::Right);
    kept.append(&sells("bob", 2));
    kept.chain.mine();
    assert_eq!(kept.answers(["alice", "bob", "carol"]), ["1", "2", "free"]);
    // it drops the last append
    let mut dropped = operator();
    dropped.append(&sells("alice", 1));
    dropped.append(&sells("bob", 2));
    dropped.link(Takes::Coin);
    dropped.append(&sells("carol", 3));
    dropped.chain.mine();
    assert_eq!(dropped.answers(["alice", "bob", "carol"]), ["1", "free", "3"]);
    // it drops a transaction that looks like an append and that nobody can read
    let mut lost = operator();
    lost.append(&sells("alice", 1));
    let tx = lost.write(&sells("bob", 2), &Form::default());
    lost.mine(&tx);
    lost.lose();
    assert_eq!(lost.answers(["alice", "bob"]), ["not proven"; 2]);
    lost.others.push(tx);
    assert_eq!(lost.answers(["alice", "bob"]), ["1", "not proven"]);
    lost.link(Takes::Coin);
    lost.chain.mine();
    assert_eq!(lost.answers(["alice", "bob"]), ["1", "free"]);
    // a wrong payment ended the log
    let mut paid = operator();
    paid.append(&sells("alice", 1));
    let coin = paid.log().log_coin;
    let tx = paid.pay(&[coin], &ScriptBuf::new());
    paid.mine(&tx);
    paid.chain.mine();
    assert_eq!(paid.answers(["alice", "bob"]), ["not proven"; 2]);
    paid.link(Takes::Nothing);
    paid.append(&sells("bob", 2));
    paid.chain.mine();
    assert_eq!(paid.answers(["alice", "bob", "carol"]), ["1", "2", "free"]);
    let names = paid.names();
    assert_eq!((names.links, names.all, names.deep, names.log), (1, 2, 2, Some(paid.log().id())));
    // without the payment in the copy the link proves nothing
    paid.others.clear();
    assert_eq!(paid.answers(["alice", "bob"]), ["not proven"; 2]);

    // behind a link without its next log the list ends
    let mut files = kept.files();
    files.logs.pop();
    let names = files.read(None, &kept.chain).unwrap();
    assert_eq!((names.log, names.coin), (None, None));
    assert_eq!([&b"alice"[..], b"bob"].map(|name| word(names.says(name))), ["1", "not proven"]);
}

#[test]
fn one_transaction_can_hold_more_operations() {
    let mut operator = operator();
    operator.append(&sells("alice", 1));
    // a move beside an append
    let coin = operator.link_coin();
    let log = operator.log().clone();
    let entries = sells("bob", 2);
    let steps = [Step::Move(Some(coin)), Step::Append(&entries)];
    let form = Form { lock: Some(operator.lock()), ..Form::default() };
    let tx = operator.write_steps(&steps, &[log.link_coin, log.right_coin], &log.address(), &form);
    operator.mine(&tx);
    // a move and behind it the link that spends the moved right
    let log = operator.log().clone();
    let (to, next) = (operator.link_coin(), operator.new_log(&regtest_rules(2)));
    let steps = [Step::Move(Some(to)), Step::Link { next: next.id(), takes_append_right: true }];
    let inputs = [log.link_coin, to, log.right_coin];
    let tx = operator.write_steps(&steps, &inputs, &next.keys.public().link_address(), &Form::default());
    operator.logs.push(next);
    operator.mine(&tx);
    operator.append(&sells("carol", 3));
    operator.chain.mine();
    assert_eq!(operator.answers(["alice", "bob", "carol", "dave"]), ["1", "2", "3", "free"]);
    assert_eq!(operator.names().links, 1);

    // the public writer writes the same operations
    let mut stored = Log::new(NETWORK, &RULE_SET, &operator.logs[0].genesis).unwrap();
    for witness in &operator.logs[0].bundles[..2] {
        stored.add(witness).unwrap();
    }
    assert_eq!(Rights::of(&stored), log.rights);
    let last = &operator.logs[0].bundles[2];
    let written =
        writer::write(&stored, &steps, &inputs, last.tx.output[1].clone(), bitcoin::absolute::LockTime::ZERO).unwrap();
    assert_eq!((&written.bundle, written.tx.compute_txid()), (&last.bundle, last.tx.compute_txid()));
    // without the move in the file RGB refuses the link
    let link_alone = showing(last, LINK).unwrap();
    assert!(stored.add(&link_alone).is_err());
    stored.add(&showing(last, MOVE).unwrap()).unwrap();
}

#[test]
fn an_append_with_a_hidden_log_coin_ends_the_list() {
    let mut operator = operator();
    operator.append(&sells("alice", 1));
    operator.append(&sells("bob", 2));
    operator.chain.mine();
    operator.chain.mine();
    assert_eq!(operator.answers(["alice", "bob"]), ["1", "2"]);
    let last = operator.log().bundles[1].clone();
    operator.log_mut().bundles[1] = hiding(&last, APPEND_RIGHT);
    assert_eq!(operator.answers(["alice", "bob"]), ["1", "not proven"]);
}

#[test]
fn a_term_is_final_behind_another_deep_append() {
    let mut operator = operator();
    let is_final = |operator: &Operator| operator.names().is_final(b"alice");
    operator.append(&sells("alice", 1));
    operator.chain.mine_to(START + 5);
    assert_eq!((operator.answers(["alice"]), is_final(&operator)), (["1".into()], false));
    operator.append(&sells("bob", 2));
    assert!(!is_final(&operator));
    operator.chain.mine();
    assert!(is_final(&operator) && !operator.names().is_final(b"bob") && !operator.names().is_final(b"carol"));
    // a link that drops the append behind it keeps the term final
    operator.link(Takes::Coin);
    operator.chain.mine();
    assert_eq!((operator.answers(["alice", "bob"]), is_final(&operator)), (["1".into(), "free".into()], true));
}

#[test]
fn a_reader_looks_at_the_first_waiting_appends() {
    let mut operator = operator();
    operator.signs = false;
    operator.append(&[entry(&[Line::Key([3; 32])])]);
    for n in 0..=MAX_WAITING {
        let tx = operator.write(&sells(&format!("name-{n}"), n as u64), &Form::default());
        operator.send(&tx);
        let expected = if n < MAX_WAITING { ["pending", "pending"] } else { ["not proven", "not proven"] };
        if n + 2 > MAX_WAITING {
            assert_eq!(operator.answers(["name-0", &format!("name-{n}")]), expected, "{} waiting", n + 1);
        }
    }
}

#[test]
fn a_reader_looks_at_a_limited_number_of_heights() {
    let mut operator = operator();
    operator.append(&sells("alice", 1));
    operator.append_at(START + 1, &[entry(&[Line::Key([3; 32])])]);
    // each of the other transactions has its own block above the first append
    let mut others = vec![];
    for _ in 0..MAX_HEIGHTS {
        let coin = operator.coin(ScriptBuf::new());
        let tx = operator.pay(&[coin], &ScriptBuf::new());
        operator.mine(&tx);
        others.push(Tx::new(tx.clone(), operator.chain.proof(&tx.compute_txid())));
    }
    // the newest block gives less than the confirmation depth, so its height comes behind the one of the append
    assert_eq!(Files { others: others.clone(), ..operator.files() }.read(None, &operator.chain).unwrap().all, 2);
    operator.chain.mine();
    let base = Files { others: vec![], ..operator.files() };
    let first = base.logs[0].bundles[0].tx.compute_txid();
    let all = |count: usize| {
        let files = Files { others: others[others.len() - count..].to_vec(), ..base.clone() };
        files.read(None, &operator.chain).unwrap().all
    };
    assert_eq!([all(0), all(MAX_HEIGHTS - 1), all(MAX_HEIGHTS)], [2, 2, 0]);
    // the proof of a later append is one for the first append too
    assert_eq!(base.clone().without_proof(first).read(None, &operator.chain).unwrap().all, 2);

    // a height above the newest block takes no place
    let mut above = others[1..].to_vec();
    let mut proof = above[0].proof.clone().unwrap();
    proof.block_height = NonZeroU32::new(operator.chain.height() + 1).unwrap();
    above.push(Tx::new(others[0].tx().clone(), Some(proof)));
    let files = Files { others: above, ..base.clone() };
    assert_eq!(files.read(None, &operator.chain).unwrap().all, 2);
}

#[test]
fn only_a_good_block_proof_puts_an_append_into_the_chain() {
    let mut operator = operator();
    // the append is the last of five transactions in its block
    let tx = operator.write(&sells("alice", 1), &Form::default());
    operator.mine_behind(3, &tx);
    operator.chain.mine();
    let whole = operator.files();
    let good = whole.logs[0].bundles[0].spv_proof.clone().unwrap();
    assert_eq!((good.pos, good.merkle.len()), (4, 3));
    let all = |proof| {
        let mut copy = whole.copy();
        copy.logs.get_mut(&whole.root).unwrap().prove(0, Some(proof));
        let known = Default::default();
        rgb_names_verify::logs::read(NETWORK, whole.root, &RULE_SET, &copy, None, &known, &operator.chain).unwrap().all
    };
    assert_eq!(all(good.clone()), 1);
    let height =
        |height| rgbstd::containers::SpvProof { block_height: NonZeroU32::new(height).unwrap(), ..good.clone() };
    let pos = |pos| rgbstd::containers::SpvProof { pos, ..good.clone() };
    for bad in [height(START + 1), height(START - 1), height(START + 9), pos(5), pos(12), pos(0)] {
        assert_eq!(all(bad.clone()), 0, "{bad:?}");
    }
}

#[test]
fn a_reorganization_takes_a_sale_back() {
    let mut operator = operator();
    operator.append(&sells("alice", 1));
    operator.append(&sells("bob", 2));
    operator.chain.mine();
    let before = operator.files();
    assert_eq!(operator.answers(["alice", "bob"]), ["1", "2"]);
    operator.chain.remove(START + 1);
    // the append waits again, and the old proof fits no header
    operator.chain.mine_to(START + 1);
    let names = before.read(None, &operator.chain).unwrap();
    assert_eq!([&b"alice"[..], b"bob"].map(|name| word(names.says(name))), ["1", "pending"]);
    operator.chain.forget();
    operator.chain.mine();
    let names = before.read(None, &operator.chain).unwrap();
    assert_eq!([&b"alice"[..], b"bob"].map(|name| word(names.says(name))), ["1", "free"]);
}

#[test]
fn a_new_block_starts_the_read_again() {
    let mut operator = operator();
    operator.append(&sells("alice", 1));
    let files = operator.files();
    let read = |chain: &TestChain| files.read(None, chain);
    // `blocks`: so many blocks come, one before each view
    let run = |blocks: u32, read: &dyn Fn(&TestChain) -> Result<Names, ReadError>| {
        let (mut chain, opened) = (operator.chain.clone(), Cell::new(0));
        let open = || {
            opened.set(opened.get() + 1);
            if (2..2 + blocks).contains(&opened.get()) {
                chain.mine();
            }
            Ok(chain.clone())
        };
        (at_one_block(open, read), opened.get())
    };
    let (names, views) = run(0, &read);
    assert_eq!((names.unwrap().tip, views), (START, 2));
    let (names, views) = run(3, &read);
    assert_eq!((names.unwrap().tip, views), (START + 3, 5));
    assert_eq!(run(9, &read).0.unwrap().tip, START + 9);
    assert_eq!(run(10, &read).0.unwrap_err(), ReadError::Source(SourceError::NewBlocks));
    // an error counts only if no block came
    let fails = |chain: &TestChain| {
        if chain.tip() > START { read(chain) } else { Err(ReadError::Source(SourceError::TimeOut)) }
    };
    assert_eq!(run(0, &fails).0.unwrap_err(), ReadError::Source(SourceError::TimeOut));
    assert_eq!(run(1, &fails).0.unwrap().tip, START + 1);
}

#[test]
fn the_export_has_every_answer_of_the_chain() {
    let mut operator = operator();
    operator.append(&sells("alice", 1));
    operator.append(&sells("bob", 2));
    let coin = operator.log().log_coin;
    let tx = operator.pay(&[coin], &ScriptBuf::new());
    operator.mine(&tx);
    operator.link(Takes::Nothing);
    let tx = operator.write(&sells("carol", 3), &Form::default());
    operator.send(&tx);
    let line = export("a wrong payment", &operator.files(), &["alice", "dave"], &operator.chain);
    assert!(!line.contains('\n'));
    let value: Value = serde_json::from_str(&line).unwrap();
    let (copy, answers) = (&value["copy"], &value["answers"]);
    assert_eq!((&value["name"], &copy["network"]), (&"a wrong payment".into(), &"regtest".into()));
    let logs = copy["logs"].as_array().unwrap();
    assert_eq!((logs.len(), &logs[0]["id"], &logs[0]["format"]), (2, &copy["root"], &"rgb-names/1".into()));
    let bundles = logs[0]["bundles"].as_array().unwrap();
    let kinds: Vec<_> = bundles.iter().map(|bundle| &bundle["operations"][0]["kind"]).collect();
    assert_eq!(kinds, ["append", "append", "link"]);
    let (first, second) = (&bundles[0]["operations"][0], &bundles[1]["operations"][0]);
    assert_eq!((&first["spendsAppendRightOf"], &first["seal"]), (&logs[0]["genesis"], &"own:1".into()));
    assert_eq!(second["spendsAppendRightOf"], first["id"]);
    assert_eq!((&bundles[2]["operations"][0]["nextLog"], &bundles[2]["accepted"]), (&logs[1]["id"], &true.into()));
    assert_eq!(bundles[0]["proof"]["height"], START);
    assert_eq!(copy["others"].as_array().unwrap().len(), 1);
    assert_eq!(logs[1]["bundles"][0]["proof"], Value::Null);
    let keys = |value: &Value| value.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&copy["tokens"]).len(), 3);
    assert_eq!(keys(&copy["chain"]["headers"]), ["1000", "1001", "1002", "1003"]);
    // two first log coins, output 1 of the five transactions
    assert_eq!(keys(&copy["chain"]["coins"]).len(), 7);
    assert_eq!(copy["chain"]["coins"][format!("{}:1", tx.compute_txid())], serde_json::json!([false, true]));
    assert_eq!(keys(&answers["names"]), ["alice", "bob", "carol", "dave"]);
    assert_eq!((&answers["names"]["dave"], &answers["names"]["carol"]), (&"free".into(), &"pending".into()));
    assert_eq!((&answers["links"], &answers["all"], &answers["log"]), (&1.into(), &2.into(), &logs[1]["id"]));
}

#[test]
fn a_file_with_changed_bytes_gives_an_error_or_an_answer() {
    let mut operator = Operator::new(regtest_rules(2), 100);
    for n in 1..5 {
        operator.append(&[entry(&[sale("alice", n, 150)]), entry(&[Line::Key(hash(n))])]);
    }
    let coin = operator.link_coin();
    let tx = operator.write_move(Some(coin), &Form::default());
    operator.mine(&tx);
    operator.link(Takes::Right);
    let good = operator.files();
    let bytes = file::save(&good.logs[0]).unwrap();
    let seed = Dice::seed();
    println!("seed {seed}");
    let (mut dice, mut answers, mut errors) = (Dice(seed), 0, 0);
    for _ in 0..CHANGED {
        let mut bad = bytes.to_vec();
        for _ in 0..1 + dice.below(3) {
            let at = dice.below(bad.len() as u32) as usize;
            bad[at] = [0, 1, 0xff, dice.below(256) as u8][dice.below(4) as usize];
        }
        let Ok(log) = file::load(&bad, file::MAX_FILE) else { continue };
        let logs = [vec![log], good.logs[1..].to_vec()].concat();
        // a panic ends the test
        match (Files { logs, ..good.clone() }).read(None, &operator.chain) {
            Ok(names) => answers += usize::from(!names.says(b"alice").to_string().is_empty()),
            Err(_) => errors += 1,
        }
    }
    let fact =
        format!("{CHANGED} files with changed bytes up to a name: {answers} answers and {errors} errors, seed {seed}");
    holds("REQ-47", "changed-bytes-no-panic", answers > CHANGED / 2 && errors > 0, fact);
}
