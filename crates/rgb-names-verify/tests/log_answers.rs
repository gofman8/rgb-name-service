//! The answer for a name: when the last append counts, what the waiting appends change, and what an old copy says.
use std::cell::Cell;

use bitcoin::ScriptBuf;
use bitcoin::absolute::LockTime;
use rgb_names_chain::SourceError;
use rgb_names_chain::chain::{Chain, at_one_block};
use rgb_names_check::{equal, holds};
use rgb_names_testkit::{
    Dice, Files, Form, Operator, Question, Takes, TestChain, entry, regtest_rules, renewal, sale, word,
};
use rgb_names_verify::logs::{ReadError, Says};

const START: u32 = 1_000;
const DEPTH: u8 = 6;
const END: u32 = START + 50;
/// The first grace period of the root.
const GRACE: u32 = 8;

fn sells(name: &str, token: u64, end: u32) -> [Vec<u8>; 1] {
    [entry(&[sale(name, token, end)])]
}

/// An operator that sold `alice` with token 1 and then `bob` with token 2, both with the confirmation depth.
fn operator() -> Operator {
    let mut operator = Operator::new(regtest_rules(DEPTH), START - 1);
    operator.append(&sells("alice", 1, END));
    operator.append(&sells("bob", 2, END));
    operator.chain.mine_to(START + 10);
    operator
}

/// The answers for the names of the two sales and for one that nobody bought.
const NAMES: [&str; 3] = ["alice", "bob", "carol"];

fn words(answers: [&str; 3]) -> [String; 3] {
    answers.map(str::to_owned)
}

#[test]
fn the_last_append_counts_only_if_nothing_can_drop_it() {
    let good = operator();
    let all = words(["1", "2", "free"]);
    equal("REQ-32", "unspent-log-coin-counts", good.answers(NAMES), all, "the log coin behind the sale is unspent");

    // `bob` stands in the last append of the copy, and the next transaction is one of the others
    let behind = |entries: &[Vec<u8>]| {
        let mut operator = operator();
        let tx = operator.write(entries, &Form::default());
        operator.mine(&tx);
        operator.lose();
        let without = operator.answers(NAMES);
        operator.others.push(tx);
        (without, operator.answers(NAMES))
    };
    let expected = (words(["1", "not proven", "not proven"]), words(["1", "2", "not proven"]));
    let fact = "bob is held with the transaction of the next append in the copy, and not proven without it";
    let kept = behind(&sells("carol", 3, END));
    equal("REQ-32", "log-coin-spent-by-an-append-counts", kept, expected.clone(), fact);
    let fact = "the same with an append without an entry, which RGB refuses";
    equal("REQ-32", "log-coin-spent-by-an-unreadable-append-counts", behind(&[]), expected, fact);

    let mut linked = operator();
    linked.link(Takes::Right);
    let mut old = linked.files();
    old = old.change(0, |bundles| drop(bundles.pop()));
    let found = (linked.answers(NAMES), old.answers(NAMES, &linked.chain));
    let expected = (words(["1", "2", "free"]), words(["1", "not proven", "not proven"]));
    let fact = "bob is held with the link in the copy, and not proven without it";
    equal("REQ-32", "kept-by-a-link-counts", found, expected, fact);

    let mut paid = operator();
    let coin = paid.log().log_coin;
    let tx = paid.pay(&[coin], &ScriptBuf::new());
    paid.send(&tx);
    // a waiting payment takes no append away
    assert_eq!(paid.answers(NAMES), words(["1", "2", "not proven"]));
    paid.chain.mine();
    let found = paid.answers(NAMES);
    let fact = "bob in the last append is not proven, alice in the append before is held";
    let expected = words(["1", "not proven", "not proven"]);
    equal("REQ-32", "log-coin-spent-by-another-payment-not-proven", found, expected, fact);

    let ask = |name: &str| {
        good.chain.asked();
        let says = word(good.files().read(Some(name), &good.chain).unwrap().says(name.as_bytes()));
        let asked = good.chain.asked().into_iter();
        (says, asked.filter(|question| matches!(question, Question::Unspent { .. })).count())
    };
    let found = NAMES.map(ask);
    let expected = [("1".into(), 0), ("2".into(), 2), ("free".into(), 2)];
    let fact = "0 questions for a coin for alice, 2 for bob in the last append and 2 for a free name";
    equal("REQ-32", "older-append-asks-for-no-coin", found, expected, fact);
}

#[test]
fn waiting_appends_change_the_answer_of_a_name_without_a_holder() {
    let mut waits = operator();
    for (name, token) in [("carol", 3), ("dave", 4)] {
        let tx = waits.write(&sells(name, token, END), &Form::default());
        waits.send(&tx);
    }
    let found = waits.answers(["carol", "dave", "bob"]);
    let fact = "two sales in two waiting appends, and bob stays held";
    equal("REQ-33", "pending-while-an-append-waits", found, words(["pending", "pending", "2"]), fact);
    let mut young = operator();
    young.append(&sells("carol", 3, END));
    let found = [waits.answers(["erin"]), young.answers(["erin"])].concat();
    assert_eq!(young.answers(["carol"]), ["pending"]);
    let fact = "a name without a sale, behind two waiting appends and behind one with 1 confirmation";
    equal("REQ-33", "free-in-both-lists", found, vec!["free".to_owned(); 2], fact);

    // the operator shows one more append that it never sent
    let mut never = waits.clone();
    never.write(&sells("erin", 5, END), &Form::default());
    let found = never.answers(["dave", "erin", "frank"]);
    let fact = "the sale in it leaves the name free, and the waiting one in front of it is pending";
    equal("REQ-33", "append-that-was-never-sent-does-not-block", found, words(["pending", "free", "free"]), fact);

    let mut ended = operator();
    let says = [END, END + 1, END + GRACE - 1, END + GRACE].map(|height| word(ended.says_at(height, "bob")));
    let fact = "held at the end, ended in the next block and in the last but one of the grace period, then free";
    equal("REQ-33", "ended-in-the-grace-period", says, ["2", "ended", "ended", "free"].map(str::to_owned), fact);

    // a waiting payment spends the log coin
    let spent = |height: u32, name: &str| {
        let mut operator = operator();
        let before = word(operator.says_at(height, name));
        let coin = operator.log().log_coin;
        let tx = operator.pay(&[coin], &ScriptBuf::new());
        operator.send(&tx);
        [before, word(operator.says(name))]
    };
    let fact = "free, and not proven while a payment that spends the coin waits";
    let expected = ["free", "not proven"].map(str::to_owned);
    equal("REQ-33", "free-needs-an-unspent-log-coin", spent(START + 11, "carol"), expected, fact);
    let fact = "ended, and not proven while a payment that spends the coin waits";
    let expected = ["ended", "not proven"].map(str::to_owned);
    equal("REQ-33", "ended-needs-an-unspent-log-coin", spent(END + 1, "bob"), expected, fact);

    // the waiting sale has an end that has passed, and its grace period runs: free in one list only
    let mut between = operator();
    between.chain.mine_to(START + 30);
    let lock = Some(LockTime::from_height(START + 5).unwrap());
    let tx = between.write(&sells("carol", 3, START + 25), &Form { lock, ..Form::default() });
    between.send(&tx);
    let found = between.answers(["carol", "dave", "Dave"]);
    let fact = "a name that is free in the first list only, and a false label";
    equal("REQ-33", "else-not-proven", found, words(["not proven", "free", "not proven"]), fact);
}

/// What a payer sees: a failure of the source is the answer unknown for every name.
fn payer(files: &Files, name: &str, chain: &TestChain) -> String {
    match files.read(None, chain) {
        Ok(names) => word(names.says(name.as_bytes())),
        Err(ReadError::Source(error)) => format!("{} because {error}", Says::Unknown),
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn a_source_that_fails_gives_no_answer() {
    let mut operator = operator();
    let files = operator.files();
    let ask = |chain: &TestChain| NAMES.map(|name| payer(&files, name, chain));
    let good = words(["1", "2", "free"]);
    equal("REQ-34", "good-source-answers", ask(&operator.chain), good.clone(), "two held names and a free one");
    let with = |fault| {
        let mut chain = operator.chain.clone();
        chain.fault = Some(fault);
        chain
    };
    let unknown = |error: &SourceError| [(); 3].map(|()| format!("unknown because {error}"));
    let faults = [SourceError::Cut, SourceError::InitialDownload, SourceError::MissingBlocks { blocks: 5, headers: 6 }];
    let found = faults.clone().map(|fault| ask(&with(fault)));
    let expected = faults.each_ref().map(unknown);
    equal("REQ-34", "error-is-unknown", found, expected, "3 names with a cut answer and with a node that still loads");
    let late = ask(&with(SourceError::TimeOut));
    equal("REQ-34", "time-out-is-unknown", late, unknown(&SourceError::TimeOut), "3 names with a late answer");
    let mut stale = operator.chain.clone();
    stale.is_old = true;
    let old = ask(&stale);
    equal("REQ-34", "stale-tip-is-unknown", old, words(["unknown"; 3]), "3 names with an old newest block");

    // a block with a payment that spends the log coin comes during the first read
    let coin = operator.log().log_coin;
    let tx = operator.pay(&[coin], &ScriptBuf::new());
    let before = operator.chain.clone();
    operator.mine(&tx);
    let (opened, reads) = (Cell::new(0), Cell::new(vec![]));
    let open = || {
        opened.set(opened.get() + 1);
        Ok(if opened.get() == 1 { before.clone() } else { operator.chain.clone() })
    };
    let read = |chain: &TestChain| {
        let names = files.read(None, chain)?;
        reads.set([reads.take(), vec![(chain.tip(), word(names.says(b"bob")))]].concat());
        Ok::<_, ReadError>(names)
    };
    let names = at_one_block(open, read).unwrap();
    let found = (reads.take(), word(names.says(b"bob")));
    let (first, second) = ((START + 10, "2".to_owned()), (START + 11, "not proven".to_owned()));
    let fact = "read at the heights 1010 and 1011, and the second answer counts";
    equal("REQ-34", "new-block-during-a-read-repeats", found, (vec![first, second], "not proven".into()), fact);
}

#[test]
fn an_old_copy_names_no_other_holder() {
    // alice is renewed, bob is sold again behind the first grace period
    let mut operator = operator();
    let root = operator.root();
    operator.chain.mine_to(START + 19);
    let before = operator.chain.clone();
    operator.append_at(START + 20, &[entry(&[renewal(root, "alice", 1, END + 20)])]);
    let early = operator.chain.clone();
    let resold = END + GRACE + 1;
    operator.append_at(resold, &sells("bob", 3, resold + 40));
    operator.append(&sells("carol", 4, resold + 40));
    let whole = operator.files();
    let first = |appends: usize| whole.clone().change(0, |bundles| bundles.truncate(appends));

    let at = |height: u32, files: &Files| {
        let mut chain = early.clone();
        chain.mine_to(height);
        files.answers(["alice", "bob"], &chain)
    };
    let old = first(2);
    let found = [END, END + 1].map(|height| [at(height, &old), at(height, &whole)].map(|answers| answers[0].clone()));
    let expected = [["1", "1"], ["not proven", "1"]].map(|answers| answers.map(str::to_owned));
    let fact = "without the renewal alice is held until 1050, with it also at 1051";
    equal("REQ-35", "old-copy-holds-until-the-old-end", found, expected, fact);

    // the sale of bob is the last append of the copy, and the renewal of alice comes behind it
    let found = [&before, &early].map(|chain| old.answers(["bob"], chain)[0].clone());
    let expected = ["2", "not proven"].map(str::to_owned);
    let fact = "bob is held at 1019, and not proven as soon as the next append has a block";
    equal("REQ-35", "sale-in-the-last-append-of-an-old-copy-not-proven", found, expected, fact);
}

/// Every part of a random log against the whole log.
#[test]
fn no_part_of_a_log_names_another_holder() {
    const LOGS: u64 = 8;
    const APPENDS: u32 = 6;
    let seed = Dice::seed();
    println!("RNS_SEED={seed}");
    // the copies and their held names: those with a gap, and those that only miss the newest appends
    let (mut copies, mut held) = ([0, 0], [0, 0]);
    for n in 0..LOGS {
        let mut dice = Dice(seed.wrapping_add(n));
        let mut operator = Operator::new(regtest_rules(DEPTH), START - 1);
        operator.signs = false;
        for token in 1..=u64::from(APPENDS) {
            // the first log is short, so that its first sale is always held
            let height = operator.chain.height() + if n == 0 { 1 } else { dice.pick(&[1, 5, 30]) };
            let (name, end) =
                (dice.pick(&["alice", "bob"]), height + if token == 1 { 40 } else { 10 + dice.below(45) });
            let old = 1 + u64::from(dice.below(token as u32));
            let line = if token == 1 || dice.one_in(2) {
                sale(name, token, end)
            } else {
                renewal(operator.root(), name, old, end)
            };
            operator.append_at(height, &[entry(&[line])]);
        }
        let whole = operator.files();
        let read = |files: &Files, later: u32| {
            let mut chain = operator.chain.clone();
            chain.mine_to(chain.height() + later);
            files.read(None, &chain).unwrap()
        };
        let views = [0, 6, 12, 25].map(|later| (later, read(&whole, later)));
        // the bits of the number are the appends that stay
        for kept in 0..1_u32 << APPENDS {
            let mut places = 0..APPENDS;
            let stays = |_: &_| places.next().is_some_and(|place| kept >> place & 1 == 1);
            let part = whole.clone().change(0, |bundles| bundles.retain(stays));
            let kind = usize::from(kept & (kept + 1) == 0);
            copies[kind] += 1;
            for (later, truth) in &views {
                let mine = read(&part, *later);
                for name in ["alice", "bob"].map(str::as_bytes) {
                    let Says::Held(found) = mine.says(name) else { continue };
                    let real = truth.says(name);
                    let is_same =
                        matches!(real, Says::Held(real) if real.first == found.first && real.end >= found.end);
                    assert!(is_same, "seed {seed}, log {n}, part {kept:b}: {found:?} and {real:?}");
                    held[kind] += 1;
                }
            }
        }
    }
    let fact = |kind: usize| {
        format!("{} copies of {LOGS} random logs, {} held names, each of its holder", copies[kind], held[kind])
    };
    holds("REQ-35", "no-copy-names-another-holder", held[1] > 0, fact(1));
    holds("REQ-35", "copy-without-its-middle-names-no-other-holder", held[0] > 0, fact(0));
}
