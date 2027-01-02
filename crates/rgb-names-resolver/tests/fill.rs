//! Gives a nameserver what it lacks of the logs of a root.
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::{ScriptBuf, Txid};
use rgb_names::audit_log::Tx;
use rgb_names_check::{equal, holds};
use rgb_names_resolver::http::{Address, Client, HttpError};
use rgb_names_resolver::logs::{Asked, FetchError, Filled, MAX_PART, NotFilled, id_text};
use rgb_names_testkit::nameserver::{problem, root};
use rgb_names_testkit::token::NOW;
use rgb_names_testkit::{Form, Registrar, Takes, TestNameserver, TestSource, entry, regtest_rules, sale};
use rgb_names_verify::log_files::{Lacking, LogFiles};
use rgb_names_verify::logs::{Known, Says};
use rgbstd::containers::Transfer;

const START: u32 = 1_000;

fn sell(registrar: &mut Registrar, name: &str, token: u64) -> Txid {
    registrar.append(&[entry(&[sale(name, token, START + 100)])])
}

fn registrar_with(names: &[&str]) -> Registrar {
    let mut registrar = Registrar::new(regtest_rules(2), START);
    names.iter().zip(1..).for_each(|(name, token)| _ = sell(&mut registrar, name, token));
    registrar
}

fn nothing(registrar: &Registrar) -> LogFiles {
    let files = registrar.log_files();
    LogFiles::new(files.network(), *files.rule_set(), files.root(), 1)
}

/// The transactions of each log with their proofs, and the others.
fn content(files: &LogFiles) -> (Vec<Vec<(Txid, bool)>>, Vec<Txid>) {
    let txs = |log| files.log(log).unwrap().txs().iter().map(|tx| (tx.id(), tx.proof.is_some())).collect();
    (files.chain().into_iter().map(txs).collect(), files.copy().others.iter().map(Tx::id).collect())
}

/// What a program with this own copy learns from the nameservers.
fn ask(registrar: &Registrar, own: LogFiles, nameservers: &[&TestNameserver]) -> Asked {
    let addresses: Vec<Address> = nameservers.iter().map(|nameserver| nameserver.address.parse().unwrap()).collect();
    let source = TestSource::new(&registrar.chain);
    Client::default().newest_logs(&addresses, own, &source, None, &Known::default(), NOW).unwrap()
}

fn fill_until(asked: &Asked, end: Instant) -> Vec<(String, Filled)> {
    let fill = |(address, lacking): &(Address, _)| {
        (address.to_string(), Client::default().fill(address, &asked.files, lacking, asked.names.tip, end))
    };
    asked.behind.iter().map(fill).collect()
}

/// The address of each nameserver that lacked something, its new transactions, and why it still lacks some.
fn fill(asked: &Asked) -> Vec<(String, usize, Option<String>)> {
    let filled = fill_until(asked, Instant::now() + Duration::from_secs(60)).into_iter();
    filled.map(|(address, Filled { taken, left })| (address, taken, left.map(|why| why.to_string()))).collect()
}

/// The operations of each log and the other transactions that each nameserver lacks.
fn lacking(asked: &Asked) -> Vec<(String, Vec<Vec<Txid>>, Vec<Txid>)> {
    let ids = |part: &Transfer| part.bundles.iter().map(|witness| witness.tx.compute_txid()).collect();
    let lacks = |(address, lacking): &(Address, Lacking)| {
        (address.to_string(), lacking.parts.iter().map(ids).collect(), lacking.others.iter().map(Tx::id).collect())
    };
    asked.behind.iter().map(lacks).collect()
}

fn uploads(nameserver: &TestNameserver) -> Vec<String> {
    nameserver.requests().into_iter().filter(|request| request.starts_with("POST")).collect()
}

/// A log with a move, a payment that spends its last coin and a link, and the next log with one append.
fn two_logs() -> Registrar {
    let mut registrar = registrar_with(&["alice"]);
    let moved = registrar.write_move(None, &Form::default());
    registrar.mine(&moved);
    sell(&mut registrar, "bob", 2);
    let coin = registrar.log().log_coin;
    let wrong = registrar.pay(&[coin], &ScriptBuf::new());
    registrar.mine(&wrong);
    registrar.link(Takes::Nothing);
    sell(&mut registrar, "carol", 3);
    registrar.chain.mine();
    registrar
}

#[test]
fn each_nameserver_gets_what_it_lacks() {
    let mut registrar = two_logs();
    let coin = registrar.coin(ScriptBuf::new());
    let strange = registrar.pay(&[coin], &ScriptBuf::new());
    registrar.mine(&strange);
    registrar.chain.mine();
    let with_a_strange_one = registrar.log_files();
    registrar.others.pop();
    let mut whole = registrar.log_files();
    // the block proof of the link also proves the move
    whole.prove(whole.root(), 1, None);
    let [mut beginning, mut one_log, mut no_others] = [whole.clone(), whole.clone(), whole.clone()];
    beginning.cut(whole.root(), 1);
    beginning.keep(&[whole.root()]);
    one_log.keep(&[whole.root()]);
    let wrong = whole.copy().others[0].id();
    [&mut beginning, &mut no_others].into_iter().for_each(|files| files.remove_other(wrong));
    let copies = [nothing(&registrar), beginning, one_log, no_others, whole.clone()];
    let nameservers = copies.map(|files| TestNameserver::new(files, MAX_PART));
    let all: Vec<_> = nameservers.iter().collect();

    // the best copy comes from a nameserver, or it is the own one with a transaction of a stranger
    let [asked, own] = [nothing(&registrar), with_a_strange_one].map(|own| ask(&registrar, own, &all));
    assert!(own.is_own && own.files.copy().others.len() == 2 && asked.files.copy().others.len() == 1);
    nameservers.iter().for_each(|nameserver| _ = nameserver.requests());
    let filled = fill(&asked);
    let addresses = || nameservers.iter().map(|nameserver| nameserver.address.clone());
    // the one with a new database is the last one, because it gave no answer
    let expected = addresses().skip(1).zip([5, 1, 1]).chain(addresses().take(1).zip([6]));
    let expected: Vec<_> = expected.map(|(address, count)| (address, count, None)).collect();
    let same = nameservers.iter().all(|nameserver| content(&nameserver.files()) == content(&whole));
    let fact =
        format!("five nameservers have both logs with 5 operations and 1 other transaction, new ones: {filled:?}");
    equal("REQ-146", "new-database-gets-the-whole-log", (filled, same), (expected, true), fact);

    let [first, next] = [0, 1].map(|n| format!("POST /v1/logs/{}", id_text(whole.chain()[n])));
    let root = "POST /v1/root".to_owned();
    let sent = nameservers.each_ref().map(uploads);
    let all = vec![first.clone(), next.clone(), root.clone()];
    let fact = format!("uploads: {:?}, and a program with the whole log finds the same", sent.each_ref().map(Vec::len));
    let expected = [all.clone(), all, vec![next], vec![root], vec![]];
    equal("REQ-146", "only-the-missing-part-goes-out", (sent, lacking(&own)), (expected, lacking(&asked)), fact);
    assert!(ask(&registrar, whole, &nameservers.iter().collect::<Vec<_>>()).behind.is_empty());
}

#[test]
fn only_operations_with_the_confirmation_depth_go_out() {
    let mut registrar = registrar_with(&["alice", "bob"]);
    let nameserver = TestNameserver::new(nothing(&registrar), MAX_PART);
    let mut counts = vec![];
    for block in 0..4 {
        if block == 1 {
            let coin = registrar.log().log_coin;
            let wrong = registrar.pay(&[coin], &ScriptBuf::new());
            registrar.mine(&wrong);
        }
        if block == 2 {
            registrar.link(Takes::Nothing);
        }
        let filled = fill(&ask(&registrar, registrar.log_files(), &[&nameserver]));
        let refusals: Vec<_> = filled.into_iter().filter_map(|(_, _, why)| why).collect();
        let (logs, others) = content(&nameserver.files());
        counts.push((logs.iter().map(Vec::len).collect::<Vec<_>>(), others.len(), refusals));
        registrar.chain.mine();
    }
    let fact = "the second line and the wrong payment behind it come with their second confirmations, and the next log \
                with the one of its link";
    let expected = [(vec![1], 0), (vec![2], 0), (vec![2], 1), (vec![3, 0], 1)];
    let expected = expected.map(|(lines, others)| (lines, others, vec![])).to_vec();
    equal("REQ-146", "line-goes-out-with-its-confirmations", counts, expected, fact);
}

#[test]
fn a_nameserver_gets_the_block_proof_that_it_lacks() {
    let mut registrar = registrar_with(&["alice", "bob"]);
    registrar.chain.mine();
    let whole = registrar.log_files();
    let mut without_proof = whole.clone();
    without_proof.prove(whole.root(), 1, None);
    let nameserver = TestNameserver::new(without_proof.clone(), MAX_PART);
    let held = || {
        let names = ask(&registrar, nothing(&registrar), &[&nameserver]).names;
        ["alice", "bob"].map(|name| matches!(names.says(name.as_bytes()), Says::Held(_)))
    };
    let before = held();
    let filled = fill(&ask(&registrar, whole.clone(), &[&nameserver]));
    let found = (before, filled, held(), ask(&registrar, whole, &[&nameserver]).behind.len());
    let fact = "a nameserver without the block proof of the newest line proves no name of the log, and both with the \
                one of a client";
    let expected = ([false; 2], vec![(nameserver.address.clone(), 0, None)], [true; 2], 0);
    equal("REQ-146", "missing-block-proof-goes-out", found, expected, fact);

    // nobody takes a line that only a payment behind it proves
    let coin = registrar.log().log_coin;
    let wrong = registrar.pay(&[coin], &ScriptBuf::new());
    registrar.mine(&wrong);
    registrar.chain.mine();
    without_proof.add_other(registrar.log_files().copy().others[0].clone()).unwrap();
    let empty = TestNameserver::new(nothing(&registrar), MAX_PART);
    let alice = registrar.log().bundles[0].tx.compute_txid();
    let expected = vec![(empty.address.clone(), vec![vec![alice]], vec![wrong.compute_txid()])];
    assert_eq!(lacking(&ask(&registrar, without_proof, &[&empty])), expected);
}

#[test]
fn an_operation_in_front_of_the_own_part_is_found() {
    let mut registrar = registrar_with(&["alice"]);
    let moved = registrar.write_move(None, &Form::default());
    registrar.mine(&moved);
    sell(&mut registrar, "bob", 2);
    sell(&mut registrar, "carol", 3);
    registrar.chain.mine();
    let own = registrar.log_files();
    // the nameserver does not have the move, which no append needs
    let mut without_move = nothing(&registrar);
    let mut part = own.file(own.root()).unwrap().clone();
    part.bundles.remove(1).unwrap();
    assert_eq!(without_move.add_part(&part).unwrap(), 3);
    registrar.link(Takes::Right);
    sell(&mut registrar, "dave", 4);
    registrar.chain.mine();
    let whole = registrar.log_files();
    let [behind, good] = [without_move, whole.clone()].map(|files| TestNameserver::new(files, MAX_PART));
    let asked = ask(&registrar, own, &[&behind, &good]);
    behind.requests();
    let filled = fill(&asked);
    let missing = |files: &LogFiles| {
        whole
            .chain()
            .into_iter()
            .flat_map(|log| {
                let txs = |files: &LogFiles| files.log(log).map(|log| log.txs().to_vec()).unwrap_or_default();
                let ids = |files: &LogFiles| txs(files).iter().map(Tx::id).collect::<Vec<_>>();
                let theirs = ids(files);
                ids(&whole).into_iter().filter(move |id| !theirs.contains(id))
            })
            .count()
    };
    let found = (filled, missing(&behind.files()), uploads(&behind).len());
    let fact = "a nameserver without the move refuses the link, and then gets the move, the link and the next log";
    let expected = (vec![(behind.address.clone(), 3, None)], 0, 3);
    equal("REQ-146", "missing-operation-in-front-found", found, expected, fact);
}

#[test]
fn uploads_end_with_the_time_and_at_a_refusal() {
    let registrar = two_logs();
    let whole = registrar.log_files();
    let nameserver = TestNameserver::new(nothing(&registrar), MAX_PART);
    let asked = ask(&registrar, whole.clone(), &[&nameserver]);
    nameserver.requests();
    let late = fill_until(&asked, Instant::now()).remove(0).1;
    let fact = format!("{:?} uploads behind the end of the time: {:?}", uploads(&nameserver).len(), late.left);
    let is_late = matches!(late, Filled { taken: 0, left: Some(NotFilled::Time) });
    holds("REQ-146", "no-upload-behind-the-time", is_late && nameserver.files().chain().is_empty(), fact);

    let next = format!("/v1/logs/{}", id_text(whole.chain()[1]));
    nameserver.set(&next, problem(429, "too-many-uploads"));
    let refused = fill_until(&asked, Instant::now() + Duration::from_secs(60)).remove(0).1;
    let (sent, why) = (uploads(&nameserver), refused.left.expect("a refusal").to_string());
    let fact = format!("the nameserver took {} operations and then said: {why}", refused.taken);
    let found = (refused.taken, sent.len(), sent.last().unwrap().ends_with(&next), why.contains("429"));
    equal("REQ-146", "refusal-ends-the-uploads", found, (4, 2, true, true), fact);

    // the next reading finds what is left
    nameserver.honest();
    assert_eq!(fill(&ask(&registrar, whole.clone(), &[&nameserver])), [(nameserver.address.clone(), 2, None)]);
    assert_eq!(content(&nameserver.files()), content(&whole));

    // a second look has no time of its own
    let time = Duration::from_secs(1);
    let answer = (200, root(&whole).to_string().into_bytes());
    let slow = TestNameserver::false_one(whole.root(), move |path| {
        if path == "/v1/root" {
            return answer.clone();
        }
        thread::sleep(time);
        problem(409, "no-place")
    });
    let (address, end) = (slow.address.parse().unwrap(), Instant::now() + time);
    let filled = Client::default().fill(&address, &whole, &asked.behind[0].1, asked.names.tip, end);
    assert!(matches!(filled.left, Some(NotFilled::Fetch(FetchError::Http(HttpError::TimeLimit)))), "{filled:?}");
    assert_eq!(slow.requests().len(), 2, "one upload, and the question for the root");
}

#[test]
fn a_copy_without_a_block_proof_makes_no_name_worse() {
    // the nameserver has a newer line, and not the block proof of the one in front of it
    let mut registrar = registrar_with(&["alice", "bob"]);
    registrar.chain.mine();
    let own = registrar.log_files();
    sell(&mut registrar, "carol", 3);
    let mut theirs = registrar.log_files();
    theirs.prove(theirs.root(), 1, None);
    let line = ask(&registrar, own, &[&TestNameserver::new(theirs, MAX_PART)]);

    // the same with a link, and the newer line stands in the next log
    let mut registrar = registrar_with(&["alice"]);
    registrar.link(Takes::Right);
    sell(&mut registrar, "bob", 2);
    registrar.chain.mine();
    let own = registrar.log_files();
    sell(&mut registrar, "carol", 3);
    registrar.chain.mine();
    let mut theirs = registrar.log_files();
    theirs.prove(theirs.root(), 1, None);
    let nameserver = TestNameserver::new(theirs, MAX_PART);
    let link = ask(&registrar, own, &[&nameserver]);

    let found = [&line, &link].map(|asked| {
        let held = ["alice", "bob", "carol"].map(|name| matches!(asked.names.says(name.as_bytes()), Says::Held(_)));
        let has_proofs = content(&asked.files).0.concat().iter().all(|(_, has_proof)| *has_proof);
        (held, has_proofs)
    });
    let fact = "the newer copy of a nameserver lacks the block proof of a line or of a link, and a program with this \
                proof still reads every name";
    equal("REQ-146", "own-block-proof-stays", found, [([true, true, false], true), ([true; 3], true)], fact);
    assert_eq!(fill(&link), [(nameserver.address.clone(), 0, None)]);
    assert!(ask(&registrar, registrar.log_files(), &[&nameserver]).behind.is_empty());
}
