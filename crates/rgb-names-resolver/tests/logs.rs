//! Gets the logs of a root from a publisher and keeps them in a folder.
use rgb_names::audit_log::schema::APPEND_RIGHT;
use rgb_names::audit_log::{Log, Tx, file};
use rgb_names_resolver::http::{Address, Client};
use rgb_names_resolver::logs::{FetchError, MAX_PART, id_text};
use rgb_names_testkit::forge::hiding;
use rgb_names_testkit::publisher::{problem, root};
use rgb_names_testkit::{NETWORK, Operator, RULE_SET, Takes, TestPublisher, entry, regtest_rules, sale};
use rgb_names_verify::log_files::{LogFiles, LogFilesError, MOST_OTHERS};
use rgb_names_verify::logs::{Known, read};
use rgbstd::ContractId;
use tempfile::TempDir;

const START: u32 = 1_000;

/// The logs of an operator as a program keeps them.
fn files_of(operator: &Operator) -> LogFiles {
    let files = operator.files();
    let mut found = LogFiles::new(NETWORK, RULE_SET, files.root);
    for log in &files.logs {
        assert_eq!(found.add_part(log).unwrap(), log.bundles.len());
    }
    files.others.into_iter().for_each(|tx| found.add_other(tx).unwrap());
    found
}

fn operator_with(sales: u64) -> Operator {
    let mut operator = Operator::new(regtest_rules(2), START);
    for n in 0..sales {
        operator.append(&[entry(&[sale(&format!("name-{n}"), n, START + 50)])]);
    }
    operator
}

/// The transactions of each log with their proofs, and the others.
fn content(files: &LogFiles) -> (Vec<Vec<(String, bool)>>, usize) {
    let txs = |log: &Log| log.txs().iter().map(|tx| (tx.id().to_string(), tx.proof.is_some())).collect();
    let logs = files.chain().iter().map(|id| txs(files.log(*id).unwrap())).collect();
    (logs, files.copy().others.len())
}

fn says(files: &LogFiles, operator: &Operator, name: &str) -> String {
    let known = Known::default();
    let names = read(NETWORK, files.root(), &RULE_SET, files.copy(), None, &known, &operator.chain).unwrap();
    names.says(name.as_bytes()).to_string()
}

fn address(publisher: &TestPublisher) -> Address {
    publisher.address.parse().unwrap()
}

#[test]
fn a_client_gets_only_what_is_new() {
    let mut operator = operator_with(5);
    let publisher = TestPublisher::new(files_of(&operator), MAX_PART);
    let (client, id) = (Client::default(), operator.root());
    let nothing = LogFiles::new(NETWORK, RULE_SET, id);
    let first = client.fetch_logs(&address(&publisher), &nothing).unwrap();
    assert_eq!(content(&first), content(&files_of(&operator)));
    // the last append has one confirmation
    let settled = first.settled(&operator.chain).unwrap();
    assert_eq!(settled.log(id).unwrap().txs(), &first.log(id).unwrap().txs()[..4]);
    let path = format!("/v1/logs/{}", id_text(id));
    assert_eq!(publisher.requests(), ["GET /v1/root".to_owned(), format!("GET {path}")]);

    // a next append, a link that drops nothing, and an append of the next log
    operator.append(&[entry(&[sale("next", 9, START + 50)])]);
    operator.link(Takes::Right);
    operator.append(&[entry(&[sale("later", 10, START + 50)])]);
    *publisher.files() = files_of(&operator);
    let second = client.fetch_logs(&address(&publisher), &settled).unwrap();
    assert_eq!(content(&second), content(&files_of(&operator)));
    assert_eq!(second.chain().len(), 2);
    let settled = first.log(id).unwrap().txs()[3].id();
    let next = format!("GET /v1/logs/{}", id_text(second.chain()[1]));
    assert_eq!(publisher.requests(), ["GET /v1/root".to_owned(), format!("GET {path}?after={settled}"), next]);
}

#[test]
fn a_long_log_comes_in_parts() {
    let mut operator = Operator::new(regtest_rules(2), START);
    operator.signs = false;
    for n in 0..MAX_PART as u64 + 3 {
        operator.append(&[entry(&[sale("name", n, START)])]);
    }
    let whole = files_of(&operator);
    let publisher = TestPublisher::new(whole.clone(), MAX_PART);
    let nothing = LogFiles::new(NETWORK, RULE_SET, operator.root());
    let all = Client::default().fetch_logs(&address(&publisher), &nothing).unwrap();
    assert_eq!(content(&all), content(&whole));
    assert_eq!(publisher.requests().len(), 3, "the root and two parts");
}

#[test]
fn a_publisher_with_another_version_gives_the_whole_log() {
    let mut operator = operator_with(3);
    // the last append gets another version, and the client has the old one with the confirmation depth
    let mut before = operator.chain.clone();
    before.mine();
    let old = files_of(&operator).settled(&before).unwrap();
    let dropped = operator.lose();
    assert_eq!(old.log(operator.root()).unwrap().txs()[2].id(), dropped.tx.compute_txid());
    let publisher = TestPublisher::new(files_of(&operator), MAX_PART);
    let found = Client::default().fetch_logs(&address(&publisher), &old).unwrap();
    assert_eq!(content(&found), content(&files_of(&operator)));
    assert_eq!(publisher.requests().len(), 3);
}

#[test]
fn a_moved_append_gets_its_new_proof() {
    let mut operator = operator_with(2);
    let tx = operator.append(&[entry(&[sale("alice", 5, START + 100)])]);
    let first = operator.chain.place(&tx).unwrap();
    let publisher = TestPublisher::new(files_of(&operator), MAX_PART);
    let nothing = LogFiles::new(NETWORK, RULE_SET, operator.root());
    let own = Client::default().fetch_logs(&address(&publisher), &nothing).unwrap();
    // the newest block is replaced, and the same transaction comes one block later
    operator.chain.remove(first);
    operator.chain.mine_to(first);
    operator.chain.forget();
    operator.chain.mine_these(&[own.log(operator.root()).unwrap().txs()[2].tx().clone()]).unwrap();
    operator.chain.mine_to(first + 20);
    assert_eq!(operator.chain.place(&tx), Some(first + 1));
    *publisher.files() = files_of(&operator);
    assert_eq!(says(&own, &operator, "alice"), "pending");
    let settled = own.settled(&operator.chain).unwrap();
    assert_eq!(settled.log(operator.root()).unwrap().txs().len(), 2);
    let found = Client::default().fetch_logs(&address(&publisher), &settled).unwrap();
    assert_eq!(says(&found, &operator, "alice"), "held");
}

#[test]
fn a_kept_log_takes_only_whole_operations() {
    let mut operator = operator_with(3);
    operator.chain.mine();
    let (good, root) = (files_of(&operator), operator.root());
    let whole = good.file(root).unwrap();
    let mut own = LogFiles::new(NETWORK, RULE_SET, root);
    own.add_log(&whole.genesis).unwrap();
    own.add(root, &whole.bundles[0]).unwrap();
    let hidden = own.add(root, &hiding(&whole.bundles[1], APPEND_RIGHT));
    assert!(matches!(hidden, Err(LogFilesError::Hidden)), "{hidden:?}");
    // the same operation from another copy still has its place
    assert_eq!(own.add_part(&file::part(whole, Some(whole.bundles[0].witness_id()), 9).unwrap()).unwrap(), 2);
    assert_eq!(content(&own), content(&good));

    // a file ends at the first append that it repeats
    let repeated = operator.files().change(0, |bundles| bundles.insert(1, bundles[0].clone()));
    let mut own = LogFiles::new(NETWORK, RULE_SET, root);
    assert_eq!(own.add_part(&repeated.logs[0]).unwrap(), 1);
}

#[test]
fn a_kept_log_has_the_size_of_a_file() {
    let mut operator = Operator::new(regtest_rules(2), START);
    operator.signs = false;
    let (root, folder) = (operator.root(), TempDir::new().unwrap());
    let mut own = LogFiles::new(NETWORK, RULE_SET, root);
    own.add_log(&operator.log().genesis).unwrap();
    let mut full = None;
    while full.is_none() {
        operator.append(&vec![vec![9; 65_000]; 100]);
        full = own.add(root, operator.log().bundles.last().unwrap()).err();
    }
    assert!(matches!(full, Some(LogFilesError::Full)), "{full:?}");
    own.save(folder.path()).unwrap();
    let loaded = LogFiles::load(NETWORK, RULE_SET, root, folder.path()).unwrap();
    assert_eq!(content(&loaded), content(&own));
    let size = file::save(own.file(root).unwrap()).unwrap().len();
    assert!(size > file::MAX_FILE * 9 / 10, "{size}");
}

#[test]
fn the_other_transactions_have_a_limit() {
    let mut operator = operator_with(1);
    let coin = operator.coin(bitcoin::ScriptBuf::new());
    let tx = operator.pay(&[coin], &bitcoin::ScriptBuf::new());
    let other = |n: usize| {
        let lock_time = bitcoin::absolute::LockTime::from_consensus(n as u32);
        Tx::new(bitcoin::Transaction { lock_time, ..tx.clone() }, None)
    };
    let mut files = files_of(&operator);
    (0..MOST_OTHERS).for_each(|n| files.add_other(other(n)).unwrap());
    // one that is there gets a new proof
    files.add_other(other(1)).unwrap();
    assert!(matches!(files.add_other(other(MOST_OTHERS)), Err(LogFilesError::Full)));
    assert_eq!(files.copy().others.len(), MOST_OTHERS);
}

#[test]
fn a_publisher_starts_a_log_once_from_the_beginning() {
    let operator = operator_with(MAX_PART as u64);
    let files = files_of(&operator);
    let (answer, part) = (root(&files).to_string(), file::save(files.file(files.root()).unwrap()).unwrap());
    let publisher = TestPublisher::false_one(files.root(), move |path| match path {
        "/v1/root" => (200, answer.clone().into_bytes()),
        path if path.contains("after") => problem(404, "no-place"),
        _ => (200, part.clone()),
    });
    let nothing = LogFiles::new(NETWORK, RULE_SET, files.root());
    for (own, requests) in [(&nothing, 3), (&files, 4)] {
        let refused = Client::default().fetch_logs(&address(&publisher), own);
        assert!(matches!(refused, Err(FetchError::Part)), "{refused:?}");
        assert_eq!(publisher.requests().len(), requests);
    }
}

#[test]
fn a_log_that_is_named_twice_comes_once() {
    let operator = operator_with(1);
    let files = files_of(&operator);
    let part = file::save(files.file(files.root()).unwrap()).unwrap();
    let mut answer = root(&files);
    answer["logs"] = vec![id_text(files.root()); 5].into();
    let publisher = TestPublisher::false_one(files.root(), move |path| {
        (200, if path == "/v1/root" { answer.to_string().into_bytes() } else { part.clone() })
    });
    let nothing = LogFiles::new(NETWORK, RULE_SET, files.root());
    let found = Client::default().fetch_logs(&address(&publisher), &nothing).unwrap();
    assert_eq!(content(&found), content(&files));
    assert_eq!(publisher.requests().len(), 2);
}

#[test]
fn the_logs_of_another_root_are_refused() {
    let operator = operator_with(1);
    let publisher = TestPublisher::new(files_of(&operator), MAX_PART);
    let other = LogFiles::new(NETWORK, RULE_SET, ContractId::from([7; 32]));
    let refused = Client::default().fetch_logs(&address(&publisher), &other);
    assert!(matches!(refused, Err(FetchError::OtherRoot)));
}

#[test]
fn an_operation_reaches_the_publisher_once() {
    let mut operator = operator_with(2);
    let publisher = TestPublisher::new(files_of(&operator), MAX_PART);
    let known = operator.log().bundles.last().unwrap().tx.compute_txid();
    operator.append(&[entry(&[sale("new", 5, START + 50)])]);
    let whole = operator.log().file(&operator.chain);
    let part = file::part(&whole, Some(known), 10).unwrap();
    let part = file::save(&part).unwrap();
    let client = Client::default();
    assert_eq!(client.add_log_part(&address(&publisher), operator.root(), &part).unwrap(), 1);
    assert_eq!(content(&publisher.files()), content(&files_of(&operator)));
    let again = client.add_log_part(&address(&publisher), operator.root(), &part).unwrap_err();
    assert!(again.to_string().contains("no-place"), "{again}");
}

#[test]
fn a_folder_keeps_the_logs() {
    let mut operator = operator_with(3);
    let coin = operator.log().log_coin;
    let wrong = operator.pay(&[coin], &bitcoin::ScriptBuf::new());
    operator.mine(&wrong);
    operator.link(Takes::Nothing);
    let files = files_of(&operator);
    let folder = TempDir::new().unwrap();
    let load = || LogFiles::load(NETWORK, RULE_SET, operator.root(), folder.path());
    assert!(load().unwrap().chain().is_empty());
    files.save(folder.path()).unwrap();
    let loaded = load().unwrap();
    assert_eq!(content(&loaded), content(&files));
    assert_eq!(loaded.copy().others, files.copy().others);
    assert_eq!((loaded.chain().len(), loaded.copy().others.len()), (2, 1));
    // half a file is no log
    let name = format!("{}.rgb", id_text(operator.root()));
    let bytes = std::fs::read(folder.path().join(&name)).unwrap();
    std::fs::write(folder.path().join(&name), &bytes[..bytes.len() - 1]).unwrap();
    assert!(load().is_err());
}
