//! Gets the logs of a root from a publisher and keeps them in a folder.
use rgb_names::audit_log::{Log, file};
use rgb_names_resolver::http::{Address, Client};
use rgb_names_resolver::logs::{FetchError, MAX_PART, id_text};
use rgb_names_testkit::{NETWORK, Operator, RULE_SET, Takes, TestPublisher, entry, regtest_rules, sale};
use rgb_names_verify::log_files::LogFiles;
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
    files.others.into_iter().for_each(|tx| found.add_other(tx));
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

fn address(publisher: &TestPublisher) -> Address {
    publisher.address.parse().unwrap()
}

#[test]
fn a_client_gets_only_what_is_new() {
    let mut operator = operator_with(5);
    let publisher = TestPublisher::new(files_of(&operator), MAX_PART);
    let (client, id) = (Client::default(), operator.root());
    let nothing = LogFiles::new(NETWORK, RULE_SET, id);
    let first = client.fetch_logs(&address(&publisher), &nothing, START + 4).unwrap();
    assert_eq!(content(&first), content(&files_of(&operator)));
    let path = format!("/v1/logs/{}", id_text(id));
    assert_eq!(publisher.requests(), ["GET /v1/root".to_owned(), format!("GET {path}")]);

    // a next append, a link that drops nothing, and an append of the next log
    operator.append(&[entry(&[sale("next", 9, START + 50)])]);
    operator.link(Takes::Right);
    operator.append(&[entry(&[sale("later", 10, START + 50)])]);
    *publisher.files() = files_of(&operator);
    let second = client.fetch_logs(&address(&publisher), &first, START + 4).unwrap();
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
    let all = Client::default().fetch_logs(&address(&publisher), &nothing, START).unwrap();
    assert_eq!(content(&all), content(&whole));
    assert_eq!(publisher.requests().len(), 3, "the root and two parts");
}

#[test]
fn a_publisher_with_another_version_gives_the_whole_log() {
    let mut operator = operator_with(3);
    let old = files_of(&operator);
    // the last append gets another version, and the client has the old one with a proof
    let dropped = operator.lose();
    assert_eq!(old.log(operator.root()).unwrap().txs()[2].id(), dropped.tx.compute_txid());
    let publisher = TestPublisher::new(files_of(&operator), MAX_PART);
    let found = Client::default().fetch_logs(&address(&publisher), &old, START + 100).unwrap();
    assert_eq!(content(&found), content(&files_of(&operator)));
    assert_eq!(publisher.requests().len(), 3);
}

#[test]
fn the_logs_of_another_root_are_refused() {
    let operator = operator_with(1);
    let publisher = TestPublisher::new(files_of(&operator), MAX_PART);
    let other = LogFiles::new(NETWORK, RULE_SET, ContractId::from([7; 32]));
    let refused = Client::default().fetch_logs(&address(&publisher), &other, START);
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
