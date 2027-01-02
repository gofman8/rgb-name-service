//! Gets the logs of a root from a nameserver and keeps them in a folder.
use rgb_names::audit_log::schema::APPEND_RIGHT;
use rgb_names::audit_log::{Line, Log, Tx, file};
use rgb_names_resolver::http::{Address, Client};
use rgb_names_resolver::logs::{FetchError, MAX_PART, id_text};
use rgb_names_testkit::forge::hiding;
use rgb_names_testkit::nameserver::{problem, root};
use rgb_names_testkit::{Form, NETWORK, RULE_SET, Registrar, Takes, TestNameserver, entry, regtest_rules, sale};
use rgb_names_verify::log_files::{LogFiles, LogFilesError, MOST_OTHERS, OtherForm, ProofForm};
use rgb_names_verify::logs::{Known, read};
use rgbstd::ContractId;
use rgbstd::containers::{Transfer, WitnessBundle};
use tempfile::TempDir;

const START: u32 = 1_000;

/// The logs of a registrar as a program keeps them.
fn files_of(registrar: &Registrar) -> LogFiles {
    let files = registrar.files();
    let mut found = LogFiles::new(NETWORK, RULE_SET, files.root, 1);
    for log in &files.logs {
        assert_eq!(found.add_part(log).unwrap(), log.bundles.len());
    }
    files.others.into_iter().for_each(|tx| found.add_other(tx).unwrap());
    found
}

fn registrar_with(sales: u64) -> Registrar {
    let mut registrar = Registrar::new(regtest_rules(2), START);
    for n in 0..sales {
        registrar.append(&[entry(&[sale(&format!("name-{n}"), n, START + 50)])]);
    }
    registrar
}

/// The transactions of each log with their proofs, and the others.
fn content(files: &LogFiles) -> (Vec<Vec<(String, bool)>>, usize) {
    let txs = |log: &Log| log.txs().iter().map(|tx| (tx.id().to_string(), tx.proof.is_some())).collect();
    let logs = files.chain().iter().map(|id| txs(files.log(*id).unwrap())).collect();
    (logs, files.copy().others.len())
}

fn says(files: &LogFiles, registrar: &Registrar, name: &str) -> String {
    let known = Known::default();
    let names = read(NETWORK, files.root(), &RULE_SET, files.copy(), None, &known, &registrar.chain).unwrap();
    names.says(name.as_bytes()).to_string()
}

fn address(nameserver: &TestNameserver) -> Address {
    nameserver.address.parse().unwrap()
}

#[test]
fn a_client_gets_only_what_is_new() {
    let mut registrar = registrar_with(5);
    let nameserver = TestNameserver::new(files_of(&registrar), MAX_PART);
    let (client, id) = (Client::default(), registrar.root());
    let nothing = LogFiles::new(NETWORK, RULE_SET, id, 1);
    let first = client.fetch_logs(&address(&nameserver), &nothing).unwrap();
    assert_eq!(content(&first), content(&files_of(&registrar)));
    // the last append has one confirmation
    let settled = first.settled(&registrar.chain).unwrap();
    assert_eq!(settled.log(id).unwrap().txs(), &first.log(id).unwrap().txs()[..4]);
    let path = format!("/v1/logs/{}", id_text(id));
    assert_eq!(nameserver.requests(), ["GET /v1/root".to_owned(), format!("GET {path}")]);

    // a next append, a link that drops nothing, and an append of the next log
    registrar.append(&[entry(&[sale("next", 9, START + 50)])]);
    registrar.link(Takes::Right);
    registrar.append(&[entry(&[sale("later", 10, START + 50)])]);
    *nameserver.files() = files_of(&registrar);
    let second = client.fetch_logs(&address(&nameserver), &settled).unwrap();
    assert_eq!(content(&second), content(&files_of(&registrar)));
    assert_eq!(second.chain().len(), 2);
    // the nameserver shows the last settled append again, because it can lack the block proof
    let before = first.log(id).unwrap().txs()[2].id();
    let next = format!("GET /v1/logs/{}", id_text(second.chain()[1]));
    assert_eq!(nameserver.requests(), ["GET /v1/root".to_owned(), format!("GET {path}?after={before}"), next]);
}

#[test]
fn a_move_at_another_place_does_not_bring_the_whole_log_again() {
    let mut registrar = registrar_with(1);
    let moved = registrar.write_move(None, &Form::default());
    registrar.mine(&moved);
    for name in ["bob", "carol"] {
        registrar.append(&[entry(&[sale(name, 9, START + 50)])]);
    }
    registrar.chain.mine();
    let orders = [[1, 0, 2, 3], [0, 1, 2, 3], [0, 2, 1, 3], [0, 2, 3, 1]];
    let [copies, served] = [(); 2].map(|()| {
        orders.map(|order| {
            let mut files = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
            assert_eq!(files.add_part(&only(&registrar, &order)).unwrap(), order.len());
            files
        })
    });
    for files in served {
        let nameserver = TestNameserver::new(files.clone(), MAX_PART);
        for own in &copies {
            let settled = own.settled(&registrar.chain).unwrap();
            let found = Client::default().fetch_logs(&address(&nameserver), &settled).unwrap();
            let appends = |files: &LogFiles| files.log(registrar.root()).unwrap().appends().len();
            assert_eq!((appends(&settled), appends(&found), nameserver.requests().len()), (3, 3, 2));
        }
    }
}

#[test]
fn a_full_part_with_nothing_new_is_not_the_end() {
    let mut registrar = registrar_with(1);
    registrar.signs = false;
    for _ in 0..MAX_PART {
        let moved = registrar.write_move(None, &Form::default());
        registrar.mine(&moved);
    }
    for name in ["bob", "carol"] {
        registrar.append(&[entry(&[sale(name, 9, START + 50)])]);
    }
    // the own copy has all moves in front of the first append, and not the last append
    let order: Vec<usize> = (1..=MAX_PART).chain([0, MAX_PART + 1]).collect();
    let mut own = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
    assert_eq!(own.add_part(&only(&registrar, &order)).unwrap(), order.len());
    let nameserver = TestNameserver::new(files_of(&registrar), MAX_PART);
    let found = Client::default().fetch_logs(&address(&nameserver), &own).unwrap();
    let found = (found.log(registrar.root()).unwrap().appends().len(), nameserver.requests().len());
    assert_eq!(found, (3, 3), "the root, the moves, and the appends behind them");
}

#[test]
fn a_long_log_comes_in_parts() {
    let mut registrar = Registrar::new(regtest_rules(2), START);
    registrar.signs = false;
    for n in 0..MAX_PART as u64 + 3 {
        registrar.append(&[entry(&[sale("name", n, START)])]);
    }
    let whole = files_of(&registrar);
    let nameserver = TestNameserver::new(whole.clone(), MAX_PART);
    let nothing = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
    let all = Client::default().fetch_logs(&address(&nameserver), &nothing).unwrap();
    assert_eq!(content(&all), content(&whole));
    assert_eq!(nameserver.requests().len(), 3, "the root and two parts");

    // the same part again and again is the end
    let first = file::part(whole.file(whole.root()).unwrap(), None, MAX_PART).unwrap();
    let (path, last) = (format!("/v1/logs/{}", id_text(whole.root())), first.bundles.last().unwrap().tx.compute_txid());
    for path in [path.clone(), format!("{path}?after={last}")] {
        nameserver.set(&path, (200, file::save(&first).unwrap()));
    }
    let found = Client::default().fetch_logs(&address(&nameserver), &nothing).unwrap();
    assert_eq!((found.log(whole.root()).unwrap().txs().len(), nameserver.requests().len()), (MAX_PART, 3));
}

#[test]
fn a_nameserver_with_another_version_gives_the_whole_log() {
    let mut registrar = registrar_with(3);
    // the last appends get other versions, and the client has the old ones with the confirmation depth
    let mut before = registrar.chain.clone();
    before.mine();
    let old = files_of(&registrar).settled(&before).unwrap();
    assert_eq!(old.log(registrar.root()).unwrap().txs().len(), 3);
    // the last one alone costs no further question
    for requests in [2, 3] {
        registrar.lose();
        let nameserver = TestNameserver::new(files_of(&registrar), MAX_PART);
        let found = Client::default().fetch_logs(&address(&nameserver), &old).unwrap();
        assert_eq!(content(&found), content(&files_of(&registrar)));
        assert_eq!(nameserver.requests().len(), requests);
    }
}

#[test]
fn a_moved_append_gets_its_new_proof() {
    let mut registrar = registrar_with(2);
    let tx = registrar.append(&[entry(&[sale("alice", 5, START + 100)])]);
    let first = registrar.chain.place(&tx).unwrap();
    let nameserver = TestNameserver::new(files_of(&registrar), MAX_PART);
    let nothing = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
    let own = Client::default().fetch_logs(&address(&nameserver), &nothing).unwrap();
    // the newest block is replaced, and the same transaction comes one block later
    registrar.chain.remove(first);
    registrar.chain.mine_to(first);
    registrar.chain.forget();
    registrar.chain.mine_these(&[own.log(registrar.root()).unwrap().txs()[2].tx().clone()]).unwrap();
    registrar.chain.mine_to(first + 20);
    assert_eq!(registrar.chain.place(&tx), Some(first + 1));
    *nameserver.files() = files_of(&registrar);
    assert_eq!(says(&own, &registrar, "alice"), "pending");
    let settled = own.settled(&registrar.chain).unwrap();
    assert_eq!(settled.log(registrar.root()).unwrap().txs().len(), 2);
    let found = Client::default().fetch_logs(&address(&nameserver), &settled).unwrap();
    assert_eq!(says(&found, &registrar, "alice"), "held");
}

/// The same operation with a false signature of this size. The transaction ID says nothing about it.
fn signed(witness: &WitnessBundle, size: usize) -> WitnessBundle {
    let mut witness = witness.clone();
    witness.tx.input[0].witness = bitcoin::Witness::from_slice(&[vec![7_u8; size]]);
    witness
}

/// A part of the first log with only these transactions.
fn only(registrar: &Registrar, places: &[usize]) -> Transfer {
    let whole = &registrar.files().logs[0];
    file::assemble(&whole.genesis, places.iter().map(|at| whole.bundles[*at].clone()).collect()).unwrap()
}

/// A client whose own copy comes from `first` alone has the same answers after one fetch as a new client.
fn heals(registrar: &mut Registrar, own: &LogFiles, names: &[&str]) {
    registrar.chain.mine();
    let nameserver = TestNameserver::new(files_of(registrar), MAX_PART);
    let fetch = |own: &LogFiles| {
        let settled = own.settled(&registrar.chain).unwrap();
        Client::default().fetch_logs(&address(&nameserver), &settled).unwrap()
    };
    let (after, new) = (fetch(own), fetch(&LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1)));
    for name in names {
        assert_ne!(says(&new, registrar, name), "not proven");
        assert_eq!(says(&after, registrar, name), says(&new, registrar, name), "{name}");
    }
}

#[test]
fn a_client_fills_a_gap_in_front_of_a_link() {
    let sold = |name: &str, n| [entry(&[sale(name, n, START + 100)])];
    for order in [&[1, 2][..], &[1, 0, 2][..]] {
        // the first nameserver does not have the move, or has it behind an append
        let mut registrar = Registrar::new(regtest_rules(2), START);
        let moved = registrar.write_move(None, &Form::default());
        registrar.mine(&moved);
        registrar.append(&sold("alice", 1));
        registrar.append(&sold("bob", 2));
        registrar.chain.mine();
        let mut own = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
        assert_eq!(own.add_part(&only(&registrar, order)).unwrap(), order.len());
        registrar.link(Takes::Right);
        registrar.append(&sold("carol", 3));
        heals(&mut registrar, &own, &["alice", "bob", "carol", "eve"]);
    }
    for takes in [Takes::Coin, Takes::Nothing] {
        // the first nameserver leaves out the append in front of the link
        let mut registrar = Registrar::new(regtest_rules(2), START);
        registrar.append(&sold("alice", 1));
        registrar.append(&sold("bob", 2));
        registrar.link(takes);
        registrar.append(&sold("carol", 3));
        registrar.chain.mine();
        let mut own = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
        assert_eq!(own.add_part(&only(&registrar, &[0, 2])).unwrap(), 2);
        own.add_part(&registrar.files().logs[1]).unwrap();
        heals(&mut registrar, &own, &["alice", "carol", "eve"]);
    }
}

#[test]
fn false_signatures_do_not_fill_a_copy_for_good() {
    let mut registrar = registrar_with(17);
    registrar.chain.mine();
    let mut own = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
    own.add_log(&registrar.log().genesis).unwrap();
    let bundles = registrar.files().logs[0].bundles.to_vec();
    let mut left = file::MAX_FILE;
    for witness in &bundles {
        let size = file::size(&signed(witness, 100_000)) - 100_000;
        let room = (left - size - 600).min(3_990_000);
        own.add(registrar.root(), &signed(witness, room)).unwrap();
        left -= size + room;
    }
    registrar.append(&[entry(&[sale("later", 99, START + 100)])]);
    heals(&mut registrar, &own, &["name-0", "later", "eve"]);
}

#[test]
fn a_link_counts_behind_an_append_that_nobody_shows() {
    let mut registrar = Registrar::new(regtest_rules(2), START);
    registrar.append(&[entry(&[sale("alice", 1, START + 100)])]);
    let lost = registrar.append(&[entry(&[sale("bob", 2, START + 100)])]);
    registrar.link(Takes::Coin);
    registrar.append(&[entry(&[sale("carol", 3, START + 100)])]);
    registrar.chain.mine();
    let files = registrar.files().change(0, |bundles| bundles[1] = hiding(&bundles[1], APPEND_RIGHT));
    let mut own = LogFiles::new(NETWORK, RULE_SET, files.root, 1);
    assert_eq!(own.add_part(&files.logs[0]).unwrap(), 2);
    own.add_part(&files.logs[1]).unwrap();
    own.add_other(Tx::new(files.logs[0].bundles[1].tx.clone(), registrar.chain.proof(&lost))).unwrap();
    let names = files.read(None, &registrar.chain).unwrap();
    for (name, answer) in [("alice", "held"), ("bob", "free"), ("carol", "held")] {
        assert!(says(&own, &registrar, name).starts_with(answer), "{name}: {}", says(&own, &registrar, name));
        assert_eq!(names.says(name.as_bytes()).to_string(), says(&own, &registrar, name), "{name}");
    }
}

#[test]
fn a_log_that_no_link_names_is_not_settled() {
    let mut registrar = registrar_with(1);
    registrar.chain.mine();
    let mut own = files_of(&registrar);
    own.add_log(&registrar.new_log(&regtest_rules(2)).genesis.clone()).unwrap();
    let settled = own.settled(&registrar.chain).unwrap();
    assert_eq!((own.copy().logs.len(), settled.copy().logs.len()), (2, 1));
    assert_eq!(settled.log(registrar.root()).unwrap().txs().len(), 1);
}

#[test]
fn a_kept_log_takes_only_whole_operations() {
    let mut registrar = registrar_with(3);
    registrar.chain.mine();
    let (good, root) = (files_of(&registrar), registrar.root());
    let whole = good.file(root).unwrap();
    let mut own = LogFiles::new(NETWORK, RULE_SET, root, 1);
    own.add_log(&whole.genesis).unwrap();
    own.add(root, &whole.bundles[0]).unwrap();
    let hidden = own.add(root, &hiding(&whole.bundles[1], APPEND_RIGHT));
    assert!(matches!(hidden, Err(LogFilesError::Hidden)), "{hidden:?}");
    // the same operation from another copy still has its place
    assert_eq!(own.add_part(&file::part(whole, Some(whole.bundles[0].witness_id()), 9).unwrap()).unwrap(), 2);
    assert_eq!(content(&own), content(&good));

    // a file ends at the first append that it repeats
    let repeated = registrar.files().change(0, |bundles| bundles.insert(1, bundles[0].clone()));
    let mut own = LogFiles::new(NETWORK, RULE_SET, root, 1);
    assert_eq!(own.add_part(&repeated.logs[0]).unwrap(), 1);
}

#[test]
fn a_kept_log_has_the_size_of_a_file() {
    let mut registrar = Registrar::new(regtest_rules(2), START);
    registrar.signs = false;
    let (root, folder) = (registrar.root(), TempDir::new().unwrap());
    let mut own = LogFiles::new(NETWORK, RULE_SET, root, 1);
    own.add_log(&registrar.log().genesis).unwrap();
    registrar.append(&vec![vec![9; 65_000]; 20]);
    own.add(root, registrar.log().bundles.last().unwrap()).unwrap();
    let mut full = None;
    while full.is_none() {
        registrar.append(&[entry(&[Line::Key([3; 32])])]);
        full = own.add(root, &signed(registrar.log().bundles.last().unwrap(), 3_900_000)).err();
    }
    assert!(matches!(full, Some(LogFilesError::Full)), "{full:?}");
    own.save(folder.path()).unwrap();
    let loaded = LogFiles::load(NETWORK, RULE_SET, root, 1, folder.path()).unwrap();
    assert_eq!(content(&loaded), content(&own));
    let size = file::save(own.file(root).unwrap()).unwrap().len();
    assert!(size > file::MAX_FILE * 9 / 10, "{size}");

    // the longest proof takes no more than its room
    let form = ProofForm { height: 1, pos: 0, merkle: vec!["03".repeat(32); 32] };
    let mut witness = registrar.log().bundles[0].clone();
    let other = OtherForm { proof: Some(form), ..OtherForm::from(&Tx::new(witness.tx.clone(), None)) };
    witness.spv_proof = other.read().unwrap().proof;
    let bytes = |bundles| file::save(&file::assemble(&registrar.log().genesis, bundles).unwrap()).unwrap().len();
    let taken = bytes(vec![witness.clone()]) - bytes(vec![]);
    assert!(taken <= file::size(&witness), "{taken}");
}

#[test]
fn the_other_transactions_have_a_limit() {
    let mut registrar = registrar_with(1);
    let coin = registrar.coin(bitcoin::ScriptBuf::new());
    let tx = registrar.pay(&[coin], &bitcoin::ScriptBuf::new());
    let other = |n: usize| {
        let lock_time = bitcoin::absolute::LockTime::from_consensus(n as u32);
        Tx::new(bitcoin::Transaction { lock_time, ..tx.clone() }, None)
    };
    let mut files = files_of(&registrar);
    (0..MOST_OTHERS).for_each(|n| files.add_other(other(n)).unwrap());
    // one that is there gets a new proof
    files.add_other(other(1)).unwrap();
    assert!(matches!(files.add_other(other(MOST_OTHERS)), Err(LogFilesError::Full)));
    // a refused one changes nothing
    let mut large = other(1).tx().clone();
    large.input[0].witness = bitcoin::Witness::from_slice(&[vec![7_u8; 17 << 20]]);
    assert!(matches!(files.add_other(Tx::new(large, None)), Err(LogFilesError::Full)));
    assert_eq!(files.copy().others.len(), MOST_OTHERS);
}

#[test]
fn a_nameserver_starts_a_log_once_from_the_beginning() {
    let registrar = registrar_with(MAX_PART as u64);
    let files = files_of(&registrar);
    let (answer, part) = (root(&files).to_string(), file::save(files.file(files.root()).unwrap()).unwrap());
    let nameserver = TestNameserver::false_one(files.root(), move |path| match path {
        "/v1/root" => (200, answer.clone().into_bytes()),
        path if path.contains("after") => problem(404, "no-place"),
        _ => (200, part.clone()),
    });
    let nothing = LogFiles::new(NETWORK, RULE_SET, files.root(), 1);
    for (own, requests) in [(&nothing, 3), (&files, 4)] {
        let refused = Client::default().fetch_logs(&address(&nameserver), own);
        assert!(matches!(refused, Err(FetchError::Part)), "{refused:?}");
        assert_eq!(nameserver.requests().len(), requests);
    }
}

#[test]
fn a_log_that_is_named_twice_comes_once() {
    let registrar = registrar_with(1);
    let files = files_of(&registrar);
    let part = file::save(files.file(files.root()).unwrap()).unwrap();
    let mut answer = root(&files);
    answer["logs"] = vec![id_text(files.root()); 5].into();
    let nameserver = TestNameserver::false_one(files.root(), move |path| {
        (200, if path == "/v1/root" { answer.to_string().into_bytes() } else { part.clone() })
    });
    let nothing = LogFiles::new(NETWORK, RULE_SET, files.root(), 1);
    let found = Client::default().fetch_logs(&address(&nameserver), &nothing).unwrap();
    assert_eq!(content(&found), content(&files));
    assert_eq!(nameserver.requests().len(), 2);
}

#[test]
fn the_logs_of_another_root_are_refused() {
    let registrar = registrar_with(1);
    let nameserver = TestNameserver::new(files_of(&registrar), MAX_PART);
    let other = LogFiles::new(NETWORK, RULE_SET, ContractId::from([7; 32]), 1);
    let refused = Client::default().fetch_logs(&address(&nameserver), &other);
    assert!(matches!(refused, Err(FetchError::OtherRoot)));
}

#[test]
fn an_operation_reaches_the_nameserver_once() {
    let mut registrar = registrar_with(2);
    let nameserver = TestNameserver::new(files_of(&registrar), MAX_PART);
    let known = registrar.log().bundles.last().unwrap().tx.compute_txid();
    registrar.append(&[entry(&[sale("new", 5, START + 50)])]);
    let whole = registrar.log().file(&registrar.chain);
    let part = file::part(&whole, Some(known), 10).unwrap();
    let part = file::save(&part).unwrap();
    let client = Client::default();
    assert_eq!(client.add_log_part(&address(&nameserver), registrar.root(), &part).unwrap(), 1);
    assert_eq!(content(&nameserver.files()), content(&files_of(&registrar)));
    assert_eq!(client.add_log_part(&address(&nameserver), registrar.root(), &part).unwrap(), 0);
    registrar.append(&[entry(&[sale("lost", 6, START + 50)])]);
    registrar.append(&[entry(&[sale("last", 7, START + 50)])]);
    let whole = registrar.log().file(&registrar.chain);
    let last = file::save(&file::assemble(&whole.genesis, whole.bundles[4..].to_vec()).unwrap()).unwrap();
    let refused = client.add_log_part(&address(&nameserver), registrar.root(), &last).unwrap_err();
    assert!(refused.to_string().contains("no-place"), "{refused}");
}

#[test]
fn a_folder_keeps_the_logs() {
    let mut registrar = registrar_with(3);
    let coin = registrar.log().log_coin;
    let wrong = registrar.pay(&[coin], &bitcoin::ScriptBuf::new());
    registrar.mine(&wrong);
    registrar.link(Takes::Nothing);
    let files = files_of(&registrar);
    let folder = TempDir::new().unwrap();
    let load = || LogFiles::load(NETWORK, RULE_SET, registrar.root(), 1, folder.path());
    assert!(load().unwrap().chain().is_empty());
    files.save(folder.path()).unwrap();
    let loaded = load().unwrap();
    assert_eq!(content(&loaded), content(&files));
    assert_eq!(loaded.copy().others, files.copy().others);
    assert_eq!((loaded.chain().len(), loaded.copy().others.len()), (2, 1));
    // half a file is no log
    let name = format!("{}.rgb", id_text(registrar.root()));
    let bytes = std::fs::read(folder.path().join(&name)).unwrap();
    std::fs::write(folder.path().join(&name), &bytes[..bytes.len() - 1]).unwrap();
    assert!(load().is_err());
}
