//! The writer with its files, two real signer programs, a nameserver, and a node whose chain the check makes. The
//! seller stands in the memory of the check.
mod common;

use std::collections::BTreeSet;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::hashes::Hash;
use bitcoin::{Transaction, Txid};
use common::office::{DEPTH, Office, RATE, TestSales, first_input};
use common::{HIGHEST, VALUE};
use rgb_names::audit_log::file::{self, MAX_FILE};
use rgb_names::audit_log::{Leaf, Line, has_append};
use rgb_names::spec::RULE_SET;
use rgb_names::token::token_genesis;
use rgb_names_check::{equal, holds};
use rgb_names_nameserver::http::{More, serve};
use rgb_names_registrar::fees::MAX_WAITING;
use rgb_names_registrar::journal::Origin;
use rgb_names_registrar::sales::LogState;
use rgb_names_registrar::writer::Step;
use rgb_names_resolver::http::Client;
use rgb_names_testkit::uploads::Uploads;
use rgb_names_testkit::{NETWORK, first_coin, sale};
use rgb_names_verify::log_files::LogFiles;
use rgbstd::Operation;
use serde_json::{Value, json};
use tokio::runtime::Runtime;

/// A nameserver gets what it lacks within this time.
const SOON: Duration = Duration::from_secs(20);

fn waits(step: &Result<Step, String>, reason: &str) -> bool {
    matches!(step, Ok(Step::Waits(why)) if why.contains(reason))
}

/// The buyers get the append after a nameserver and before the network, and a stop at any place changes nothing.
#[test]
fn a_stop_at_any_place_gives_the_same_transaction() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    let offer = sales.pay(sale("alice", 1, 130), 1_000);

    office.lab.signers[1].stop();
    office.lab.core.calls();
    let silent = office.step(&mut sales);
    assert!(matches!(silent, Ok(Step::Waits(_))), "{silent:?}");
    let begun = office.journal();
    let tx = begun[0].id();
    assert!(begun.len() == 1 && !begun[0].is_signed());
    assert_eq!(office.lab.signers[0].record().len(), 1);
    let nothing_left = |office: &Office, sales: &TestSales| {
        assert!(!office.lab.core.calls().contains(&"sendrawtransaction".to_owned()));
        assert!(office.lab.core.waiting().is_empty() && sales.answers.is_empty());
    };
    nothing_left(&office, &sales);
    assert_eq!(office.nameserver.taken(), []);

    // both signers sign, and the nameserver is silent
    office.start_signer_again(1);
    office.nameserver.shut(true);
    assert!(waits(&office.step(&mut sales), "no nameserver has the operation"));
    assert!(office.journal()[0].is_signed());
    nothing_left(&office, &sales);

    // the nameserver has it, and the seller cannot write the answer
    office.nameserver.shut(false);
    sales.is_broken = true;
    assert!(office.step(&mut sales).unwrap_err().contains("the disk is full"));
    assert_eq!(office.nameserver.txs(office.root()), [tx]);
    nothing_left(&office, &sales);

    // the buyer has the answer, and the node takes nothing
    sales.is_broken = false;
    office.lab.core.shut(true);
    assert!(office.step(&mut sales).is_err() || office.lab.core.waiting().is_empty());
    assert_eq!(sales.answer_of(&offer), Some(tx));
    office.lab.core.shut(false);
    // the signers have done their part, so nobody needs them any more
    office.lab.signers.iter_mut().for_each(|signer| signer.stop());
    assert_eq!(office.sent(&mut sales), tx);
    assert_eq!(office.lab.core.waiting().iter().map(|tx| tx.compute_txid()).collect::<Vec<_>>(), [tx]);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    assert_eq!((office.journal().len(), sales.answers.len()), (1, 1));
}

/// A buyer waits until the append is final. If no other line comes, an append without a line stands behind it, once.
#[test]
fn an_append_without_a_line_makes_the_last_one_final() {
    let mut office = Office::usual();
    let mut sales = TestSales { waits_for_final: true, ..TestSales::default() };
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    let alice = sales.pay(sale("alice", 1, 130), 1_000);
    let first = office.sent(&mut sales);
    // a stop before the signatures gives the same transaction again
    office.lab.signers[1].stop();
    assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
    let begun = office.journal();
    assert_eq!((begun.len(), begun[1].line(), begun[1].origin), (2, None, Some(Origin::Next)));
    office.start_signer_again(1);
    let second = office.sent(&mut sales);
    assert_eq!((second, office.step(&mut sales)), (begun[1].id(), Ok(Step::Nothing)));
    assert_eq!(sales.answers.iter().map(|(offer, append)| (*offer, append.txid)).collect::<Vec<_>>(), [(alice, first)]);

    // another line does it as well
    let is_last = |office: &Office, offer| {
        let mut writer = office.writer();
        writer.refresh().unwrap();
        writer.board().status().append(&offer).unwrap().is_last
    };
    sales.waits_for_final = false;
    let bob = sales.pay(sale("bob", 2, 130), 1_000);
    office.sent(&mut sales);
    assert_eq!((is_last(&office, alice), is_last(&office, bob)), (false, true));
    let carol = sales.pay(sale("carol", 3, 130), 1_000);
    office.sent(&mut sales);
    assert_eq!((is_last(&office, bob), is_last(&office, carol)), (false, true));
    assert_eq!((office.step(&mut sales), office.journal().len()), (Ok(Step::Nothing), 4));
}

/// The settings can have a larger confirmation depth than the root. A smaller one does not count.
#[test]
fn a_confirmation_depth_of_the_registrar() {
    let office = Office::usual();
    let depth = |own: Option<u8>| {
        let file = office.folder.join("settings.json");
        let mut settings: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        settings["log"]["confirmationDepth"] = json!(own);
        fs::write(&file, settings.to_string()).unwrap();
        let mut writer = office.writer();
        writer.refresh().unwrap();
        writer.board().status().names.as_ref().unwrap().depth
    };
    let found = [None, Some(1), Some(DEPTH + 3)].map(depth);
    let fact = format!("without a number, with 1 and with {} the program takes {found:?}", DEPTH + 3);
    equal("REQ-132", "registrar-takes-its-own-depth", found, [DEPTH, DEPTH, DEPTH + 3], fact);
}

/// Somebody takes the signed append from the nameserver and sends it before the program does. The buyer still gets the
/// answer.
#[test]
fn a_stranger_sends_the_append_first() {
    for is_full_disk in [false, true] {
        let office = Office::usual();
        let mut sales = TestSales::default();
        let offer = sales.pay(sale("alice", 1, 150), 1_000);
        office.nameserver.mute(!is_full_disk);
        sales.is_broken = is_full_disk;
        assert!(!matches!(office.step(&mut sales), Ok(Step::Sent { .. })));
        let tx = office.nameserver.file(office.root()).unwrap().bundles.last().unwrap().tx.clone();
        office.lab.core.send(&tx).unwrap();
        if is_full_disk {
            assert!(office.step(&mut sales).unwrap_err().contains("the disk is full"));
        }
        office.nameserver.mute(false);
        sales.is_broken = false;
        let mut writer = office.writer();
        assert_eq!(writer.step(&mut sales).unwrap(), Step::Nothing);
        writer.close();
        assert_eq!((sales.answer_of(&offer), office.labels()), (Some(tx.compute_txid()), vec!["alice".to_owned()]));
        // one answer is enough, also behind a new start
        office.lab.core.mine();
        assert_eq!((office.step(&mut sales), sales.answers.len()), (Ok(Step::Nothing), 1));
    }
}

/// A block goes away, and the other chain has only the first of its two appends.
#[test]
fn a_block_that_is_gone_stays_gone() {
    let office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    office.sent(&mut sales);
    office.sent(&mut sales);
    let txs = office.lab.core.waiting();
    let height = office.lab.core.mine();
    let block = |sales: &mut TestSales, n: usize| {
        let mut writer = office.writer();
        assert_eq!(writer.step(sales).unwrap(), Step::Nothing);
        writer.board().status().append(&sales.paid[n].offer).unwrap().block
    };
    assert_eq!([0, 1].map(|n| block(&mut sales, n)), [Some(height); 2]);
    office.lab.core.remove(height);
    office.lab.core.forget();
    office.lab.core.mine_to(height);
    office.lab.core.mine_these(&txs[..1]);
    office.lab.core.send(&txs[1]).unwrap();
    // each one with a new start
    assert_eq!([0, 1, 0, 1].map(|n| block(&mut sales, n)), [Some(height + 1), None, Some(height + 1), None]);
    office.lab.core.mine();
    assert_eq!(block(&mut sales, 1), Some(height + 2));
}

/// The other chain takes an older version of the first append, and the program ends before it has written anything.
#[test]
fn a_new_start_behind_a_reorganization() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    office.sent(&mut sales);
    let old = office.lab.core.waiting();
    office.set_rate(4);
    office.sent(&mut sales);
    sales.sell("other", 1);
    office.sent(&mut sales);
    let height = office.lab.core.mine();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    office.lab.core.remove(height);
    office.lab.core.forget();
    office.lab.core.mine_to(height);
    office.lab.core.mine_these(&old);
    office.lab.signers[1].stop();
    assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
    office.start_signer_again(1);
    let again = office.sent(&mut sales);
    assert_eq!(first_input(&office.lab.core.waiting()[0]).txid, old[0].compute_txid());
    assert_eq!(sales.answer_of(&sales.paid[1].offer), Some(again));
    assert_eq!((office.step(&mut sales), office.labels()), (Ok(Step::Nothing), vec!["name0".into(), "other0".into()]));
    assert!(office.run("look", &[]).unwrap().contains("is open"));
}

/// The same, and nothing is written before the lost block is old. The next start still knows that it is lost.
#[test]
fn a_new_start_long_behind_a_reorganization() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    office.sent(&mut sales);
    office.sent(&mut sales);
    let txs = office.lab.core.waiting();
    let height = office.lab.core.mine();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    office.lab.core.remove(height);
    office.lab.core.forget();
    office.lab.core.mine_to(height);
    office.lab.core.mine_these(&txs[..1]);
    office.lab.signers[1].stop();
    let block = |sales: &mut TestSales, n: usize| {
        let mut writer = office.writer();
        writer.step(sales).unwrap();
        writer.board().status().append(&sales.paid[n].offer).unwrap().block
    };
    assert_eq!([0, 1].map(|n| block(&mut sales, n)), [Some(height + 1), None]);
    office.lab.core.forget();
    office.lab.core.mine_to(height + 200);
    assert_eq!([0, 1].map(|n| block(&mut sales, n)), [Some(height + 1), None]);
}

/// The address of a server that takes each connection and says nothing.
fn silent() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || listener.incoming().collect::<Vec<_>>());
    address
}

/// The address of a server that passes everything on, the first request after a second.
fn slow(target: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let target = target.trim_start_matches("http://").to_owned();
    thread::spawn(move || {
        for (n, near) in listener.incoming().map(Result::unwrap).enumerate() {
            thread::sleep(Duration::from_secs(u64::from(n == 0)));
            let far = TcpStream::connect(&target).unwrap();
            let ways = [(near.try_clone(), far.try_clone()), (Ok(far), Ok(near))];
            for (from, to) in ways {
                let (mut from, mut to) = (from.unwrap(), to.unwrap());
                thread::spawn(move || std::io::copy(&mut from, &mut to));
            }
        }
    });
    address
}

/// The settings get one more nameserver, in front of the one of the test.
fn add_nameserver(office: &Office, address: &str) {
    office.set_nameservers(&[address, &office.nameserver.address]);
}

/// A nameserver with a new database.
fn new_nameserver(office: &Office) -> Uploads {
    Uploads::new(LogFiles::new(NETWORK, RULE_SET, office.root(), 1))
}

/// The second append comes while the second nameserver still takes the first one.
#[test]
fn a_slow_nameserver_gets_each_append() {
    let office = Office::usual();
    let second = new_nameserver(&office);
    add_nameserver(&office, &slow(&second.address));
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    let mut writer = office.writer();
    while writer.step(&mut sales).unwrap().goes_on() {}
    writer.close();
    assert_eq!(second.txs(office.root()), office.nameserver.txs(office.root()));
}

/// One nameserver is off during two appends, and the other one takes them. No step comes behind them.
#[test]
fn a_nameserver_that_was_off_gets_what_it_lacks() {
    let office = Office::usual();
    let second = new_nameserver(&office);
    add_nameserver(&office, &second.address);
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    let mut writer = office.writer();
    second.shut(true);
    while writer.step(&mut sales).unwrap().goes_on() {}
    let (all, before) = (office.nameserver.txs(office.root()), second.txs(office.root()));
    second.shut(false);
    let start = Instant::now();
    while second.txs(office.root()) != all && start.elapsed() < SOON {
        thread::sleep(Duration::from_millis(50));
    }
    let fact = format!("it was off during {} appends and has them {:?} later", all.len(), start.elapsed());
    equal("REQ-69", "missed-append-comes-later", (before, second.txs(office.root())), (vec![], all), fact);
}

/// A move of the link right stands between the appends of a log. A nameserver that was off around it gets everything
/// later, also if somebody else has shown it the appends behind the move, and a new one gets the next log too.
#[test]
fn a_missed_move_comes_later() {
    let office = Office::usual();
    let (first_log, own) = (office.root(), &office.nameserver);
    let [second, third, new] = [(); 3].map(|()| new_nameserver(&office));
    office.set_nameservers(&[&own.address, &second.address, &third.address]);
    let mut sales = TestSales::default();
    let mut sell = |word| {
        sales.sell(word, 1);
        office.work(&mut sales);
    };
    sell("first");
    for nameserver in [&second, &third] {
        nameserver.shut(true);
    }
    sell("second");
    office.carry("move");
    second.shut(false);
    office.lab.core.mine();
    sell("third");
    third.shut(false);
    let file = own.file(first_log).unwrap();
    let appends = file.bundles.iter().filter(|witness| has_append(witness)).cloned().collect();
    let appends = file::save(&file::assemble(&file.genesis, appends).unwrap()).unwrap();
    let (stranger, address) = (Client::new(SOON), third.address.parse().unwrap());
    assert_eq!(stranger.add_log_part(&address, first_log, &appends).unwrap(), 2);
    office.step(&mut sales).unwrap();
    let all = |nameserver: &Uploads| nameserver.txs(first_log).into_iter().collect::<BTreeSet<_>>();
    let (found, wanted) = ([all(&second), all(&third)], all(own));
    let fact = format!("they have {:?} operations of {}", found.each_ref().map(BTreeSet::len), wanted.len());
    equal("REQ-69", "missed-move-comes-later", (found, wanted.len()), ([wanted.clone(), wanted], 4), fact);

    office.lab.core.mine();
    let next = office.next_log([7, 8, 9], [VALUE / 2, 4 * VALUE]).id();
    office.carry("link");
    office.set_nameservers(&[&own.address, &new.address]);
    office.step(&mut sales).unwrap();
    let has = |nameserver: &Uploads| (all(nameserver).len(), nameserver.has_log(next));
    let found = [own, &second, &third, &new].map(has);
    let fact = format!("operations of the first log, and the next one: {found:?}");
    equal("REQ-69", "link-and-next-log-everywhere", found, [(5, true); 4], fact);
}

/// The network has lost a move of the link right, and its fee is too low now. So the link right stands where it stood
/// before, and nobody gets this move to see.
#[test]
fn a_refused_move_is_not_shown() {
    const LATER: Duration = Duration::from_secs(4);
    let office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    office.work(&mut sales);
    office.lab.core.mine();
    office.carry("move");
    office.lab.core.forget();
    office.lab.core.ask_rate(10 * RATE);
    let new = new_nameserver(&office);
    new.shut(true);
    office.set_nameservers(&[&new.address]);
    let mut writer = office.writer();
    let step = writer.step(&mut sales).map_err(|e| e.to_string());
    new.shut(false);
    let start = Instant::now();
    while start.elapsed() < LATER && new.txs(office.root()).len() < 2 {
        thread::sleep(Duration::from_millis(50));
    }
    let shown = new.txs(office.root());
    writer.close();
    let fact = format!("{step:?}, and a new nameserver has the {} append in front of the move", shown.len());
    equal("REQ-69", "refused-move-is-not-shown", shown, office.nameserver.txs(office.root())[..1].to_vec(), fact);
}

/// A real nameserver starts behind the block of the last appends, so its node takes them only with their block proofs. No
/// append comes behind them.
#[test]
fn a_late_nameserver_gets_the_proofs() {
    let office = Office::usual();
    let address = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    add_nameserver(&office, &format!("http://{address}"));
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    let mut writer = office.writer();
    while writer.step(&mut sales).unwrap().goes_on() {}
    office.lab.core.mine();
    writer.step(&mut sales).unwrap();

    let (real, runtime) = (office.real_nameserver(), Runtime::new().unwrap());
    let listener = runtime.block_on(tokio::net::TcpListener::bind(address)).unwrap();
    runtime.spawn(serve(real.clone(), More::default(), listener));
    let _tasks = real.start().unwrap();
    let count = || real.log_part(office.root(), None).map_or(0, |part| part.bundles.len());
    let start = Instant::now();
    while count() < 2 && start.elapsed() < SOON {
        thread::sleep(Duration::from_millis(50));
    }
    let fact = format!("a real nameserver has both appends {:?} behind its start", start.elapsed());
    equal("REQ-69", "late-nameserver-gets-the-proofs", count(), 2, fact);
    writer.close();
}

/// An answer that says nothing was taken is good only if the nameserver has the operation.
#[test]
fn a_nameserver_that_takes_nothing_does_not_count() {
    let office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    office.nameserver.deafen(true);
    let step = office.step(&mut sales);
    let is_kept = waits(&step, "it still lacks an operation") && office.lab.core.waiting().is_empty();
    holds("REQ-69", "nothing-taken-nothing-sent", is_kept, format!("{step:?}"));
    office.nameserver.deafen(false);
    assert_eq!(office.sent(&mut sales), office.nameserver.txs(office.root())[0]);
}

/// Only a new operation waits for a nameserver.
#[test]
fn a_step_without_a_line_waits_for_nobody() {
    let office = Office::usual();
    office.set_nameservers(&[&silent()]);
    let (mut writer, start) = (office.writer(), Instant::now());
    let step = writer.step(&mut TestSales::default());
    let time = start.elapsed();
    let is_quick = matches!(step, Ok(Step::Nothing)) && time < Duration::from_secs(5);
    holds("REQ-69", "silent-nameserver-holds-up-nobody", is_quick, format!("{step:?} after {time:?}"));
}

/// A thief has the last log coin, so no append will come, and the only nameserver has a new database. Then a person makes
/// a link that does not take the append right, and there is a new database again.
#[test]
fn a_log_in_alarm_is_shown() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    office.work(&mut sales);
    office.lab.core.mine();
    let (coin, output) = office.coin();
    let to = output.script_pubkey.clone();
    office.steal_coin(coin, output, &to, Leaf::Daily);
    let all = office.nameserver.txs(office.root());
    office.nameserver = new_nameserver(&office);
    office.write_settings();
    let step = office.step(&mut sales).unwrap();
    let found = (matches!(step, Step::Alarm(_)), office.nameserver.txs(office.root()));
    let fact = format!("the step says {step}, and the new database has {} appends", found.1.len());
    equal("REQ-145", "log-shown-in-an-alarm", found, (true, all), fact);

    office.lab.core.mine();
    let next = office.next_log([7, 8, 9], [VALUE / 2, 4 * VALUE]).id();
    office.carry("link");
    let all = office.nameserver.txs(office.root());
    office.nameserver = new_nameserver(&office);
    office.write_settings();
    office.step(&mut sales).unwrap();
    let found = (office.nameserver.txs(office.root()), office.nameserver.has_log(next));
    let fact =
        format!("the new database has {} operations with the link, and the next log: {}", found.0.len(), found.1);
    equal("REQ-145", "link-shown-in-an-alarm", (found, all.len()), ((all, true), 3), fact);
}

/// One nameserver has each append at once. The work for the second one ends with the time for one answer.
#[test]
fn a_silent_nameserver_holds_up_nothing() {
    let office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 6);
    assert!((0..3).all(|_| office.sent(&mut sales) != Txid::all_zeros()));
    add_nameserver(&office, &silent());
    let start = Instant::now();
    let mut writer = office.writer();
    while writer.step(&mut sales).unwrap().goes_on() {}
    assert_eq!(office.lab.core.waiting().len(), 6);
    assert!(start.elapsed() < Duration::from_secs(15), "{:?}", start.elapsed());
    writer.close();
    assert!(start.elapsed() < Duration::from_secs(45), "{:?}", start.elapsed());
}

#[test]
fn sixty_four_appends_wait() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", MAX_WAITING + 3);
    let mut writer = office.writer();
    let mut count = 0;
    let last = loop {
        match writer.step(&mut sales).unwrap() {
            Step::Sent { .. } => count += 1,
            step => break step,
        }
    };
    assert_eq!((count, office.lab.core.waiting().len() as u64), (MAX_WAITING, MAX_WAITING));
    assert!(waits(&Ok(last), "64 appends wait"));
    // a full line can still pay more
    office.set_rate(RATE + 1);
    let higher = office.sent(&mut sales);
    let waiting = office.lab.core.waiting();
    assert_eq!((waiting.len() as u64, waiting[63].compute_txid()), (MAX_WAITING, higher));
    assert!(waits(&office.step(&mut sales), "64 appends wait"));
    office.lab.core.mine();
    assert_eq!(office.work(&mut sales), Step::Nothing);
    let labels = office.labels();
    assert_eq!(labels, (0..MAX_WAITING + 3).map(|n| format!("name{n}")).collect::<Vec<_>>());
    // the service sees the block of the first sale and none of the last one
    let mut writer = office.writer();
    writer.step(&mut sales).unwrap();
    let status = writer.board().status();
    assert_eq!(status.append(&sales.paid[0].offer).unwrap().block, Some(office.lab.core.height()));
    assert_eq!(status.append(&sales.paid[66].offer).unwrap().block, None);
    assert_eq!((status.state.clone(), sales.returned.len()), (LogState::Open, 0));
}

#[test]
fn the_newest_append_gets_a_higher_fee() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    let (first, second) = (office.sent(&mut sales), office.sent(&mut sales));
    let fee = |office: &Office, tx: &Txid| office.lab.core.fee(tx).unwrap();
    assert_eq!([&first, &second].map(|tx| fee(&office, tx).0), [214 * RATE; 2]);

    // the rate goes up: only the newest append gets another version, and it pays for the one before it
    office.set_rate(5);
    let higher = office.sent(&mut sales);
    let waiting: Vec<_> = office.lab.core.waiting().iter().map(|tx| tx.compute_txid()).collect();
    assert_eq!(waiting, [first, higher]);
    assert_eq!(fee(&office, &higher).0, 2 * 214 * 5 - 214 * RATE);
    assert_eq!(sales.answer_of(&sales.paid[1].offer), Some(higher));
    assert_eq!(office.labels(), ["name0", "name1"]);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));

    // the next append pays for all of them
    office.set_rate(6);
    sales.sell("other", 1);
    let third = office.sent(&mut sales);
    let sum: u64 = [&first, &higher, &third].iter().map(|tx| fee(&office, tx).0).sum();
    assert_eq!(sum, 3 * 214 * 6);

    // the signers refuse a rate above their limit
    office.set_rate(HIGHEST + 1);
    assert!(waits(&office.step(&mut sales), "refuses"));
    assert_eq!(office.lab.core.waiting().len(), 3);
    office.set_rate(6);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    // each replacement pays at least 1 sat/vB more for its own size
    let before = fee(&office, &third).0;
    office.set_rate(7);
    let last = office.sent(&mut sales);
    assert!(fee(&office, &last).0 >= before + 214);
}

#[test]
fn lost_appends_are_sent_and_written_again() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 3);
    let txs: Vec<_> = (0..3).map(|_| office.sent(&mut sales)).collect();
    office.lab.core.forget();
    let again: Vec<_> = (0..3).map(|_| office.sent(&mut sales)).collect();
    assert_eq!((again, office.step(&mut sales)), (txs, Ok(Step::Nothing)));

    // a new version of the third append, and two sales behind it
    let old = office.lab.core.waiting();
    office.set_rate(4);
    let higher = office.sent(&mut sales);
    sales.sell("later", 2);
    assert_eq!(office.work(&mut sales), Step::Nothing);
    assert_eq!(office.lab.core.waiting().len(), 5);
    // a miner takes the old version
    office.lab.core.mine_these(&old);
    assert_eq!(office.lab.core.waiting().len(), 0);
    let answers = sales.answers.len();
    let first = office.sent(&mut sales);
    // its buyer gets the version with the block again
    assert_eq!(sales.answers[answers].1.txid, old[2].compute_txid());
    assert_ne!(sales.answers[answers].1.txid, higher);
    let second = office.sent(&mut sales);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    let waiting = office.lab.core.waiting();
    assert_eq!(waiting.iter().map(|tx| tx.compute_txid()).collect::<Vec<_>>(), [first, second]);
    assert_eq!(first_input(&waiting[0]).txid, old[2].compute_txid());
    assert_eq!(office.labels(), ["name0", "name1", "name2", "later0", "later1"]);

    // a reorganization brings everything back into the line, also with a nameserver that has lost much
    office.lab.core.mine();
    office.nameserver.cut(office.root(), 1);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    let height = office.lab.core.height();
    office.lab.core.remove(height - 1);
    office.lab.core.mine_to(height + 1);
    // the node has given back only those whose lock time was in the shorter chain
    assert_eq!(office.lab.core.waiting().len(), 3);
    assert_eq!([office.sent(&mut sales), office.sent(&mut sales)], [first, second]);
    sales.sell("last", 1);
    office.sent(&mut sales);
    office.lab.core.mine();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    assert_eq!(office.labels().iter().collect::<BTreeSet<_>>().len(), 6);
    assert_eq!(office.labels().len(), 6);
    assert_eq!(sales.returned, []);
}

/// A renewal that is lost until its name is free becomes a sale to the same token.
#[test]
fn a_lost_renewal_of_a_free_name_is_a_sale() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.pay(sale("alice", 1, 110), 1_000);
    office.sent(&mut sales);
    office.lab.core.mine();
    let genesis = token_genesis(&office.root().to_byte_array(), NETWORK, "alice", &first_coin(1)).unwrap();
    let token = genesis.contract_id().to_byte_array();
    let bob = sales.pay(sale("bob", 2, 140), 1_000);
    office.sent(&mut sales);
    let old = office.lab.core.waiting();
    office.set_rate(4);
    office.sent(&mut sales);
    let renewal = sales.pay(Line::Renewal { label: b"alice".into(), token, end: 150 }, 1_000);
    let lost = office.sent(&mut sales);

    // the old version of the append before the renewal gets a block when the name is free
    office.lab.core.mine_to(130);
    office.lab.core.mine_these(&old);
    let again = office.sent(&mut sales);
    assert_ne!(again, lost);
    assert_eq!((sales.answer_of(&bob), sales.answer_of(&renewal)), (Some(old[0].compute_txid()), Some(again)));
    let line = office.journal().pop().unwrap().line();
    assert_eq!(line, Some(Line::Sale { label: b"alice".into(), first: first_coin(1), end: 150 }));
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
}

#[test]
fn a_line_that_would_do_something_else_goes_back() {
    let office = Office::usual();
    let mut sales = TestSales::default();
    let alice = sales.pay(sale("alice", 1, 150), 1_000);
    let late = sales.pay(sale("late", 2, 150), office.lab.core.height());
    let taken = sales.pay(sale("alice", 3, 150), 1_000);
    let bob = sales.pay(sale("bob", 4, 150), 1_000);
    assert!(matches!(office.step(&mut sales), Ok(Step::GaveBack { offer, .. }) if offer == late));
    office.sent(&mut sales);
    assert!(matches!(office.step(&mut sales), Ok(Step::GaveBack { offer, .. }) if offer == taken));
    office.sent(&mut sales);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    assert!(sales.answer_of(&alice).is_some() && sales.answer_of(&bob).is_some());
    assert!(sales.returned[0].1.contains("the last append block") && sales.returned[1].1.contains("the name is taken"));

    // new settings of a person cut a sale that is paid already
    let terms = office.lab.path("terms");
    std::fs::write(&terms, "one\n").unwrap();
    let words = ["settings", "--term", "20", "--grace", "5", "--terms", terms.to_str().unwrap()];
    office.order(&words);
    let cut = sales.pay(sale("carol", 5, 150), 1_000);
    let dave = sales.pay(sale("dave", 6, 115), 1_000);
    assert_eq!(office.work(&mut sales), Step::Nothing);
    assert_eq!(sales.returned.last().unwrap().0, cut);
    assert!(sales.answer_of(&dave).is_some());
    assert_eq!(office.labels(), ["alice", "bob", "dave"]);
}

#[test]
fn a_person_gives_a_lost_line_again() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    let key = rgb_names_testkit::public_key(9).to_string();
    sales.sell("name", 1);
    let old = office.sent(&mut sales);
    let old = office.lab.core.waiting().into_iter().find(|tx| tx.compute_txid() == old).unwrap();
    office.set_rate(4);
    office.sent(&mut sales);
    office.order(&["key", &key]);
    office.sent(&mut sales);
    office.lab.core.mine_these(&[old]);
    let dropped = office.step(&mut sales);
    assert!(matches!(&dropped, Ok(Step::Dropped { reason }) if reason.contains("order it again")), "{dropped:?}");
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    office.order(&["key", &key]);
    office.sent(&mut sales);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    let mut writer = office.writer();
    writer.step(&mut sales).unwrap();
    let names = writer.board().status().names.clone().unwrap();
    assert_eq!(names.later.keys.len(), 2);
}

/// The first signer has signed the line of a person. Then the line is lost, and a reorganization makes it possible again.
/// This signer signs nothing else on the coin, so the line comes before any other one.
#[test]
fn a_closed_line_that_a_signer_has_signed() {
    let key = rgb_names_testkit::public_key(9).to_string();
    for (is_cut, is_turned) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut office = Office::usual();
        let mut sales = TestSales::default();
        let core = office.lab.core.clone();
        sales.sell("name", 1);
        office.sent(&mut sales);
        let old = core.waiting();
        office.set_rate(4);
        office.sent(&mut sales);
        let new = core.waiting();
        let signers = [0, 1].map(|n: usize| office.lab.signers[n].folder.to_str().unwrap().to_owned());
        common::run(&["allow", "--folder", &signers[0], "key", &key]).unwrap();
        office.run("line", &["key", &key]).unwrap();
        assert!(waits(&office.step(&mut sales), "only a person can allow"));
        if is_cut {
            // the program ended before it asked the second signer
            office.cut_journal("asked");
        }

        let height = core.mine_these(&old);
        let dropped = office.step(&mut sales);
        assert!(matches!(&dropped, Ok(Step::Dropped { reason }) if reason.contains("order it again")), "{dropped:?}");
        core.remove(height);
        core.forget();
        core.mine_these(&new);
        if is_turned {
            office.lab.signers.reverse();
            office.write_settings();
        }
        sales.sell("other", 1);
        let step = office.step(&mut sales);
        assert!(waits(&step, "only a person can allow"), "{is_cut} {is_turned}: {step:?}");
        common::run(&["allow", "--folder", &signers[1], "key", &key]).unwrap();
        office.sent(&mut sales);
        office.sent(&mut sales);
        assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
        assert_eq!(office.labels(), ["name0", "other0"]);
    }
}

/// The program ended behind the answer with the newer version, and a block takes the older one.
#[test]
fn a_stop_behind_the_answer() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    let first = office.sent(&mut sales);
    let old = office.lab.core.waiting();
    office.set_rate(4);
    let second = office.sent(&mut sales);
    office.cut_journal("answered");
    let offer = sales.paid[0].offer;
    assert_eq!(sales.answer_of(&offer), Some(second));
    office.lab.core.mine_these(&old);
    assert_eq!((office.step(&mut sales), sales.answer_of(&offer)), (Ok(Step::Nothing), Some(first)));
    let count = sales.answers.len();
    assert_eq!((office.step(&mut sales), sales.answers.len()), (Ok(Step::Nothing), count));
}

/// A person orders a wrong key and gives no permission. The next sale does not wait for it.
#[test]
fn a_line_without_a_permission_holds_up_nothing() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    let [wrong, key] = [77, 9].map(|key| rgb_names_testkit::public_key(key).to_string());
    let dropped = |step: Result<Step, String>| {
        assert!(matches!(&step, Ok(Step::Dropped { reason }) if reason.contains("has no permission")), "{step:?}");
    };
    office.run("line", &["key", &wrong]).unwrap();
    dropped(office.step(&mut sales));
    sales.sell("name", 1);
    office.sent(&mut sales);
    assert_eq!((office.step(&mut sales), office.labels()), (Ok(Step::Nothing), vec!["name0".into()]));
    assert_eq!(std::fs::read_dir(office.folder.join("lines")).unwrap().count(), 0);

    // the first signer has signed for it, so the line has to come before any other one
    let signers = [0, 1].map(|n: usize| office.lab.signers[n].folder.to_str().unwrap().to_owned());
    common::run(&["allow", "--folder", &signers[0], "key", &key]).unwrap();
    office.run("line", &["key", &key]).unwrap();
    sales.sell("other", 1);
    assert!(waits(&office.step(&mut sales), "only a person can allow"));
    // the same with the signers in the other order
    office.lab.signers.reverse();
    office.write_settings();
    assert!(waits(&office.step(&mut sales), "only a person can allow"));
    common::run(&["allow", "--folder", &signers[1], "key", &key]).unwrap();
    office.sent(&mut sales);
    office.sent(&mut sales);
    assert_eq!((office.step(&mut sales), office.labels()), (Ok(Step::Nothing), vec!["name0".into(), "other0".into()]));
    let mut writer = office.writer();
    writer.step(&mut sales).unwrap();
    let names = writer.board().status().names.clone().unwrap();
    assert_eq!(names.later.keys.len(), 2);
}

/// The appends end where the reserve for a link begins.
#[test]
fn a_full_log() {
    let office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 10);
    let mut writer = office.writer();
    writer.step(&mut sales).unwrap();
    let size = || file::save(&office.nameserver.file(office.root()).unwrap()).unwrap().len();
    writer.reserve = MAX_FILE - size() - 6_000;
    writer.step(&mut sales).unwrap();
    assert_eq!(writer.board().status().can_pay, 2);
    let last = loop {
        let step = writer.step(&mut sales).unwrap();
        if !step.goes_on() {
            break Ok(step);
        }
    };
    assert!(waits(&last, "the log is full: a person has to link it to a next log"), "{last:?}");
    assert_eq!((writer.board().status().can_pay, sales.returned.len()), (0, 0));
    assert!((4..8).contains(&office.labels().len()) && size() <= MAX_FILE - writer.reserve, "{:?}", office.labels());
    // a program with more room goes on
    writer.reserve = 0;
    assert!(matches!(writer.step(&mut sales), Ok(Step::Sent { .. })));
}

#[test]
fn the_money_of_the_log_coin() {
    // enough for two appends with 1 sat/vB
    let mut office = Office::new([330 + 2 * 214, VALUE]);
    office.set_rate(1);
    let mut sales = TestSales::default();
    sales.sell("name", 3);
    let mut writer = office.writer();
    writer.step(&mut sales).unwrap();
    assert_eq!(writer.board().status().can_pay, 1);
    writer.step(&mut sales).unwrap();
    assert_eq!(writer.board().status().can_pay, 0);
    let empty = writer.step(&mut sales).map_err(|e| e.to_string());
    assert!(waits(&empty, "no money"), "{empty:?}");

    let address = office.lab.log().keys.public().log_address();
    let payment = office.lab.core.pay_waiting(&[common::pays(&address, 5_000)]);
    let coin = format!("{payment}:0");
    office.run("refill", &["--coin", &coin]).unwrap();
    assert!(waits(&office.step(&mut sales), "no money"));
    office.lab.core.mine();
    writer.step(&mut sales).unwrap();
    let last = office.lab.core.waiting().pop().unwrap();
    assert_eq!((last.input.len(), last.output.len()), (2, 2));
    assert_eq!(last.output[1].value.to_sat(), 330 + 5_000 - 330);
    assert_eq!(writer.board().status().can_pay, (5_000 - 330) / 214);
    office.lab.core.mine();
    writer.step(&mut sales).unwrap();
    assert_eq!(std::fs::read_dir(office.folder.join("refills")).unwrap().count(), 0);
}

/// A rate above the limit of the signers holds up nothing for longer than the settings have it.
#[test]
fn a_begun_append_gets_another_fee() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    office.set_rate(HIGHEST + 1);
    assert!(waits(&office.step(&mut sales), "refuses"));
    office.set_rate(RATE);
    let tx = office.sent(&mut sales);
    assert_eq!(office.lab.core.fee(&tx).unwrap().0, 214 * RATE);

    // one signer has signed the higher version, so the lower one is no longer possible
    sales.sell("other", 1);
    office.lab.signers[1].stop();
    office.set_rate(5);
    assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
    let begun = office.journal().pop().unwrap().id();
    office.start_signer_again(1);
    office.set_rate(RATE);
    assert_eq!(office.sent(&mut sales), begun);

    // the network lost both and wants more now: the first one gets a new version, and the second sale stands behind it
    office.lab.core.forget();
    office.lab.core.ask_rate(6);
    assert!(waits(&office.step(&mut sales), "min relay fee not met"));
    office.set_rate(8);
    let again = [office.sent(&mut sales), office.sent(&mut sales)];
    assert_eq!(again.map(|tx| office.lab.core.fee(&tx).unwrap().0), [214 * 8; 2]);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    assert_eq!(office.labels(), ["name0", "other0"]);
}

/// A nameserver has the version with the higher fee when the program stops, and the network does not have it. Then a
/// person sets the lower rate again. A payer builds on what the nameserver shows.
#[test]
fn a_signed_version_goes_out_at_a_lower_rate() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    let low = office.sent(&mut sales);
    office.set_rate(RATE + 2);
    sales.is_broken = true;
    assert!(office.step(&mut sales).unwrap_err().contains("the disk is full"));
    sales.is_broken = false;
    let high = office.nameserver.txs(office.root())[0];
    let network =
        |office: &Office| -> Vec<_> { office.lab.core.waiting().iter().map(Transaction::compute_txid).collect() };
    assert!(high != low && network(&office) == [low]);
    office.set_rate(RATE);
    let step = office.step(&mut sales);
    let found = (network(&office), office.nameserver.txs(office.root()));
    let fact = format!("{step:?}: the network has {:?}, and the nameserver shows {:?}", found.0, found.1);
    equal("REQ-85", "signed-version-goes-out-at-a-lower-rate", found, (vec![high], vec![high]), fact);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
}

/// The nameserver in the program does not read the chain yet, and the node of the other one wants a higher fee.
#[test]
fn a_refusal_counts_during_the_first_look() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    office.nameserver.shut(true);
    assert!(waits(&office.step(&mut sales), "no nameserver has the operation"));
    office.nameserver.shut(false);
    let low = office.journal()[0].id();
    office.nameserver.refuse(low);
    office.set_rate(RATE + 2);
    let step = office.writer_that_starts().0.step(&mut sales).map_err(|e| e.to_string());
    let is_higher = matches!(step, Ok(Step::Sent { tx, fee }) if tx != low && fee == 214 * (RATE + 2));
    holds("REQ-85", "refusal-counts-during-the-first-look", is_higher, format!("a nameserver refuses {low}: {step:?}"));
}

/// The service answers from the board while another thread takes the steps.
#[test]
fn the_board_is_readable_during_a_step() {
    let office = Office::usual();
    let mut writer = office.writer();
    let board = writer.board();
    assert!(board.status().check(&sale("alice", 1, 130)).is_none());
    let steps = std::thread::spawn(move || {
        let mut sales = TestSales::default();
        sales.sell("name", 3);
        while writer.step(&mut sales).unwrap().goes_on() {}
        sales.paid[2].offer
    });
    while !steps.is_finished() {
        let status = board.status();
        assert!(status.names.is_none() || status.state == LogState::Open);
    }
    let last = steps.join().unwrap();
    let status = board.status();
    assert!(status.append(&last).is_some_and(|begun| begun.block.is_none()));
    // a waiting append holds its name already
    assert!(status.check(&sale("name2", 9, 130)).unwrap().is_err());
    assert_eq!(status.check(&sale("alice", 9, 130)), Some(Ok(())));
}

/// With a node of another network the registrar does not know the state of the log, so it makes no offer.
#[test]
fn a_wrong_node_makes_the_state_unknown() {
    let office = Office::usual();
    let (mut writer, mut sales) = (office.writer(), TestSales::default());
    let board = writer.board();
    assert_eq!(writer.step(&mut sales).unwrap(), Step::Nothing);
    let known = board.status();
    assert_eq!(known.state, LogState::Open);
    office.lab.core.load_blocks("main");
    assert!(writer.step(&mut sales).is_err());
    let status = board.status();
    assert_eq!(status.state, LogState::Unknown);
    assert_eq!(status.names.as_ref().map(|names| names.tip), known.names.as_ref().map(|names| names.tip));
}

/// The second signer has a node of its own that gets the blocks later.
#[test]
fn a_signer_with_a_node_behind() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    let second = office.lab.core.second();
    let path = office.lab.signers[1].folder.join("settings.json");
    let settings = std::fs::read_to_string(&path).unwrap().replace(&office.lab.core.url, &second.url);
    std::fs::write(&path, settings).unwrap();
    office.start_signer_again(1);
    office.lab.core.mine_to(office.lab.core.height() + 1);
    sales.sell("name", 1);
    assert!(waits(&office.step(&mut sales), "signs later"));
    let begun = office.journal().pop().unwrap().id();
    assert_eq!(office.lab.core.waiting(), []);
    second.mine_to(office.lab.core.height());
    assert_eq!(office.sent(&mut sales), begun);
}

/// The copy of the journal on another disk is enough to go on.
#[test]
fn the_copy_of_the_journal() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    let copy = office.lab.path("copy");
    std::fs::create_dir(&copy).unwrap();
    let path = office.folder.join("settings.json");
    let settings = std::fs::read_to_string(&path).unwrap().replace("\"feeRate\"", "\"copy\":\"../copy\",\"feeRate\"");
    std::fs::write(&path, &settings).unwrap();
    let tx = office.sent(&mut sales);
    office.lab.core.mine();
    office.step(&mut sales).unwrap();
    let journal = |folder: &std::path::Path| std::fs::read(folder.join("journal")).unwrap();
    assert!(journal(&office.folder) == journal(&copy));

    // a new computer with the settings and the copy
    let new = office.lab.path("new");
    std::fs::create_dir(&new).unwrap();
    for name in ["settings.json", "login"] {
        std::fs::copy(office.folder.join(name), new.join(name)).unwrap();
    }
    std::fs::copy(copy.join("journal"), new.join("journal")).unwrap();
    office.folder = new;
    sales.sell("other", 1);
    office.sent(&mut sales);
    assert_eq!(first_input(&office.lab.core.waiting()[0]).txid, tx);
    assert_eq!(office.labels(), ["name0", "other0"]);
}
