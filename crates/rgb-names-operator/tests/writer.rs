//! The writer with its files, two real signer programs, two publishers, and a node whose chain the check makes. The
//! seller stands in the memory of the check.
mod common;

use std::collections::BTreeSet;

use bitcoin::Txid;
use common::office::{Office, RATE, TestSales, first_input};
use common::{HIGHEST, VALUE};
use rgb_names::audit_log::Line;
use rgb_names::token::token_genesis;
use rgb_names_operator::fees::MAX_WAITING;
use rgb_names_operator::sales::LogState;
use rgb_names_operator::writer::Step;
use rgb_names_testkit::{NETWORK, first_coin, sale};
use rgbstd::Operation;

fn waits(step: &Result<Step, String>, reason: &str) -> bool {
    matches!(step, Ok(Step::Waits(why)) if why.contains(reason))
}

/// The buyers get the append after two publishers and before the network, and a stop at any place changes nothing.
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
    assert_eq!(office.publishers[0].taken(), []);

    // both signers sign, and one publisher is silent
    office.start_signer_again(1);
    office.publishers[1].shut(true);
    assert!(waits(&office.step(&mut sales), "fewer than 2 publishers"));
    assert!(office.journal()[0].is_signed());
    assert_eq!(office.publishers[0].txs(office.root()), [tx]);
    nothing_left(&office, &sales);

    // two publishers have it, and the seller cannot write the answer
    office.publishers[1].shut(false);
    sales.is_broken = true;
    assert!(office.step(&mut sales).unwrap_err().contains("the disk is full"));
    assert_eq!(office.publishers[1].txs(office.root()), [tx]);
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
    assert_eq!(office.journal().len(), 1);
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

    // a reorganization brings everything back into the line, also with a publisher that has lost much
    office.lab.core.mine();
    office.publishers[1].cut(office.root(), 1);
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
    // without a permission the signers refuse, and the line stays the next one
    office.run("line", &["key", &key]).unwrap();
    assert!(waits(&office.step(&mut sales), "a person"));
    office.allow(&["key", &key]);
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
