//! What a link to a next log does with the list, and the block proof of each transaction that decides about it.
use std::num::NonZeroU32;

use amplify::ByteArray;
use amplify::confinement::Confined;
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::{ScriptBuf, TxMerkleNode, Txid};
use rgb_names::audit_log::writer::Step;
use rgb_names::audit_log::{Limits, Line, Rules};
use rgb_names::token::token_genesis;
use rgb_names_check::{equal, holds};
use rgb_names_testkit::{
    Files, Form, NETWORK, Registrar, Takes, TestKeys, entry, first_coin, hash, regtest_rules, renewal, sale, word,
};
use rgbstd::containers::SpvProof;
use rgbstd::{ContractId, Operation};

const START: u32 = 1_000;
const END: u32 = START + 40;
const NAMES: [&str; 4] = ["alice", "bob", "carol", "dave"];

fn sells(name: &str, token: u64) -> [Vec<u8>; 1] {
    [entry(&[sale(name, token, END)])]
}

/// A registrar that sold `alice` with token 1 and then `bob` with token 2, both with the confirmation depth.
fn registrar_with(depth: u8) -> Registrar {
    let mut registrar = Registrar::new(regtest_rules(depth), START - 1);
    registrar.append(&sells("alice", 1));
    registrar.append(&sells("bob", 2));
    registrar.chain.mine_to(START + u32::from(depth));
    registrar
}

fn registrar() -> Registrar {
    registrar_with(2)
}

/// The number of links that count, the number of appends that count, and the answers for the four names.
type Found = (usize, usize, [String; 4]);

fn look(registrar: &Registrar) -> Found {
    let names = registrar.names();
    (names.links, names.all, registrar.answers(NAMES))
}

fn found(links: usize, all: usize, answers: [&str; 4]) -> Found {
    (links, all, answers.map(str::to_owned))
}

/// The last log sells `carol` with token 3 in a block with a second one behind it, and then the answers.
fn sell_carol(registrar: &mut Registrar) -> Found {
    registrar.append(&sells("carol", 3));
    registrar.chain.mine();
    look(registrar)
}

/// A transaction that spends the last log coin and looks like an append. The file does not show its operation.
fn unreadable(registrar: &mut Registrar) {
    let tx = registrar.write(&sells("dave", 4), &Form::default());
    registrar.mine(&tx);
    registrar.lose();
    registrar.others.push(tx);
}

/// A payment that spends the last log coin and is no append.
fn wrong_payment(registrar: &mut Registrar) {
    let coin = registrar.log().log_coin;
    let tx = registrar.pay(&[coin], &ScriptBuf::new());
    registrar.mine(&tx);
}

#[test]
fn a_link_with_the_append_right_drops_nothing() {
    let mut kept = registrar();
    kept.link(Takes::Right);
    let fact = "2 appends in front of the link and 1 behind it count";
    equal("REQ-36", "last-append-stays", sell_carol(&mut kept), found(1, 3, ["1", "2", "3", "free"]), fact);
    let mut empty = Registrar::new(regtest_rules(2), START - 1);
    empty.link(Takes::Right);
    let fact = "the first log has no append, and 1 append behind the link counts";
    let expected = found(1, 1, ["free", "free", "3", "free"]);
    equal("REQ-36", "link-of-an-empty-log", sell_carol(&mut empty), expected, fact);
}

#[test]
fn a_link_without_the_append_right_drops_one_append() {
    // the third append sells dave, and the link spends its output 1
    let dropped = |third: &dyn Fn(&mut Registrar)| {
        let mut registrar = registrar();
        third(&mut registrar);
        registrar.chain.mine();
        let before = look(&registrar);
        registrar.link(Takes::Coin);
        (before, sell_carol(&mut registrar))
    };
    let after = found(1, 3, ["1", "2", "3", "free"]);
    let waits = found(0, 2, ["1", "2", "not proven", "not proven"]);
    let no_entry = dropped(&|registrar| {
        let tx = registrar.write(&[], &Form::default());
        registrar.mine(&tx);
        registrar.others.push(tx);
    });
    let fact = "RGB refuses the third append: carol is not proven before the link and sold behind it";
    equal("REQ-37", "unreadable-append-dropped", no_entry, (waits.clone(), after.clone()), fact);
    let fact = "the same with a transaction whose operation no file shows";
    equal("REQ-37", "append-that-nobody-shows-dropped", dropped(&unreadable), (waits, after.clone()), fact);
    let good = dropped(&|registrar| {
        registrar.append(&sells("dave", 4));
    });
    let fact = "dave is held before the link and free behind it";
    let expected = (found(0, 3, ["1", "2", "free", "4"]), after);
    equal("REQ-37", "newest-good-append-dropped", good.clone(), expected, fact);
    let older = [good.0, good.1].map(|(_, _, answers)| [answers[0].clone(), answers[1].clone()]);
    let fact = "alice and bob in the two appends before it, before and behind the link";
    equal("REQ-37", "older-appends-stay", older, [["1", "2"]; 2].map(|both| both.map(str::to_owned)), fact);
}

#[test]
fn a_link_repairs_a_log_behind_a_wrong_payment() {
    let mut behind = registrar();
    wrong_payment(&mut behind);
    let before = look(&behind);
    behind.link(Takes::Nothing);
    behind.chain.mine();
    let expected =
        (found(0, 1, ["1", "not proven", "not proven", "not proven"]), found(1, 2, ["1", "2", "free", "free"]));
    let fact = "bob in the last append is not proven behind the payment, and held again behind the link";
    equal("REQ-38", "last-append-counts-again", (before, look(&behind)), expected, fact);

    let whole = found(1, 3, ["1", "2", "3", "free"]);
    let fact = "the link has a later block than the payment";
    equal("REQ-38", "link-behind-the-payment", sell_carol(&mut behind), whole.clone(), fact);
    let mut before = registrar();
    let coin = before.log().log_coin;
    before.link(Takes::Nothing);
    let alone = sell_carol(&mut before);
    assert_eq!(alone, found(0, 2, ["1", "2", "free", "free"]));
    let tx = before.pay(&[coin], &ScriptBuf::new());
    before.mine(&tx);
    before.chain.mine();
    let fact = "the link has an earlier block, and counts as soon as the payment has one";
    equal("REQ-38", "link-before-the-payment", look(&before), whole, fact);

    // the first log has no append, so a link that only spends its coin fits no case
    let empty = [Takes::Right, Takes::Coin].map(|takes| {
        let mut registrar = Registrar::new(regtest_rules(2), START - 1);
        registrar.link(takes);
        sell_carol(&mut registrar)
    });
    let expected = [found(1, 1, ["free", "free", "3", "free"]), found(0, 0, ["not proven"; 4])];
    let fact = "a link that spends the first log coin counts with the append right, and without it nothing counts";
    equal("REQ-38", "link-is-not-its-own-wrong-payment", empty, expected, fact);
}

#[test]
fn a_link_that_fits_no_case_changes_nothing() {
    let pays = |own_address: bool| {
        let mut registrar = registrar();
        unreadable(&mut registrar);
        let next = registrar.new_log(&{ registrar.rules });
        let to = own_address.then(|| registrar.log().address());
        let tx = registrar.write_link(next, Takes::Coin, &Form { to, ..Form::default() });
        registrar.mine(&tx);
        sell_carol(&mut registrar)
    };
    let expected = [found(1, 3, ["1", "2", "3", "free"]), found(0, 2, ["1", "2", "not proven", "not proven"])];
    let fact = "the same link counts if its output 1 pays another address, and not with the log address";
    equal("REQ-39", "link-that-pays-the-log-address-changes-nothing", [pays(false), pays(true)], expected, fact);

    let mut beside = registrar();
    let before = look(&beside);
    beside.link(Takes::Nothing);
    let after = sell_carol(&mut beside);
    let fact = "the same answers before and behind it, and the sale in the next log has no effect";
    let same = found(0, 2, ["1", "2", "free", "free"]);
    equal("REQ-39", "link-beside-an-unspent-log-coin-changes-nothing", [before, after], [same.clone(), same], fact);
    let tx = beside.write_in(0, &sells("carol", 5), &Form::default());
    beside.mine(&tx);
    beside.chain.mine();
    let fact = "an append of the first log behind the link sells carol";
    equal("REQ-39", "log-goes-on-behind-it", look(&beside), found(0, 3, ["1", "2", "5", "free"]), fact);
}

#[test]
fn every_transaction_of_a_link_stands_in_the_chain() {
    const DEPTH: u8 = 6;
    // the next log sells carol. `tx` is the transaction that is missing or young
    let linked = |takes: Takes, moves: bool, pays: bool, missing: &str| {
        let mut registrar = registrar_with(DEPTH);
        let mut late = vec![];
        let mut finish = |registrar: &mut Registrar, name: &str, tx: &bitcoin::Transaction| {
            if name == missing {
                late.push(tx.clone());
            } else {
                registrar.mine(tx);
            }
        };
        let coin = registrar.log().log_coin;
        if pays {
            let tx = registrar.pay(&[coin], &ScriptBuf::new());
            finish(&mut registrar, "payment", &tx);
        }
        if moves {
            let to = registrar.link_coin();
            let tx = registrar.write_move(Some(to), &Form::default());
            finish(&mut registrar, "move", &tx);
        }
        let next = registrar.new_log(&{ registrar.rules });
        let tx = registrar.write_link(next, takes, &Form::default());
        finish(&mut registrar, "link", &tx);
        registrar.append(&sells("carol", 3));
        registrar.append(&[entry(&[Line::Key([5; 32])])]);
        registrar.chain.mine_to(START + 25);
        (registrar, late)
    };
    let short = |registrar: &Registrar| (registrar.names().links, registrar.answers(["carol"])[0].clone());
    let (all, _) = linked(Takes::Nothing, true, true, "");
    let fact = "a link behind a move and a wrong payment, and carol is sold behind it";
    equal("REQ-40", "confirmed-link-counts", short(&all), (1, "3".into()), fact);
    let none = [
        ("link-not-in-the-chain-changes-nothing", Takes::Right, false, false, "link", "free"),
        ("move-not-in-the-chain-changes-nothing", Takes::Right, true, false, "move", "not proven"),
        ("payment-not-in-the-chain-changes-nothing", Takes::Nothing, false, true, "payment", "free"),
    ];
    for (case, takes, moves, pays, missing, says) in none {
        let good = short(&linked(takes, moves, pays, "").0);
        let bad = short(&linked(takes, moves, pays, missing).0);
        let fact = format!("carol is sold behind the link, and {says} if the {missing} has no block");
        equal("REQ-40", case, (good, bad), ((1, "3".into()), (0, says.into())), fact);
    }

    // the appends of the next log are deep, and the last transaction that the link needs gets its block now
    for (case, takes, moves, missing) in [
        ("appends-behind-a-young-link-wait", Takes::Right, false, "link"),
        ("appends-behind-a-young-link-wait", Takes::Right, true, "move"),
        ("appends-behind-a-young-payment-wait", Takes::Nothing, false, "payment"),
    ] {
        let (mut registrar, late) = linked(takes, moves, missing == "payment", missing);
        registrar.mine(&late[0]);
        let says: Vec<_> = (1..=DEPTH)
            .map(|confirmations| {
                if confirmations > 1 {
                    registrar.chain.mine();
                }
                short(&registrar).1
            })
            .collect();
        let expected = [vec!["pending"; 5], vec!["3"]].concat().into_iter().map(str::to_owned).collect();
        let fact = format!("carol is pending with 1 to 5 confirmations of the {missing}, and held with 6");
        equal("REQ-40", case, says, expected, fact);
    }
}

#[test]
fn the_next_log_has_the_same_rules_and_is_new() {
    let to = |change: &dyn Fn(&mut Registrar) -> Rules| {
        let mut registrar = registrar();
        let rules = change(&mut registrar);
        let next = registrar.new_log(&rules);
        let tx = registrar.write_link(next, Takes::Right, &Form::default());
        registrar.mine(&tx);
        registrar
    };
    let whole = found(1, 3, ["1", "2", "3", "free"]);
    let mut same = to(&|registrar| registrar.rules);
    equal("REQ-41", "same-rules-ok", sell_carol(&mut same), whole.clone(), "91 equal bytes in both rules fields");
    let mut other = to(&|registrar| {
        registrar.keys = TestKeys::new([11, 12, 13], [14, 15, 16]);
        registrar.rules
    });
    assert_ne!(other.logs[0].address(), other.logs[1].address());
    equal("REQ-41", "other-log-address-ok", sell_carol(&mut other), whole, "six other keys in the next log");

    // the answers behind the link, at the end of the terms and one block later
    let ends = |mut registrar: Registrar| {
        let now = sell_carol(&mut registrar);
        let later = [END, END + 1].map(|height| word(registrar.says_at(height, "bob")));
        let names = registrar.names();
        // a reader and the programs that only follow the links stop at the same log
        (now, later, names.log.or(names.coin.map(|_| registrar.root())), registrar.log_files().chain().len())
    };
    let words = ["2", "not proven"].map(str::to_owned);
    let expected = (found(1, 2, ["1", "2", "not proven", "not proven"]), words, None, 1);
    let changes: [fn(&mut Rules); 3] = [
        |rules| rules.grace = Limits { first: 9, ..rules.grace },
        |rules| rules.smallest_depth = 3,
        |rules| rules.offer_key = rgb_names_testkit::public_key(9),
    ];
    let found_all = changes.map(|change| {
        ends(to(&|registrar| {
            let mut rules = registrar.rules;
            change(&mut rules);
            rules
        }))
    });
    let fact = "with another grace period, depth or offer key: bob is held until 1040, and carol is not proven";
    equal("REQ-41", "other-rules-end-the-list", found_all, [(); 3].map(|()| expected.clone()), fact);

    // a first log with the same rules, and a log that was made to follow another log
    let other_place = [None, Some(ContractId::from([7; 32]))].map(|before| {
        let mut registrar = registrar();
        let next = registrar.new_log_behind(before, &{ registrar.rules });
        let tx = registrar.write_link(next, Takes::Right, &Form::default());
        registrar.mine(&tx);
        ends(registrar)
    });
    let fact = "with the name of a first log, or the ID of a third log: carol is not proven";
    equal(
        "REQ-41",
        "log-with-another-log-before-it-ends-the-list",
        other_place,
        [(); 2].map(|()| expected.clone()),
        fact,
    );

    let mut own = registrar();
    let itself = own.log().clone();
    let tx = own.write_link(itself, Takes::Right, &Form::default());
    own.mine(&tx);
    own.logs.pop();
    own.chain.mine();
    let mut circle = to(&|registrar| registrar.rules);
    let first = circle.logs[0].clone();
    let tx = circle.write_link(first, Takes::Right, &Form::default());
    circle.mine(&tx);
    circle.logs.pop();
    circle.chain.mine();
    let found_both = [look(&own), look(&circle)];
    let ended = |links| found(links, 2, ["1", "2", "not proven", "not proven"]);
    let fact = "a link to the own log, and a link of the second log to the first one";
    equal("REQ-41", "log-of-the-list-ends-the-list", found_both, [ended(1), ended(2)], fact);
}

#[test]
fn everything_goes_on_behind_a_link() {
    let mut registrar = registrar();
    let root = registrar.root();
    let settings = entry(&[Line::Settings { term: 20, grace: 5, terms: [9; 32] }]);
    registrar.append_at(START + 10, &[settings, entry(&[Line::Key([5; 32])])]);
    registrar.link(Takes::Right);
    let next = registrar.log().id();
    let held = |registrar: &Registrar, name: &str| registrar.names().later.names[name.as_bytes()];
    // the lock time of the first append of the next log lies before the height of the last append
    let lock = Some(LockTime::from_height(START + 2).unwrap());
    let lines = [sale("carol", 3, u32::MAX), sale("bob", 9, END)];
    let tx = registrar.write(&[entry(&lines)], &Form { lock, ..Form::default() });
    registrar.mine(&tx);
    let carol = held(&registrar, "carol");
    let fact = "the lock time 1002 behind an append with the height 1010";
    equal("REQ-42", "heights-go-on", registrar.names().later.height, START + 10, fact);
    let fact = "20 blocks of term and 5 blocks of grace from a line of the first log";
    equal("REQ-42", "settings-go-on", (carol.end, carol.last), (START + 30, u64::from(START + 35)), fact);
    let bob = held(&registrar, "bob");
    let fact = "a second sale of bob in the next log has no effect";
    equal("REQ-42", "terms-go-on", (bob.first, bob.end), (first_coin(2), END), fact);
    equal("REQ-42", "offer-key-goes-on", registrar.names().key, [5; 32], "the key line stands in the first log");
    registrar.append_at(START + 25, &[entry(&[renewal(root, "alice", 1, END + 5)])]);
    let alice = held(&registrar, "alice");
    let fact = "a renewal in the next log with the ID of the token from the first log";
    equal("REQ-42", "renewal-with-the-same-token", (alice.first, alice.end), (first_coin(1), END + 5), fact);
    let token_of = |id: rgbstd::ContractId| {
        token_genesis(&id.to_byte_array(), NETWORK, "carol", &first_coin(3)).unwrap().contract_id()
    };
    let token = registrar.names().token(b"carol", &carol).unwrap();
    let is_first = token == token_of(root) && token != token_of(next);
    holds("REQ-42", "token-names-the-first-root", is_first, format!("{token} has the root ID of the first log"));
}

#[test]
fn a_move_changes_no_answer() {
    let mut registrar = registrar();
    let before = look(&registrar);
    let moves = [false, true].map(|outside| {
        let to = outside.then(|| registrar.link_coin());
        let tx = registrar.write_move(to, &Form::default());
        registrar.mine(&tx);
        look(&registrar)
    });
    let fact = "a move to the own output 1 and one to a coin of another transaction";
    equal("REQ-43", "move-changes-no-answer", moves, [before.clone(), before], fact);
    let linked = found(1, 3, ["1", "2", "3", "free"]);
    let mut after = registrar.clone();
    after.link(Takes::Right);
    equal("REQ-43", "link-after-a-move", sell_carol(&mut after), linked.clone(), "a link from the new link coin");

    let mut both = registrar.clone();
    let (log, to, next) = (both.log().clone(), both.link_coin(), both.new_log(&{ both.rules }));
    let steps = [Step::Move(Some(to)), Step::Link { next: next.id(), takes_append_right: true }];
    let address = next.keys.public().link_address();
    let tx = both.write_steps(&steps, &[log.link_coin, to, log.right_coin], &address, &Form::default());
    both.logs.push(next);
    both.mine(&tx);
    let fact = "2 operations in 1 transaction";
    equal("REQ-43", "move-and-link-in-one-transaction", sell_carol(&mut both), linked, fact);

    let mut beside = registrar.clone();
    let (log, to, entries) = (beside.log().clone(), beside.link_coin(), sells("dave", 4));
    let form = Form { lock: Some(beside.lock()), ..Form::default() };
    let steps = [Step::Move(Some(to)), Step::Append(&entries)];
    let tx = beside.write_steps(&steps, &[log.link_coin, log.right_coin], &log.address(), &form);
    beside.mine(&tx);
    beside.link(Takes::Right);
    let fact = "the append of the transaction sells dave, and a link from the new link coin counts";
    let expected = found(1, 4, ["1", "2", "3", "4"]);
    equal("REQ-43", "move-in-the-transaction-of-an-append", sell_carol(&mut beside), expected, fact);

    // behind the move a link drops the sale of bob, and the next log sells bob to somebody else
    let mut resold = registrar;
    resold.link(Takes::Coin);
    resold.append(&sells("bob", 6));
    resold.chain.mine();
    let whole = resold.files();
    let hidden = whole.clone().change(0, |bundles| drop(bundles.remove(3)));
    let found_both = [&whole, &hidden].map(|files: &Files| files.answers(["alice", "bob"], &resold.chain));
    let expected = [["1", "6"], ["1", "not proven"]].map(|answers| answers.map(str::to_owned));
    let fact = "with the second move bob has token 6, and without it bob is not proven";
    equal("REQ-43", "hidden-move-names-no-other-holder", found_both, expected, fact);
}

#[test]
fn a_link_drops_no_two_transactions() {
    let linked = |second: Option<fn(&mut Registrar)>, takes: Takes| {
        let mut registrar = registrar();
        unreadable(&mut registrar);
        if let Some(second) = second {
            second(&mut registrar);
        }
        registrar.link(takes);
        let now = sell_carol(&mut registrar);
        (now, [END, END + 1].map(|height| word(registrar.says_at(height, "bob"))))
    };
    let (one, _) = linked(None, Takes::Coin);
    assert_eq!(one, found(1, 3, ["1", "2", "3", "free"]));
    let ended = found(0, 2, ["1", "2", "not proven", "not proven"]);
    let (two, bob) = linked(Some(unreadable), Takes::Coin);
    let fact = "a link behind one of them counts, and behind two of them it changes nothing";
    equal("REQ-44", "two-unreadable-appends-end-the-log", two.clone(), ended.clone(), fact);
    let (paid, bob_paid) = linked(Some(wrong_payment), Takes::Nothing);
    let fact = "the payment spends output 1 of the unreadable append, and the link changes nothing";
    equal("REQ-44", "unreadable-append-and-payment-end-the-log", paid.clone(), ended, fact);
    let expected = ["2", "not proven"].map(str::to_owned);
    let fact = "bob is held at 1040 and not at 1041, in both logs";
    equal("REQ-44", "paid-term-stays-until-its-end", [bob, bob_paid], [expected.clone(), expected], fact);
    let free = [two.2[3].clone(), paid.2[3].clone()];
    equal("REQ-44", "free-name-not-proven", free, ["not proven"; 2].map(str::to_owned), "dave in both logs");
}

#[test]
fn a_log_goes_on_without_its_link_coin() {
    let mut registrar = registrar();
    let coin = registrar.log().link_coin;
    let tx = registrar.pay(&[coin], &ScriptBuf::new());
    registrar.mine(&tx);
    let fact = "an append behind the payment that spent the link coin sells carol";
    equal("REQ-45", "log-goes-on", sell_carol(&mut registrar), found(0, 3, ["1", "2", "3", "free"]), fact);
}

#[test]
fn every_transaction_has_a_good_block_proof() {
    /// In front of the transaction the block has a coinbase transaction and so many others: it is the fifth of 5.
    const UNKNOWN: usize = 3;
    let mut registrar = registrar();
    let coin = registrar.log().log_coin;
    let payment = registrar.pay(&[coin], &ScriptBuf::new());
    registrar.mine_behind(UNKNOWN, &payment);
    let to = registrar.link_coin();
    let moved = registrar.write_move(Some(to), &Form::default());
    registrar.mine_behind(UNKNOWN, &moved);
    let next = registrar.new_log(&{ registrar.rules });
    let link = registrar.write_link(next, Takes::Nothing, &Form::default());
    registrar.mine_behind(UNKNOWN, &link);
    let last = registrar.write(&sells("dave", 4), &Form::default());
    registrar.mine_behind(UNKNOWN, &last);
    registrar.chain.mine();
    let whole = registrar.files();
    let ids = [&payment, &moved, &link, &last].map(|tx| tx.compute_txid());
    let proofs = ids.map(|id| registrar.chain.proof(&id).unwrap());
    let is_fifth = proofs.iter().all(|proof| (proof.pos, proof.merkle.len()) == (4, 3));
    let good = whole.answers(["dave"], &registrar.chain)[0].clone();
    let fact = "dave is sold behind a wrong payment, a move and a link, each the last of 5 transactions of its block";
    equal("REQ-49", "good-proofs-ok", (is_fifth, good), (true, "4".into()), fact);

    // the answer for dave with one false proof: of the payment, the move, the link and the append
    let forged = |change: &dyn Fn(&SpvProof) -> SpvProof| {
        [0, 1, 2, 3].map(|n| {
            let files = whole.clone().with_proof(ids[n], Some(change(&proofs[n])));
            files.answers(["dave"], &registrar.chain)[0].clone()
        })
    };
    let refused = ["not proven", "not proven", "not proven", "pending"].map(str::to_owned);
    let node = |level: usize| {
        move |proof: &SpvProof| {
            let mut branch = proof.merkle.to_vec();
            branch[level] = TxMerkleNode::from_byte_array(hash(1));
            SpvProof { merkle: Confined::try_from(branch).unwrap(), ..proof.clone() }
        }
    };
    let branches = [0, 1, 2].map(|level| forged(&node(level)));
    let fact = "4 transactions, each with one false hash at each of 3 levels";
    equal("REQ-49", "forged-branch-refused", branches, [(); 3].map(|()| refused.clone()), fact);
    let height = |change: fn(u32) -> u32| {
        move |proof: &SpvProof| {
            let block_height = NonZeroU32::new(change(proof.block_height.get())).unwrap();
            SpvProof { block_height, ..proof.clone() }
        }
    };
    let changes: [fn(u32) -> u32; 4] = [|height| height - 1, |height| height + 1, |_| 1, |_| u32::MAX];
    let heights = changes.map(|change| forged(&height(change)));
    let fact = "4 transactions, each with the height before and behind its own one, 1 and 4294967295";
    equal("REQ-49", "forged-height-refused", heights, [(); 4].map(|()| refused.clone()), fact);
    let positions = [5, 6, 7, 0, 3, 12, u32::MAX];
    let answers = positions.map(|pos| forged(&move |proof| SpvProof { pos, ..proof.clone() }));
    let fact = "4 transactions, each with 3 places of repeated nodes and with the positions 0, 3, 12 and 4294967295";
    equal("REQ-49", "forged-position-refused", answers, positions.map(|_| refused.clone()), fact);

    assert_eq!(whole.answers(["dave", "carol"], &registrar.chain), ["4", "free"]);
    let without = |id: Txid| whole.clone().without_proof(id).answers(["dave", "carol"], &registrar.chain);
    let link_alone = [ids[0], ids[1], ids[2]].map(without);
    let fact = "dave and carol without the proof of the wrong payment, of the move or of the link";
    let expected = [["not proven"; 2]; 3].map(|answers| answers.map(str::to_owned));
    equal("REQ-49", "missing-proof-of-a-link-not-proven", link_alone, expected, fact);
}
