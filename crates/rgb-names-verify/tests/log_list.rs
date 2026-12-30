//! Which appends of a file stand in the list, and the height of each one.
use amplify::confinement::Confined;
use bitcoin::absolute::LockTime;
use bitcoin::{ScriptBuf, Txid};
use rgb_names::audit_log::schema::ENTRY;
use rgb_names_check::{equal, holds, refused};
use rgb_names_testkit::forge::put_state;
use rgb_names_testkit::{
    Files, Form, Next, OwnLog, Registrar, Takes, TestChain, TestKeys, entry, public_key, regtest_rules, sale, word,
};
use rgb_names_verify::logs::ReadError;
use rgbstd::containers::WitnessBundle;
use rgbstd::{KnownTransition, Operation};

const START: u32 = 1_000;
const END: u32 = START + 50;
/// The first maximum term of the root.
const TERM: u32 = 55;
/// The names of the appends in their order. The token of each one has its number, from 1 on.
const NAMES: [&str; 5] = ["a", "b", "c", "d", "e"];

fn sells(place: usize) -> [Vec<u8>; 1] {
    [entry(&[sale(NAMES[place], place as u64 + 1, END)])]
}

/// A registrar with this number of appends. Each one sells the name of its place.
fn sold(appends: usize) -> Registrar {
    let mut registrar = Registrar::new(regtest_rules(2), START - 1);
    for place in 0..appends {
        registrar.append(&sells(place));
    }
    registrar
}

/// The number of appends that count by section 11.1 of the rules, and the tokens and answers for the five names.
type Found = (usize, [String; 5]);

fn read(files: &Files, registrar: &Registrar) -> Found {
    (files.read(None, &registrar.chain).unwrap().all, files.answers(NAMES, &registrar.chain))
}

fn found(appends: usize, answers: [&str; 5]) -> Found {
    (appends, answers.map(str::to_owned))
}

#[test]
fn a_verifier_takes_only_the_root_that_it_was_given() {
    let mut registrar = sold(2);
    registrar.chain.mine();
    let good = registrar.files();
    let ok = read(&good, &registrar);
    equal("REQ-04", "right-root-ok", ok.0, 2, "2 appends of the log with the root ID");
    // the same operations below another genesis
    let (own, mut rules) = (registrar.log(), registrar.rules);
    rules.offer_key = public_key(9);
    let coin = own.genesis.contract_id();
    let first_coins = good.copy().logs[&coin].last(0).1.unwrap();
    let changed = OwnLog::new(&rules, None, TestKeys::default(), first_coins, own.link_coin, 0).genesis;
    assert_ne!(changed.contract_id(), good.root);
    let mut files = good.clone();
    files.logs[0].genesis = changed.clone();
    let reason = &ReadError::NoRoot.to_string();
    refused("REQ-04", "changed-genesis-refused", files.read(None, &registrar.chain), reason);
    // it is a root of its own, and RGB refuses the operations of the other one in it
    files.root = changed.contract_id();
    assert_eq!(files.read(None, &registrar.chain).unwrap().all, 0);
    let logs = vec![registrar.new_log_behind(None, &{ registrar.rules }).file(&registrar.chain)];
    let other = Files { logs, ..good };
    refused("REQ-04", "log-of-another-root-refused", other.read(None, &registrar.chain), reason);
    // a next log is good behind its link, and alone it would call every sold name free
    registrar.link(Takes::Right);
    let next = Files { root: registrar.log().id(), ..registrar.files() };
    refused("REQ-04", "next-log-as-root-refused", next.read(None, &registrar.chain), reason);
}

#[test]
fn the_list_ends_before_the_first_append_that_does_not_count() {
    let mut registrar = sold(5);
    registrar.chain.mine();
    // with every transaction in the copy the append before the end has a known spender
    let whole = Files { others: registrar.transactions(), ..registrar.files() };
    let after = |change: &dyn Fn(&mut Vec<WitnessBundle>)| read(&whole.clone().change(0, change), &registrar);
    equal("REQ-15", "complete-file-ok", after(&|_| ()), found(5, ["1", "2", "3", "4", "5"]), "5 of 5 appends count");
    let ended = |appends: usize| {
        let answers = std::array::from_fn(|n| if n < appends { (n + 1).to_string() } else { "not proven".into() });
        (appends, answers)
    };
    // the operation has another name, with the old ID and with its own one
    let changed = [false, true].map(|own_id| {
        after(&|bundles| {
            let mut known = bundles[2].bundle.known_transitions.to_vec();
            put_state(&mut known[0].transition.globals, ENTRY, 2, &entry(&[sale("e", 9, END)]));
            if own_id {
                known[0] = KnownTransition::new(known[0].transition.id(), known[0].transition.clone());
            }
            bundles[2].bundle.known_transitions = Confined::try_from(known).unwrap();
        })
    });
    let fact = "2 of 5 appends count, with the old ID of the operation and with a new one";
    equal("REQ-15", "changed-append-ends-the-list", changed, [ended(2), ended(2)], fact);
    let left_out = after(&|bundles| drop(bundles.remove(2)));
    equal("REQ-15", "left-out-append-ends-the-list", left_out, ended(2), "2 of 5 appends count without the third");
    let swapped = after(&|bundles| bundles.swap(2, 3));
    equal("REQ-15", "swapped-appends-end-the-list", swapped, ended(2), "2 of 5 count, the third and fourth swapped");
    let repeated = after(&|bundles| bundles.insert(2, bundles[1].clone()));
    equal("REQ-15", "repeated-append-ends-the-list", repeated, ended(2), "2 of 5 count, the second stands twice");
}

#[test]
fn an_append_without_an_entry_or_without_a_block_ends_the_list() {
    // the third append is empty, or an ordinary one
    let third = |entries: &[Vec<u8>]| {
        let mut registrar = sold(2);
        registrar.append(entries);
        registrar.append(&sells(3));
        registrar.append(&sells(4));
        registrar.chain.mine();
        read(&Files { others: registrar.transactions(), ..registrar.files() }, &registrar)
    };
    assert_eq!(third(&sells(2)).0, 5);
    let ends = found(2, ["1", "2", "not proven", "not proven", "not proven"]);
    let fact = "2 of 5 appends count, the third has no entry";
    equal("REQ-15", "append-without-an-entry-ends-the-list", third(&[]), ends.clone(), fact);

    // two third appends on one coin: the chain takes `real`, the file has `never` and one more behind it
    let mut never = sold(2);
    let mut real = never.clone();
    real.append(&sells(3));
    real.chain.mine();
    never.write(&sells(2), &Form::default());
    never.write(&sells(4), &Form::default());
    let files = Files { others: real.transactions(), ..never.files() };
    let fact = "2 of 4 appends count, the third one never had a block";
    let result = read(&files, &real);
    equal("REQ-15", "append-that-never-came-into-the-chain-ends-the-list", result, ends, fact);

    // both third appends stand in one file, in both orders
    let mut mined = real.log().bundles.clone();
    mined.push(never.log().bundles[2].clone());
    let both = Files { others: real.transactions(), ..real.files() };
    let mut result = |swaps: bool| {
        if swaps {
            mined.swap(2, 3);
        }
        let mut proven = mined.clone();
        proven.iter_mut().for_each(|witness| witness.spv_proof = real.chain.proof(&witness.tx.compute_txid()));
        read(&both.clone().change(0, |bundles| *bundles = proven), &real)
    };
    let expected =
        [found(3, ["1", "2", "free", "4", "free"]), found(2, ["1", "2", "not proven", "not proven", "not proven"])];
    let fact = "3 appends count with the one of the chain in front, and 2 with the other one in front";
    let results = [result(false), result(true)];
    equal("REQ-15", "second-append-on-one-coin-does-not-count", results, expected, fact);
}

#[test]
fn the_next_append_right_stands_on_output_1_at_the_log_address() {
    // the third append has this form, and the fourth one spends its right if it can
    let after = |form: &dyn Fn(&mut Registrar) -> Form, goes_on: bool| {
        let mut registrar = sold(2);
        let form = form(&mut registrar);
        let tx = registrar.write(&sells(2), &form);
        registrar.mine(&tx);
        if goes_on {
            registrar.append(&sells(3));
        }
        registrar.chain.mine();
        let files = registrar.files();
        assert_eq!(files.copy().logs[&files.root].txs().len(), 3 + usize::from(goes_on), "RGB takes each append");
        read(&files, &registrar)
    };
    let good = after(&|_| Form::default(), true);
    let fact = "4 of 4 appends count";
    equal("REQ-16", "right-on-output-1-ok", good, found(4, ["1", "2", "3", "4", "free"]), fact);
    let ended = found(2, ["1", "2", "not proven", "not proven", "not proven"]);
    let own = |output| move |_: &mut Registrar| Form { next: Next::Own(output), ..Form::default() };
    let fact = "2 of 4 appends count, the third puts the right on its output 0";
    equal("REQ-16", "right-on-another-output-ends-the-list", after(&own(0), true), ended.clone(), fact);
    let fact = "2 of 3 appends count, the third puts the right on its output 2 of 2";
    equal("REQ-16", "right-on-a-missing-output-ends-the-list", after(&own(2), false), ended.clone(), fact);
    let elsewhere = |registrar: &mut Registrar| {
        let (coin, address) = (registrar.coin(ScriptBuf::new()), registrar.log().address());
        let tx = registrar.pay(&[coin], &address);
        registrar.mine(&tx);
        registrar.others.clear();
        Form { next: Next::Coin(bitcoin::OutPoint::new(tx.compute_txid(), 1)), ..Form::default() }
    };
    let fact = "2 of 4 appends count, the third puts the right on output 1 of another transaction at the log address";
    equal("REQ-16", "right-on-another-transaction-ends-the-list", after(&elsewhere, true), ended.clone(), fact);
    let address = |_: &mut Registrar| Form { to: Some(ScriptBuf::new()), ..Form::default() };
    let paid = found(1, ["1", "not proven", "not proven", "not proven", "not proven"]);
    let fact = "1 of 4 appends counts: output 1 of the third pays another address, so nothing keeps the second";
    equal("REQ-16", "other-address-ends-the-list", after(&address, true), paid, fact);
}

#[test]
fn a_block_proof_covers_the_appends_before_it() {
    let mut registrar = sold(4);
    registrar.append_at(START + 9, &sells(4));
    let files = registrar.files();
    let ids: Vec<Txid> = registrar.log().bundles.iter().map(|witness| witness.tx.compute_txid()).collect();
    let without = |places: &[usize]| places.iter().fold(files.clone(), |files, n| files.without_proof(ids[*n]));
    let deep = |files: &Files, chain: &TestChain| {
        let names = files.read(None, chain).unwrap();
        (names.all, names.deep, word(names.says(b"d")))
    };
    let young = registrar.chain.clone();
    registrar.chain.mine();
    let last_only = without(&[0, 1, 2, 3]).read(None, &registrar.chain).unwrap();
    let fact = "5 appends with the depth from the block proof of the fifth";
    equal("REQ-17", "one-proof-covers-the-earlier-appends", (last_only.all, last_only.deep), (5, 5), fact);
    let (own, later) = (deep(&files, &young), deep(&without(&[3]), &young));
    let fact = "the fourth append has 7 confirmations by its own proof, and 1 by the proof of the fifth";
    let expected = ((5, 4, "4".into()), (5, 3, "pending".into()));
    equal("REQ-17", "confirmations-follow-the-later-append", (own, later), expected, fact);
    // the spent log coin of the fourth append leaves it open too, and the fifth one waits for the reader
    let pending = found(3, ["1", "2", "3", "pending", "pending"]);
    let alone = read(&without(&[4]), &registrar);
    let fact = "the fifth append has no proof: its sale is pending, and the spent log coin of the fourth has no reason";
    equal("REQ-17", "append-without-a-proof-does-not-count", alone, pending.clone(), fact);
    let other = files.clone().with_proof(ids[4], registrar.chain.proof(&ids[3]));
    let fact = "the same answers if the fifth append has the proof of the fourth";
    equal("REQ-17", "proof-of-another-transaction-does-not-count", read(&other, &registrar), pending, fact);
}

/// The height of a sale until the largest number: its end is this height plus the maximum term.
fn height(registrar: &Registrar, name: &str) -> u32 {
    registrar.names().later.names[name.as_bytes()].end - TERM
}

#[test]
fn the_height_of_an_append_is_its_lock_time_plus_one() {
    let sells = |name: &str| [entry(&[sale(name, 1, u32::MAX)])];
    // the height of a second append with this form in the block START + 10. The first one has the height START
    let second = |form: &dyn Fn(&mut Registrar) -> Form| {
        let mut registrar = Registrar::new(regtest_rules(2), START - 1);
        registrar.append(&sells("a"));
        registrar.chain.mine_to(START + 9);
        let form = form(&mut registrar);
        let tx = registrar.write(&sells("b"), &form);
        registrar.mine(&tx);
        assert_eq!((registrar.chain.height(), height(&registrar, "a")), (START + 10, START));
        height(&registrar, "b")
    };
    let lock = |height: u32| Some(LockTime::from_height(height).unwrap());
    let with = |height| move |_: &mut Registrar| Form { lock: lock(height), ..Form::default() };
    let fact = "the lock time 1006 gives 1007";
    equal("REQ-18", "lock-time-plus-one", second(&with(START + 6)), START + 7, fact);
    let lower = [START - 1, START - 2, 0].map(|height| second(&with(height)));
    let fact = "the lock times 999, 998 and 0 give 1000 behind an append with 1000";
    equal("REQ-18", "lower-lock-time-keeps-the-height", lower, [START; 3], fact);
    let time = |_: &mut Registrar| Form { lock: Some(LockTime::from_time(1_500_000_000).unwrap()), ..Form::default() };
    let fact = "the lock time 1500000000 keeps 1000";
    equal("REQ-18", "time-as-lock-time-keeps-the-height", second(&time), START, fact);
    // the second append spends the log coin and one more coin
    let two = |final_inputs| {
        move |registrar: &mut Registrar| {
            let inputs = vec![registrar.coin(ScriptBuf::new())];
            Form { lock: lock(START + 6), final_inputs, inputs, ..Form::default() }
        }
    };
    let fact = "the lock time 1006 with 2 of 2 final inputs keeps 1000";
    equal("REQ-18", "final-inputs-keep-the-height", second(&two(2)), START, fact);
    let fact = "the lock time 1006 with 1 of 2 final inputs gives 1007";
    equal("REQ-18", "one-open-input-is-enough", second(&two(1)), START + 7, fact);

    let mut first = Registrar::new(regtest_rules(2), START - 1);
    let tx = first.write(&[entry(&[sale("a", 1, 1)])], &Form { final_inputs: 1, ..Form::default() });
    first.mine(&tx);
    let names = first.names();
    let result = (names.later.height, names.later.names[b"a".as_slice()].end);
    let fact = "the end 1 is above the height 0 of a first append without a lock time that counts";
    equal("REQ-18", "zero-before-the-first-append", result, (0, 1), fact);

    let in_block = [START + 7, START + 8, START + 40].map(|block| {
        let mut registrar = Registrar::new(regtest_rules(2), START - 1);
        registrar.chain.mine_to(START + 6);
        let tx = registrar.write(&sells("b"), &Form::default());
        registrar.chain.mine_to(block - 1);
        assert_eq!(registrar.mine(&tx), block);
        height(&registrar, "b")
    });
    let same = in_block == [START + 7; 3];
    holds("REQ-18", "later-block-same-result", same, format!("heights {in_block:?} in the blocks 1007, 1008 and 1040"));
}
