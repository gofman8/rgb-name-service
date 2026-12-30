//! What each line of a log does, read from files on a made-up chain.
use std::borrow::Borrow;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::{OutPoint, Txid, XOnlyPublicKey};
use rgb_names::audit_log::schema::{AUDIT_LOG, ENTRY};
use rgb_names::audit_log::{FirstCoin, Id, Line, Rules};
use rgb_names::offer::{Currency, Offer, OfferError};
use rgb_names::spec;
use rgb_names_check::{equal, holds, refused};
use rgb_names_testkit::registrar::key_pair;
use rgb_names_testkit::{
    Form, NETWORK, OFFER_KEY, RULE_SET, Registrar, entry, first_coin, public_key, regtest_rules, sale,
};
use rgb_names_verify::logs::{Copy, Held, Known, ReadError, Says, read};
use rgbstd::contract::{FilteredContractState, UnfilteredContractState};
use rgbstd::vm::{ContractStateAccess, ContractStateEvolve, GlobalStateEntry, OrdOpRef};

/// The height of the first append.
const START: u32 = 1_000;
/// The first maximum term and the first grace period of the root.
const TERM: u32 = 55;
const GRACE: u32 = 8;
const DEPTH: u8 = 2;
/// The address of an offer.
const PAY_TO: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

fn registrar_with(rules: Rules) -> Registrar {
    Registrar::new(rules, START - 1)
}

fn registrar() -> Registrar {
    registrar_with(regtest_rules(DEPTH))
}

/// The number, the end and the last grace block of the token that has a name.
type Token = (u64, u32, u64);

fn token(held: &Held) -> Token {
    assert_eq!(held.first, first_coin(held.first.random_number));
    (held.first.random_number, held.end, held.last)
}

/// The token that the whole list gives a name.
fn state(registrar: &Registrar, name: &str) -> Option<Token> {
    registrar.names().later.names.get(name.as_bytes()).map(token)
}

/// A token with the grace period of the root.
fn term(number: u64, end: u32) -> Option<Token> {
    Some((number, end, u64::from(end + GRACE)))
}

fn answer(says: Says) -> String {
    if let Says::Held(held) = says {
        format!("held by {} until {}", token(&held).0, held.end)
    } else {
        says.to_string()
    }
}

/// The entry that renews a name with the token of this number.
fn renewal(registrar: &Registrar, name: &str, number: u64, end: u32) -> Vec<u8> {
    entry(&[rgb_names_testkit::renewal(registrar.root(), name, number, end)])
}

fn settings(term: u32, grace: u32) -> Vec<u8> {
    entry(&[Line::Settings { term, grace, terms: [9; 32] }])
}

/// The end and the last grace block of the sale by `sold`.
const END: u32 = START + 20;
const LAST: u32 = END + GRACE;

/// A registrar that sold `alice` with token 1 at `START`.
fn sold() -> Registrar {
    let mut registrar = registrar();
    registrar.append(&[entry(&[sale("alice", 1, END)])]);
    assert_eq!(state(&registrar, "alice"), term(1, END));
    registrar
}

#[test]
fn a_verifier_takes_only_a_root_of_its_rule_set() {
    // the programs give the hash of the manifest of their rules
    let manifest = sha256::Hash::hash(include_bytes!("../../../spec/registrar-v1/MANIFEST")).to_byte_array();
    let registrar = registrar_with(Rules { rule_set: manifest, ..regtest_rules(DEPTH) });
    let files = registrar.files();
    let read_with = |rule_set: &Id| {
        let mut copy = Copy::default();
        let added = copy.add(NETWORK, rule_set, &files.logs[0]);
        (added, read(NETWORK, files.root, rule_set, &copy, None, &Known::default(), &registrar.chain))
    };
    let (added, names) = read_with(&spec::RULE_SET);
    added.unwrap();
    let is_free = names.unwrap().says(b"alice") == Says::Free;
    holds("REQ-05", "own-rule-set-ok", is_free, "the root with the own hash is read, and a name is free");
    let (added, names) = read_with(&RULE_SET);
    assert_eq!(names.unwrap_err(), ReadError::NoRoot);
    refused("REQ-05", "other-rule-set-refused", added, "the rules field names another rule set");
    // a log that was read for another rule set is no root either
    let names = read(NETWORK, files.root, &RULE_SET, &files.copy(), None, &Known::default(), &registrar.chain);
    assert_eq!(names.unwrap_err(), ReadError::NoRoot);
}

#[test]
fn every_line_and_every_entry_of_an_append_counts() {
    let mut registrar = registrar();
    let first = entry(&[sale("a", 1, END), sale("b", 2, END), sale("c", 3, END)]);
    let second = entry(&[sale("d", 4, END), sale("b", 5, END + 1), sale("e", 6, END), sale("e", 7, END + 1)]);
    registrar.append(&[first, second, entry(&[Line::Key([5; 32])])]);
    let found = |names: &[&str]| names.iter().map(|name| state(&registrar, name).unwrap().0).collect::<Vec<_>>();
    equal("REQ-11", "many-lines-in-one-entry", found(&["a", "b", "c"]), vec![1, 2, 3], "3 names from 3 lines");
    let found_two = (found(&["a", "d"]), registrar.names().key);
    equal("REQ-11", "many-entries-in-one-append", found_two, (vec![1, 4], [5; 32]), "3 entries have their effect");
    let fact = "the first of two sales has the name, in one entry and in two";
    equal("REQ-11", "first-sale-of-a-name-in-an-append-wins", found(&["b", "e"]), vec![2, 6], fact);
}

#[test]
fn an_unknown_kind_breaks_nothing() {
    let mut registrar = registrar();
    let unknown = [&[5], &entry(&[sale("alice", 1, END)])[1..]].concat();
    registrar.append(&[unknown.clone(), entry(&[sale("bob", 2, END)])]);
    let names = registrar.names();
    let nothing = (names.later.names.len(), names.later.term, names.later.grace, names.key);
    let expected = (1, TERM, GRACE, public_key(OFFER_KEY).serialize());
    equal("REQ-12", "unknown-kind-no-effect", nothing, expected, "no name, no setting and no key from it");
    let bob = state(&registrar, "bob");
    equal("REQ-12", "good-entry-beside-it-counts", bob, term(2, END), "the sale behind it counts");
    registrar.append(&[unknown]);
    registrar.append(&[entry(&[sale("alice", 3, END)])]);
    let found = (registrar.names().all, state(&registrar, "alice"));
    let fact = "the append behind an append with it alone counts";
    equal("REQ-12", "log-goes-on-behind-it", found, (3, term(3, END)), fact);
}

#[test]
fn a_line_of_another_form_ends_its_entry_and_a_false_label_only_its_line() {
    let whole = entry(&[sale("alice", 1, END)]);
    let after = |entries: &[Vec<u8>]| {
        let mut registrar = registrar();
        registrar.append(entries);
        let names = registrar.names().later.names.into_keys().map(|name| String::from_utf8(name).unwrap());
        let mut names: Vec<_> = names.collect();
        names.sort();
        names
    };
    assert_eq!(after(std::slice::from_ref(&whole)), ["alice"]);
    let short = whole[..whole.len() - 1].to_vec();
    equal("REQ-13", "short-line-no-effect", after(std::slice::from_ref(&short)), vec![], "one byte is missing");
    let long = [&whole[..], &[0]].concat();
    equal("REQ-13", "extra-byte-no-effect", after(&[long]), vec![], "one byte too much");
    let broken = [&entry(&[sale("bob", 2, END)])[..], &short[1..]].concat();
    let fact = "the good first line has no effect either";
    equal("REQ-13", "broken-second-line-ends-the-whole-entry", after(std::slice::from_ref(&broken)), vec![], fact);
    let beside = after(&[entry(&[sale("carol", 3, END)]), broken, entry(&[sale("dave", 4, END)])]);
    let expected = vec!["carol".to_owned(), "dave".to_owned()];
    equal("REQ-13", "good-entry-beside-it-counts", beside, expected.clone(), "the entries in front and behind count");
    for (case, labels) in [
        ("false-label-loses-only-its-line", &["Alice", "", "xn--a", "al ice", "alic\u{e9}"][..]),
        ("label-with-a-dot-loses-only-its-line", &["alice.carol", "a.b", "."]),
    ] {
        let lines = |label: &&str| entry(&[sale("carol", 3, END), sale(label, 1, END), sale("dave", 4, END)]);
        let names: Vec<_> = labels.iter().map(|label| after(&[lines(label)])).collect();
        equal("REQ-13", case, names, vec![expected.clone(); labels.len()], format!("{} labels", labels.len()));
    }
}

/// The entries in the order in which the RGB library shows them as the state of the contract, the oldest first.
fn list_of_rgb(registrar: &Registrar) -> Vec<Vec<u8>> {
    let log = registrar.log();
    let mut state = FilteredContractState::<UnfilteredContractState>::init((AUDIT_LOG.schema(), log.id()));
    state.evolve_state(OrdOpRef::Genesis(&log.genesis)).unwrap();
    for witness in &log.bundles {
        for known in &witness.bundle.known_transitions {
            let (tx, bundle) = (witness.tx.compute_txid(), witness.bundle.bundle_id());
            state.evolve_state(OrdOpRef::Transition(&known.transition, tx, bundle)).unwrap();
        }
    }
    let content = |entry: &GlobalStateEntry| entry.data().as_unconfined()[2..].to_vec();
    let mut entries: Vec<_> = state.global(ENTRY).unwrap().map(|entry| content(entry.borrow())).collect();
    entries.reverse();
    entries
}

#[test]
fn lines_apply_in_the_order_of_the_log() {
    let key = |n| entry(&[Line::Key([n; 32])]);
    let mut by_coin = registrar();
    by_coin.append(&[entry(&[sale("alice", 1, END)]), key(1)]);
    by_coin.append(&[entry(&[sale("alice", 2, END)]), key(2)]);
    let result = |registrar: &Registrar| (state(registrar, "alice").unwrap().0, registrar.names().key[0]);
    equal("REQ-14", "order-by-log-coin", result(&by_coin), (1, 2), "the first sale and the last key of two appends");
    let mut by_entry = registrar();
    by_entry.append(&[key(1), entry(&[sale("alice", 2, END)]), entry(&[sale("alice", 1, END)]), key(2)]);
    equal("REQ-14", "order-by-entry", result(&by_entry), (2, 2), "the first sale and the last key of four entries");
    let mut by_line = registrar();
    let keys = entry(&[Line::Key([3; 32]), Line::Key([2; 32]), Line::Key([4; 32])]);
    by_line.append(&[entry(&[sale("alice", 3, END), sale("alice", 1, END)]), keys]);
    equal("REQ-14", "order-by-line", result(&by_line), (3, 4), "the first sale and the last key of an entry");

    let mut long = registrar();
    let entries: Vec<_> = (0..12).map(|n| [vec![200, n, 0], vec![200, n, 1]]).collect();
    entries.iter().for_each(|entries| _ = long.append(entries));
    let fact = "24 entries of 12 appends stand in the list of the RGB library as in the log";
    equal("REQ-14", "rgb-programs-show-the-same-order", list_of_rgb(&long), entries.concat(), fact);

    // a registrar can number its appends in another way
    let sales = [1, 2].map(|token| entry(&[sale("alice", token, END)]));
    let mut other = registrar();
    for (sale, number) in sales.iter().zip([1, 0]) {
        other.log_mut().rights.number = number;
        other.append(std::slice::from_ref(sale));
    }
    let found = (result(&other).0, list_of_rgb(&other));
    let expected = (1, vec![sales[1].clone(), sales[0].clone()]);
    equal(
        "REQ-14",
        "state-list-of-rgb-not-used",
        found,
        expected,
        "the first sale has the name, and the list has it last",
    );
}

#[test]
fn a_sale_gives_a_free_name_a_term() {
    let buy = |line: Line| {
        let mut registrar = registrar();
        registrar.append(&[entry(&[line])]);
        registrar.names().later.names.get(b"alice".as_slice()).copied()
    };
    let until = |end| buy(sale("alice", 1, end)).as_ref().map(token);
    equal("REQ-22", "free-name-sold", until(END), term(1, END), "the end of the line and 8 blocks of grace");
    equal("REQ-22", "end-above-the-height-ok", until(START + 1), term(1, START + 1), "one block above r");
    let none = [START, START - 1, 0].map(until);
    equal("REQ-22", "end-not-above-the-height-no-effect", none, [None; 3], "r, one block less and 0");
    let largest = START + TERM;
    equal("REQ-22", "end-at-the-maximum-ok", until(largest), term(1, largest), "r and the maximum term");
    let cut = [largest + 1, u32::MAX].map(until);
    equal("REQ-22", "end-beyond-the-maximum-cut", cut, [term(1, largest); 2], "one block more and the largest number");

    let zero = |vout| FirstCoin { first_coin: OutPoint::new(Txid::all_zeros(), vout), time: 0, random_number: 1 };
    let buy_with =
        |first| buy(Line::Sale { label: "alice".into(), first, end: END }).map(|held| (held.first, held.end));
    equal("REQ-22", "null-output-no-effect", buy_with(zero(u32::MAX)), None, "32 zero bytes and output 4294967295");
    let outputs = [0, 1, u32::MAX - 1].map(zero);
    let (found, expected) = (outputs.map(buy_with), outputs.map(|first| Some((first, END))));
    equal("REQ-22", "zero-transaction-id-with-another-output-counts", found, expected, "outputs 0, 1 and 4294967294");

    let mut registrar = sold();
    registrar.append(&[entry(&[sale("alice", 2, START + 50)])]);
    let behind_the_grace_period = registrar.says_at(LAST, "alice");
    let next = START + 40;
    registrar.append_at(next, &[entry(&[sale("alice", 3, next + 5)])]);
    let found = (behind_the_grace_period, state(&registrar, "alice"));
    let fact = "the name is free behind the last grace block, and the next sale takes it";
    let expected = (Says::Free, term(3, next + 5));
    equal("REQ-22", "sale-without-effect-stays-without-effect", found, expected, fact);
}

#[test]
fn a_sale_cannot_take_a_name_from_its_holder() {
    let mut registrar = sold();
    let mut second = |height| {
        registrar.append_at(height, &[entry(&[sale("alice", 2, height + 50)])]);
        state(&registrar, "alice")
    };
    let in_term = [START + 1, END].map(&mut second);
    equal("REQ-23", "sale-in-the-term-no-effect", in_term, [term(1, END); 2], "at the second block and at the end");
    let in_grace = [END + 1, LAST].map(&mut second);
    let fact = "in the first and the last grace block";
    equal("REQ-23", "sale-in-the-grace-period-no-effect", in_grace, [term(1, END); 2], fact);
    let found = (state(&registrar, "alice"), registrar.says_at(LAST + 5, "alice"));
    equal("REQ-23", "holder-and-end-stay", found, (term(1, END), Says::Free), "token 1 with its end, then nobody");
}

#[test]
fn the_last_grace_block_divides_renewals_and_sales() {
    let at = |height: u32, renews: bool, number: u64| {
        let mut registrar = sold();
        let renewal = renewal(&registrar, "alice", number, height + 10);
        let sale = entry(&[sale("alice", number, height + 10)]);
        registrar.append_at(height, &[if renews { renewal } else { sale }]);
        state(&registrar, "alice")
    };
    let (old, next) = (term(1, END), LAST + 1);
    equal("REQ-24", "renewal-in-the-last-grace-block-ok", at(LAST, true, 1), term(1, LAST + 10), "r is the end plus 8");
    equal("REQ-24", "renewal-one-block-later-no-effect", at(next, true, 1), old, "r is the end plus 9");
    equal("REQ-24", "sale-in-the-last-grace-block-no-effect", at(LAST, false, 2), old, "r is the end plus 8");
    equal("REQ-24", "sale-one-block-later-ok", at(next, false, 2), term(2, next + 10), "r is the end plus 9");
    equal("REQ-24", "same-token-sold-again", at(next, false, 1), term(1, next + 10), "a new sale names token 1");
}

#[test]
fn a_renewal_moves_the_end_only_forwards() {
    let old = term(1, END);
    let renewed = |height: u32, number: u64, until: u32| {
        let mut registrar = sold();
        registrar.append_at(height, &[renewal(&registrar, "alice", number, until)]);
        state(&registrar, "alice")
    };
    let (height, fact) = (START + 5, "the end of the line");
    equal("REQ-25", "renewal-in-the-term", renewed(height, 1, END + 10), term(1, END + 10), fact);
    equal("REQ-25", "renewal-in-the-grace-period", renewed(END + 3, 1, END + 10), term(1, END + 10), fact);
    let cut = [height + TERM + 1, u32::MAX].map(|until| renewed(height, 1, until));
    equal("REQ-25", "end-beyond-the-maximum-cut", cut, [term(1, height + TERM); 2], "r and the maximum term");
    equal("REQ-25", "earlier-end-keeps-the-old-end", renewed(height, 1, END - 1), old, "one block earlier");

    let mut registrar = sold();
    registrar.append(&[settings(TERM, 5)]);
    registrar.append(&[renewal(&registrar, "alice", 1, END + 1)]);
    let shorter = state(&registrar, "alice");
    registrar.append(&[renewal(&registrar, "alice", 1, END + 9)]);
    let found = (shorter, state(&registrar, "alice"));
    let expected = (Some((1, END + 1, LAST.into())), Some((1, END + 9, u64::from(END + 9 + 5))));
    let fact = "with 5 blocks of grace an end 1 block later keeps it, and an end 9 blocks later moves it";
    equal("REQ-25", "shorter-grace-keeps-the-last-grace-block", found, expected, fact);

    equal("REQ-25", "other-token-no-effect", renewed(height, 2, END + 10), old, "the ID of token 2");
    let mut registrar = sold();
    registrar.append_at(LAST + 1, &[entry(&[sale("alice", 2, LAST + 20)])]);
    registrar.append(&[renewal(&registrar, "alice", 1, LAST + 40)]);
    let fact = "token 1 had the name before token 2";
    equal("REQ-25", "former-token-no-effect", state(&registrar, "alice"), term(2, LAST + 20), fact);
    let none = [END + 3, END + 2].map(|until| renewed(END + 3, 1, until));
    equal("REQ-25", "end-not-above-the-height-no-effect", none, [old; 2], "r and one block less");
}

#[test]
fn settings_count_between_the_limits_of_the_root() {
    /// The end and the last grace block of a sale until the largest number.
    fn longest(number: u64, term: u32, grace: u32) -> Option<Token> {
        Some((number, START + term, u64::from(START + term + grace)))
    }
    let after = |term, grace| {
        let mut registrar = registrar();
        registrar.append(&[settings(60, 9), settings(term, grace), entry(&[sale("alice", 1, u32::MAX)])]);
        state(&registrar, "alice")
    };
    let old = longest(1, 60, 9);
    equal("REQ-26", "smallest-values-ok", after(11, 4), longest(1, 11, 4), "11 and 4 blocks count for the next line");
    equal("REQ-26", "largest-values-ok", after(110, 26), longest(1, 110, 26), "110 and 26 blocks count");
    equal("REQ-26", "term-below-the-limit-no-effect", after(10, 5), old, "10 blocks: both old values stay");
    equal("REQ-26", "term-above-the-limit-no-effect", after(111, 5), old, "111 blocks: both old values stay");
    equal("REQ-26", "grace-below-the-limit-no-effect", after(20, 3), old, "3 blocks: both old values stay");
    equal("REQ-26", "grace-above-the-limit-no-effect", after(20, 27), old, "27 blocks: both old values stay");

    let mut registrar = registrar();
    let sale = |name, number| entry(&[sale(name, number, u32::MAX)]);
    registrar.append(&[sale("alice", 1), settings(20, 26), sale("bob", 2)]);
    let both = |registrar: &Registrar| ["alice", "bob"].map(|name| state(registrar, name));
    let expected = [longest(1, TERM, GRACE), longest(2, 20, 26)];
    equal("REQ-26", "lines-before-it-stay", both(&registrar), expected, "a sale in front of it has the old values");
    registrar.append(&[settings(20, 4)]);
    let fact = "a longer and a shorter grace period change no sold name";
    equal("REQ-26", "sold-name-keeps-its-grace-period", both(&registrar), expected, fact);
}

#[test]
fn the_offer_key_is_the_last_one_in_the_chain() {
    let key = |byte| entry(&[Line::Key(public_key(byte).serialize())]);
    let found = |registrar: &Registrar| {
        let names = registrar.names();
        assert_eq!(names.keys.last().map(|offer| offer.key), Some(names.key));
        XOnlyPublicKey::from_slice(&names.key).ok()
    };
    let mut registrar = registrar();
    let first = found(&registrar);
    registrar.append(&[key(21), key(22)]);
    registrar.append(&[key(23), entry(&[sale("alice", 1, END)])]);
    registrar.append(&[settings(TERM, GRACE)]);
    let expected = (Some(public_key(OFFER_KEY)), Some(public_key(23)));
    let fact = "the key of the root, then the last of 3 lines";
    equal("REQ-27", "last-key-counts", (first, found(&registrar)), expected, fact);
    registrar.append(&[key(24)]);
    let names = registrar.names();
    let found_one = (names.all - names.deep, found(&registrar));
    let fact = "1 confirmation, and the depth is 2";
    equal("REQ-27", "key-with-one-confirmation-counts", found_one, (1, Some(public_key(24))), fact);
    let from: Vec<_> = names.keys.iter().map(|offer| offer.from).collect();
    assert_eq!(from, [0, START, START, START + 1, START + 3]);

    let waiting = registrar.write(&[key(25), entry(&[sale("bob", 2, END)])], &Form::default());
    registrar.send(&waiting);
    let found_waiting = (registrar.says("bob"), found(&registrar));
    let expected = (Says::Pending, Some(public_key(24)));
    equal("REQ-27", "waiting-key-does-not-count", found_waiting, expected, "the sale beside it is pending");
    registrar.chain.mine();
    assert_eq!(found(&registrar), Some(public_key(25)));

    let offer = Offer {
        root: registrar.root().to_byte_array(),
        label: "carol".into(),
        token: [3; 32],
        end: END,
        currency: Currency::Bitcoin,
        amount: 1_000,
        pay_to: PAY_TO.into(),
        refund: Some(PAY_TO.into()),
        pay_until: START + 100,
        append_until: START + 100,
        promise: None,
    };
    let offer = offer.sign(&key_pair(26)).unwrap();
    registrar.append(&[entry(&[Line::Key([0xff; 32])])]);
    let none = (found(&registrar), offer.verify(&registrar.names().key));
    registrar.append(&[key(26)]);
    let next = (found(&registrar), offer.verify(&registrar.names().key));
    let fact = "an offer verifies only behind the next key line";
    let expected = ((None, Err(OfferError::Key)), (Some(public_key(26)), Ok(())));
    equal("REQ-27", "key-that-is-no-key-leaves-no-valid-offer", (none, next), expected, fact);
}

#[test]
fn a_name_resolves_until_its_end() {
    let mut registrar = sold();
    registrar.append(&[settings(TERM, GRACE)]);
    let held = answer(registrar.says_at(END, "alice"));
    equal("REQ-29", "resolves-at-its-end", held, format!("held by 1 until {END}"), "the newest block is the end");
    let ended = answer(registrar.says_at(END + 1, "alice"));
    equal("REQ-29", "not-one-block-later", ended, "ended".into(), "one more block");
}

#[test]
fn a_renewal_in_the_grace_period_resolves_again() {
    let mut registrar = sold();
    registrar.append(&[settings(TERM, GRACE)]);
    let in_grace = [END + 1, END + 4].map(|height| answer(registrar.says_at(height, "alice")));
    let mut without = registrar.clone();
    let free = [LAST - 1, LAST].map(|height| answer(without.says_at(height, "alice")));
    assert_eq!(free, ["ended", "free"]);
    let fact = "the first and the fourth grace block";
    equal("REQ-30", "grace-does-not-resolve", in_grace, ["ended"; 2].map(str::to_owned), fact);
    registrar.append(&[renewal(&registrar, "alice", 1, END + 30)]);
    let waits = answer(registrar.says("alice"));
    registrar.chain.mine();
    let found = [waits, answer(registrar.says("alice"))];
    let expected = ["pending".to_owned(), format!("held by 1 until {}", END + 30)];
    equal("REQ-30", "renewal-in-grace-resolves-again", found, expected, "pending with 1 confirmation, held with 2");
}

#[test]
fn a_line_counts_from_the_confirmation_depth_on() {
    const DEEP: u8 = 6;
    let mut registrar = registrar_with(regtest_rules(DEEP));
    // the answers while the append waits, and with 1 to 6 confirmations
    let follow = |registrar: &mut Registrar, entries: &[Vec<u8>], name: &str| {
        let tx = registrar.write(entries, &Form::default());
        registrar.send(&tx);
        let mut says = vec![answer(registrar.says(name))];
        for confirmations in 1..=u32::from(DEEP) {
            registrar.chain.mine();
            assert_eq!(
                registrar.chain.proof(&tx.compute_txid()).unwrap().block_height.get(),
                registrar.chain.height() + 1 - confirmations
            );
            says.push(answer(registrar.says(name)));
        }
        says
    };
    let held = |end| format!("held by 1 until {end}");
    let mut says = follow(&mut registrar, &[entry(&[sale("alice", 1, END)])], "alice");
    equal("REQ-31", "counts-at-the-depth", says.pop(), Some(held(END)), "6 confirmations");
    let fact = "the append waits, then it has 1 to 5 confirmations";
    equal("REQ-31", "pending-one-block-earlier", says, vec!["pending".to_owned(); 6], fact);

    let renewal = [renewal(&registrar, "alice", 1, END + 20)];
    let says = follow(&mut registrar.clone(), &renewal, "alice");
    let expected = [vec![held(END); 6], vec![held(END + 20)]].concat();
    let fact = "the old end until 5 confirmations, the new end with 6";
    equal("REQ-31", "waiting-renewal-keeps-a-held-name", says, expected, fact);

    let mut ended = registrar.clone();
    let before = answer(ended.says_at(END + 1, "alice"));
    let says = [vec![before], follow(&mut ended, &renewal, "alice")].concat();
    let pending = vec!["pending".to_owned(); 6];
    let expected = [vec!["ended".to_owned()], pending, vec![held(END + 20)]].concat();
    let fact = "ended, pending until 5 confirmations, then held";
    equal("REQ-31", "waiting-renewal-of-an-ended-name-is-pending", says, expected, fact);

    let nothing = [sale("bob", 2, START), sale("Bob", 3, END)].map(|line| entry(&[line]));
    let says = follow(&mut registrar, &nothing, "bob");
    let fact = "a sale with a past end, waiting and with 1 to 6 confirmations";
    equal("REQ-31", "line-without-effect-stays-free", says, vec!["free".to_owned(); 7], fact);
}
