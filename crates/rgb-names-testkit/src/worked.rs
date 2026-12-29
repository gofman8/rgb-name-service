//! The worked cases of the rules for names of a registrar: the logs of their table, and its results typed by hand.
use amplify::ByteArray;
use bitcoin::ScriptBuf;
use rgb_names::audit_log::Line;
use rgb_names::token::token_genesis;
use rgb_names_verify::logs::Says;
use rgbstd::Operation;
use serde_json::{Map, json};

use crate::chain::TestChain;
use crate::export::{Shared, Taken, hex, input, line};
use crate::files::Files;
use crate::registrar::{Form, Registrar, Takes};
use crate::{entry, first_coin, recommended_rules, sale};

const DEPTH: u8 = 6;
/// The name of the cases, and the numbers of its tokens A and B.
const NAME: &str = "alice";
const A: u64 = 1;
const B: u64 = 2;

/// What the table says about a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Held { token: u64, end: u32, last: u64 },
    Pending,
    Free,
    Ended,
    NotProven,
}
use Answer::{Ended, Free, NotProven, Pending};

const fn held(token: u64, end: u32, last: u64) -> Answer {
    Answer::Held { token, end, last }
}

/// Token A as its sale makes it.
const A_AS_SOLD: Answer = held(A, 1_062_560, 1_066_592);
/// Token A behind its renewal.
const A_RENEWED: Answer = held(A, 1_115_120, 1_119_152);

/// One copy at one height, with the results of the table.
pub struct Case {
    /// The case of the list of checks, what is special about the copy, and the height.
    pub name: String,
    pub files: Files,
    pub chain: TestChain,
    pub names: Vec<(&'static str, Answer)>,
    /// The number of links that count.
    pub links: usize,
}

impl Case {
    /// The answers of the Rust reader in the form of the typed ones.
    pub fn read(&self) -> (Vec<(&'static str, Answer)>, usize) {
        let names = self.files.read(None, &self.chain).expect("the files hold the root");
        let answer = |name: &str| match names.says(name.as_bytes()) {
            Says::Held(found) => {
                assert_eq!(found.first, first_coin(found.first.random_number));
                held(found.first.random_number, found.end, found.last)
            }
            Says::Pending => Pending,
            Says::Free => Free,
            Says::Ended => Ended,
            Says::NotProven => NotProven,
            Says::Unknown => panic!("the made-up chain has a newest block that counts"),
        };
        (self.names.iter().map(|(name, _)| (*name, answer(name))).collect(), names.links)
    }

    fn json(&self) -> String {
        let answer = |name: &str, answer: Answer| match answer {
            Answer::Held { token, end, last } => {
                let token = token_genesis(&self.files.root.to_byte_array(), crate::NETWORK, name, &first_coin(token));
                let token = token.expect("a good label").contract_id();
                json!({ "token": hex(&token.to_byte_array()), "end": end, "last": last })
            }
            Pending => json!("pending"),
            Free => json!("free"),
            Ended => json!("ended"),
            NotProven => json!("not proven"),
        };
        let names: Map<_, _> =
            self.names.iter().map(|(name, typed)| (name.to_string(), answer(name, *typed))).collect();
        let mut shared = Shared::default();
        let taken = Taken::new(&self.files, &mut shared);
        let copy = input(&self.files, &taken, &mut shared, &self.chain);
        line(&self.name, copy, json!({ "names": names, "links": self.links }))
    }
}

/// The text of `spec/registrar-v1/worked-cases.json`.
pub fn file() -> String {
    let lines: Vec<_> = cases().iter().map(Case::json).collect();
    format!("{{\"cases\": [\n{}\n]}}\n", lines.join(",\n"))
}

/// The copies of one case of the table.
struct Row {
    case: &'static str,
    registrar: Registrar,
    copies: Vec<Case>,
}

impl Row {
    /// A registrar that sold the name to token A at 1,010,000 until 1,062,560.
    fn new(case: &'static str) -> Self {
        Self::with_sale_until(case, 1_062_560)
    }

    fn with_sale_until(case: &'static str, end: u32) -> Self {
        let mut registrar = Registrar::new(recommended_rules(DEPTH), 1_000_000);
        registrar.append_at(1_010_000, &[sells(NAME, A, end)]);
        Row { case, registrar, copies: vec![] }
    }

    /// The names of these files at this height, which the chain has reached or will reach with empty blocks.
    fn read(&mut self, special: &str, files: &Files, height: u32, names: &[(&'static str, Answer)]) {
        let mut chain = self.registrar.chain.clone();
        chain.mine_to(height);
        let name = format!("{} {special} {height}", self.case).replace("  ", " ");
        let links = self.registrar.logs.len() - 1;
        self.copies.push(Case { name, files: files.clone(), chain, names: names.to_vec(), links });
    }

    /// The answer for the name with everything that there is.
    fn at(&mut self, height: u32, answer: Answer) {
        self.all_at(height, &[(NAME, answer)]);
    }

    fn all_at(&mut self, height: u32, names: &[(&'static str, Answer)]) {
        let files = self.registrar.files();
        self.read("", &files, height, names);
    }

    fn renew_at(&mut self, height: u32) {
        let renewal = renews(&self.registrar, A, 1_115_120);
        self.registrar.append_at(height, &[renewal]);
    }

    /// Another transaction than an append spends the last log coin.
    fn pay_at(&mut self, height: u32) {
        let coin = self.registrar.log().log_coin;
        let tx = self.registrar.pay(&[coin], &ScriptBuf::new());
        self.registrar.chain.mine_to(height - 1);
        self.registrar.mine(&tx);
    }

    fn link_at(&mut self, height: u32, takes: Takes) {
        self.registrar.chain.mine_to(height - 1);
        self.registrar.link(takes);
    }
}

fn sells(name: &str, token: u64, end: u32) -> Vec<u8> {
    entry(&[sale(name, token, end)])
}

/// The entry that renews the name with this token.
fn renews(registrar: &Registrar, token: u64, end: u32) -> Vec<u8> {
    let genesis = token_genesis(&registrar.root().to_byte_array(), crate::NETWORK, NAME, &first_coin(token));
    let token = genesis.expect("a good label").contract_id().to_byte_array();
    entry(&[Line::Renewal { label: NAME.into(), token, end }])
}

fn renewal_in_time() -> Row {
    let mut row = Row::new("renewal-in-time");
    row.at(1_010_000, Pending);
    row.at(1_010_004, Pending);
    row.at(1_010_005, A_AS_SOLD);
    row.at(1_062_499, A_AS_SOLD);
    row.renew_at(1_062_500);
    row.at(1_062_500, A_AS_SOLD);
    row.at(1_062_504, A_AS_SOLD);
    row.at(1_062_505, A_RENEWED);
    row.at(1_062_560, A_RENEWED);
    row.at(1_062_561, A_RENEWED);
    row.at(1_115_120, A_RENEWED);
    row.at(1_115_121, Ended);
    row
}

fn renewal_in_grace() -> Row {
    let mut row = Row::new("renewal-in-grace");
    row.at(1_062_560, A_AS_SOLD);
    row.at(1_062_561, Ended);
    row.at(1_064_999, Ended);
    row.renew_at(1_065_000);
    row.at(1_065_000, Pending);
    row.at(1_065_004, Pending);
    row.at(1_065_005, A_RENEWED);
    row.at(1_115_120, A_RENEWED);
    row.at(1_115_121, Ended);
    row
}

fn sold_after_grace() -> Row {
    let mut row = Row::new("sold-after-grace");
    row.at(1_066_591, Ended);
    row.at(1_066_592, Free);
    row.registrar.append_at(1_066_593, &[sells(NAME, B, 1_119_153)]);
    row.at(1_066_593, Pending);
    row.at(1_066_597, Pending);
    row.at(1_066_598, held(B, 1_119_153, 1_123_185));
    row.at(1_119_153, held(B, 1_119_153, 1_123_185));
    row.at(1_119_154, Ended);
    row
}

fn sold_one_block_earlier() -> Row {
    let mut row = Row::new("sold-one-block-earlier");
    row.at(1_066_591, Ended);
    row.registrar.append_at(1_066_592, &[sells(NAME, B, 1_119_153)]);
    row.at(1_066_592, Free);
    row.at(1_066_597, Free);
    row.at(1_119_153, Free);
    row
}

fn sold_twice() -> Row {
    let mut row = Row::new("sold-twice");
    row.registrar.append_at(1_030_000, &[sells(NAME, B, 1_082_560)]);
    row.at(1_030_000, A_AS_SOLD);
    row.at(1_030_005, A_AS_SOLD);
    row.at(1_062_560, A_AS_SOLD);
    row.at(1_062_561, Ended);
    row.at(1_066_592, Free);
    row.renew_at(1_062_500);
    row.at(1_062_505, A_RENEWED);
    row.at(1_082_560, A_RENEWED);
    row.at(1_115_120, A_RENEWED);
    row
}

fn end_too_far() -> Row {
    let mut row = Row::with_sale_until("end-too-far", 1_272_801);
    row.at(1_010_005, held(A, 1_272_800, 1_276_832));
    row.at(1_272_800, held(A, 1_272_800, 1_276_832));
    row.at(1_272_801, Ended);
    row
}

fn wrong_payment() -> Row {
    let mut row = Row::new("wrong-payment");
    let before = row.registrar.clone();
    row.registrar.append_at(1_015_000, &[sells("bob", 3, 1_067_560)]);
    row.pay_at(1_020_000);
    let behind = row.registrar.files();
    let both = |alice| [(NAME, alice), ("bob", NotProven)];
    row.read("append-behind-the-sale", &behind, 1_020_000, &both(A_AS_SOLD));
    row.read("append-behind-the-sale", &behind, 1_062_560, &both(A_AS_SOLD));
    row.read("append-behind-the-sale", &behind, 1_062_561, &both(NotProven));
    row.registrar = before;
    let newest = "sale-in-the-newest-append";
    let files = row.registrar.files();
    row.read(newest, &files, 1_019_999, &[(NAME, A_AS_SOLD)]);
    row.pay_at(1_020_000);
    // the reader needs no payment to see that the log coin is spent
    row.read("copy-without-the-payment", &files, 1_020_000, &[(NAME, NotProven)]);
    let files = row.registrar.files();
    row.read(newest, &files, 1_020_000, &[(NAME, NotProven)]);
    row.read(newest, &files, 1_020_999, &[(NAME, NotProven)]);
    row.link_at(1_021_000, Takes::Nothing);
    let files = row.registrar.files();
    row.read("behind-the-link", &files, 1_021_000, &[(NAME, A_AS_SOLD)]);
    row
}

fn repair_by_a_link() -> Row {
    let mut row = Row::new("repair-by-a-link");
    row.pay_at(1_020_000);
    row.link_at(1_021_000, Takes::Nothing);
    row.at(1_021_000, A_AS_SOLD);
    row.at(1_062_499, A_AS_SOLD);
    row.renew_at(1_062_500);
    row.at(1_062_504, A_AS_SOLD);
    row.at(1_062_505, A_RENEWED);
    row.at(1_115_120, A_RENEWED);
    row
}

fn unreadable_append_dropped() -> Row {
    let mut row = Row::new("unreadable-append-dropped");
    let bob = |answer| [(NAME, A_AS_SOLD), ("bob", answer)];
    row.registrar.chain.mine_to(1_019_999);
    let tx = row.registrar.write(&[sells("bob", 3, 1_072_560)], &Form::default());
    row.registrar.mine(&tx);
    row.registrar.lose();
    let without = row.registrar.files();
    row.read("nobody-shows-it", &without, 1_020_000, &[(NAME, NotProven), ("bob", NotProven)]);
    row.registrar.others.push(tx);
    row.all_at(1_020_000, &bob(NotProven));
    row.all_at(1_020_099, &bob(NotProven));
    row.link_at(1_020_100, Takes::Coin);
    row.all_at(1_020_100, &bob(Free));
    row.all_at(1_062_560, &bob(Free));
    row.renew_at(1_062_500);
    row.all_at(1_062_505, &[(NAME, A_RENEWED), ("bob", Free)]);
    row
}

fn link_cannot_drop_two() -> Row {
    let mut row = Row::new("link-cannot-drop-two");
    row.registrar.append_at(1_020_000, &[sells("bob", 3, 1_072_560)]);
    let first = row.registrar.log().log_coin;
    row.registrar.append_at(1_020_150, &[sells("carol", 4, 1_072_710)]);
    let answers = [(NAME, A_AS_SOLD), ("bob", held(3, 1_072_560, 1_076_592)), ("carol", held(4, 1_072_710, 1_076_742))];
    let good = row.registrar.files();
    let mut other = row.registrar.clone();
    let next = other.new_log(&recommended_rules(DEPTH));
    let form = Form { inputs: vec![first], ..Form::default() };
    let tx = other.write_link(next, Takes::Nothing, &form);
    assert!(other.refusal(&tx).is_some(), "the second append has spent the output");
    for (special, files) in [("without-the-link", good), ("", other.files())] {
        row.read(special, &files, 1_020_155, &answers);
        row.read(special, &files, 1_062_560, &answers);
        row.read(special, &files, 1_062_561, &[(NAME, Ended), answers[1], answers[2]]);
    }
    row
}

fn shorter_grace_period() -> Row {
    let mut row = Row::new("shorter-grace-period");
    let settings = entry(&[Line::Settings { term: 262_800, grace: 2_500, terms: [9; 32] }]);
    row.registrar.append_at(1_020_000, &[settings, sells("bob", 3, 1_062_560)]);
    // a name that is sold behind the settings line has the shorter period
    let bob = held(3, 1_062_560, 1_065_060);
    row.all_at(1_020_005, &[(NAME, A_AS_SOLD), ("bob", bob)]);
    row.all_at(1_062_560, &[(NAME, A_AS_SOLD), ("bob", bob)]);
    row.all_at(1_065_059, &[(NAME, Ended), ("bob", Ended)]);
    row.all_at(1_065_060, &[(NAME, Ended), ("bob", Free)]);
    row.all_at(1_066_591, &[(NAME, Ended), ("bob", Free)]);
    row.all_at(1_066_592, &[(NAME, Free), ("bob", Free)]);
    row
}

fn old_copy() -> Row {
    let mut row = Row::new("old-copy");
    let sale_alone = row.registrar.files();
    let last = "sale-in-the-last-append";
    row.read(last, &sale_alone, 1_029_999, &[(NAME, A_AS_SOLD)]);
    row.registrar.append_at(1_030_000, &[sells("bob", 3, 1_082_560)]);
    row.read(last, &sale_alone, 1_030_000, &[(NAME, NotProven)]);
    row.read(last, &sale_alone, 1_062_560, &[(NAME, NotProven)]);
    let old = row.registrar.files();
    row.renew_at(1_062_500);
    let without = "without-the-renewal";
    row.read(without, &old, 1_062_505, &[(NAME, A_AS_SOLD)]);
    row.read(without, &old, 1_062_560, &[(NAME, A_AS_SOLD)]);
    row.read(without, &old, 1_062_561, &[(NAME, NotProven)]);
    let whole = row.registrar.files();
    row.read("with-the-renewal", &whole, 1_062_561, &[(NAME, A_RENEWED)]);
    row
}

/// Every copy of the twelve cases, in the order of the table.
pub fn cases() -> Vec<Case> {
    let rows = [
        renewal_in_time(),
        renewal_in_grace(),
        sold_after_grace(),
        sold_one_block_earlier(),
        sold_twice(),
        end_too_far(),
        wrong_payment(),
        repair_by_a_link(),
        unreadable_append_dropped(),
        link_cannot_drop_two(),
        shorter_grace_period(),
        old_copy(),
    ];
    rows.into_iter().flat_map(|row| row.copies).collect()
}
