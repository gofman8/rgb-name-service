//! A log of ten thousand appends with one link and the recommended numbers. Each transaction has its block proof.
use std::collections::HashMap;
use std::time::Instant;

use amplify::ByteArray;
use rgb_names::audit_log::{Line, Log};
use rgb_names::token::token_genesis;
use rgb_names_check::equal;
use rgb_names_testkit::{Dice, NETWORK, RULE_SET, Registrar, Takes, entry, first_coin, recommended_rules, sale};
use rgb_names_verify::logs::{Known, Names, Says};
use rgbstd::Operation;

const APPENDS: u32 = 10_000;
/// The link stands behind so many appends.
const BEFORE_THE_LINK: u32 = 6_000;
const DEPTH: u8 = 3;
/// The numbers of the rules field behind the rule-set hash and in front of the offer key.
const NUMBERS: &str = "03013f9002040050cd000020050800c00f0000e0070000a0320000";
/// The first maximum term and the first grace period in these numbers.
const TERM: u32 = 262_800;
const GRACE: u32 = 4_032;
/// The blocks from one append to the next one, at most. The whole log takes about two terms.
const STEP: u32 = 110;
/// The names that are read alone.
const ALONE: usize = 60;

/// The token of a name, its end and its last grace block.
type Token = (u64, u32, u32);

/// What the generator knows about its names, because it chooses what each line does.
#[derive(Default)]
struct Sold {
    names: Vec<String>,
    tokens: HashMap<String, Token>,
    lines: HashMap<&'static str, usize>,
}

impl Sold {
    /// A name whose last grace block lies in front of `height`, or not. None: no luck in some tries.
    fn pick(&self, dice: &mut Dice, height: u32, is_over: bool) -> Option<String> {
        let mut tries = (0..20).filter(|_| !self.names.is_empty()).map(|_| dice.pick(&self.names));
        tries.find(|name| (self.tokens[name].2 < height) == is_over)
    }

    /// The next line, for an append with this height.
    fn line(&mut self, dice: &mut Dice, registrar: &Registrar, number: u64, height: u32) -> Line {
        let most = height + TERM;
        let (over, running) = (self.pick(dice, height, true), self.pick(dice, height, false));
        let (what, name, end, line) = match (dice.below(20), over, running) {
            (0..3, Some(name), _) => {
                let end = height + 1 + dice.below(TERM);
                ("sale of a name that was sold before", name.clone(), end, sale(&name, number, end))
            }
            (3..11, _, Some(name)) => {
                let (token, old, _) = self.tokens[&name];
                let end = old.max(height) + 1 + dice.below(most - old.max(height));
                let root = registrar.root().to_byte_array();
                let genesis = token_genesis(&root, NETWORK, &name, &first_coin(token)).unwrap();
                let id = genesis.contract_id().to_byte_array();
                ("renewal", name.clone(), end, Line::Renewal { label: name.into(), token: id, end })
            }
            (11, _, Some(name)) => {
                *self.lines.entry("sale of a name that is not free").or_default() += 1;
                return sale(&name, number, most);
            }
            (12, _, _) => {
                let name = format!("name-{number}");
                ("sale beyond the maximum term", name.clone(), most, sale(&name, number, most + 1 + dice.below(1_000)))
            }
            _ => {
                let (name, end) = (format!("name-{number}"), height + 1 + dice.below(TERM));
                ("sale", name.clone(), end, sale(&name, number, end))
            }
        };
        *self.lines.entry(what).or_default() += 1;
        let token = if what == "renewal" { self.tokens[&name].0 } else { number };
        if self.tokens.insert(name.clone(), (token, end, end + GRACE)).is_none() {
            self.names.push(name);
        }
        line
    }
}

#[test]
fn ten_thousand_appends_give_the_right_names() {
    let rules = recommended_rules(DEPTH);
    let numbers: String = rules.write()[32..59].iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(numbers, NUMBERS);
    let start = Instant::now();
    let (mut registrar, mut dice, mut sold) = (Registrar::new(rules, 900_000), Dice(48), Sold::default());
    // the chain checks no signature
    registrar.signs = false;
    for number in 0..APPENDS {
        if number == BEFORE_THE_LINK {
            registrar.link(Takes::Right);
        }
        let height = registrar.chain.height() + 1 + dice.below(STEP);
        let line = sold.line(&mut dice, &registrar, number.into(), height);
        registrar.append_at(height, &[entry(&[line])]);
    }
    let last = registrar.chain.height();
    registrar.chain.mine_to(last + u32::from(DEPTH) - 1);
    let (files, height) = (registrar.files(), registrar.chain.height());
    assert!(files.logs.iter().all(|log| log.bundles.iter().all(|witness| witness.spv_proof.is_some())));
    let written = start.elapsed();

    let start = Instant::now();
    let copy = files.copy();
    let checked = start.elapsed();
    let (start, known) = (Instant::now(), Known::default());
    let names = files.read_copy(&copy, None, &known, &registrar.chain).unwrap();
    let read = start.elapsed();
    let found = names.now.names.iter().map(|(name, held)| {
        assert_eq!(held.first, first_coin(held.first.random_number));
        let name = String::from_utf8(name.clone()).unwrap();
        (name, (held.first.random_number, held.end, held.last as u32))
    });
    let found: HashMap<String, Token> = found.collect();
    assert_eq!((names.all, names.deep, names.links), (APPENDS as usize, APPENDS as usize, 1));
    // the answer that follows from the token of the generator
    let expected = |name: &str| match sold.tokens.get(name) {
        Some((token, end, _)) if *end >= height => format!("token {token} until {end}"),
        Some((_, _, last)) if *last > height => "ended".into(),
        _ => "free".into(),
    };
    let word = |says: Says| match says {
        Says::Held(held) => format!("token {} until {}", held.first.random_number, held.end),
        other => other.to_string(),
    };
    let mut answers: HashMap<String, usize> = HashMap::new();
    for name in &sold.names {
        let answer = word(names.says(name.as_bytes()));
        assert_eq!(answer, expected(name), "{name}");
        *answers.entry(if answer.starts_with("token") { "held".into() } else { answer }).or_default() += 1;
    }
    let mut lines: Vec<_> = sold.lines.iter().map(|(what, count)| format!("{count} times {what}")).collect();
    lines.sort();
    let mut answers: Vec<_> = answers.iter().map(|(answer, count)| format!("{count} {answer}")).collect();
    answers.sort();
    assert_eq!((lines.len(), answers.len()), (5, 3), "{lines:?} {answers:?}");
    let fact = format!(
        "{} appends in {} blocks, {} link, {} names with the right token and end ({}); {}; written in {written:.1?}, \
         files checked in {checked:.1?}, names read in {read:.1?}",
        names.all,
        height - 900_000,
        names.links,
        found.len(),
        answers.join(", "),
        lines.join(", "),
    );
    equal("REQ-48", "ten-thousand-appends-with-a-link", found, sold.tokens.clone(), fact);

    let mut alone: Vec<String> = (0..ALONE).map(|_| dice.pick(&sold.names)).collect();
    alone.extend(["name-1".into(), "never-sold".into(), "Not-a-label".into()]);
    let start = Instant::now();
    let one = |name: &String| {
        let known = Known::default();
        files.read_copy(&copy, Some(name), &known, &registrar.chain).unwrap().says(name.as_bytes())
    };
    let found: Vec<_> = alone.iter().map(one).collect();
    let time = start.elapsed() / alone.len() as u32;
    let all: Vec<_> = alone.iter().map(|name| names.says(name.as_bytes())).collect();
    let held = found.iter().filter(|says| matches!(says, Says::Held(_))).count();
    let fact = format!("{} names, {held} of them held, each one read alone in {time:.1?}", alone.len());
    equal("REQ-48", "one-name-alone-equal", found, all, fact);

    // the last log without its last append, and then with it
    let mut short = files.logs[1].clone();
    let last = short.bundles.pop().expect("the last append");
    let mut log = Log::read(NETWORK, &RULE_SET, &short).unwrap();
    let start = Instant::now();
    log.add(&last).unwrap();
    let added = start.elapsed();
    let mut other = copy.clone();
    let whole = other.logs.insert(log.id(), log).expect("the log of the whole read");
    assert!(whole == other.logs[&whole.id()], "the log is not the same");
    let start = Instant::now();
    let again = files.read_copy(&other, None, &known, &registrar.chain).unwrap();
    let read = start.elapsed();
    let fact = format!(
        "append {} added in {added:.1?} to a log with {} appends, and all {} names read in {read:.1?}",
        again.all,
        whole.appends().len() - 1,
        again.now.names.len(),
    );
    let state = |names: &Names| (names.now.clone(), names.later.clone(), names.coin, names.all);
    equal("REQ-48", "one-more-append-equal", state(&again), state(&names), fact);
}
