//! Random registrars write real transactions into their logs. In each state four sources give the same answers, and the
//! second reader, `model/audit_log_model.py`, gives them too.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::process::Command;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, ScriptBuf, Transaction};
use rgb_names::audit_log::{FirstCoin, Line};
use rgb_names_chain::at_newest_block;
use rgb_names_check::equal;
use rgb_names_e2e::readers::Answers;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_registrar::{paid, test_keys};
use rgb_names_e2e::{Readers, Stack, TestRegistrar};
use rgb_names_testkit::export::export;
use rgb_names_testkit::{Dice, Files, NETWORK, RULE_SET, entry, regtest_rules};
use rgb_names_verify::logs::Says;
use rgbstd::ContractId;
use serde_json::json;
use tempfile::TempDir;

const REGISTRARS: usize = 20;
const ROUNDS: u32 = 16;
const DEPTH: u8 = 2;
/// `test_keys` has keys for so many logs.
const KEYS: usize = 25;
const NAMES: [&str; 7] = ["alice", "bob", "carol", "dave", "erin", "frank", "zoe"];
/// Nobody sells the last name.
const SOLD: usize = NAMES.len() - 1;
const MODEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../model/audit_log_model.py");

/// How often each thing happened.
#[derive(Default)]
struct Counts(BTreeMap<&'static str, usize>);

impl Counts {
    fn add(&mut self, what: &'static str) {
        *self.0.entry(what).or_default() += 1;
    }
}

struct Player {
    registrar: TestRegistrar,
    /// The logs that wait for a link.
    next: Vec<ContractId>,
    /// A wrong payment has spent the last log coin.
    is_stuck: bool,
    /// The answers of the last read.
    last: Option<Answers>,
    /// The transactions in their order.
    txs: Vec<Transaction>,
}

struct Game {
    stack: Stack,
    readers: Readers,
    dice: Dice,
    tokens: Vec<FirstCoin>,
    counts: Counts,
    lines: BufWriter<File>,
    copies: usize,
    transactions: usize,
}

impl Game {
    fn height(&self) -> u32 {
        self.stack.height() as u32
    }

    /// A line that has an effect or not.
    fn line(&mut self, player: &Player) -> Line {
        let label = NAMES[self.dice.below(SOLD as u32) as usize];
        let end = self.height() + 5 + self.dice.below(80);
        match self.dice.below(10) {
            0..=5 => Line::Sale { label: label.into(), first: self.dice.pick(&self.tokens), end },
            6 | 7 => {
                let holder = player.last.as_ref().and_then(|answers| answers.names[label].holder);
                let token = holder.map_or_else(|| self.dice.bytes(), |holder| holder.token.to_byte_array());
                Line::Renewal { label: label.into(), token, end: end + 40 }
            }
            8 => Line::Key(self.dice.bytes()),
            _ => {
                let (term, grace) = (11 + self.dice.below(100), 4 + self.dice.below(23));
                Line::Settings { term, grace, terms: self.dice.bytes() }
            }
        }
    }

    fn entries(&mut self, player: &Player) -> Vec<Vec<u8>> {
        let mut entries = vec![];
        for _ in 0..1 + self.dice.below(3) {
            entries.push(entry(&[self.line(player)]));
            if self.dice.one_in(8) {
                self.counts.add("unknown entry");
                entries.push(vec![9; 4]);
            }
        }
        entries
    }

    /// The next operation of a registrar goes into the mempool of the first node.
    fn play(&mut self, player: &mut Player) {
        let (what, tx) = match self.dice.below(12) {
            _ if player.is_stuck && player.next.is_empty() => return,
            _ if player.is_stuck => {
                let next = player.next.remove(0);
                player.is_stuck = false;
                ("link behind a wrong payment", player.registrar.link(next, false, &[]))
            }
            0 if !player.next.is_empty() => {
                let (next, coin) = (player.next.remove(0), player.registrar.log_coin());
                ("link that keeps the last append", player.registrar.link(next, true, &[coin]))
            }
            1 if !player.next.is_empty() && !player.registrar.log().appends().is_empty() => {
                let (next, coin) = (player.next.remove(0), player.registrar.log_coin());
                ("link that drops the last append", player.registrar.link(next, false, &[coin]))
            }
            2 if !player.next.is_empty() => {
                player.is_stuck = true;
                ("wrong payment", player.registrar.pay(&ScriptBuf::from(vec![0x51]).to_p2wsh()))
            }
            3 => ("move", player.registrar.move_link()),
            _ => {
                let (entries, height) = (self.entries(player), self.height() - self.dice.below(4));
                ("append", player.registrar.append(&entries, height))
            }
        };
        self.stack.rpc("sendrawtransaction", json!([serialize_hex(&tx)]));
        self.counts.add(what);
        self.transactions += 1;
        player.txs.push(tx);
    }

    /// Both nodes and the Electrum server get what has no block. A node that goes back below a lock time has dropped the
    /// transaction.
    fn send(&self, players: &[Player]) {
        for tx in players.iter().flat_map(|player| &player.txs) {
            let found = self.stack.try_rpc("getrawtransaction", json!([tx.compute_txid(), 1]));
            if !found.is_ok_and(|found| found["confirmations"].as_u64().is_some_and(|count| count > 0)) {
                self.stack.send(tx);
            }
        }
    }

    /// Every source gives the same answers for the copy of a registrar. The copy and the answers go to the second
    /// reader.
    fn read(&mut self, name: &str, player: &mut Player) {
        player.registrar.prove(&self.stack);
        let (root, kept) = (player.registrar.root(), &player.registrar.files);
        let alone = self.dice.pick(&NAMES);
        let found = self.readers.all(root, kept.copy(), &NAMES, &[alone]);
        for answer in found.names.values() {
            self.counts.add(match answer.says {
                Says::Held(_) => "held",
                Says::Pending => "pending",
                Says::Free => "free",
                Says::Ended => "ended",
                Says::NotProven => "not proven",
                Says::Unknown => "unknown",
            });
        }
        player.last = Some(found);
        let logs = kept.copy().logs.keys().filter_map(|log| kept.file(*log).cloned()).collect();
        let others = kept.copy().others.clone();
        let files = Files { network: NETWORK, rule_set: RULE_SET, root, logs, others, depth: 0 };
        let line = at_newest_block(&self.stack.core(), now(), |chain| {
            Ok::<_, rgb_names_chain::SourceError>(export(name, &files, &NAMES, chain))
        });
        writeln!(self.lines, "{}", line.expect("the node answers")).expect("a line of the file");
        self.copies += 1;
    }

    fn read_all(&mut self, name: &str, players: &mut [Player]) {
        for (n, player) in players.iter_mut().enumerate() {
            self.read(&format!("registrar {n}, {name}"), player);
        }
    }

    fn round(&mut self, round: u32, players: &mut [Player]) {
        for player in players.iter_mut() {
            for _ in 0..self.dice.below(3) {
                self.play(player);
            }
        }
        if round.is_multiple_of(4) {
            self.send(players);
            self.read_all(&format!("round {round}, before the block"), players);
        }
        match round % 5 {
            // the transactions of the last blocks wait again, and then get blocks with other heights
            4 => {
                let height = self.stack.height() - u64::from(self.dice.below(3));
                self.stack.replace_blocks(height, &[]);
                self.stack.wait_same_tip();
                self.counts.add("reorganization");
                self.send(players);
                self.read_all(&format!("round {round}, without the last blocks"), players);
                self.stack.mine(1);
            }
            3 => self.stack.mine(8 + u64::from(self.dice.below(8))),
            _ => self.stack.mine(1),
        }
        self.stack.wait_same_tip();
        self.read_all(&format!("round {round}"), players);
    }
}

fn main() {
    let stack = Stack::from_env();
    let (seed, folder) = (Dice::seed(), TempDir::new().expect("a folder"));
    println!("RNS_SEED={seed}");
    let path = folder.path().join("copies");
    let script = ScriptBuf::from(vec![0x51]).to_p2wsh();
    let token = |random_number| {
        let (first_coin, _) = paid(&stack, &script, Amount::from_sat(1_000));
        FirstCoin { first_coin, time: 1_800_000_000, random_number }
    };
    let tokens = (0..12).map(token).collect();
    let mut dice = Dice(seed);
    let player = |n: usize| {
        let keys = |log: usize| test_keys(((n + log) % KEYS) as u8);
        let mut registrar = TestRegistrar::new(&stack, regtest_rules(DEPTH), keys(0));
        let mut before = registrar.root();
        let next = (1..=1 + dice.below(2) as usize).map(|log| {
            before = registrar.next_log_behind(before, &stack, keys(log));
            before
        });
        let next = next.collect();
        Player { registrar, next, is_stuck: false, last: None, txs: vec![] }
    };
    let mut players: Vec<_> = (0..REGISTRARS).map(player).collect();
    stack.wait_same_tip();
    let lines = BufWriter::new(File::create(&path).expect("a file"));
    let (readers, counts) = (Readers::new(&stack), Counts::default());
    let mut game = Game { stack, readers, dice, tokens, counts, lines, copies: 0, transactions: 0 };
    for round in 0..ROUNDS {
        game.round(round, &mut players);
    }
    game.lines.flush().expect("the file");
    println!("{:?}", game.counts.0);
    for what in ["append", "move", "wrong payment", "link behind a wrong payment", "reorganization"] {
        assert!(game.counts.0.contains_key(what), "no {what}");
    }
    for what in ["held", "pending", "free", "ended", "not proven"] {
        assert!(game.counts.0.get(what).is_some_and(|count| *count >= 20), "too few answers: {what}");
    }

    let second = Command::new("python3").args(["-I".as_ref(), Path::new(MODEL), "--compare".as_ref(), &path]).output();
    let second = second.expect("the second reader runs");
    let text = String::from_utf8_lossy(&second.stdout);
    print!("{text}{}", String::from_utf8_lossy(&second.stderr));
    let result = text.lines().find(|line| line.contains(" with a difference")).unwrap_or_default();
    let fact = format!(
        "seed {seed}, {REGISTRARS} registrars, {} transactions, {} copies up to height {}: {result}",
        game.transactions,
        game.copies,
        game.height()
    );
    let expected = (true, format!("{} copies, 0 with a difference", game.copies));
    equal("REQ-46", "random-registrars-on-regtest", (second.status.success(), result.to_owned()), expected, fact);
}
