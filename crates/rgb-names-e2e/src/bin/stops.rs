//! Stops of the real program `rgb-names` during a purchase and a renewal on regtest: after each of its writes and calls,
//! and at random moments. In the end the wallet has one token and has paid once.
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bitcoin::Txid;
use rgb_lib::Assignment::Fungible;
use rgb_names::token::details;
use rgb_names_check::holds;
use rgb_names_e2e::test_service::world::{BITCOIN, Buyer, DEPTH, SATS, STOCK, UNITS, World};
use rgb_names_e2e::test_service::{ORDER, PAYMENT, PRICE, Word};
use rgb_names_e2e::{Proxy, Reply};
use rgb_names_testkit::{Dice, sale};
use rgb_names_verify::logs::Says;
use serde_json::Value;

/// The least number of kills at random moments.
const KILLS: usize = 20;
/// The milliseconds in which each step of an order ends for sure.
const LONGEST: u32 = 60_000;
/// The longest run of the program until it reaches a stop.
const LIMIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_micros(100);
const BROADCAST: &str = "blockchain.transaction.broadcast";
/// The database of rgb-lib and the files beside it begin with this name.
const DATABASE: &str = "rgb_lib_db";
/// The files of rgb-lib with a payment that began and with its transfer file.
const BEGUN: &str = "unsigned.psbt";
const TRANSFER: &str = "consignment_out.rgb";
/// The time of the first run of the program to a pipe. Each next run has twice the time.
const TO_THE_PIPE: Duration = Duration::from_millis(100);
/// The most runs of the program for one stop.
const TRIES: u32 = 10;

/// How far the file of an order is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Nothing,
    Order,
    Question,
    Offer,
    Payment,
    Answer,
    Append,
    End,
}

/// What the program has just done at a stop.
#[derive(Clone, Copy, Debug)]
enum Did {
    /// It wrote the order file.
    Order,
    /// It asked the registrar, who gives no answer.
    Ask(&'static str),
    /// It sent a transaction, and the server gives no answer.
    Send,
    /// It made the token.
    Token,
    /// rgb-lib wrote this file of the payment.
    RgbLib(&'static str),
    /// It wrote the transfer file of the payment.
    Transfer,
    /// rgb-lib holds the coins of the payment in bitcoin, and a pipe in the place of the new order file keeps the
    /// program there.
    Held,
    /// It wrote the bought name to its state.
    State,
}

/// The program is stopped when it has done this and the order file is at this stage.
type Stop = (Stage, Did);

const BEFORE_THE_ORDER: [Stop; 6] = [
    (Stage::Order, Did::Order),
    (Stage::Order, Did::Ask(PRICE)),
    (Stage::Order, Did::Send),
    (Stage::Order, Did::Token),
    (Stage::Question, Did::Order),
    (Stage::Question, Did::Ask(ORDER)),
];
const BEFORE_THE_PAYMENT: [Stop; 8] = [
    (Stage::Offer, Did::Order),
    (Stage::Offer, Did::Send),
    (Stage::Offer, Did::RgbLib(BEGUN)),
    (Stage::Offer, Did::RgbLib(TRANSFER)),
    (Stage::Offer, Did::Transfer),
    (Stage::Offer, Did::Held),
    (Stage::Payment, Did::Order),
    (Stage::Payment, Did::Ask(PAYMENT)),
];
const AFTER_THE_YES: [Stop; 6] = [
    (Stage::Answer, Did::Order),
    (Stage::Answer, Did::Send),
    (Stage::Answer, Did::Ask(PAYMENT)),
    (Stage::Append, Did::Order),
    (Stage::Append, Did::State),
    (Stage::End, Did::Order),
];

/// One order of a wallet.
struct Run<'a> {
    buyer: &'a Buyer,
    name: &'a str,
    currency: String,
    command: Vec<String>,
    file: PathBuf,
    /// The units of the wallet before the order.
    units: u64,
    end: u32,
}

/// The files below a folder.
fn files(folder: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten().map(|entry| entry.path());
    entries.flat_map(|path| if path.is_dir() { files(&path) } else { vec![path] }).collect()
}

fn has_text(file: &[u8], text: &str) -> bool {
    String::from_utf8_lossy(file).contains(text)
}

impl<'a> Run<'a> {
    fn new(w: &mut World, buyer: &'a Buyer, name: &'a str, currency: &str, renewal: bool) -> Self {
        let command = Buyer::order(if renewal { "renew" } else { "buy" }, name, currency, &[]);
        if renewal {
            let Says::Held(held) = w.names().says(name.as_bytes()) else { panic!("{name} has no holder") };
            w.service.change(|script| script.old_end = held.end);
        }
        w.next_offer(Word::Yes);
        let orders = files(&buyer.folder.join("orders"));
        let number = 1 + orders.iter().filter(|path| path.extension().is_some_and(|kind| kind == "json")).count();
        let file = buyer.folder.join("orders").join(format!("{number:04}-{name}.json"));
        let units = if currency == BITCOIN { 0 } else { buyer.units(&w.asset).0 };
        Run { buyer, name, currency: currency.to_owned(), command, file, units, end: 0 }
    }

    fn stage(&self) -> Stage {
        let Ok(file) = fs::read(&self.file) else { return Stage::Nothing };
        let order: Value = serde_json::from_slice(&file).expect("a whole file");
        let fields = [
            ("end", Stage::End),
            ("append", Stage::Append),
            ("answer", Stage::Answer),
            ("payment", Stage::Payment),
            ("offer", Stage::Offer),
            ("question", Stage::Question),
        ];
        let found = fields.into_iter().find(|(field, _)| !order[*field].is_null());
        found.map_or(Stage::Order, |(_, stage)| stage)
    }

    fn tokens(&self, w: &World) -> Vec<String> {
        self.buyer.rgb().tokens_with(&details(&w.root(), self.name)).expect("the tokens")
    }

    /// The payments in bitcoin whose coins rgb-lib holds.
    fn held(&self) -> Vec<Txid> {
        self.buyer.rgb().open_bitcoin().expect("the open payments")
    }

    /// True if the state of the wallet has the token of the name.
    fn has_name(&self) -> bool {
        let state = fs::read(self.buyer.folder.join("state.json")).expect("the state");
        let state: Value = serde_json::from_slice(&state).expect("a whole file");
        !state["names"][self.name]["token"].is_null()
    }

    /// Starts the order, or the program again if the order stands on the disk.
    fn start(&self) -> Child {
        if self.stage() == Stage::Nothing { self.buyer.start(&self.command) } else { self.buyer.start(&["advance"]) }
    }

    /// Kills the program at a stop. False if it did not stop there.
    fn stop(&self, w: &World, electrum: &Proxy, (stage, did): Stop) -> bool {
        let asked = |path: &str| w.service.asked(path).len();
        let before = if let Did::Ask(path) = did { asked(path) } else { 0 };
        let (folder, token) = (self.buyer.folder.join("rgb-lib"), details(&w.root(), self.name));
        let database = || {
            let is_part =
                |path: &PathBuf| path.file_name().is_some_and(|name| name.to_string_lossy().starts_with(DATABASE));
            files(&folder).into_iter().filter(is_part)
        };
        let new = self.file.with_extension("new");
        for run in 0..TRIES {
            match did {
                Did::Ask(path) => w.service.change(|script| script.held = Some(path)),
                Did::Send => electrum.change(|method, _, answer| match method {
                    BROADCAST => Reply::Silence,
                    _ => answer.into(),
                }),
                Did::Held => {
                    // a kill can leave the new file behind
                    fs::remove_file(&new).ok();
                    assert!(Command::new("mkfifo").arg(&new).status().expect("mkfifo starts").success());
                }
                _ => {}
            }
            let start = SystemTime::now();
            let is_new = |path: &PathBuf| {
                let changed = path.metadata().and_then(|file| file.modified());
                changed.is_ok_and(|changed| changed > start)
            };
            let is_done = || match did {
                Did::Order => true,
                Did::Ask(path) => asked(path) > before,
                Did::Send => electrum.calls().iter().any(|(method, _)| method == BROADCAST),
                Did::Token => database().any(|path| fs::read(path).is_ok_and(|file| has_text(&file, &token))),
                Did::RgbLib(name) => files(&folder).iter().any(|path| path.ends_with(name) && is_new(path)),
                Did::Held => start.elapsed().is_ok_and(|time| time > TO_THE_PIPE * 2_u32.pow(run)),
                Did::Transfer => self.file.with_extension("transfer").exists(),
                Did::State => self.has_name(),
            };
            let mut program = self.start();
            let end = Instant::now() + LIMIT;
            let is_there = loop {
                if self.stage() == stage && is_done() {
                    break true;
                }
                if self.stage() > stage || program.try_wait().expect("the program").is_some() {
                    break false;
                }
                assert!(Instant::now() < end, "{stage:?} {did:?}: time-out");
                thread::sleep(POLL);
            };
            program.kill().expect("the program is killed");
            program.wait().expect("the program ends");
            w.service.go_on();
            let is_right = || match did {
                Did::Token => self.tokens(w).len() == 1,
                Did::Held => self.held().len() == 1,
                _ => true,
            };
            let is_there = is_there && self.stage() == stage && is_right();
            match did {
                Did::Send => electrum.honest(),
                Did::Held => fs::remove_file(&new).expect("the pipe"),
                _ => {}
            }
            if is_there || self.stage() > stage {
                return is_there;
            }
        }
        false
    }

    /// The registrar writes the entry.
    fn enter(&mut self, w: &mut World) {
        self.end = w.service.offer().end;
        w.write(&[w.line()]);
        w.blocks(DEPTH.into());
    }

    /// The next append of the registrar is about another name.
    fn finish(&self, w: &mut World) {
        w.write(&[sale(&format!("after-{:x}", w.newest()), 6, w.newest() + 40)]);
        w.blocks(DEPTH.into());
    }

    /// True if the order is final, and the wallet has one token and the name, has paid once and holds no coins for a
    /// payment any more. Gives also what it measured. No other order of the wallet is open.
    fn check(&self, w: &World) -> (bool, String) {
        let tokens = self.tokens(w);
        let place = tokens.first().map(|token| self.buyer.rgb().token_output(token).expect("the outputs"));
        let is_here = place.flatten().is_some();
        let asked = w.service.asked(PAYMENT);
        let payments: BTreeSet<_> = asked.iter().map(|asked| asked.transaction().compute_txid()).collect();
        let (paid, price) = if self.currency == BITCOIN {
            (w.received(&w.service.offer()), SATS)
        } else {
            (self.units - self.buyer.units(&w.asset).0, UNITS)
        };
        let names = self.buyer.ok(&["names"]);
        let line = names.lines().find(|line| line.starts_with(&format!("{}: until height {}", self.name, self.end)));
        let held = self.held().len();
        let is_good =
            tokens.len() == 1 && is_here && payments.len() == 1 && paid == price && held == 0 && line.is_some();
        let kind = if self.currency == BITCOIN { "sat" } else { "units" };
        let line = line.unwrap_or("no name");
        let (tokens, payments) = (tokens.len(), payments.len());
        let fact = format!("{tokens} token, {payments} payment of {paid} {kind}, {held} with held coins, {line}");
        (is_good && self.stage() == Stage::End, fact)
    }
}

/// Stops an order at each of these places, one after the other, and gives those where the program did not stop. The
/// registrar writes to the log when the next place needs it.
fn stop_at(w: &mut World, electrum: &Proxy, run: &mut Run<'_>, stops: &[Stop]) -> Vec<Stop> {
    let mut missed = vec![];
    for stop in stops {
        match stop.0 {
            Stage::Append if run.end == 0 => run.enter(w),
            Stage::End => run.finish(w),
            _ => {}
        }
        if !run.stop(w, electrum, *stop) {
            missed.push(*stop);
        }
    }
    missed
}

/// The stops that this order has: only a payment in an asset has a transfer file, and a renewal has no token. A
/// wallet with an asset has an output for its token, and makes a new one for its payment.
fn stops_of(stops: &[Stop], currency: &str, is_renewal: bool) -> Vec<Stop> {
    let is_bitcoin = currency == BITCOIN;
    let has = |(stage, did): &Stop| match (stage, did) {
        (_, Did::RgbLib(_) | Did::Transfer) => !is_bitcoin,
        (_, Did::Held) => is_bitcoin,
        (_, Did::Token | Did::State) => !is_renewal,
        (Stage::Order, Did::Send) => !is_renewal && is_bitcoin,
        (Stage::Offer, Did::Send) => !is_renewal && !is_bitcoin,
        _ => true,
    };
    stops.iter().copied().filter(has).collect()
}

/// A purchase that stops at each place.
fn purchase(w: &mut World, electrum: &Proxy, buyer: &Buyer, name: &str, currency: &str) {
    let mut run = Run::new(w, buyer, name, currency, false);
    let groups = [
        ("stopped-before-the-order", &BEFORE_THE_ORDER[..]),
        ("stopped-before-the-payment", &BEFORE_THE_PAYMENT[..]),
        ("stopped-after-the-yes", &AFTER_THE_YES[..]),
    ];
    let mut done = vec![];
    for (case, stops) in groups {
        let stops = stops_of(stops, currency, false);
        done.push((case, stop_at(w, electrum, &mut run, &stops), stops));
    }
    buyer.advance();
    let (is_good, fact) = run.check(w);
    for (case, missed, stops) in done {
        let fact = format!("stops at {stops:?}, not stopped at {missed:?}: {fact}");
        holds("RUN-08", case, is_good && missed.is_empty(), fact);
    }
}

/// The wallet stops behind the yes, and a block has the payment before it runs again. So only the registrar has sent
/// it.
fn sent_by_the_registrar(w: &mut World, electrum: &Proxy, buyer: &Buyer, name: &str) {
    let mut run = Run::new(w, buyer, name, BITCOIN, false);
    let stop = (Stage::Answer, Did::Order);
    let missed = stop_at(w, electrum, &mut run, &[stop]);
    w.stack.send(&w.payment().transaction());
    run.enter(w);
    buyer.advance();
    run.finish(w);
    buyer.advance();
    let (is_good, fact) = run.check(w);
    let fact = format!("stop at {stop:?} until a block has the payment, not stopped at {missed:?}: {fact}");
    holds("RUN-08", "stopped-after-the-yes", is_good && missed.is_empty(), fact);
}

/// A renewal that stops at each place.
fn renewal(w: &mut World, electrum: &Proxy, buyer: &Buyer, name: &str, currency: &str) {
    let mut run = Run::new(w, buyer, name, currency, true);
    let stops = [&BEFORE_THE_ORDER[..], &BEFORE_THE_PAYMENT, &AFTER_THE_YES].concat();
    let stops = stops_of(&stops, currency, true);
    let missed = stop_at(w, electrum, &mut run, &stops);
    buyer.advance();
    let (is_good, fact) = run.check(w);
    let fact = format!("stops at {stops:?}, not stopped at {missed:?}: {fact}");
    holds("RUN-08", "stopped-during-a-renewal", is_good && missed.is_empty(), fact);
}

/// Kills the program at random moments until the order has its append, and lets the order end then. Gives how far the
/// order was at each kill. A kill counts if the program was running and the order stood on the disk.
fn kill(w: &mut World, run: &mut Run<'_>, dice: &mut Dice) -> Vec<Stage> {
    // in milliseconds; it is long enough for about one step of the order
    let (mut longest, mut stages) = (1_000, vec![]);
    while run.stage() < Stage::Append {
        let before = run.stage();
        let mut program = run.start();
        thread::sleep(Duration::from_millis(dice.below(longest).into()));
        let runs = program.try_wait().expect("the program").is_none();
        program.kill().expect("the program is killed");
        program.wait().expect("the program ends");
        let stage = run.stage();
        if runs && stage != Stage::Nothing {
            stages.push(stage);
        }
        longest = if stage == before { longest + longest / 3 } else { longest - longest / 3 };
        assert!(longest < LONGEST, "the order stays at {stage:?}");
        if stage >= Stage::Answer && run.end == 0 {
            run.enter(w);
        }
    }
    run.buyer.advance();
    run.finish(w);
    run.buyer.advance();
    stages
}

/// Purchases in both currencies and renewals of these names, with kills at random moments.
fn random_kills(w: &mut World, buyer: &Buyer, units: &str) {
    let seed = Dice::seed();
    println!("RNS_SEED={seed}");
    let (mut dice, mut facts, mut stages, mut is_good) = (Dice(seed), vec![], vec![], true);
    for round in 0.. {
        let name = format!("dora-{round}");
        if buyer.units(&w.asset).0 < UNITS {
            w.give(buyer, &w.asset.clone(), Fungible(STOCK));
        }
        let (first, second) = if round % 2 == 0 { (units, BITCOIN) } else { (BITCOIN, units) };
        for (currency, is_renewal) in [(first, false), (second, true)] {
            let mut run = Run::new(w, buyer, &name, currency, is_renewal);
            stages.extend(kill(w, &mut run, &mut dice));
            let (is_right, fact) = run.check(w);
            is_good &= is_right;
            facts.push(fact);
        }
        if stages.len() >= KILLS && round > 0 {
            break;
        }
    }
    let fact = format!("seed {seed}, {} kills at {stages:?}: {}", stages.len(), facts.join("; "));
    holds("RUN-08", "killed-at-random-moments", is_good, fact);
}

fn main() {
    let mut world = World::new();
    let electrum = Proxy::electrum(world.stack.port(), world.stack.electrs());
    world.servers.electrum = electrum.address();
    let w = &mut world;
    let [alice, bob, dora] = ["alice", "bob", "dora"].map(|name| w.buyer(name));
    w.blocks(1);
    let (asset, units) = (w.asset.clone(), w.units.clone());
    for buyer in [&alice, &dora] {
        w.give(buyer, &asset, Fungible(STOCK));
    }
    purchase(w, &electrum, &alice, "alice", &units);
    purchase(w, &electrum, &bob, "bob", BITCOIN);
    renewal(w, &electrum, &alice, "alice", &units);
    renewal(w, &electrum, &bob, "bob", BITCOIN);
    sent_by_the_registrar(w, &electrum, &bob, "beth");
    random_kills(w, &dora, &units);
}
