//! The thread of a nameserver, with a nameserver in the memory of the test.
use std::sync::MutexGuard;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, TxMerkleNode};
use rgb_names_check::{equal, holds};
use rgb_names_testkit::{Dice, Form, Registrar, Takes, entry, regtest_rules, sale};
use rgbstd::{OpId, Operation};

use super::*;

/// What another thread does comes within this time.
const SOON: Duration = Duration::from_secs(20);
/// The rounds of the random test.
const ROUNDS: usize = 300;

struct Stored {
    tx: Txid,
    id: OpId,
    witness: WitnessBundle,
}

struct State {
    root: ContractId,
    /// The log that each link names.
    links: HashMap<Txid, ContractId>,
    /// The operations that it has. Each one stands at any place behind those that it needs.
    logs: HashMap<ContractId, Vec<Stored>>,
    /// The versions that have lost their place. One of them comes back only if it waits at the node.
    versions: HashSet<Txid>,
    waiting: Option<Txid>,
    dice: Dice,
    /// The most operations of one answer.
    most: usize,
    /// It gives so many answers and takes so many uploads until the test allows it more.
    answers: usize,
    uploads: usize,
    refused: Option<Txid>,
    /// The only block proof that it takes.
    proof: Option<SpvProof>,
    /// The time for each answer.
    delay: Duration,
    questions: usize,
    /// The operations of the uploads that it read.
    sent: Vec<Txid>,
}

/// A nameserver that takes an operation by the rights that this one spends, as a real one does.
#[derive(Clone)]
struct Fake(Arc<Mutex<State>>);

fn says(status: u16) -> Reason {
    Reason::Http(HttpError::Status { status, word: None, wait: None })
}

impl Fake {
    fn new(files: &LogFiles, seed: u64) -> Self {
        let link = |log: &Log| log.link().map(|link| (log.txs()[link.at].id(), link.next_log));
        let logs = files.chain().into_iter().filter_map(|log| files.log(log));
        Fake(Arc::new(Mutex::new(State {
            root: files.root(),
            links: logs.filter_map(link).collect(),
            logs: HashMap::new(),
            versions: HashSet::new(),
            waiting: None,
            dice: Dice(seed),
            most: MAX_PART,
            answers: usize::MAX,
            uploads: usize::MAX,
            refused: None,
            proof: None,
            delay: Duration::ZERO,
            questions: 0,
            sent: vec![],
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("no panic")
    }

    fn answer(&self, time: Duration) -> Result<MutexGuard<'_, State>, Reason> {
        let delay = self.state().delay;
        thread::sleep(delay.min(time));
        let mut state = self.state();
        state.answers = state.answers.checked_sub(1).filter(|_| delay <= time).ok_or(HttpError::TimeLimit)?;
        Ok(state)
    }

    /// Gives it these operations one after the other, as far as it takes them.
    fn get(&self, files: &LogFiles, is_wanted: impl Fn(&Txid) -> bool) {
        for log in files.chain() {
            let file = files.file(log).unwrap();
            for witness in file.bundles.iter().filter(|witness| is_wanted(&witness.witness_id())) {
                let _ = self.add(log, &assemble(&file.genesis, vec![witness.clone()]).unwrap(), PATIENCE);
            }
        }
    }

    /// The operations that it has, in the order of these logs.
    fn has(&self, files: &LogFiles) -> Vec<Txid> {
        let state = self.state();
        let has: HashSet<_> = state.logs.values().flatten().map(|own| own.tx).collect();
        txs(files).into_iter().filter(|tx| has.contains(tx)).collect()
    }
}

impl Door for Fake {
    fn most(&self) -> usize {
        self.state().most
    }

    fn behind(&self, log: ContractId, tx: Option<Txid>, time: Duration) -> Result<Option<Vec<WitnessBundle>>, Reason> {
        let mut state = self.answer(time)?;
        state.questions += 1;
        let Some(all) = state.logs.get(&log) else { return Ok(None) };
        let at = tx.map_or(Some(0), |tx| all.iter().position(|own| own.tx == tx).map(|at| at + 1));
        Ok(at.map(|at| all.iter().skip(at).take(state.most).map(|own| own.witness.clone()).collect()))
    }

    fn add(&self, log: ContractId, part: &Transfer, time: Duration) -> Result<usize, Reason> {
        let mut state = self.answer(time)?;
        state.uploads = state.uploads.checked_sub(1).ok_or(says(429))?;
        let State { root, links, logs, versions, waiting, dice, refused, proof, sent, .. } = &mut *state;
        let is_named =
            |(tx, next): (&Txid, &ContractId)| *next == log && logs.values().flatten().any(|has| has.tx == *tx);
        if log != *root && !links.iter().any(is_named) {
            return Err(says(NOT_FOUND));
        }
        let own = logs.entry(log).or_default();
        let mut taken = 0;
        for witness in &part.bundles {
            let tx = witness.witness_id();
            sent.push(tx);
            if own.iter().any(|has| has.tx == tx) {
                continue;
            }
            if *refused == Some(tx) || proof.is_some() && witness.spv_proof != *proof {
                return Err(says(CONFLICT));
            }
            let operation = &witness.bundle.known_transitions[0].transition;
            let new = Stored { tx, id: operation.id(), witness: witness.clone() };
            if let Some(other) = own.iter_mut().find(|has| has.id == new.id) {
                if witness.spv_proof.is_some() || *waiting == Some(tx) || !versions.contains(&tx) {
                    versions.insert(other.tx);
                    *other = new;
                    taken += 1;
                }
                continue;
            }
            let spends = |front: Txid| witness.tx.input.iter().any(|input| input.previous_output.txid == front);
            let place = |need: OpId| match need == OpId::from(*log) {
                true => Some(0),
                false => own.iter().position(|has| has.id == need && spends(has.tx)).map(|at| at + 1),
            };
            let places: Option<Vec<_>> = operation.inputs.into_iter().map(|input| place(input.op)).collect();
            let least = places.ok_or(says(CONFLICT))?.into_iter().max().expect("a right that it spends");
            own.insert(least + dice.below((own.len() - least + 1) as u32) as usize, new);
            taken += 1;
        }
        Ok(taken)
    }
}

/// All operations of these logs.
fn txs(files: &LogFiles) -> Vec<Txid> {
    let logs = files.chain().into_iter().filter_map(|log| files.log(log));
    logs.flat_map(|log| log.txs().iter().map(Tx::id)).collect()
}

fn line() -> [Vec<u8>; 1] {
    [entry(&[sale("name", 1, 2_000)])]
}

fn append(registrar: &mut Registrar) {
    registrar.append(&line());
}

fn put_off(registrar: &mut Registrar) {
    let tx = registrar.write_move(None, &Form::default());
    registrar.mine(&tx);
}

fn registrar() -> Registrar {
    let mut registrar = Registrar::new(regtest_rules(2), 1_000);
    // nobody looks at the signatures here
    registrar.signs = false;
    registrar
}

/// One log with so many operations. Every tenth one moves the link right.
fn long_log(length: usize) -> LogFiles {
    let mut registrar = registrar();
    for n in 1..=length {
        if n % 10 == 0 { put_off(&mut registrar) } else { append(&mut registrar) }
    }
    registrar.log_files()
}

/// Up to three logs with appends, moves of the link right, and links that take the append right or leave it.
fn some_logs(dice: &mut Dice) -> LogFiles {
    let mut registrar = registrar();
    for n in 0..=dice.below(3) {
        if n > 0 {
            registrar.link(dice.pick(&[Takes::Right, Takes::Nothing]));
        }
        for _ in 0..dice.below(12) {
            if dice.one_in(4) { put_off(&mut registrar) } else { append(&mut registrar) }
        }
    }
    registrar.log_files()
}

/// The state of a thread that does not run, and who gives it work.
fn at_rest(fake: &Fake) -> (Nameserver, Sender<Work>) {
    let (work, next) = channel();
    (Nameserver::new(address(), Box::new(fake.clone()), next, Slot::default()), work)
}

fn address() -> Address {
    "http://127.0.0.1:1".parse().unwrap()
}

/// The nameservers of the registrar: only this one.
fn only(fake: &Fake, again: Duration) -> Nameservers {
    let workers = vec![Worker::start(address(), fake.clone())];
    Nameservers { workers, kept: vec![], asked: Instant::now(), again }
}

fn wait(what: &str, mut is_there: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_there() {
        assert!(start.elapsed() < SOON, "{what} does not come");
        thread::sleep(Duration::from_millis(5));
    }
}

/// A nameserver that has the first ones of the appends and the first ones of the moves of some logs. It takes one upload
/// at each try, and it can refuse one operation for a while. Gives the number of operations that it lacked and of
/// questions, and if there was a refusal. An error says what is wrong.
fn complete(dice: &mut Dice) -> Result<(usize, usize, bool), String> {
    let files = Arc::new(some_logs(dice));
    let (all, fake) = (txs(&files), Fake::new(&files, dice.wide()));
    let mut first = HashSet::new();
    for log in files.chain() {
        let bundles = &files.file(log).unwrap().bundles;
        let (appends, others): (Vec<_>, Vec<_>) = bundles.iter().partition(|witness| has_append(witness));
        for line in [appends, others] {
            let count = dice.below(line.len() as u32 + 1) as usize;
            first.extend(line.iter().take(count).map(|witness| witness.witness_id()));
        }
    }
    fake.get(&files, |tx| first.contains(tx));
    let had = fake.has(&files);
    fake.state().most = 1 + dice.below(8) as usize;
    let (mut nameserver, _work) = at_rest(&fake);
    let refused = all.get(dice.below(2 * all.len() as u32 + 1) as usize).filter(|tx| !had.contains(tx));
    if let Some(refused) = refused {
        let other = Fake::new(&files, 1);
        other.get(&files, |tx| tx != refused);
        let possible: HashSet<_> = [other.has(&files), had.clone()].concat().into_iter().collect();
        fake.state().refused = Some(*refused);
        nameserver.wanted = Some(files.clone());
        nameserver.catch_up();
        let found = fake.has(&files).len();
        if nameserver.wanted.is_none() || found != possible.len() {
            return Err(format!("one refused, and it has {found} of {} that do not need this one", possible.len()));
        }
        fake.state().refused = None;
    }
    let before = fake.has(&files).len();
    fake.state().sent.clear();
    nameserver.wanted = Some(files.clone());
    // at most three logs with two lines
    for _ in 0..6 {
        fake.state().uploads = 1;
        nameserver.catch_up();
    }
    let (found, sent) = (fake.has(&files), fake.state().sent.len());
    if found != all || sent != all.len() - before || nameserver.wanted.is_some() {
        return Err(format!("it had {before} operations of {}, got {sent} and has {}", all.len(), found.len()));
    }
    let questions = fake.state().questions;
    Ok((all.len() - had.len(), questions, refused.is_some()))
}

/// A refused operation holds up what needs it, and nothing else.
#[test]
fn a_nameserver_with_any_part_of_the_logs_gets_the_rest() {
    let seed = Dice::seed();
    println!("RNS_SEED={seed}");
    let mut dice = Dice(seed);
    let rounds: Result<Vec<_>, _> = (0..ROUNDS).map(|_| complete(&mut dice)).collect();
    let fact = rounds.as_ref().map_or_else(String::clone, |rounds| {
        let sum = |number: fn(&(usize, usize, bool)) -> usize| rounds.iter().map(number).sum::<usize>();
        let (lacked, questions, refusals) = (sum(|round| round.0), sum(|round| round.1), sum(|round| round.2.into()));
        format!("{ROUNDS} logs, {refusals} refusals: {lacked} operations, each one sent once, {questions} questions")
    });
    holds("REQ-69", "any-part-of-the-logs-completed", rounds.is_ok(), fact);
}

/// Each try ends with the limit of the nameserver, and the next one goes on there.
#[test]
fn a_long_log_comes_in_few_uploads() {
    let files = Arc::new(long_log(1_500));
    let fake = Fake::new(&files, 1);
    let (mut nameserver, _work) = at_rest(&fake);
    nameserver.wanted = Some(files.clone());
    let mut steps = vec![];
    while nameserver.wanted.is_some() && steps.len() < 10 {
        fake.state().uploads = 3;
        nameserver.catch_up();
        steps.push(fake.has(&files).len());
    }
    let state = fake.state();
    let (sent, questions) = (state.sent.len(), state.questions);
    let fact = format!("3 uploads at each try: {steps:?} operations, {sent} sent, {questions} questions");
    equal("REQ-69", "long-log-in-few-uploads", (steps, sent), (vec![300, 600, 900, 1_200, 1_450, 1_500], 1_500), fact);
}

/// The only nameserver is new, and each try has time for twelve answers.
#[test]
fn a_slow_nameserver_gets_further_with_each_try() {
    let files = long_log(1_501);
    let (fake, newest) = (Fake::new(&files, 1), (files.root(), *txs(&files).last().unwrap()));
    let (mut nameserver, _work) = at_rest(&fake);
    let (mut steps, mut answer) = (vec![0], Err(Reason::NoTime));
    while answer.is_err() && steps.len() < 10 {
        fake.state().answers = 12;
        nameserver.until = Some(Instant::now() + SOON);
        answer = nameserver.show(&files, newest);
        steps.push(fake.has(&files).len());
    }
    let is_good = answer.is_ok() && steps[..steps.len() - 1].is_sorted_by(|before, behind| before < behind);
    let fact = format!("12 answers at each try: {steps:?} of {} operations, and the end is {answer:?}", 1_501);
    holds("REQ-69", "slow-new-nameserver-gets-further", is_good, fact);
}

/// The registrar raises the fee of the newest append. The nameserver gets this version first, and then the network
/// refuses it for a while and keeps the old one. A link behind the old one ends this.
#[test]
fn an_old_version_does_not_come_back() {
    let mut registrar = registrar();
    append(&mut registrar);
    put_off(&mut registrar);
    let log = registrar.root();
    let write = |registrar: &mut Registrar| registrar.write(&line(), &Form::default());
    let tx = write(&mut registrar);
    let (old, mut new) = (registrar.log_files(), registrar.log_files());
    let mut witness = new.file(log).unwrap().bundles.last().unwrap().clone();
    witness.tx.output[1].value -= Amount::from_sat(100);
    new.cut(log, new.log(log).unwrap().txs().len() - 1);
    new.add(log, &witness).unwrap();
    let mut mined = registrar.clone();
    mined.mine(&tx);
    let mined = mined.log_files();
    let mut linked = registrar.clone();
    let next_log = linked.new_log(&regtest_rules(2));
    let link = linked.write_link(next_log, Takes::Right, &Form::default()).compute_txid();
    let linked = linked.log_files();
    let next = write(&mut registrar);
    let behind = registrar.log_files();

    let names =
        [(tx.compute_txid(), "old"), (witness.witness_id(), "new"), (next.compute_txid(), "next"), (link, "link")];
    // what a nameserver shows of them behind each step
    let shows = |steps: &[(&str, &LogFiles)]| {
        let fake = Fake::new(&linked, 1);
        fake.state().waiting = Some(names[0].0);
        let (mut nameserver, _work) = at_rest(&fake);
        let mut found = vec![];
        for (step, files) in steps {
            if *step == "give" {
                nameserver.until = Some(Instant::now() + SOON);
                let answer = nameserver.show(files, (log, names[1].0));
                found.extend(answer.err().map(|e| e.to_string()));
            } else {
                nameserver.until = None;
                nameserver.wanted = Some(Arc::new((*files).clone()));
                nameserver.catch_up();
            }
            let has: HashSet<_> = fake.state().logs.values().flatten().map(|own| own.tx).collect();
            let shown = names.iter().filter(|(tx, _)| has.contains(tx)).map(|(_, name)| *name);
            found.push(shown.collect::<Vec<_>>().join("+"));
        }
        found.join(" ")
    };
    let found = [
        shows(&[("keep", &old), ("give", &new), ("keep", &old), ("give", &new), ("keep", &mined)]),
        shows(&[("keep", &old), ("keep", &new)]),
        shows(&[("keep", &old), ("give", &new), ("keep", &behind)]),
        shows(&[("give", &new), ("keep", &linked)]),
    ];
    let fact = format!(
        "a nameserver shows {:?}, one that missed the version {:?}, with the next append {:?}, and with a link {:?}",
        found[0], found[1], found[2], found[3]
    );
    let expected = ["old new new new old", "old new", "old new old+next", "new old+link"].map(String::from);
    equal("REQ-85", "old-version-does-not-come-back", found, expected, fact);
}

/// Many appends stand behind a move of the link right, and an answer about the moves holds all of them.
#[test]
fn a_sale_asks_for_nothing_old() {
    const SALES: usize = 3;
    let mut registrar = registrar();
    put_off(&mut registrar);
    (0..200).for_each(|_| append(&mut registrar));
    let files = registrar.log_files();
    let fake = Fake::new(&files, 1);
    let mut nameservers = only(&fake, AGAIN);
    nameservers.keep(&files);
    wait("the log", || fake.has(&files) == txs(&files));
    let (before, sent) = (fake.state().questions, txs(&files).len());
    for _ in 0..SALES {
        append(&mut registrar);
        let files = registrar.log_files();
        nameservers.give(&files, (files.root(), *txs(&files).last().unwrap())).unwrap();
        nameservers.keep(&files);
    }
    nameservers.close();
    let state = fake.state();
    let found = (state.questions - before, state.sent.len() - sent);
    let fact = format!("{SALES} sales: {} questions about the older operations, {} operations sent", found.0, found.1);
    equal("REQ-69", "sale-asks-for-nothing-old", found, (0, SALES), fact);
}

/// A nameserver misses a move of the link right and takes the append behind it. The move comes at the next look.
#[test]
fn a_sale_hides_no_missed_move() {
    let mut registrar = registrar();
    append(&mut registrar);
    let before = Arc::new(registrar.log_files());
    put_off(&mut registrar);
    append(&mut registrar);
    let files = Arc::new(registrar.log_files());
    let fake = Fake::new(&files, 1);
    let (mut nameserver, _work) = at_rest(&fake);
    nameserver.wanted = Some(before);
    nameserver.catch_up();
    let answer = nameserver.show(&files, (files.root(), *txs(&files).last().unwrap()));
    let behind_the_sale = fake.has(&files).len();
    nameserver.wanted = Some(files.clone());
    nameserver.catch_up();
    let found = (answer.is_ok(), behind_the_sale, fake.has(&files));
    let fact =
        format!("{answer:?}, {behind_the_sale} operations behind the sale and {} at the next look", found.2.len());
    equal("REQ-69", "sale-hides-no-missed-move", found, (true, 2, txs(&files)), fact);
}

/// Somebody waits for the newest operation while the thread of a slow nameserver brings many older ones. The answer comes
/// in time, and then the older work goes on.
#[test]
fn nobody_waits_for_the_older_operations() {
    const TIME: Duration = Duration::from_millis(300);
    const LATE: Duration = Duration::from_secs(1);
    let files = Arc::new(long_log(1_500));
    let (fake, newest) = (Fake::new(&files, 1), (files.root(), *txs(&files).last().unwrap()));
    fake.state().delay = Duration::from_millis(20);
    let nameservers = only(&fake, AGAIN);
    nameservers.workers[0].keep(files.clone(), false);
    wait("the first upload", || !fake.state().sent.is_empty());
    // the other uploads take longer than the time and the delay that is allowed behind it
    fake.state().delay = Duration::from_millis(200);
    let (done, answers) = channel();
    let until = Instant::now() + TIME;
    let show = Show { files: Arc::downgrade(&files), newest, until, done };
    nameservers.workers[0].work.send(Work::Show(show)).unwrap();
    let answer = answers.recv_timeout(SOON).unwrap().map_err(|missing| missing.reason);
    let late = until.elapsed();
    let is_there = fake.has(&files).contains(&newest.1);
    fake.state().delay = Duration::ZERO;
    nameservers.close();
    let is_in_time = answer.as_ref().is_err_and(Reason::is_silent) && !is_there && late < LATE;
    let fact = format!("{answer:?} {late:?} behind the end of {TIME:?}");
    holds("REQ-69", "answer-in-time-from-a-new-nameserver", is_in_time, fact);
    assert_eq!(fake.has(&files), txs(&files));
}

/// The registrar sells while a nameserver takes long for one answer.
#[test]
fn a_slow_nameserver_holds_no_old_logs() {
    let mut registrar = registrar();
    append(&mut registrar);
    let fake = Fake::new(&registrar.log_files(), 1);
    fake.state().delay = Duration::from_millis(400);
    let mut nameservers = only(&fake, AGAIN);
    let mut given = vec![];
    for _ in 0..8 {
        nameservers.keep(&registrar.log_files());
        given.extend(nameservers.workers[0].slot.lock().unwrap().as_ref().map(|keep| Arc::downgrade(&keep.files)));
        append(&mut registrar);
    }
    let alive = given.iter().filter(|files| files.strong_count() > 0).count();
    let files = registrar.log_files();
    nameservers.keep(&files);
    nameservers.close();
    assert_eq!(fake.has(&files), txs(&files));
    // the thread works with one and can have the next one, and the newest one waits in the slot
    let fact = format!("{} new versions of the logs during a slow answer, and {alive} in memory", given.len());
    holds("REQ-69", "slow-nameserver-holds-no-old-logs", given.len() > 4 && alive <= 3, fact);
}

/// A reorganization leaves an operation at the same height and place, and its block has other transactions now.
#[test]
fn a_new_block_proof_comes_too() {
    let mut registrar = registrar();
    append(&mut registrar);
    let (log, old) = (registrar.root(), registrar.log_files());
    let mut new = old.clone();
    let mut proof = old.log(log).unwrap().txs()[0].proof.clone().unwrap();
    let place = (proof.block_height, proof.pos);
    proof.merkle.iter_mut().for_each(|hash| *hash = TxMerkleNode::all_zeros());
    new.prove(log, 0, Some(proof.clone()));
    let fake = Fake::new(&old, 1);
    fake.state().proof = Some(proof);
    let mut nameservers = only(&fake, AGAIN);
    nameservers.keep(&old);
    wait("the refusal", || !fake.state().sent.is_empty());
    let before = fake.has(&new).len();
    nameservers.keep(&new);
    nameservers.close();
    let found = (before, fake.has(&new).len());
    let fact =
        format!("operations with the old proof {}, with the new one of the same place {place:?} {}", found.0, found.1);
    equal("REQ-69", "new-proof-of-the-same-place", found, (0, 1), fact);
}

/// Nobody tells the registrar that a nameserver has lost its database.
#[test]
fn a_lost_database_is_found_again() {
    let files = long_log(20);
    let fake = Fake::new(&files, 1);
    let count = |again| {
        let mut nameservers = only(&fake, again);
        nameservers.keep(&files);
        wait("the log", || fake.has(&files) == txs(&files));
        fake.state().logs.clear();
        nameservers.keep(&files);
        nameservers.close();
        fake.has(&files).len()
    };
    let found = [AGAIN, Duration::ZERO].map(count);
    let fact = format!(
        "operations at a nameserver that lost all 20: before the next question {}, behind it {}",
        found[0], found[1]
    );
    equal("REQ-69", "lost-database-found-again", found, [0, 20], fact);
}
