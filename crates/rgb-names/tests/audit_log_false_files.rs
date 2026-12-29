//! Files of strangers: the check of each transaction alone gives the verdict of RGB validation, and no bytes end the
//! program. `RNS_SEED` repeats a run.
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread;

use amplify::Wrapper;
use rgb_names::audit_log::{Line, Log, LogError, file};
use rgb_names_check::{equal, holds};
use rgb_names_testkit::forge::accepted_by_rgb;
use rgb_names_testkit::registrar::{Form, Registrar};
use rgb_names_testkit::{Dice, Forger, NETWORK, RULE_SET, Takes, entry, hash, regtest_rules, sale};
use rgbstd::containers::Transfer;

const FILES: u64 = 2_400;
const CHANGED: u64 = 12_000;
const THREADS: u64 = 6;

/// The places of the transactions that the reader takes.
fn accepted(file: &Transfer) -> Result<(Vec<usize>, Log), LogError> {
    let mut log = Log::new(NETWORK, &RULE_SET, &file.genesis)?;
    let places = file.bundles.iter().enumerate().filter_map(|(n, witness)| log.add(witness).ok().map(|()| n)).collect();
    Ok((places, log))
}

#[derive(Default)]
struct Count {
    files: u64,
    transactions: usize,
    /// How often each kind of transaction was accepted: the last digits of its operations.
    good: BTreeMap<String, u32>,
    different: Vec<String>,
}

fn compare(seed: u64) -> Count {
    let registrar = Registrar::new(regtest_rules(2), 100);
    let (mut forger, mut count) = (Forger::new(registrar.log().clone(), seed), Count::default());
    for n in 0..FILES / THREADS {
        let file = forger.file();
        let (expected, (found, mut log)) = (accepted_by_rgb(&file), accepted(&file).unwrap());
        if found != expected {
            count.different.push(format!("seed {seed}, file {n}: RGB takes {expected:?}, the reader {found:?}"));
        }
        // a log that goes back and on again is the log of a new reader
        let whole = log.clone();
        let at = forger.dice.below(found.len() as u32 + 1) as usize;
        log.cut(at);
        found[at..].iter().for_each(|place| log.add(&file.bundles[*place]).unwrap());
        assert_eq!(log, whole, "seed {seed}, file {n}: cut at {at}");
        count.files += 1;
        count.transactions += file.bundles.len();
        for place in expected {
            let known = file.bundles[place].bundle.known_transitions.iter();
            let kinds = known.map(|known| (known.transition.transition_type.into_inner() % 10).to_string());
            *count.good.entry(kinds.collect()).or_default() += 1;
        }
    }
    count
}

/// Runs a part of the work for each seed at the same time.
fn in_threads<T: Send>(seed: u64, work: impl Fn(u64) -> T + Sync) -> Vec<T> {
    thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|n| {
                scope.spawn({
                    let work = &work;
                    move || work(seed.wrapping_add(n))
                })
            })
            .collect();
        threads.into_iter().map(|thread| thread.join().expect("a part of the check failed")).collect()
    })
}

#[test]
fn the_reader_takes_what_rgb_validation_takes() {
    let seed = Dice::seed();
    println!("seed {seed}");
    let mut sum = Count::default();
    for count in in_threads(seed, compare) {
        (sum.files, sum.transactions) = (sum.files + count.files, sum.transactions + count.transactions);
        sum.different.extend(count.different);
        count.good.into_iter().for_each(|(kind, n)| *sum.good.entry(kind).or_default() += n);
    }
    // appends, both links and moves are among the accepted ones, also more operations in one transaction
    assert!(["0", "1", "2"].iter().all(|kind| sum.good[*kind] > 100), "{:?}", sum.good);
    assert!(sum.good.iter().any(|(kind, n)| kind.len() > 1 && *n > 10), "{:?}", sum.good);
    let good: u32 = sum.good.values().sum();
    let fact = format!(
        "{} false files with {} transactions, {good} of them accepted by both, seed {seed}",
        sum.files, sum.transactions
    );
    equal("REQ-47", "same-verdict-as-rgb-validation", sum.different, vec![], fact);
}

/// How far the reader comes with changed bytes.
#[derive(Default)]
struct Read {
    files: u64,
    loaded: u64,
    read: u64,
    panics: Vec<String>,
}

fn change(bytes: &[u8], seed: u64) -> Read {
    let (mut dice, mut count) = (Dice(seed), Read::default());
    for n in 0..CHANGED / THREADS {
        let mut bad = bytes.to_vec();
        for _ in 0..1 + dice.below(3) {
            let at = dice.below(bad.len() as u32) as usize;
            match dice.below(8) {
                0 => drop(bad.remove(at)),
                1 => bad.insert(at, dice.below(256) as u8),
                2 => bad.truncate(at.max(8)),
                _ => bad[at] = [0, 1, 0xff, dice.below(256) as u8][dice.below(4) as usize],
            }
        }
        count.files += 1;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let Ok(file) = file::load(&bad, file::MAX_FILE) else { return (0, 0) };
            let same = accepted(&file).map(|(places, _)| places).ok();
            let read = Log::read(NETWORK, &RULE_SET, &file).ok().map(|log| log.txs().len());
            assert_eq!(read, same.as_ref().map(Vec::len));
            assert!(same.is_none_or(|places| places == accepted_by_rgb(&file)));
            (1, u64::from(read.is_some()))
        }));
        match result {
            Ok((loaded, read)) => (count.loaded, count.read) = (count.loaded + loaded, count.read + read),
            Err(_) => count.panics.push(format!("seed {seed}, file {n}")),
        }
    }
    count
}

#[test]
fn changed_bytes_give_an_error_or_an_answer() {
    let mut registrar = Registrar::new(regtest_rules(2), 100);
    for n in 1..5 {
        registrar.append(&[entry(&[sale("alice", n, 150)]), entry(&[Line::Key(hash(n))])]);
    }
    let coin = registrar.link_coin();
    let tx = registrar.write_move(Some(coin), &Form::default());
    registrar.mine(&tx);
    registrar.link(Takes::Right);
    let bytes = file::save(&registrar.logs[0].file(&registrar.chain)).unwrap();
    assert_eq!(Log::read(NETWORK, &RULE_SET, &file::load(&bytes, bytes.len()).unwrap()).unwrap().txs().len(), 6);

    let seed = Dice::seed();
    println!("seed {seed}");
    let mut sum = Read::default();
    for count in in_threads(seed, |seed| change(&bytes, seed)) {
        sum.files += count.files;
        (sum.loaded, sum.read) = (sum.loaded + count.loaded, sum.read + count.read);
        sum.panics.extend(count.panics);
    }
    assert!(sum.loaded > 1_000 && sum.read > 1_000 && sum.read < sum.loaded);
    let fact = format!(
        "{} files with changed bytes: {} are RGB files, {} have a log, no panic, seed {seed} {:?}",
        sum.files, sum.loaded, sum.read, sum.panics
    );
    holds("REQ-47", "changed-bytes-no-panic", sum.panics.is_empty(), fact);
}
