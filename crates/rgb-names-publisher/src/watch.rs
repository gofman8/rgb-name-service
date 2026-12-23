//! Follows the chain and reads the state of each name again that a new block can change.
use bitcoin::BlockHash;
use rgb_names::root::PaidRoot;
use rgb_names_chain::{SourceError, Tip};

use crate::chain::{Chain, Fate};
use crate::log::note;
use crate::publisher::Shared;
use crate::store::{ChainState, StoreError};

/// How often the watch starts again with a new tip before the new blocks count as a failure of the source.
const TRIES: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error("the state of the chain is unknown: {0}")]
    Source(#[from] SourceError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the publisher stops")]
    Stopped,
}

/// Adds the blocks up to the tip. A spend counts here at once, and no reading of a name holds the blocks up. After an
/// error the next call goes on where this one stopped.
pub fn follow(chain: &dyn Chain, store: &Shared, now: u64) -> Result<Tip, WatchError> {
    for _ in 0..TRIES {
        let tip = chain.tip(now)?;
        if store.lock().is_at(&tip)? {
            return Ok(tip);
        }
        match add_blocks(chain, store, &tip, now) {
            Err(WatchError::Source(SourceError::NewBlocks)) => {}
            added => return added.map(|()| tip),
        }
    }
    Err(SourceError::NewBlocks.into())
}

/// Goes back to the last stored block that is still in the chain, and adds all later blocks.
fn add_blocks(chain: &dyn Chain, store: &Shared, tip: &Tip, now: u64) -> Result<(), WatchError> {
    let stored = store.lock().blocks()?;
    let mut fork = None;
    for (height, hash) in stored.iter().filter(|(height, _)| *height <= tip.height) {
        if chain.block_hash(*height)? == *hash {
            fork = Some((*height, *hash));
            break;
        }
    }
    // the first start, or a reorganization below every stored block
    let Some((fork, mut last)) = fork else {
        return Ok(store.lock().restart(tip.height, &tip.hash, now)?);
    };
    let mut written = store.lock().rewind(fork, now);
    if !chain.gives_blocks() {
        written?;
        if fork < tip.height {
            let (names, scripts) = store.lock().scripts()?;
            let marks: Vec<_> = names.into_iter().zip(chain.marks(tip, &scripts)?).collect();
            store.lock().add_tip(tip, &marks, now)?;
        }
        return Ok(());
    }
    for height in fork.saturating_add(1)..=tip.height {
        if store.stops() {
            return Err(WatchError::Stopped);
        }
        let hash: BlockHash = chain.block_hash(height)?;
        let block = chain.block(&hash)?;
        // the chain changed while the program read it
        if block.header.prev_blockhash != last {
            return Err(SourceError::NewBlocks.into());
        }
        // after a change that the database does not take, the blocks only show what is spent
        written = written.and_then(|()| store.lock().add_block(height, &hash, &block, now));
        if written.is_err() {
            store.lock().note_spent(&block)?;
        }
        last = hash;
    }
    Ok(written?)
}

/// Reads the state of each name that is due. True if all of them are known now.
pub fn read_names(
    chain: &dyn Chain,
    root: &PaidRoot,
    store: &Shared,
    clock: impl Fn() -> u64,
) -> Result<bool, WatchError> {
    let due = {
        let store = store.lock();
        // the missing blocks come first, because they can touch a name again
        if store.chain != ChainState::Known {
            return Ok(true);
        }
        store.due(store.last()?)?
    };
    let mut all = true;
    for known in due {
        if store.stops() {
            return Err(WatchError::Stopped);
        }
        let consignment = || store.lock().consignment(&known.label).ok().flatten();
        let reading = chain.read(root, &known, &consignment, clock());
        all &= store.lock().add_reading(&known, &reading, clock())?;
        if let Fate::Unknown(why) = reading.0 {
            note(format_args!("{}: the state is unknown: {why}", known.label));
            all = false;
            // one name with an unknown state does not stop the others, and a source that fails does
            chain.tip(clock())?;
        }
        store.wake();
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use bitcoin::ScriptBuf;

    use super::*;
    use crate::chain::Known;
    use crate::store::{ChainState, NotStored, hash_of};
    use crate::test_parts::{
        Bench, DAY, FIRST, Holder, MadeChain, NOW, Running, addresses, outpoint, spend, store, uri,
    };

    const LATER: u64 = NOW + 10 * DAY;
    const NAMES: [(&str, u8); 3] = [("alice", 2), ("bob", 3), ("carol", 4)];

    fn holders() -> [Holder; 3] {
        NAMES.map(|(name, byte)| Holder::paid(name, byte))
    }

    /// Three names that were read so often after their upload that no payment waits for its depth.
    fn bench() -> Bench {
        let bench = Bench::new(store());
        bench.step(NOW);
        for holder in holders() {
            bench.add(&holder, &[&holder.record(1, LATER, &uri(&holder.name, None))]);
        }
        for _ in 0..3 {
            bench.chain.add(vec![]);
            bench.step(NOW);
        }
        bench.chain.reads();
        assert_eq!(shown(&bench), ["alice", "bob", "carol"]);
        bench
    }

    fn shown(bench: &Bench) -> Vec<String> {
        bench.shown()
    }

    fn whole() -> Vec<String> {
        NAMES.map(|(name, _)| name.into()).to_vec()
    }

    fn gone() -> Fate {
        Fate::Gone { why: "spent".into(), tip: 0 }
    }

    fn elsewhere() -> ScriptBuf {
        ScriptBuf::new_op_return([1])
    }

    #[test]
    fn a_block_brings_only_its_names() {
        let bench = bench();
        bench.chain.add(vec![]);
        bench.step(NOW);
        assert!(bench.chain.reads().is_empty());
        // the token of bob moves, which needs no reading, and somebody pays the two addresses of the others
        bench.chain.add(vec![
            spend(outpoint(90), addresses("alice").claim),
            spend(outpoint(3), elsewhere()),
            spend(outpoint(91), addresses("carol").renewal),
        ]);
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), ["alice", "carol"]);
        assert_eq!(shown(&bench), ["alice", "carol"]);
        // a payment has its effect when it has the depth, which is 2 on regtest
        bench.chain.add(vec![]);
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), ["alice", "carol"]);
        bench.chain.add(vec![]);
        bench.step(NOW);
        assert!(bench.chain.reads().is_empty());
    }

    #[test]
    fn a_name_is_read_when_its_term_ends() {
        let bench = bench();
        while bench.chain.last().0 < FIRST + 100 {
            bench.chain.add(vec![]);
        }
        bench.step(NOW);
        assert!(bench.chain.reads().is_empty());
        NAMES.iter().for_each(|(name, _)| bench.chain.set(name, gone()));
        bench.chain.add(vec![]);
        bench.step(NOW);
        assert_eq!((bench.chain.reads().len(), shown(&bench).len()), (3, 0));
    }

    #[test]
    fn a_reorganization_removes_and_brings_back() {
        let bench = bench();
        bench.chain.set("bob", gone());
        bench.chain.add(vec![spend(outpoint(3), elsewhere())]);
        bench.step(NOW);
        assert_eq!(shown(&bench), ["alice", "carol"]);
        bench.chain.reads();
        // the block of the spend leaves the chain
        bench.chain.cut(1);
        bench.chain.set("bob", Fate::Held { expiry: FIRST + 100, tip: 0 });
        bench.chain.add(vec![spend(outpoint(80), elsewhere()), spend(outpoint(81), elsewhere())]);
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), ["bob"]);
        assert_eq!(shown(&bench), ["alice", "bob", "carol"]);
        // the chain is shorter, and the claims are gone
        bench.chain.cut(4);
        NAMES.iter().for_each(|(name, _)| bench.chain.set(name, gone()));
        bench.step(NOW);
        assert_eq!((bench.chain.reads().len(), shown(&bench).len()), (3, 0));
        let last = bench.chain.last();
        assert_eq!(bench.shared.lock().blocks().unwrap().first(), Some(&last));
    }

    #[test]
    fn another_chain_reads_every_name() {
        let bench = bench();
        bench.chain.add(vec![spend(outpoint(2), elsewhere())]);
        bench.step(NOW);
        assert_eq!(shown(&bench), ["bob", "carol"]);
        let count = bench.chain.made().blocks.len();
        bench.chain.cut(count);
        bench.chain.add(vec![spend(outpoint(80), elsewhere())]);
        (0..2 * count).for_each(|_| bench.chain.add(vec![]));
        bench.step(NOW);
        assert_eq!(bench.shared.lock().blocks().unwrap(), [bench.chain.last()]);
        // the spend is not in this chain
        assert_eq!((bench.chain.reads(), shown(&bench)), (whole(), whole()));
        // the claims can be in the last block of the new chain
        bench.chain.add(vec![]);
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), whole());
    }

    #[test]
    fn a_start_waits_for_the_first_reading() {
        let folder = tempfile::tempdir().unwrap();
        let open = || crate::store::Store::open(&folder.path().join("store"), crate::test_parts::rules(), NOW).unwrap();
        let bench = Bench::new(open());
        bench.step(NOW);
        let [alice, ..] = holders();
        bench.add(&alice, &[&alice.record(1, LATER, &uri("alice", None))]);
        bench.update(NOW);
        // the publisher was stopped for longer than a state can be unknown
        for fault in [None, Some(SourceError::TimeOut)] {
            let bench = Bench { shared: Shared::new(open()), chain: bench.chain.clone(), zone: bench.zone.clone() };
            bench.update(NOW + 2 * DAY);
            assert_eq!(shown(&bench), ["alice"]);
            let fails = fault.is_some();
            bench.chain.made().fault = fault;
            bench.step(NOW + 2 * DAY + u64::from(fails) * DAY);
            assert_eq!(shown(&bench).len(), usize::from(!fails));
        }
    }

    /// A name with a new payment, and what a reading at this tip gives.
    fn begun(bench: &Bench, name: &str) -> (Known, (Fate, Option<BlockHash>)) {
        bench.chain.add(vec![spend(outpoint(90), addresses(name).renewal)]);
        assert_eq!(bench.blocks(NOW), ChainState::Known);
        let due = bench.shared.lock().due(bench.chain.last().0).unwrap();
        let known = due.into_iter().find(|known| known.label == name).unwrap();
        let reading = bench.chain.read(&crate::test_parts::roots().paid.unwrap(), &known, &|| Some(vec![]), NOW);
        (known, reading)
    }

    #[test]
    fn a_spend_waits_for_no_reading() {
        let running = Running::new(|_| {});
        for (name, byte) in NAMES {
            let holder = Holder::paid(name, byte);
            running.chain.prove(name, Ok(holder.proved(FIRST + 100, running.chain.last())));
            assert_eq!(running.post(&holder.proof(&[&running.record(&holder, 1)])).0, 200);
        }
        running.until("the names are in the zone", |running| running.zone.shown().records.len() == 3);
        // the reading of alice begins and does not end
        let (begins, begun) = mpsc::channel();
        let (end, ends) = mpsc::channel::<()>();
        running.chain.made().during = Some(Box::new(move || {
            begins.send(()).unwrap();
            ends.recv().ok();
        }));
        running.chain.add(vec![spend(outpoint(90), addresses("alice").renewal)]);
        begun.recv_timeout(Duration::from_secs(30)).unwrap();
        for (byte, name, left) in [(3, "bob", 2), (4, "carol", 1)] {
            let start = Instant::now();
            running.chain.add(vec![spend(outpoint(byte), elsewhere())]);
            running.until("the record leaves", |running| running.zone.uri(name).is_none());
            assert!(start.elapsed() < Duration::from_secs(5), "{name}: {:?}", start.elapsed());
            assert_eq!(running.zone.shown().records.len(), left);
        }
        assert_eq!(running.get("/v1/status").1["waiting"], 1);
        // a stop does not wait for the reading either
        let start = Instant::now();
        running.end();
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
        drop(end);
    }

    #[test]
    fn a_block_during_a_reading_counts() {
        let waiting = |bench: &Bench| bench.shared.lock().waiting().unwrap();
        let add = |bench: &Bench, known: &Known, reading: &(Fate, Option<BlockHash>)| {
            bench.shared.lock().add_reading(known, reading, NOW).unwrap()
        };
        // no block, and one that does not touch the name
        for blocks in [vec![], vec![vec![]]] {
            let bench = bench();
            let (known, reading) = begun(&bench, "alice");
            blocks.into_iter().for_each(|block| bench.chain.add(block));
            bench.blocks(NOW);
            assert!(add(&bench, &known, &reading));
            assert_eq!(waiting(&bench), u64::from(bench.chain.last().0 > FIRST + 4));
            assert!(bench.shared.lock().name("alice").unwrap().unwrap().unknown_since.is_none());
        }
        // a second payment
        let bench = bench();
        let (known, reading) = begun(&bench, "alice");
        bench.chain.add(vec![spend(outpoint(91), addresses("alice").renewal)]);
        bench.blocks(NOW);
        add(&bench, &known, &reading);
        assert_eq!(waiting(&bench), 1);
        assert!(bench.shared.lock().name("alice").unwrap().unwrap().unknown_since.is_some());
        // a spend
        let (known, reading) = begun(&bench, "bob");
        bench.chain.add(vec![spend(outpoint(3), elsewhere())]);
        bench.blocks(NOW);
        add(&bench, &known, &reading);
        bench.step(NOW);
        assert_eq!(shown(&bench), ["alice", "carol"]);
        // another block takes the place of the one that the reading saw
        let (known, _) = begun(&bench, "carol");
        let (height, hash) = bench.chain.last();
        let reading = (Fate::Gone { why: "spent".into(), tip: height }, Some(hash));
        bench.chain.cut(1);
        bench.chain.add(vec![spend(outpoint(92), addresses("carol").renewal)]);
        bench.blocks(NOW);
        assert!(!add(&bench, &known, &reading));
        assert_eq!(waiting(&bench), 1);
        // the tip changed while the reading ended
        assert!(!add(&bench, &known, &(reading.0, None)));
        bench.step(NOW);
        assert_eq!((waiting(&bench), shown(&bench)), (0, vec!["alice".into(), "carol".into()]));
    }

    #[test]
    fn a_block_that_the_watch_never_saw_can_leave() {
        // the chain ends at the last block of the watch again, or other blocks follow it
        for later in [&[][..], &[80, 81]] {
            let bench = bench();
            // the reading of alice is ahead of the watch and sees a block that spends her token
            let (known, _) = begun(&bench, "alice");
            bench.chain.add(vec![spend(outpoint(2), elsewhere())]);
            let (height, hash) = bench.chain.last();
            let gone = (Fate::Gone { why: "spent".into(), tip: height }, Some(hash));
            assert!(bench.shared.lock().add_reading(&known, &gone, NOW).unwrap());
            // so does the check of a proof
            let buyer = Holder::paid("bob", 5);
            bench.add(&buyer, &[&buyer.record(1, LATER, &uri("buyer", None))]);
            bench.update(NOW);
            assert_eq!(shown(&bench), ["bob", "carol"]);
            // this block leaves the chain before the next question for the tip
            bench.chain.cut(1);
            bench.chain.set("bob", self::gone());
            bench.chain.reads();
            for byte in later {
                bench.chain.add(vec![spend(outpoint(*byte), elsewhere())]);
            }
            bench.step(NOW);
            assert_eq!(
                (bench.chain.reads(), shown(&bench)),
                (vec!["alice".into(), "bob".into()], vec!["alice".into(), "carol".into()]),
                "{later:?}"
            );
        }
    }

    #[test]
    fn a_lower_chain_leaves_no_name_due() {
        let bench = bench();
        bench.chain.add(vec![]);
        bench.step(NOW);
        // no stored block is in the new chain, whose tip is lower
        let count = bench.chain.made().blocks.len();
        bench.chain.cut(count);
        bench.chain.add(vec![spend(outpoint(80), elsewhere())]);
        bench.step(NOW);
        assert!(bench.chain.last().0 < FIRST + 4);
        assert_eq!((bench.chain.reads(), shown(&bench)), (whole(), whole()));
        assert_eq!(bench.shared.lock().waiting().unwrap(), 0);
        assert!(NAMES.iter().all(|(name, _)| bench.shared.lock().name(name).unwrap().unwrap().unknown_since.is_none()));
    }

    /// Reads at the new tip of a server without blocks, after a look at the state before the readings.
    fn tip_without_blocks(bench: &Bench, due: &[&str]) {
        assert_eq!(bench.blocks(NOW), ChainState::Known);
        for (name, _) in NAMES {
            let store = bench.shared.lock();
            let known = store.is_known(&store.name(name).unwrap().unwrap());
            assert_eq!(known, !due.contains(&name), "{name}");
        }
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), due);
        assert_eq!(bench.shared.lock().waiting().unwrap(), 0);
    }

    #[test]
    fn a_source_without_blocks_reads_the_names_with_other_histories() {
        let bench = bench();
        bench.chain.made().no_blocks = true;
        let next = |transactions| bench.chain.add(transactions);
        // the marks of the first tip are new
        next(vec![]);
        tip_without_blocks(&bench, &["alice", "bob", "carol"]);
        (0..3).for_each(|_| {
            next(vec![]);
            bench.step(NOW);
        });
        bench.chain.reads();
        next(vec![]);
        tip_without_blocks(&bench, &[]);
        // a payment, and one more reading at its depth
        next(vec![spend(outpoint(90), addresses("carol").claim)]);
        tip_without_blocks(&bench, &["carol"]);
        next(vec![]);
        assert_eq!(bench.follow(NOW), ChainState::Known);
        assert_eq!(bench.chain.reads(), ["carol"]);
        next(vec![]);
        tip_without_blocks(&bench, &[]);
        // the token of bob moves
        bench.chain.set("bob", gone());
        bench.chain.made().histories.insert(Holder::paid("bob", 3).script, 2);
        next(vec![]);
        tip_without_blocks(&bench, &["bob"]);
        assert_eq!(shown(&bench), ["alice", "carol"]);
        next(vec![]);
        bench.step(NOW);
        bench.chain.reads();
        // a reorganization shows in no history of alice, because her token is on an output that is older than its transfer
        let known = Known { label: "alice".into(), owner: outpoint(100), output: outpoint(2) };
        next(vec![]);
        bench.blocks(NOW);
        let (height, hash) = bench.chain.last();
        let held = (Fate::Held { expiry: FIRST + 100, tip: height }, Some(hash));
        assert!(bench.shared.lock().add_reading(&known, &held, NOW).unwrap());
        bench.chain.cut(1);
        bench.chain.set("alice", Fate::Waits { why: "not confirmed".into(), tip: 0 });
        next(vec![spend(outpoint(80), elsewhere())]);
        tip_without_blocks(&bench, &["alice"]);
        assert_eq!(shown(&bench), ["carol"]);
        // each later block can bring the transfer
        next(vec![]);
        bench.chain.set("alice", Fate::Held { expiry: FIRST + 100, tip: 0 });
        bench.step(NOW);
        assert_eq!((bench.chain.reads(), shown(&bench)), (vec!["alice".into()], vec!["alice".into(), "carol".into()]));
        // a block arrives while the server gives its histories, and the names stay known
        bench.chain.made().arrives = 2;
        next(vec![]);
        tip_without_blocks(&bench, &[]);
        assert_eq!(bench.shared.lock().last().unwrap(), bench.chain.last().0);
        bench.chain.made().arrives = 3;
        next(vec![]);
        assert_eq!((bench.blocks(NOW), bench.blocks(NOW)), (ChainState::Unknown, ChainState::Known));
        // the server refuses the history of one name, and the others stay known
        bench.chain.made().refuses = Some(Holder::paid("carol", 4).script);
        for _ in 0..2 {
            next(vec![]);
            tip_without_blocks(&bench, &["carol"]);
        }
        bench.chain.made().refuses = None;
        next(vec![]);
        tip_without_blocks(&bench, &["carol"]);
        // the end of the term follows from the height alone
        while bench.chain.last().0 < FIRST + 100 {
            next(vec![]);
        }
        bench.step(NOW);
        bench.chain.reads();
        ["alice", "carol"].iter().for_each(|name| bench.chain.set(name, gone()));
        next(vec![]);
        bench.step(NOW);
        assert_eq!((bench.chain.reads(), shown(&bench).len()), (vec!["alice".into(), "carol".into()], 0));
    }

    #[test]
    fn blocks_of_a_stop_count_at_the_next_start() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("store");
        let open = || crate::store::Store::open(&file, crate::test_parts::rules(), NOW).unwrap();
        let first = Bench::new(open());
        first.step(NOW);
        let [alice, bob, _] = holders();
        first.add(&alice, &[&alice.record(1, LATER, &uri("a", None))]);
        first.add(&bob, &[&bob.record(1, LATER, &uri("b", None))]);
        first.step(NOW);
        assert_eq!(shown(&first), ["alice", "bob"]);
        first.chain.add(vec![]);
        first.chain.add(vec![spend(outpoint(2), elsewhere())]);
        first.chain.add(vec![]);

        let second = first.restart(open());
        // nothing leaves the zone before the chain is read
        second.update(NOW);
        assert_eq!(shown(&second), ["alice", "bob"]);
        second.step(NOW);
        assert_eq!(shown(&second), ["bob"]);
    }

    #[test]
    fn an_unknown_state_removes_nothing_at_once() {
        let bench = bench();
        // somebody pays the renewal addresses
        let pay = |byte, name| spend(outpoint(byte), addresses(name).renewal);
        bench.chain.add(vec![pay(90, "alice"), pay(91, "bob")]);
        bench.chain.set("alice", Fate::Unknown("a missing transaction".into()));
        bench.chain.set("bob", gone());
        // one unknown name does not stop the others
        assert_eq!(bench.follow(NOW), ChainState::Known);
        assert_eq!(bench.shared.lock().waiting().unwrap(), 1);
        bench.update(NOW);
        assert_eq!(shown(&bench), ["alice", "carol"]);
        // it is read again although no block arrives
        bench.chain.reads();
        bench.step(NOW + DAY - 1);
        assert_eq!(bench.chain.reads(), ["alice"]);
        assert_eq!(shown(&bench), ["alice", "carol"]);
        bench.step(NOW + DAY);
        assert_eq!(shown(&bench), ["carol"]);
        bench.chain.set("alice", Fate::Held { expiry: FIRST + 100, tip: 0 });
        bench.step(NOW + DAY + 1);
        assert_eq!(shown(&bench), ["alice", "carol"]);
    }

    #[test]
    fn a_source_that_fails_ends_the_reading() {
        let bench = bench();
        let pay = |byte, name| spend(outpoint(byte), addresses(name).renewal);
        bench.chain.add(vec![pay(90, "alice"), pay(91, "bob")]);
        bench.chain.made().fails = true;
        assert_eq!((bench.follow(NOW), bench.chain.reads()), (ChainState::Unknown, vec!["alice".into()]));
    }

    #[test]
    fn a_spend_in_a_block_ends_the_record_whatever_a_reading_gives() {
        for fate in [Fate::Unknown("no scan".into()), Fate::Held { expiry: FIRST + 100, tip: 0 }] {
            let bench = bench();
            bench.chain.set("alice", fate.clone());
            bench.chain.add(vec![spend(outpoint(2), elsewhere())]);
            // the transaction of the block alone ends it
            let ((height, hash), block) = (bench.chain.last(), bench.chain.made().blocks.last().cloned().unwrap());
            bench.shared.lock().add_block(height, &hash, &block, NOW).unwrap();
            let plan = bench.shared.lock().zone("alice").unwrap().unwrap();
            assert_eq!((plan.0.wanted, plan.0.shown, plan.1), (None, false, false));
            // a payment to the name later
            for transactions in [vec![], vec![spend(outpoint(90), addresses("alice").claim)], vec![]] {
                bench.chain.add(transactions);
                bench.step(NOW);
                assert_eq!(
                    (shown(&bench), bench.directory(false, NOW)),
                    (vec!["bob".into(), "carol".into()], shown(&bench))
                );
                assert_eq!(bench.shared.lock().waiting().unwrap(), 0);
            }
            assert!(bench.chain.reads().is_empty());
            let row = bench.shared.lock().name("alice").unwrap().unwrap();
            let why = format!("the block {height} spends the output that holds the token");
            assert_eq!((row.held, row.why), (false, Some(why)));
            assert_eq!(bench.shared.lock().proof("alice").unwrap(), None);

            // the block leaves the chain, and nothing comes back before the state is known
            bench.chain.cut(4);
            bench.chain.add(vec![spend(outpoint(80), elsewhere())]);
            bench.step(NOW);
            assert_eq!(bench.chain.reads()[0], "alice");
            assert_eq!(shown(&bench).contains(&"alice".into()), matches!(fate, Fate::Held { .. }));
            bench.chain.set("alice", Fate::Held { expiry: FIRST + 100, tip: 0 });
            bench.step(NOW);
            assert_eq!(shown(&bench), whole());

            // the spend confirms again and has given the token to a buyer
            bench.chain.add(vec![spend(outpoint(2), elsewhere())]);
            bench.step(NOW);
            assert_eq!(shown(&bench), ["bob", "carol"]);
            let buyer = Holder::paid("alice", 5);
            bench.add(&buyer, &[&buyer.record(1, LATER, &uri("buyer", None))]);
            bench.step(NOW);
            assert_eq!(shown(&bench), whole());
        }
    }

    #[test]
    fn a_missing_transfer_is_looked_for_in_each_block() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("store");
        let open = || crate::store::Store::open(&file, crate::test_parts::rules(), NOW).unwrap();
        for stops in [false, true] {
            std::fs::remove_file(&file).ok();
            let mut bench = Bench::new(open());
            bench.step(NOW);
            let [alice, bob, _] = holders();
            [alice, bob].iter().for_each(|name| bench.add(name, &[&name.record(1, LATER, &uri(&name.name, None))]));
            (0..3).for_each(|_| bench.chain.add(vec![]));
            bench.step(NOW);
            // the transfer of alice leaves the chain, and the one of bob was a payment outside of RGB
            bench.chain.cut(3);
            bench.chain.add(vec![spend(outpoint(80), elsewhere())]);
            bench.chain.set("alice", Fate::Waits { why: "not confirmed".into(), tip: 0 });
            bench.chain.set("bob", gone());
            bench.step(NOW);
            assert!(shown(&bench).is_empty());
            for _ in 0..5 {
                bench.chain.add(vec![]);
                bench.step(NOW);
            }
            bench.chain.reads();
            bench.step(NOW);
            assert!(bench.chain.reads().is_empty(), "one reading for each block");
            // no payment and no spend of the name shows the block with the transfer
            bench.chain.set("alice", Fate::Held { expiry: FIRST + 100, tip: 0 });
            bench.chain.add(vec![spend(outpoint(81), elsewhere())]);
            if stops {
                bench = bench.restart(open());
            }
            bench.step(NOW);
            assert_eq!((bench.chain.reads(), shown(&bench)), (vec!["alice".into()], vec!["alice".into()]));
        }
    }

    #[test]
    fn a_chain_that_changes_during_the_reading_is_read_again() {
        let bench = bench();
        let other = MadeChain::default();
        other.made().blocks = bench.chain.made().blocks.clone();
        other.add(vec![]);
        other.add(vec![spend(outpoint(2), elsewhere())]);
        bench.chain.add(vec![spend(outpoint(80), elsewhere())]);
        bench.chain.add(vec![]);
        let (height, _) = bench.chain.last();
        bench.chain.made().later = Some((height, other));
        assert_eq!(bench.follow(NOW), ChainState::Unknown);
        assert_eq!(bench.shared.lock().blocks().unwrap()[0].0, height - 1);
        bench.chain.made().later = None;
        bench.step(NOW);
        assert_eq!((bench.shared.lock().blocks().unwrap()[0], shown(&bench).len()), (bench.chain.last(), 3));
    }

    #[test]
    fn an_old_reading_changes_nothing() {
        let bench = bench();
        let mut store = bench.shared.lock();
        let old = store.due(u64::MAX).unwrap().remove(0);
        // the token has a new holder since this reading began
        let (buyer, tip) = (Holder::paid("alice", 5), bench.chain.last());
        let proof = buyer.proof(&[&buyer.record(1, LATER, &uri("buyer", None))]);
        store.put_proof(&proof, &buyer.proved(FIRST + 100, tip), NOW).unwrap();
        let new = store.due(u64::MAX).unwrap().remove(0);
        assert_ne!(old.output, new.output);
        let state = |store: &crate::store::Store| {
            let row = store.name("alice").unwrap().unwrap();
            (row.held, row.expiry, row.unknown_since)
        };
        let whole = (true, Some(FIRST + 100), None);
        let gone = |tip| Fate::Gone { why: "spent".into(), tip };
        for (known, fate) in [
            (&old, gone(tip.0 + 1)),
            (&old, Fate::Held { expiry: FIRST + 200, tip: tip.0 + 1 }),
            (&old, Fate::Unknown("no answer".into())),
            // a reading at an older block
            (&new, gone(tip.0 - 1)),
        ] {
            store.set_fate(known, &fate, NOW).unwrap();
            assert_eq!(state(&store), whole, "{fate:?}");
        }
        store.set_fate(&new, &Fate::Unknown("no answer".into()), NOW).unwrap();
        assert_eq!(state(&store), (true, Some(FIRST + 100), Some(NOW)));
        store.set_fate(&new, &gone(tip.0), NOW).unwrap();
        assert_eq!(state(&store), (false, Some(FIRST + 100), None));
    }

    #[test]
    fn an_unknown_proof_is_checked_again() {
        let bench = bench();
        let has = |consignment: &[u8]| bench.shared.lock().has_proof("alice", &hash_of(consignment)).unwrap();
        assert_eq!((has(b"alice"), has(b"other")), (true, false));
        bench.chain.add(vec![spend(outpoint(90), addresses("alice").renewal)]);
        bench.chain.set("alice", Fate::Unknown("no answer".into()));
        bench.step(NOW);
        assert!(!has(b"alice"));
        bench.chain.set("alice", Fate::Held { expiry: FIRST + 100, tip: 0 });
        bench.step(NOW);
        assert!(has(b"alice"));
        bench.chain.made().fault = Some(SourceError::TimeOut);
        bench.step(NOW);
        assert!(!has(b"alice"));
    }

    #[test]
    fn a_good_proof_ends_the_unknown_state() {
        let bench = bench();
        bench.chain.add(vec![spend(outpoint(90), addresses("alice").renewal)]);
        bench.chain.set("alice", Fate::Unknown("no answer".into()));
        bench.step(NOW);
        let [alice, ..] = holders();
        let known = |bench: &Bench| {
            let store = bench.shared.lock();
            store.is_known(&store.name("alice").unwrap().unwrap())
        };
        assert!(!known(&bench));
        bench.add(&alice, &[&alice.record(2, LATER, &uri("next", None))]);
        assert!(known(&bench));
        bench.update(NOW);
        assert_eq!(bench.zone.uri("alice"), Some(uri("next", None)));
        // the old failure ends no record a day later
        bench.update(NOW + DAY);
        assert_eq!(shown(&bench), whole());
    }

    #[test]
    fn a_record_that_comes_back_gets_a_new_place_in_the_feed() {
        let bench = bench();
        let places = |bench: &Bench| bench.shared.lock().changes(0, 10).unwrap();
        let mut last = places(&bench).last().unwrap().0;
        let pay = |byte| bench.chain.add(vec![spend(outpoint(byte), addresses("alice").renewal)]);
        for (byte, fate) in [(90, gone()), (91, Fate::Held { expiry: FIRST + 100, tip: 0 })] {
            bench.chain.set("alice", fate);
            pay(byte);
            bench.step(NOW);
            let place = places(&bench).last().cloned().unwrap();
            assert!(place.0 > last && place.1 == "alice", "{place:?} after {last}");
            last = place.0;
        }
        // a reading without a change gives no new place
        pay(92);
        bench.step(NOW);
        assert_eq!(places(&bench).last().unwrap().0, last);
    }

    #[test]
    fn a_name_is_unknown_for_a_day_at_most() {
        let bench = bench();
        bench.chain.add(vec![spend(outpoint(90), addresses("alice").renewal)]);
        bench.chain.set("alice", Fate::Unknown("no answer".into()));
        bench.step(NOW);
        bench.step(NOW + DAY - 2);
        // then the source fails as a whole, and the others were known until now
        bench.chain.made().fault = Some(SourceError::TimeOut);
        bench.step(NOW + DAY - 1);
        assert_eq!(shown(&bench).len(), 3);
        bench.step(NOW + DAY);
        assert_eq!(shown(&bench), ["bob", "carol"]);
        bench.step(NOW + 2 * DAY - 3);
        assert_eq!(shown(&bench), ["bob", "carol"]);
        bench.step(NOW + 2 * DAY - 2);
        assert!(shown(&bench).is_empty());
    }

    #[test]
    fn a_source_that_fails_removes_nothing_for_a_day() {
        let bench = bench();
        let free = Holder::free(7);
        let record = free.record(1, LATER, &uri("free", None));
        bench.shared.lock().put_texts(&free.name, &[record], NOW).unwrap();
        bench.chain.made().fault = Some(SourceError::TimeOut);
        for time in [NOW, NOW + 1, NOW + DAY - 1] {
            assert_eq!(bench.follow(time), ChainState::Unknown);
            bench.update(time);
            assert_eq!(shown(&bench).len(), 4, "{time}");
        }
        bench.step(NOW + DAY);
        assert_eq!(shown(&bench), [free.name]);
        bench.chain.made().fault = None;
        bench.step(NOW + DAY + 1);
        assert_eq!(shown(&bench).len(), 4);
    }

    #[test]
    fn a_proof_from_an_older_block_is_checked_again() {
        let bench = Bench::new(store());
        let holder = Holder::paid("alice", 2);
        let proof = holder.proof(&[&holder.record(1, LATER, &uri("a", None))]);
        let add = |tip| bench.shared.lock().put_proof(&proof, &holder.proved(FIRST + 100, tip), NOW);
        let old = bench.chain.last();
        bench.chain.add(vec![spend(outpoint(2), elsewhere())]);
        bench.follow(NOW);
        assert!(matches!(add(old), Err(NotStored::Moved)));
        let same_height = (bench.chain.last().0, old.1);
        assert!(matches!(add(same_height), Err(NotStored::Moved)));
        assert!(bench.shared.lock().name("alice").unwrap().is_none());
        assert!(add(bench.chain.last()).is_ok());
        // the store is behind the check, so it matches the later blocks with the name
        let (old, behind) = (bench.chain.last(), bench.shared.lock().blocks().unwrap()[0]);
        bench.chain.add(vec![]);
        bench.chain.add(vec![]);
        assert!(add(bench.chain.last()).is_ok());
        assert_eq!(bench.shared.lock().blocks().unwrap()[0], behind);
        // a slow check that began before the other one brings an older result
        assert!(matches!(add(old), Err(NotStored::Moved)));
        assert!(add(bench.chain.last()).is_ok());
    }
}
