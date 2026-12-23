//! Follows the chain and reads the state of each name again that a new block can change.
use bitcoin::BlockHash;
use rgb_names::root::PaidRoot;
use rgb_names_chain::{SourceError, Tip};

use crate::chain::{Chain, Fate};
use crate::log::note;
use crate::publisher::Shared;
use crate::store::StoreError;

#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error("the state of the chain is unknown: {0}")]
    Source(#[from] SourceError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the publisher stops")]
    Stopped,
}

/// Reads the chain up to its tip. After an error the next call goes on where this one stopped.
pub fn follow(chain: &dyn Chain, root: &PaidRoot, store: &Shared, now: u64) -> Result<Tip, WatchError> {
    let tip = chain.tip(now)?;
    if store.lock().blocks()?.first() != Some(&(tip.height, tip.hash)) {
        add_blocks(chain, store, &tip)?;
    }
    let due = store.lock().due(tip.height)?;
    for known in due {
        if store.stops() {
            return Err(WatchError::Stopped);
        }
        let consignment = || store.lock().consignment(&known.label).ok().flatten();
        let fate = chain.read(root, &known, &consignment, now);
        store.lock().set_fate(&known, &fate, now)?;
        if let Fate::Unknown(why) = fate {
            note(format_args!("{}: the state is unknown: {why}", known.label));
            // one name with an unknown state does not stop the others, and a source that fails does
            chain.tip(now)?;
        }
        store.wake();
    }
    Ok(tip)
}

/// Goes back to the last stored block that is still in the chain, and adds all later blocks.
fn add_blocks(chain: &dyn Chain, store: &Shared, tip: &Tip) -> Result<(), WatchError> {
    let stored = store.lock().blocks()?;
    let mut fork = None;
    for (height, hash) in stored.iter().filter(|(height, _)| *height <= tip.height) {
        if chain.block_hash(*height)? == Some(*hash) {
            fork = Some((*height, *hash));
            break;
        }
    }
    // the first start, a source without blocks, or a reorganization below every stored block
    let Some((fork, mut last)) = fork else {
        return Ok(store.lock().restart(tip.height, &tip.hash)?);
    };
    if stored.first().is_some_and(|(height, _)| *height > fork) {
        store.lock().rewind(fork)?;
    }
    for height in fork.saturating_add(1)..=tip.height {
        if store.stops() {
            return Err(WatchError::Stopped);
        }
        let hash: BlockHash = chain.block_hash(height)?.ok_or(SourceError::OtherTip)?;
        let block = chain.block(&hash)?;
        // the chain changed while the program read it
        if block.header.prev_blockhash != last {
            return Err(SourceError::NewBlocks.into());
        }
        store.lock().add_block(height, &hash, &block)?;
        last = hash;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;

    use super::*;
    use crate::store::{ChainState, NotStored};
    use crate::test_parts::{Bench, DAY, FIRST, Holder, NOW, addresses, outpoint, spend, store, uri};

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
        bench.zone.shown().records.keys().cloned().collect()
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
        // the token of bob moves, and somebody pays the two addresses of the others
        bench.chain.set("bob", gone());
        bench.chain.add(vec![
            spend(outpoint(90), addresses("alice").claim),
            spend(outpoint(3), elsewhere()),
            spend(outpoint(91), addresses("carol").renewal),
        ]);
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), ["alice", "bob", "carol"]);
        assert_eq!(shown(&bench), ["alice", "carol"]);
        // a payment has its effect when it has the depth, which is 2 on regtest
        bench.chain.add(vec![]);
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), ["alice", "bob", "carol"]);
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
        let count = bench.chain.made().blocks.len();
        bench.chain.cut(count);
        bench.chain.add(vec![spend(outpoint(80), elsewhere())]);
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), ["alice", "bob", "carol"]);
        assert_eq!(bench.shared.lock().blocks().unwrap(), [bench.chain.last()]);
    }

    #[test]
    fn a_source_without_blocks_reads_every_name_at_a_new_tip() {
        let bench = bench();
        bench.chain.made().no_blocks = true;
        bench.step(NOW);
        assert!(bench.chain.reads().is_empty());
        bench.chain.set("alice", gone());
        bench.chain.add(vec![]);
        bench.step(NOW);
        assert_eq!(bench.chain.reads(), ["alice", "bob", "carol"]);
        assert_eq!(shown(&bench), ["bob", "carol"]);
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
        let Bench { chain, zone, .. } = first;
        chain.add(vec![]);
        chain.add(vec![spend(outpoint(2), elsewhere())]);
        chain.add(vec![]);
        chain.set("alice", gone());

        let second = Bench { chain, zone, shared: Shared::new(open()) };
        // nothing leaves the zone before the chain is read
        second.update(NOW);
        assert_eq!(shown(&second), ["alice", "bob"]);
        second.step(NOW);
        assert_eq!(shown(&second), ["bob"]);
    }

    #[test]
    fn an_unknown_state_removes_nothing_at_once() {
        let bench = bench();
        bench.chain.add(vec![spend(outpoint(2), elsewhere()), spend(outpoint(3), elsewhere())]);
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
    fn a_source_that_fails_removes_nothing_for_a_day() {
        let bench = bench();
        let free = Holder::free(7);
        let record = free.record(1, LATER, &uri("free", None));
        bench.shared.lock().add_texts(&free.name, &[record], NOW).unwrap();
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
        let texts = [holder.record(1, LATER, &uri("a", None))];
        let add = |tip| bench.shared.lock().add_proof("alice", &holder.proved(FIRST + 100, tip), b"alice", &texts, NOW);
        let old = bench.chain.last();
        bench.chain.add(vec![spend(outpoint(2), elsewhere())]);
        bench.follow(NOW);
        assert!(matches!(add(old), Err(NotStored::Moved)));
        let same_height = (bench.chain.last().0, old.1);
        assert!(matches!(add(same_height), Err(NotStored::Moved)));
        assert!(bench.shared.lock().name("alice").unwrap().is_none());
        assert!(add(bench.chain.last()).is_ok());
        // the store is behind the check, so it matches the later blocks with the name
        bench.chain.add(vec![]);
        assert!(add(bench.chain.last()).is_ok());
    }
}
