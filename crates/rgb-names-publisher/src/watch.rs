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
        add_blocks(chain, store, &tip, now)?;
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
fn add_blocks(chain: &dyn Chain, store: &Shared, tip: &Tip, now: u64) -> Result<(), WatchError> {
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
        store.lock().add_block(height, &hash, &block, now)?;
        last = hash;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;

    use super::*;
    use crate::store::{ChainState, NotStored, hash_of};
    use crate::test_parts::{Bench, DAY, FIRST, Holder, MadeChain, NOW, addresses, outpoint, spend, store, uri};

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
