//! Brings the plan of the database into the zone.
use std::collections::BTreeSet;

use crate::dns::{self, Change, DnsError, Served};
use crate::plan::{self, Unsent};
use crate::publisher::Shared;
use crate::store::StoreError;

/// So many plans change in one transaction.
const PLANS: u32 = 100;
/// So many changes go into one update, so that a removal never waits for more than one.
const CHANGES: usize = dns::CHANGES_IN_MESSAGE;

/// The server of the zone.
pub trait Server: Send + Sync {
    fn change(&self, changes: &[Change]) -> Result<(), DnsError>;
    fn read(&self) -> Result<Vec<Served>, DnsError>;
}

impl Server for dns::Zone {
    fn change(&self, changes: &[Change]) -> Result<(), DnsError> {
        dns::Zone::change(self, changes)
    }

    fn read(&self) -> Result<Vec<Served>, DnsError> {
        dns::Zone::read(self)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ZoneError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the zone does not take a change: {0}")]
    Dns(#[from] DnsError),
}

/// Plans every name whose time has come and sends all changes. True if nothing is left to do now.
///
/// Without a zone the plan still says which record counts.
pub fn update(server: Option<&dyn Server>, store: &Shared, now: u64) -> Result<bool, ZoneError> {
    let Some(server) = server else {
        let (planned, _) = store.lock().plan(now, PLANS, 0)?;
        return Ok(planned < PLANS as usize);
    };
    let done = send_planned(server, store, now);
    // what has to leave goes to the server also if the database takes no write
    if matches!(done, Err(ZoneError::Store(_))) || store.lock().is_behind() {
        let ended = store.lock().ended(now)?;
        for part in ended.chunks(CHANGES) {
            // an answer can be lost
            store.lock().removed.extend(part.iter().map(|one| (one.name.clone(), false)));
            send(server, part, |gone| {
                store.lock().removed.extend(gone.iter().map(|one| (one.name.clone(), true)));
                Ok(())
            })?;
        }
    }
    done
}

fn send_planned(server: &dyn Server, store: &Shared, now: u64) -> Result<bool, ZoneError> {
    let (planned, unsent) = store.lock().plan(now, PLANS, CHANGES)?;
    if !unsent.is_empty() {
        send(server, &unsent, |sent| store.lock().sent(sent))?;
    }
    Ok(planned < PLANS as usize && unsent.len() < CHANGES)
}

/// Sends the changes in one message and notes them when the server has them.
fn send(
    server: &dyn Server,
    unsent: &[Unsent],
    note: impl Fn(&[Unsent]) -> Result<(), StoreError>,
) -> Result<(), ZoneError> {
    let change = |unsent: &[Unsent]| server.change(&unsent.iter().map(as_change).collect::<Vec<_>>());
    let refused = match change(unsent) {
        Ok(()) => return Ok(note(unsent)?),
        Err(e) => e,
    };
    if let DnsError::Connection(_) | DnsError::TimeLimit = refused {
        return Err(refused.into());
    }
    // one bad change must not keep the others out of the zone, nor the record before it in the zone
    let mut last = refused;
    for one in unsent {
        let ended = one.ended && one.record.is_some();
        let removal = ended.then(|| Unsent::removal(one.name.clone(), one.change));
        for one in [Some(one), removal.as_ref()].into_iter().flatten() {
            match change(std::slice::from_ref(one)) {
                Ok(()) => {
                    note(std::slice::from_ref(one))?;
                    break;
                }
                Err(e) => last = e,
            }
        }
    }
    Err(last.into())
}

fn as_change(unsent: &Unsent) -> Change<'_> {
    match &unsent.record {
        Some((uri, ttl)) => Change::Set { name: &unsent.name, uri, ttl: *ttl },
        None => Change::Remove { name: &unsent.name },
    }
}

/// Compares the content of the zone with the database and marks the differences, which [`update`] sends.
pub fn compare(server: &dyn Server, store: &Shared) -> Result<usize, ZoneError> {
    let served = server.read()?;
    Ok(store.lock().compare(&served)?)
}

impl crate::store::Store {
    /// Renews at most `plans` plans and gives at most `changes` changes for the zone.
    pub(crate) fn plan(&mut self, now: u64, plans: u32, changes: usize) -> Result<(usize, Vec<Unsent>), StoreError> {
        let planned = self.round(now, plans, changes);
        self.plans = planned.is_ok();
        planned
    }

    fn round(&mut self, now: u64, plans: u32, changes: usize) -> Result<(usize, Vec<Unsent>), StoreError> {
        let tx = self.db.transaction()?;
        for name in self.removed.keys() {
            let sql = "UPDATE zone SET sent = 0, change = change + 1 WHERE name = ?1";
            tx.prepare_cached(sql)?.execute([name])?;
        }
        let due = plan::due(&tx, now, plans)?;
        for name in &due {
            plan::renew(&tx, &self.rules, self.chain, name, now)?;
        }
        let unsent = plan::unsent(&tx, self.chain, now, changes)?;
        plan::sending(&tx, &unsent)?;
        tx.commit()?;
        self.removed.clear();
        Ok((due.len(), unsent))
    }

    /// The removals that are due and did not go to the server yet, for a database that takes no write.
    fn ended(&self, now: u64) -> Result<Vec<Unsent>, StoreError> {
        let mut names = BTreeSet::from_iter(plan::ended(&self.db, &self.rules, self.chain, now)?);
        names.extend(self.spent.iter().cloned());
        names.retain(|name| self.removed.get(name) != Some(&true));
        Ok(names.into_iter().map(|name| Unsent::removal(name, 0)).collect())
    }

    pub(crate) fn sent(&mut self, changes: &[Unsent]) -> Result<(), StoreError> {
        let tx = self.db.transaction()?;
        plan::sent(&tx, changes)?;
        Ok(tx.commit()?)
    }

    pub(crate) fn compare(&mut self, served: &[Served]) -> Result<usize, StoreError> {
        let tx = self.db.transaction()?;
        let differences = plan::compare(&tx, served)?;
        tx.commit()?;
        Ok(differences)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;

    use super::*;
    use crate::chain::Fate;
    use crate::dns::{MAX_TTL, REMOVAL_TIME};
    use crate::store::{ChainState, NotStored};
    use crate::test_parts::{
        Bench, DAY, FIRST, Holder, NOW, Running, addresses, digest, outpoint, rules, spend, store, uri,
    };

    const LATER: u64 = NOW + 10 * DAY;

    fn free(bench: &Bench, byte: u8, texts: &[String]) -> Holder {
        let holder = Holder::free(byte);
        bench.shared.lock().put_texts(&holder.name, texts, NOW).unwrap();
        holder
    }

    #[test]
    fn a_record_leaves_at_its_planned_time() {
        let bench = Bench::new(store());
        let holder = Holder::free(7);
        let end = NOW + 1_000;
        free(&bench, 7, &[holder.record(1, end, &uri("a", None))]);
        let until = end - u64::from(MAX_TTL) - REMOVAL_TIME;
        for (time, shown) in [(NOW, true), (until - 1, true), (until, false), (until + 1, false), (end, false)] {
            bench.update(time);
            assert_eq!(bench.zone.uri(&holder.name).is_some(), shown, "{time}");
        }
        // no change comes twice
        assert_eq!(bench.zone.shown().messages, 2);
        // a clock that goes back does not bring the record back
        bench.shared.lock().db.execute("UPDATE names SET plan_at = 0", []).unwrap();
        bench.update(until - 1);
        assert_eq!(bench.zone.uri(&holder.name), None);
    }

    #[test]
    fn a_removal_happens_after_a_stop() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("store");
        let open = || crate::store::Store::open(&file, crate::test_parts::rules(), NOW).unwrap();
        let first = Bench::new(open());
        let holder = Holder::free(7);
        free(&first, 7, &[holder.record(1, NOW + 1_000, &uri("a", None))]);
        first.update(NOW);
        let second = first.restart(open());
        second.update(NOW + 1);
        assert!(second.zone.uri(&holder.name).is_some());
        second.update(NOW + 1_000);
        assert_eq!(second.zone.uri(&holder.name), None);
    }

    #[test]
    fn the_own_record_counts_again_after_the_delegation() {
        let bench = Bench::new(store());
        let holder = Holder::free(7);
        let delegation = holder.delegation(1, NOW + 1_000, 20);
        let by_key = holder.delegated(&delegation, 20, 2, LATER, &uri("key", None));
        free(&bench, 7, &[holder.record(1, LATER, &uri("own", None)), delegation, by_key]);
        let part = |now| {
            bench.update(now);
            bench.zone.uri(&holder.name).map(|uri| uri.contains("lno=own"))
        };
        assert_eq!([NOW, NOW + 999, NOW + 1_000].map(part), [Some(false), None, Some(true)]);
    }

    #[test]
    fn a_change_that_fails_is_sent_again() {
        let bench = Bench::new(store());
        let holders = [7, 8, 9].map(|byte| {
            let holder = Holder::free(byte);
            free(&bench, byte, &[holder.record(1, LATER, &uri("a", None))])
        });
        bench.zone.shown().fault = Some(DnsError::TimeLimit);
        assert!(matches!(update(Some(&bench.zone), &bench.shared, NOW), Err(ZoneError::Dns(DnsError::TimeLimit))));
        // the server refuses one name, and the others go in
        bench.zone.shown().fault = None;
        bench.zone.shown().refuses = Some(holders[0].name.clone());
        assert!(matches!(update(Some(&bench.zone), &bench.shared, NOW), Err(ZoneError::Dns(DnsError::Refused(_)))));
        assert_eq!(bench.zone.shown().records.len(), 2);
        bench.zone.shown().refuses = None;
        bench.update(NOW);
        assert_eq!(bench.zone.shown().records.len(), 3);
        // a later change during the sending stays unsent
        let (_, unsent) = bench.shared.lock().plan(LATER, PLANS, CHANGES).unwrap();
        assert_eq!(unsent.len(), 3);
        bench
            .shared
            .lock()
            .put_texts(&holders[0].name, &[holders[0].record(2, 2 * LATER, &uri("b", None))], LATER)
            .unwrap();
        bench.shared.lock().sent(&unsent).unwrap();
        let (_, unsent) = bench.shared.lock().plan(LATER, PLANS, CHANGES).unwrap();
        assert_eq!(unsent.iter().map(|change| &change.name).collect::<Vec<_>>(), [&holders[0].name]);
        assert!(unsent[0].record.as_ref().unwrap().0.contains("lno=b"));
    }

    #[test]
    fn the_zone_follows_the_database() {
        let bench = Bench::new(store());
        let holders = [7, 8, 9].map(|byte| {
            let holder = Holder::free(byte);
            free(&bench, byte, &[holder.record(1, LATER, &uri("a", None))])
        });
        bench.update(NOW);
        let whole = bench.zone.shown().records.clone();
        assert_eq!(compare(&bench.zone, &bench.shared).unwrap(), 0);
        {
            let mut shown = bench.zone.shown();
            shown.records.remove(&holders[0].name);
            shown.records.get_mut(&holders[1].name).unwrap().0 = uri("b", None);
            shown.records.get_mut(&holders[2].name).unwrap().1 = 30;
            shown.records.insert("mallory".into(), (uri("c", None), 300));
        }
        assert_eq!(compare(&bench.zone, &bench.shared).unwrap(), 4);
        bench.update(NOW);
        assert_eq!(bench.zone.shown().records, whole);
        // a name with two records
        let served = bench.zone.read().unwrap();
        let twice = [&served[..1], &served[..]].concat();
        assert_eq!(bench.shared.lock().compare(&twice).unwrap(), 1);
        bench.update(NOW);
        assert_eq!(compare(&bench.zone, &bench.shared).unwrap(), 0);
    }

    #[test]
    fn an_unknown_name_gets_no_record() {
        let bench = Bench::new(store());
        let (alice, alias) = (Holder::paid("alice", 2), Holder::free(7));
        bench.follow(NOW);
        bench.add(&alice, &[&alice.record(1, LATER, &uri("a", None))]);
        free(&bench, 7, &[alias.record(1, LATER, &uri("a", None))]);
        let empty = || {
            bench.zone.shown().records.clear();
            compare(&bench.zone, &bench.shared).unwrap();
            bench.update(NOW);
            bench.shown()
        };
        // the state became unknown before the server had the record, and after the server lost it
        for state in [ChainState::NotRead, ChainState::Unknown] {
            bench.shared.lock().set_chain(state, NOW).unwrap();
            assert_eq!(empty(), [alias.name.as_str()], "{state:?}");
            bench.step(NOW);
            assert_eq!(bench.shown(), ["alice", &alias.name], "{state:?}");
        }
        bench.chain.set("alice", Fate::Unknown("no answer".into()));
        bench.chain.add(vec![]);
        assert_eq!((bench.follow(NOW), empty()), (ChainState::Known, vec![alias.name.clone()]));
        // the end of a record waits for nothing
        bench.chain.set("alice", Fate::Held { expiry: FIRST + 100, tip: 0 });
        bench.step(NOW);
        bench.shared.lock().set_chain(ChainState::Unknown, NOW).unwrap();
        bench.update(NOW + DAY);
        assert_eq!(bench.shown(), [alias.name]);
    }

    /// Alice with a record that has to leave at this time.
    fn ending(until: u64) -> (Bench, Holder) {
        let (bench, alice) = (Bench::new(store()), Holder::paid("alice", 2));
        bench.follow(NOW);
        let end = until + u64::from(MAX_TTL) + REMOVAL_TIME;
        bench.add(&alice, &[&alice.record(1, end, &uri("old", None))]);
        bench.update(NOW);
        assert_eq!(bench.zone.uri("alice"), Some(uri("old", None)));
        (bench, alice)
    }

    #[test]
    fn an_old_record_leaves_at_its_end_while_the_next_one_waits() {
        let until = NOW + 1_000;
        let next = |holder: &Holder, seq, end| holder.record(seq, end, &uri(&format!("next{seq}"), None));
        let put = |bench: &Bench, text: String| {
            bench.shared.lock().put_texts("alice", &[text], NOW).unwrap();
        };
        let unknown = |bench: &Bench| bench.shared.lock().set_chain(ChainState::Unknown, NOW).unwrap();
        // the server of the zone takes no change until the state of the name is unknown
        let (bench, alice) = ending(until);
        put(&bench, next(&alice, 2, LATER));
        bench.zone.shown().fault = Some(DnsError::TimeLimit);
        update(Some(&bench.zone), &bench.shared, NOW).unwrap_err();
        bench.zone.shown().fault = None;
        unknown(&bench);
        bench.update(until - 1);
        assert_eq!(bench.zone.uri("alice"), Some(uri("old", None)));
        bench.update(until);
        assert_eq!(bench.zone.uri("alice"), None);
        // the next one goes there when the state is known again
        assert!(!bench.shared.lock().zone("alice").unwrap().unwrap().1);
        bench.step(until);
        assert_eq!(bench.zone.uri("alice"), Some(uri("next2", None)));

        // the server took a record with an earlier end, and its answer got lost
        let (bench, alice) = ending(until);
        put(&bench, next(&alice, 2, NOW + 830));
        bench.zone.shown().loses = true;
        update(Some(&bench.zone), &bench.shared, NOW).unwrap_err();
        assert_eq!(bench.zone.uri("alice"), Some(uri("next2", None)));
        bench.zone.shown().loses = false;
        put(&bench, next(&alice, 3, LATER));
        unknown(&bench);
        bench.update(NOW + 499);
        assert_eq!(bench.zone.uri("alice"), Some(uri("next2", None)));
        bench.update(NOW + 500);
        assert_eq!(bench.zone.uri("alice"), None);

        // the server has the second record when the third one is planned
        let (bench, alice) = ending(until);
        put(&bench, next(&alice, 2, NOW + 2_000));
        let (_, unsent) = bench.shared.lock().plan(NOW, PLANS, CHANGES).unwrap();
        bench.zone.change(&unsent.iter().map(as_change).collect::<Vec<_>>()).unwrap();
        put(&bench, next(&alice, 3, LATER));
        bench.shared.lock().sent(&unsent).unwrap();
        unknown(&bench);
        for (now, shown) in [(until, true), (NOW + 1_669, true), (NOW + 1_670, false)] {
            bench.update(now);
            assert_eq!(bench.zone.uri("alice").is_some(), shown, "{now}");
        }
    }

    #[test]
    fn an_old_record_leaves_at_its_end_if_the_server_refuses_the_next_one() {
        let until = NOW + 1_000;
        let (bench, alice) = ending(until);
        let next = alice.record(2, LATER, &uri("next", None));
        bench.shared.lock().put_texts("alice", &[next], NOW).unwrap();
        bench.zone.shown().refuses = Some("alice".into());
        for (now, shown) in [(NOW, true), (until - 1, true), (until, false), (until + 1, false)] {
            assert!(matches!(update(Some(&bench.zone), &bench.shared, now), Err(ZoneError::Dns(DnsError::Refused(_)))));
            assert_eq!(bench.zone.uri("alice").is_some(), shown, "{now}");
        }
        bench.zone.shown().refuses = None;
        bench.update(until + 2);
        assert_eq!(bench.zone.uri("alice"), Some(uri("next", None)));
    }

    #[test]
    fn a_record_of_a_due_name_waits() {
        let (bench, alice) = ending(NOW + 5 * DAY);
        bench.shared.lock().put_texts("alice", &[alice.record(2, LATER, &uri("next", None))], NOW).unwrap();
        // a payment arrives before the server gets the record, and the source stays good
        let payment = spend(outpoint(90), addresses("alice").renewal);
        bench.chain.add(vec![payment]);
        assert_eq!(bench.blocks(NOW), ChainState::Known);
        bench.update(NOW);
        assert_eq!(bench.zone.uri("alice"), Some(uri("old", None)));
        bench.step(NOW);
        assert_eq!(bench.zone.uri("alice"), Some(uri("next", None)));
    }

    #[test]
    fn a_comparison_removes_what_must_be_gone() {
        let (bench, alice) = ending(NOW + 5 * DAY);
        let old = bench.zone.shown().records.clone();
        let back = || {
            bench.zone.shown().records = old.clone();
            assert_eq!(compare(&bench.zone, &bench.shared).unwrap(), 1);
            bench.update(NOW);
            bench.zone.uri("alice")
        };
        // the server gives an earlier record again, whose end nobody knows
        bench.shared.lock().put_texts("alice", &[alice.record(2, LATER, &uri("next", None))], NOW).unwrap();
        bench.update(NOW);
        assert_eq!(back(), Some(uri("next", None)));
        bench.shared.lock().set_chain(ChainState::Unknown, NOW).unwrap();
        assert_eq!(back(), None);
        bench.step(NOW);
        assert_eq!(bench.zone.uri("alice"), Some(uri("next", None)));
        // the token is spent
        bench.chain.add(vec![spend(outpoint(2), addresses("bob").claim)]);
        bench.step(NOW);
        assert!(bench.shown().is_empty());
        assert_eq!(back(), None);
        assert_eq!(compare(&bench.zone, &bench.shared).unwrap(), 0);
    }

    #[test]
    fn a_removal_needs_no_write_to_the_database() {
        let bench = Bench::new(store());
        bench.follow(NOW);
        let [alice, bob] = [("alice", 2), ("bob", 3)].map(|(name, byte)| Holder::paid(name, byte));
        bench.add(&alice, &[&alice.record(1, LATER, &uri("a", None))]);
        bench.add(&bob, &[&bob.record(1, NOW + 1_000, &uri("a", None))]);
        // more than one message takes
        let count = CHANGES as u8 + 5;
        (0..count).for_each(|byte| {
            let holder = Holder::free(100 + byte);
            free(&bench, 100 + byte, &[holder.record(1, NOW + 1_000, &uri("a", None))]);
        });
        let stays = free(&bench, 7, &[Holder::free(7).record(1, LATER, &uri("a", None))]);
        bench.update(NOW);
        assert_eq!(bench.shown().len(), usize::from(count) + 3);
        let takes_writes = |takes: bool| {
            let sql = format!("PRAGMA query_only = {}", if takes { "OFF" } else { "ON" });
            bench.shared.lock().db.execute_batch(&sql).unwrap();
        };
        let fails = |now| {
            let result = update(Some(&bench.zone), &bench.shared, now);
            assert!(matches!(result, Err(ZoneError::Store(_))), "{now}: {result:?}");
            assert!(!bench.shared.lock().plans);
        };
        takes_writes(false);
        fails(NOW + 1_000);
        assert_eq!(bench.shown(), ["alice", &stays.name]);
        // each removal goes there once
        let messages = bench.zone.shown().messages;
        fails(NOW + 1_001);
        assert_eq!(bench.zone.shown().messages, messages);
        // the state of the paid name gets unknown, and it stays so for a day
        bench.chain.made().fault = Some(rgb_names_chain::SourceError::TimeOut);
        assert_eq!(bench.follow(NOW + 1_001), ChainState::Unknown);
        fails(NOW + DAY - 1);
        assert_eq!(bench.shown(), ["alice", &stays.name]);
        fails(NOW + DAY);
        assert_eq!(bench.shown(), [stays.name.as_str()]);
        // then the database takes writes again
        takes_writes(true);
        bench.update(NOW + DAY);
        assert_eq!(bench.shown(), [stays.name.as_str()]);
        bench.chain.made().fault = None;
        bench.step(NOW + DAY);
        assert_eq!(bench.shown(), ["alice", &stays.name]);
        assert_eq!(compare(&bench.zone, &bench.shared).unwrap(), 0);
    }

    #[test]
    fn a_state_that_the_database_does_not_take_counts() {
        let bench = Bench::new(store());
        bench.follow(NOW);
        let names = [("alice", 2), ("bob", 3), ("carol", 4), ("dave", 5)];
        for (name, byte) in names {
            let holder = Holder::paid(name, byte);
            bench.add(&holder, &[&holder.record(1, LATER, &uri("a", None))]);
        }
        bench.step(NOW);
        let takes_writes = |takes: bool| {
            let sql = format!("PRAGMA query_only = {}", if takes { "OFF" } else { "ON" });
            bench.shared.lock().db.execute_batch(&sql).unwrap();
        };
        takes_writes(false);
        let send = |now| drop(update(Some(&bench.zone), &bench.shared, now));
        // two tokens move in different blocks, and no plan of a name is due
        for byte in [2, 3] {
            bench.chain.add(vec![spend(outpoint(byte), ScriptBuf::new_op_return([1]))]);
        }
        assert_eq!(bench.blocks(NOW), ChainState::Unknown);
        send(NOW);
        assert_eq!(bench.shown(), ["carol", "dave"]);
        let messages = bench.zone.shown().messages;
        send(NOW + DAY - 1);
        assert_eq!((bench.shown().len(), bench.zone.shown().messages), (2, messages));
        // no message reaches the server, and then it removes the others and its answer is lost
        bench.zone.shown().fault = Some(DnsError::TimeLimit);
        send(NOW + DAY);
        bench.zone.shown().fault = None;
        assert_eq!(bench.shown().len(), 2);
        bench.zone.shown().loses = true;
        send(NOW + DAY);
        bench.zone.shown().loses = false;
        assert!(bench.shown().is_empty());
        // the blocks leave the chain, and the database takes writes again
        bench.chain.cut(2);
        takes_writes(true);
        let whole = |now| {
            bench.step(now);
            assert_eq!(bench.shown(), names.map(|(name, _)| name));
            assert!(!bench.shared.lock().is_behind());
            assert_eq!(compare(&bench.zone, &bench.shared).unwrap(), 0);
        };
        whole(NOW + DAY);
        // the source fails, first without and then with a write, and carol is read in between
        bench.chain.made().fault = Some(rgb_names_chain::SourceError::TimeOut);
        takes_writes(false);
        assert_eq!(bench.blocks(NOW + DAY), ChainState::Unknown);
        takes_writes(true);
        let known = bench.shared.lock().due(FIRST + 101).unwrap();
        let known = known.into_iter().find(|known| known.label == "carol").unwrap();
        let held = Fate::Held { expiry: FIRST + 100, tip: bench.chain.last().0 };
        bench.shared.lock().set_fate(&known, &held, NOW + 2 * DAY).unwrap();
        bench.chain.made().fault = None;
        whole(NOW + 2 * DAY);
        bench.chain.made().fault = Some(rgb_names_chain::SourceError::TimeOut);
        takes_writes(false);
        assert_eq!(bench.blocks(NOW + 2 * DAY), ChainState::Unknown);
        takes_writes(true);
        assert_eq!(bench.blocks(NOW + 2 * DAY), ChainState::Unknown);
        bench.update(NOW + 3 * DAY);
        assert!(bench.shown().is_empty());
    }

    #[test]
    fn a_removal_that_the_database_cannot_note_stops_no_other() {
        let bench = Bench::new(store());
        let holders: Vec<_> = (0..2 * CHANGES as u8 + 1).map(|byte| Holder::free(100 + byte)).collect();
        for (byte, holder) in holders.iter().enumerate() {
            free(&bench, 100 + byte as u8, &[holder.record(1, LATER, &uri("a", None))]);
        }
        bench.update(NOW);
        // the plan has every removal, and the database takes no later write
        for holder in &holders {
            bench.shared.lock().put_texts(&holder.name, &[holder.record(2, 0, &uri("a", None))], NOW).unwrap();
        }
        bench.shared.lock().plan(NOW, PLANS, 0).unwrap();
        bench.shared.lock().db.execute_batch("PRAGMA query_only = ON").unwrap();
        assert!(matches!(update(Some(&bench.zone), &bench.shared, NOW), Err(ZoneError::Store(_))));
        assert!(bench.shown().is_empty());
    }

    #[test]
    fn a_new_start_plans_every_name_again() {
        let folder = tempfile::tempdir().unwrap();
        let open = || crate::store::Store::open(&folder.path().join("store"), rules(), NOW).unwrap();
        let bench = Bench::new(open());
        let holder = free(&bench, 7, &[Holder::free(7).record(1, LATER, &uri("a", None))]);
        bench.update(NOW);
        // the plan of a program with other rules
        bench.shared.lock().db.execute("UPDATE zone SET uri = 'other', ends = 1, until = 1", []).unwrap();
        let bench = bench.restart(open());
        bench.update(NOW);
        assert_eq!(bench.zone.uri(&holder.name), Some(uri("a", None)));
        assert_eq!(compare(&bench.zone, &bench.shared).unwrap(), 0);
    }

    #[test]
    fn a_root_that_is_no_longer_served() {
        let (alice, bob, alias) = (Holder::paid("alice", 2), Holder::paid("bob", 3), Holder::free(7));
        for free in [false, true] {
            let folder = tempfile::tempdir().unwrap();
            let open = |rules| crate::store::Store::open(&folder.path().join("store"), rules, NOW).unwrap();
            let bench = Bench::new(open(rules()));
            bench.follow(NOW);
            bench.add(&alice, &[&alice.record(1, LATER, &uri("a", None))]);
            bench.add(&bob, &[&bob.record(1, NOW + 1_000, &uri("a", None))]);
            self::free(&bench, 7, &[alias.record(1, LATER, &uri("a", None))]);
            bench.update(NOW);
            let whole = bench.shown();
            assert_eq!(whole.len(), 3);

            let mut other = rules();
            other.roots.free = Some([9; 32]);
            let refused = crate::store::Store::open(&folder.path().join("store"), other, NOW).map(|_| ());
            assert!(matches!(refused, Err(StoreError::OtherRoot)));
            let mut less = rules();
            if free {
                less.roots.free = None
            } else {
                less.roots.paid = None
            }
            let bench = bench.restart(open(less));
            bench.update(NOW);
            let (served, ended): (&[&Holder], _) = if free { (&[&alice, &bob], &alias) } else { (&[&alias], &alice) };
            let mut names: Vec<_> = served.iter().map(|holder| holder.name.clone()).collect();
            names.sort();
            assert_eq!(bench.shown(), names);
            {
                let mut store = bench.shared.lock();
                let fault = store.fault(&store.name(&ended.name).unwrap().unwrap()).map(|e| e.to_string());
                assert_eq!(fault.as_deref(), Some("the publisher does not serve the root of this name"));
                assert_eq!(store.proof(&ended.name).unwrap(), None);
                let text = ended.record(2, LATER, &uri("b", None));
                assert!(matches!(store.put_texts(&ended.name, &[text], NOW), Err(NotStored::NoName)));
            }
            // the plan of the other names goes on
            bench.follow(NOW);
            let first = served[0];
            let next = first.record(2, LATER, &uri("b", None));
            bench.shared.lock().put_texts(&first.name, &[next], NOW).unwrap();
            bench.update(NOW + 1_000);
            assert_eq!(bench.shown(), std::slice::from_ref(&first.name));
            assert!(bench.zone.uri(&first.name).unwrap().contains("lno=b"));

            let bench = bench.restart(open(rules()));
            bench.follow(NOW);
            bench.update(NOW);
            assert!(whole.iter().filter(|name| *name != "bob").all(|name| bench.shown().contains(name)));
        }
    }

    #[test]
    fn a_name_with_a_wrong_value_stops_no_other() {
        for wrong in ["script = NULL", "output = x'00'", "owner = x'00'"] {
            let bench = Bench::new(store());
            bench.follow(NOW);
            let holders = [("alice", 2), ("bob", 3)].map(|(name, byte)| Holder::paid(name, byte));
            holders.iter().for_each(|name| bench.add(name, &[&name.record(1, LATER, &uri("a", None))]));
            bench.update(NOW);
            assert_eq!(bench.shown(), ["alice", "bob"]);
            let sql = format!("UPDATE names SET {wrong}, due = 1, plan_at = 0 WHERE name = 'alice'");
            bench.shared.lock().db.execute(&sql, []).unwrap();
            bench.chain.set("bob", Fate::Held { expiry: FIRST + 200, tip: 0 });
            bench.chain.add(vec![]);
            bench.step(NOW);
            assert_eq!(bench.shown(), ["bob"], "{wrong}");
            let store = bench.shared.lock();
            let row = |name| store.name(name).unwrap().unwrap();
            assert!(matches!(store.fault(&row("alice")), Some(StoreError::Broken(_))), "{wrong}");
            assert_eq!(row("bob").expiry, Some(FIRST + 200));
        }
    }

    #[test]
    fn the_status_shows_plans_that_fail() {
        let running = Running::new(|_| {});
        let plans = |running: &Running| running.get("/v1/status").1["plans"].clone();
        assert_eq!(plans(&running), "good");
        let rename = |from, to| {
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            running.publisher.shared.lock().db.execute_batch(&sql).unwrap();
        };
        rename("zone", "away");
        running.until("the plans fail", |running| plans(running) == "failed");
        rename("away", "zone");
        running.until("the plans are good again", |running| plans(running) == "good");
        // one name fails, and the others do not
        let holder = Holder::free(7);
        assert_eq!(running.put(&holder, &[&running.record(&holder, 1)]).0, 200);
        let state = || {
            let status = running.get(&format!("/v1/names/{}/status", holder.name)).1;
            (status["state"].clone(), status["reason"].clone())
        };
        assert_eq!(state().0, "good");
        running.publisher.shared.lock().db.execute("UPDATE texts SET text = 'wrong'", []).unwrap();
        assert_eq!(state(), ("not-good".into(), "the database holds a wrong value: a text".into()));
    }

    #[test]
    fn the_removals_go_first() {
        let bench = Bench::new(store());
        let [first, last] = {
            let mut holders = [7, 8].map(Holder::free);
            holders.sort_by(|a, b| a.name.cmp(&b.name));
            holders
        };
        let add = |holder: &Holder, seq, expires| {
            let text = holder.record(seq, expires, &uri("a", None));
            bench.shared.lock().put_texts(&holder.name, &[text], NOW).unwrap();
        };
        add(&last, 1, LATER);
        bench.update(NOW);
        // the first name in the order of the alphabet is new, and the last one ends
        add(&first, 1, LATER);
        add(&last, 2, NOW + 1);
        let (_, unsent) = bench.shared.lock().plan(NOW, PLANS, 1).unwrap();
        assert_eq!(
            unsent.iter().map(|change| (&change.name, &change.record)).collect::<Vec<_>>(),
            [(&last.name, &None)]
        );
    }

    #[test]
    fn the_directory_lists_only_what_counts() {
        let bench = Bench::new(store());
        bench.follow(NOW);
        let [alice, bob, carol] = [("alice", 2), ("bob", 3), ("carol", 4)].map(|(name, byte)| Holder::paid(name, byte));
        let delegation = bob.delegation(1, NOW + 1_000, 20);
        bench.add(&alice, &[&alice.record(1, NOW + 2_000, &uri("a", None))]);
        bench.add(&bob, &[&delegation, &bob.delegated(&delegation, 20, 1, LATER, &uri("a", None))]);
        bench.add(&carol, &[&carol.record(1, LATER, &uri("a", None))]);
        // no plan runs between the ends of the texts
        let ends = [(0, 3), (999, 3), (1_000, 2), (1_999, 2), (2_000, 1)];
        let names = ["alice", "bob", "carol"];
        for (later, count) in ends {
            let expected = match count {
                3 => names.to_vec(),
                2 => vec!["alice", "carol"],
                _ => vec!["carol"],
            };
            assert_eq!(bench.directory(false, NOW + later), expected, "{later}");
        }
        assert!(bench.directory(true, NOW).is_empty());
        let entries = bench.shared.lock().directory(false, "", 10, NOW).unwrap();
        let delegations: Vec<_> = entries.into_iter().map(|entry| entry.delegation).collect();
        assert_eq!(delegations, [None, Some(digest(&delegation)), None]);
        // the state of the name counts before the next plan
        bench.chain.set("carol", Fate::Gone { why: "spent".into(), tip: 0 });
        bench.chain.add(vec![]);
        bench.follow(NOW);
        assert_eq!(bench.directory(false, NOW), ["alice", "bob"]);
    }

    #[test]
    fn an_alias_has_a_limit() {
        let mut store = store();
        store.rules.limits.aliases = 2;
        let holder = Holder::free;
        let add = |store: &mut crate::store::Store, byte, now, expires| {
            let text = holder(byte).record(now, expires, &uri("a", None));
            store.put_texts(&holder(byte).name, &[text], now).map(|_| ()).map_err(|e| e.to_string())
        };
        let end = NOW + 1_000;
        assert_eq!(add(&mut store, 7, NOW, end), Ok(()));
        assert_eq!(add(&mut store, 8, NOW, LATER * 2), Ok(()));
        let full = Err("the publisher takes no more free names".into());
        assert_eq!(add(&mut store, 9, NOW, LATER), full);
        assert_eq!(add(&mut store, 7, NOW + 1, end), Ok(()));
        // an alias without a live record leaves the count after 30 days
        assert_eq!(add(&mut store, 9, end + 30 * DAY - 1, LATER * 2), full);
        assert_eq!(add(&mut store, 9, end + 30 * DAY, LATER * 2), Ok(()));
        assert_eq!(add(&mut store, 7, end + 30 * DAY, LATER * 2), full);
        let kept = store.proof(&holder(9).name).unwrap().unwrap();
        assert_eq!((kept.consignment, kept.texts.len()), (None, 1));
        assert_eq!(digest(&kept.texts[0]), store.name(&holder(9).name).unwrap().unwrap().record.unwrap());
    }
}
