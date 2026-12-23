//! Brings the plan of the database into the zone.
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
    let (planned, unsent) = store.lock().plan(now, PLANS, CHANGES)?;
    let done = planned < PLANS as usize && unsent.len() < CHANGES;
    if unsent.is_empty() {
        return Ok(done);
    }
    let changes: Vec<_> = unsent.iter().map(as_change).collect();
    match server.change(&changes) {
        Ok(()) => store.lock().sent(&unsent)?,
        Err(e @ (DnsError::Connection(_) | DnsError::TimeLimit)) => return Err(e.into()),
        // one bad change must not keep the others out of the zone
        Err(e) => {
            let mut last = Err(e.into());
            for one in unsent.chunks(1) {
                match server.change(&one.iter().map(as_change).collect::<Vec<_>>()) {
                    Ok(()) => store.lock().sent(one)?,
                    Err(e) => last = Err(e.into()),
                }
            }
            return last;
        }
    }
    Ok(done)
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
        let tx = self.db.transaction()?;
        let due = plan::due(&tx, now, plans)?;
        for name in &due {
            plan::renew(&tx, &self.rules, self.chain, name, now)?;
        }
        let unsent = plan::unsent(&tx, changes)?;
        tx.commit()?;
        Ok((due.len(), unsent))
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
    use super::*;
    use crate::dns::{MAX_TTL, REMOVAL_TIME};
    use crate::test_parts::{Bench, DAY, Holder, NOW, digest, store, uri};

    const LATER: u64 = NOW + 10 * DAY;

    fn free(bench: &Bench, byte: u8, texts: &[String]) -> Holder {
        let holder = Holder::free(byte);
        bench.shared.lock().add_texts(&holder.name, texts, NOW).unwrap();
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
        let second = Bench { shared: Shared::new(open()), ..first };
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
            .add_texts(&holders[0].name, &[holders[0].record(2, 2 * LATER, &uri("b", None))], LATER)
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
    fn an_alias_has_a_limit() {
        let mut store = store();
        store.rules.limits.aliases = 2;
        let holder = Holder::free;
        let add = |store: &mut crate::store::Store, byte, now, expires| {
            let text = holder(byte).record(now, expires, &uri("a", None));
            store.add_texts(&holder(byte).name, &[text], now).map(|_| ()).map_err(|e| e.to_string())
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
