//! What the zone has to show, from the texts, the state of the name and the time.
use rgb_names::select::Selected;
use rgb_names_resolver::full::live_until;
use rusqlite::{Connection, OptionalExtension, params};

use crate::dns::{self, stay};
use crate::log::note;
use crate::store::{ChainState, Name, Rules, StoreError, Tx, changed, int, name, number, optional, read_at};
use crate::texts;

/// The record that the zone has to show, and its end in Unix seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub uri: String,
    pub end: u64,
}

/// One row of the table `zone`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Planned {
    /// None if the name has no record.
    pub wanted: Option<Wanted>,
    pub ttl: u32,
    /// The time of the removal.
    pub until: u64,
    /// False before the first and after the last second in the zone.
    pub shown: bool,
}

impl Planned {
    const NOTHING: Planned = Planned { wanted: None, ttl: 0, until: 0, shown: false };

    /// The plan at `now`. A record that left the zone at its planned time does not come back.
    fn next(before: Option<&Planned>, wanted: Option<Wanted>, now: u64) -> Planned {
        if let Some(before) = before
            && before.wanted == wanted
        {
            return Planned { shown: before.shown && now < before.until, ..before.clone() };
        }
        match wanted {
            None => Planned::NOTHING,
            Some(wanted) => match stay(wanted.end, now) {
                Some(stay) => Planned { wanted: Some(wanted), ttl: stay.ttl, until: stay.until, shown: true },
                None => Planned { wanted: Some(wanted), ..Planned::NOTHING },
            },
        }
    }
}

impl Wanted {
    fn of(selected: &Selected) -> Self {
        let delegation = selected.delegation.as_ref().map(|text| text.statement().expires);
        let end = dns::end(selected.record.statement().expires, delegation, selected.invoice.expiry);
        Wanted { uri: selected.uri.clone(), end }
    }
}

/// A free name needs no chain.
pub fn is_known(name: &Name, chain: ChainState) -> bool {
    name.free || (chain == ChainState::Known && name.unknown_since.is_none())
}

pub fn planned(db: &Connection, name: &str) -> Result<Option<Planned>, StoreError> {
    let mut query = db.prepare_cached("SELECT * FROM zone WHERE name = ?1")?;
    let row = query.query_row([name], |row| {
        let (uri, end): (Option<String>, _) = (row.get("uri")?, number_or_zero(optional(row, "ends")?));
        Ok(Planned {
            wanted: uri.map(|uri| Wanted { uri, end }),
            ttl: row.get::<_, Option<u32>>("ttl")?.unwrap_or(0),
            until: number_or_zero(optional(row, "until")?),
            shown: row.get("shown")?,
        })
    });
    Ok(row.optional()?)
}

fn number_or_zero(number: Option<u64>) -> u64 {
    number.unwrap_or(0)
}

/// The time from which an unknown state removes the record.
///
/// DETAILS.md lets a zone serve an older record until it expires. The limit of the configuration is shorter, because
/// the name can have a new holder. Nothing leaves the zone before the first reading of the chain after a start fails.
fn deadline(db: &Connection, rules: &Rules, chain: ChainState, name: &Name) -> Result<Option<u64>, StoreError> {
    let since = match chain {
        _ if name.free => None,
        ChainState::NotRead => None,
        // the state can be unknown for a longer time than the chain
        ChainState::Unknown => [Some(read_at(db)?), name.unknown_since].into_iter().flatten().min(),
        ChainState::Known => name.unknown_since,
    };
    Ok(since.map(|since| since.saturating_add(rules.unknown_seconds)))
}

fn selected(db: &Tx, rules: &Rules, row: &Name, now: u64) -> Result<(Option<Selected>, Option<u64>), StoreError> {
    row.context(&rules.roots)?;
    let texts = texts::current(db, &row.name, &row.holder)?;
    let (selected, delegation) = texts::select(&texts, rules.roots.network, now);
    Ok((selected.filter(|_| row.held), delegation))
}

/// Plans the name again and notes when the plan has to change without another event.
pub fn renew(tx: &Tx, rules: &Rules, chain: ChainState, label: &str, now: u64) -> Result<(), StoreError> {
    let Some(row) = name(tx, label)? else { return Ok(()) };
    let before = planned(tx, label)?;
    let (selected, delegation) = match selected(tx, rules, &row, now) {
        // a name without a plan leaves the zone, and the others go on
        Err(StoreError::NotServed) => (None, None),
        Err(e @ StoreError::Broken(_)) => {
            note(format_args!("{label}: {e}"));
            (None, None)
        }
        selected => selected?,
    };
    let known = is_known(&row, chain);
    let deadline = deadline(tx, rules, chain, &row)?;
    let wanted = match &selected {
        // a withdrawal counts also while the state is unknown
        None => None,
        Some(selected) if known => Some(Wanted::of(selected)),
        Some(_) if deadline.is_some_and(|deadline| deadline <= now) => None,
        Some(_) => before.as_ref().and_then(|before| before.wanted.clone()),
    };
    let next = Planned::next(before.as_ref(), wanted, now);
    if before.as_ref() != Some(&next) {
        write(tx, label, before.as_ref(), &next)?;
    }

    let record = selected.as_ref().map(|selected| selected.record.statement().digest());
    let digest = selected.as_ref().and_then(|s| s.delegation.as_ref()).map(|text| text.statement().digest());
    let live = selected.as_ref().map_or(row.live_until.min(now), live_until);
    // after the end of the delegation a record of the holder can count
    let times = [next.shown.then_some(next.until), delegation, deadline.filter(|time| *time > now)];
    let plan_at = times.into_iter().flatten().min();
    tx.prepare_cached("UPDATE names SET record = ?2, delegation = ?3, live_until = ?4, plan_at = ?5 WHERE name = ?1")?
        .execute(params![label, record, digest, int(live), plan_at.map(int)])?;
    if record != row.record {
        changed(tx, label)?;
    }
    Ok(())
}

fn write(tx: &Tx, label: &str, before: Option<&Planned>, next: &Planned) -> Result<(), StoreError> {
    let seen = |plan: &Planned| plan.shown.then(|| (plan.wanted.clone(), plan.ttl));
    // the zone of a new name can hold a record that the database does not know
    let same = before.is_some_and(|before| seen(before) == seen(next));
    let (uri, end) = next.wanted.as_ref().map(|wanted| (&wanted.uri, int(wanted.end))).unzip();
    tx.prepare_cached(
        "INSERT INTO zone VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, NULL) ON CONFLICT (name) DO UPDATE SET
         uri = ?2, ends = ?3, ttl = ?4, until = ?5, shown = ?6, sent = sent AND ?7, change = change + 1",
    )?
    .execute(params![label, uri, end, next.ttl, int(next.until), next.shown, same])?;
    Ok(())
}

/// True if the texts select another record than the one that was planned.
pub fn shows_other(
    tx: &Tx,
    rules: &Rules,
    label: &str,
    planned: Option<&Planned>,
    now: u64,
) -> Result<bool, StoreError> {
    let Some(row) = name(tx, label)? else { return Ok(false) };
    let wanted = selected(tx, rules, &row, now)?.0.as_ref().map(Wanted::of);
    Ok(wanted.is_some() && wanted.as_ref() != planned.and_then(|planned| planned.wanted.as_ref()))
}

/// The names whose plan has to change by now.
pub fn due(db: &Connection, now: u64, count: u32) -> Result<Vec<String>, StoreError> {
    let mut query = db.prepare_cached("SELECT name FROM names WHERE plan_at <= ?1 ORDER BY plan_at LIMIT ?2")?;
    let rows = query.query_map(params![int(now), count], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// A change that the server of the zone does not have yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsent {
    pub name: String,
    /// The URI and the TTL. None removes the record.
    pub record: Option<(String, u32)>,
    /// The time of the removal of `record`.
    pub until: u64,
    /// The server can have an earlier record that has to leave now.
    pub ended: bool,
    /// The number of the change, which a later change raises.
    pub change: u64,
}

impl Unsent {
    pub fn removal(name: String, change: u64) -> Self {
        Unsent { name, record: None, until: 0, ended: true, change }
    }
}

/// The removals come first, because they have a time limit. A record waits while the state of its name is unknown, as
/// [`is_known`] says it, but the end of the record before it does not wait.
pub fn unsent(db: &Connection, chain: ChainState, now: u64, count: usize) -> Result<Vec<Unsent>, StoreError> {
    let mut query = db.prepare_cached(
        "SELECT * FROM (SELECT *, coalesce(served_until <= ?3, 0) AS ended, shown = 1 AND EXISTS (SELECT 1 FROM names
           WHERE names.name = zone.name AND (free = 1 OR (?1 AND unknown_since IS NULL))) AS goes
           FROM zone WHERE sent = 0)
         WHERE goes OR shown = 0 OR ended ORDER BY goes AND NOT ended, name LIMIT ?2",
    )?;
    let rows = query.query_map(params![chain == ChainState::Known, int(count as u64), int(now)], |row| {
        let (name, change) = (row.get("name")?, number(row, "change")?);
        let record: Option<String> = row.get("uri")?;
        Ok(match record.filter(|_| row.get("goes").unwrap_or(false)) {
            Some(uri) => {
                let (record, until) = (Some((uri, row.get("ttl")?)), number(row, "until")?);
                Unsent { name, record, until, ended: row.get("ended")?, change }
            }
            None => Unsent::removal(name, change),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Notes before the message that the server can have the new records or those before them, because an answer can be
/// lost. The earlier end counts.
pub fn sending(tx: &Tx, changes: &[Unsent]) -> Result<(), StoreError> {
    let sql = "UPDATE zone SET served_until = min(coalesce(served_until, ?2), ?2) WHERE name = ?1";
    let mut query = tx.prepare_cached(sql)?;
    for Unsent { name, until, .. } in changes.iter().filter(|change| change.record.is_some()) {
        query.execute(params![name, int(*until)])?;
    }
    Ok(())
}

/// Notes that the server of the zone has these changes. A plan that changed meanwhile, or that waits behind a removal,
/// still has to go there.
pub fn sent(tx: &Tx, changes: &[Unsent]) -> Result<(), StoreError> {
    let mut query = tx.prepare_cached(
        "UPDATE zone SET served_until = ?3, sent = sent OR (change = ?2 AND shown = (?3 IS NOT NULL)) WHERE name = ?1",
    )?;
    for Unsent { name, record, until, change, .. } in changes {
        query.execute(params![name, int(*change), record.as_ref().map(|_| int(*until))])?;
    }
    Ok(())
}

/// The names whose record has to leave the server now, without a write to the database.
pub fn ended(db: &Connection, rules: &Rules, chain: ChainState, now: u64) -> Result<Vec<String>, StoreError> {
    // the same rule as in [`deadline`]
    let since = match chain {
        ChainState::NotRead => None,
        ChainState::Known => Some(u64::MAX),
        ChainState::Unknown => Some(read_at(db)?),
    };
    let mut query = db.prepare_cached(
        "SELECT zone.name FROM zone LEFT JOIN names ON names.name = zone.name WHERE served_until IS NOT NULL AND
         (served_until <= ?1 OR shown = 0 OR (free = 0 AND min(coalesce(unknown_since, ?2), ?2) <= ?3))
         ORDER BY zone.name",
    )?;
    let left = now.checked_sub(rules.unknown_seconds).map(int);
    let rows = query.query_map(params![int(now), since.map(int), left], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Marks every name again whose records in the zone differ from the plan. The end of a record that nobody planned is not
/// known, so it has to leave now. `served` is sorted by name.
pub fn compare(tx: &Tx, served: &[dns::Served]) -> Result<usize, StoreError> {
    tx.execute_batch("CREATE TEMP TABLE IF NOT EXISTS served (name TEXT, uri TEXT, ttl INTEGER); DELETE FROM served")?;
    {
        let mut insert = tx.prepare_cached("INSERT INTO served VALUES (?1, ?2, ?3)")?;
        for record in served {
            insert.execute(params![record.name, record.uri, record.ttl])?;
        }
    }
    tx.execute_batch("CREATE INDEX IF NOT EXISTS temp.served_name ON served (name)")?;
    let missing = tx.execute(
        "UPDATE zone SET sent = 0, change = change + 1,
         served_until = CASE WHEN EXISTS (SELECT 1 FROM served WHERE served.name = zone.name) THEN 0 END
         WHERE sent = 1 AND shown = 1 AND (
           (SELECT count(*) FROM served WHERE served.name = zone.name) != 1 OR NOT EXISTS
           (SELECT 1 FROM served WHERE served.name = zone.name AND served.uri = zone.uri AND served.ttl = zone.ttl))",
        [],
    )?;
    let foreign = tx.execute(
        "INSERT INTO zone SELECT DISTINCT name, NULL, NULL, 0, 0, 0, 0, 0, 0 FROM served
         WHERE name NOT IN (SELECT name FROM zone WHERE shown = 1)
         ON CONFLICT (name) DO UPDATE SET sent = 0, change = change + 1, served_until = 0",
        [],
    )?;
    Ok(missing + foreign)
}
