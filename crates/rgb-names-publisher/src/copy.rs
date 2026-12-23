//! Copies the proofs of another publisher through its feed. Every proof goes through the six checks of this publisher,
//! so the other one can only hide a proof.
use std::time::Duration;

use rgb_names::label::has_alias_form;
use rgb_names_resolver::http::{Address, Client, Found, HttpError};
use rgb_names_verify::{Proof, check};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;

use crate::log::note;
use crate::publisher::{Accepted, Publisher, Refused};
use crate::store::{Store, StoreError, int};
use crate::texts::Outcome;

/// So many names can wait for their copy. The next part of the feed is read when there are fewer.
const WAITING: u64 = 1_000;
/// A name whose proof is refused so often is given up until the feed names it again.
const TRIES: u32 = 10;
/// Seconds until the second try. Each later wait is twice as long.
const FIRST_WAIT: u64 = 60;
/// The most bytes of one part of the feed.
const MAX_PAGE: u64 = 64 * 1024;
/// The longest pause that the other publisher can ask for.
const LONGEST_PAUSE: u64 = 60 * 60;

/// The publisher whose proofs this one copies.
pub struct Other {
    address: Address,
    client: Client,
}

impl Other {
    pub fn new(address: Address) -> Self {
        Other { address, client: Client::default() }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[error(transparent)]
    Http(#[from] HttpError),
    #[error("it serves neither the paid root nor the free root of this publisher")]
    OtherRoots,
    #[error("the feed of its names is not readable")]
    Feed,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Refused(#[from] Refused),
}

impl CopyError {
    /// The time that the other publisher asks for before the next question.
    pub fn wait(&self) -> Duration {
        match self {
            CopyError::Http(HttpError::Status { wait: Some(wait), .. }) => {
                Duration::from_secs((*wait).min(LONGEST_PAUSE))
            }
            _ => Duration::ZERO,
        }
    }
}

/// One part of the feed `/v1/changes`.
#[derive(Deserialize)]
struct Page {
    feed: String,
    changes: Vec<Change>,
    next: u64,
}

#[derive(Deserialize)]
struct Change {
    name: String,
}

/// Which names both publishers serve.
#[derive(Clone, Copy)]
struct Kinds {
    paid: bool,
    free: bool,
}

/// Reads the feed to its end and copies every proof whose time has come. A failure of the other publisher ends the
/// round, and the next one goes on at the same place.
pub fn round(publisher: &Publisher, other: &Other) -> Result<(), CopyError> {
    let document = other.client.document(&other.address)?;
    let (paid, free) = (publisher.roots.paid.as_ref().map(|root| root.contract_id()), publisher.roots.free);
    let same = |own: Option<[u8; 32]>, other: Option<[u8; 32]>| own.is_some() && own == other;
    let kinds = Kinds { paid: same(paid, document.paid_root), free: same(free, document.free_root) };
    if !kinds.paid && !kinds.free {
        return Err(CopyError::OtherRoots);
    }
    loop {
        let more = read_page(publisher, other, kinds)?;
        while let Some(name) = {
            let now = publisher.clock.now();
            publisher.shared.lock().next_copy(now)?
        } {
            if publisher.shared.stops() {
                return Ok(());
            }
            copy(publisher, other, &name)?;
        }
        if !more {
            return Ok(());
        }
    }
}

/// Notes the names of the next part of the feed. False at the end of the feed, or if too many names wait.
fn read_page(publisher: &Publisher, other: &Other, kinds: Kinds) -> Result<bool, CopyError> {
    // the places also belong to the roots, because the names of another root were left out
    let key = |feed: &str| format!("{} {feed} {} {}", other.address, kinds.paid, kinds.free);
    let (waiting, (stored, mut after)) = {
        let store = publisher.shared.lock();
        (store.copies()?, store.copied()?)
    };
    if waiting >= WAITING {
        return Ok(false);
    }
    let ask = |after: u64| -> Result<Page, CopyError> {
        let page = other.client.get(&other.address, &format!("/v1/changes?after={after}"), MAX_PAGE)?;
        serde_json::from_slice(&page).map_err(|_| CopyError::Feed)
    };
    let mut page = ask(after)?;
    if key(&page.feed) != stored && after > 0 {
        after = 0;
        page = ask(after)?;
    }
    let names = page.changes.into_iter().map(|change| change.name).filter(|name| serves(publisher, kinds, name));
    publisher.shared.lock().add_copies(&key(&page.feed), page.next, &names.collect::<Vec<_>>())?;
    // a feed that does not go on would never end
    Ok(page.next > after)
}

fn serves(publisher: &Publisher, kinds: Kinds, name: &str) -> bool {
    if has_alias_form(name) {
        return kinds.free && rgb_names::alias::decode(name).is_ok();
    }
    kinds.paid && publisher.roots.paid.as_ref().is_some_and(|root| root.check_label(name).is_ok())
}

/// What happens with a name after a try.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// The publisher has what counts of the proof, or it can never take it.
    Done,
    /// The proof can count after this time in seconds.
    After(u64),
    /// The proof is refused. Its state can still change with the next blocks.
    Refused(String),
}

fn copy(publisher: &Publisher, other: &Other, name: &str) -> Result<(), CopyError> {
    let next = match fetch(publisher, other, name)? {
        Ok(None) => Next::Done,
        Ok(Some(proof)) => add(publisher, &proof)?,
        Err(why) => Next::Refused(why),
    };
    let now = publisher.clock.now();
    let mut store = publisher.shared.lock();
    match next {
        Next::Done => store.end_copy(name)?,
        Next::After(wait) => store.delay_copy(name, now.saturating_add(wait.max(1)))?,
        Next::Refused(why) => {
            note(format_args!("the proof of {name} from the other publisher: {why}"));
            store.refuse_copy(name, now)?;
        }
    }
    Ok(())
}

/// The proof of the name. None if this publisher has the same, or if the other one has no good proof now.
fn fetch(publisher: &Publisher, other: &Other, name: &str) -> Result<Result<Option<Proof>, String>, CopyError> {
    let path = format!("/v1/names/{name}");
    let limit = publisher.config.limits.proof_bytes() as u64;
    let tag = publisher.proof_tag(name)?;
    let found = match tag {
        Some(tag) => other.client.get_new(&other.address, &path, &tag, limit),
        None => other.client.get(&other.address, &path, limit).map(Found::New),
    };
    let json = match found {
        Ok(Found::New(json)) => json,
        Ok(Found::Same) | Err(HttpError::Status { status: 404, .. }) => return Ok(Ok(None)),
        Err(e @ HttpError::TooLong(_)) => return Ok(Err(e.to_string())),
        Err(e) => return Err(e.into()),
    };
    Ok(match Proof::from_json(&json) {
        Ok(proof) if proof.name == name => Ok(Some(proof)),
        Ok(_) => Err("it is the proof of another name".into()),
        Err(e) => Err(e.to_string()),
    })
}

fn add(publisher: &Publisher, proof: &Proof) -> Result<Next, Refused> {
    let accepted = match publisher.add_proof(proof, None) {
        // a withdrawal gives no record, and it has to replace the record that this publisher has
        Err(Refused::Check { check: check::RECORD, .. }) => {
            match publisher.add_texts(&proof.name, &proof.texts, None) {
                Err(Refused::Check { .. } | Refused::NoName) => return Ok(Next::Done),
                result => result,
            }
        }
        result => result,
    };
    match accepted {
        Ok(Accepted { texts, .. }) => {
            let waits = texts.iter().filter_map(|report| match report.outcome {
                Outcome::TooOften(wait) => Some(wait),
                _ => None,
            });
            Ok(waits.max().map_or(Next::Done, Next::After))
        }
        // the own source has no answer now, or it does not have the last blocks
        Err(Refused::Unknown { .. }) => Ok(Next::After(FIRST_WAIT)),
        Err(e @ Refused::Internal) => Err(e),
        Err(refused) => Ok(Next::Refused(refused.to_string())),
    }
}

impl Store {
    /// The feed and the place in it up to which the names are noted.
    fn copied(&self) -> Result<(String, u64), StoreError> {
        let feed = "SELECT value FROM facts WHERE key = 'copied_feed'";
        let feed: Option<String> = self.db.query_row(feed, [], |row| row.get(0)).optional()?;
        let place = "SELECT value FROM facts WHERE key = 'copied_place'";
        let place: Option<i64> = self.db.query_row(place, [], |row| row.get(0)).optional()?;
        Ok((feed.unwrap_or_default(), place.and_then(|place| u64::try_from(place).ok()).unwrap_or(0)))
    }

    /// The number of names that wait for a copy.
    fn copies(&self) -> Result<u64, StoreError> {
        let count: i64 = self.db.query_row("SELECT count(*) FROM copies", [], |row| row.get(0))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    fn add_copies(&mut self, feed: &str, place: u64, names: &[String]) -> Result<(), StoreError> {
        let tx = self.db.transaction()?;
        for name in names {
            tx.prepare_cached("INSERT OR REPLACE INTO copies VALUES (?1, 0, 0)")?.execute([name])?;
        }
        tx.execute("INSERT OR REPLACE INTO facts VALUES ('copied_feed', ?1)", [feed])?;
        tx.execute("INSERT OR REPLACE INTO facts VALUES ('copied_place', ?1)", [int(place)])?;
        Ok(tx.commit()?)
    }

    fn next_copy(&self, now: u64) -> Result<Option<String>, StoreError> {
        let mut query = self.db.prepare_cached("SELECT name FROM copies WHERE due <= ?1 ORDER BY due, name LIMIT 1")?;
        Ok(query.query_row([int(now)], |row| row.get(0)).optional()?)
    }

    fn end_copy(&mut self, name: &str) -> Result<(), StoreError> {
        self.db.execute("DELETE FROM copies WHERE name = ?1", [name])?;
        Ok(())
    }

    fn delay_copy(&mut self, name: &str, due: u64) -> Result<(), StoreError> {
        self.db.execute("UPDATE copies SET due = ?2 WHERE name = ?1", params![name, int(due)])?;
        Ok(())
    }

    fn refuse_copy(&mut self, name: &str, now: u64) -> Result<(), StoreError> {
        let sql = "UPDATE copies SET due = ?2 + (?3 << tries), tries = tries + 1 WHERE name = ?1";
        self.db.execute(sql, params![name, int(now), int(FIRST_WAIT)])?;
        self.db.execute("DELETE FROM copies WHERE name = ?1 AND tries >= ?2", params![name, TRIES])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use bitcoin::hex::DisplayHex;
    use serde_json::{Value, json};

    use super::*;
    use crate::chain::NotProved;
    use crate::clock::Clock;
    use crate::test_parts::{FIRST, Fake, Holder, Running, roots, uri};

    fn mirror_of(address: impl std::fmt::Display) -> Running {
        Running::new(|config| {
            (config.domain, config.dns) = (None, None);
            config.mirror_of = Some(crate::config::MirrorConfig { url: format!("http://{address}"), poll_seconds: 1 });
        })
    }

    fn other(address: impl std::fmt::Display) -> Other {
        Other::new(format!("http://{address}").parse().unwrap())
    }

    fn ids() -> [String; 2] {
        [roots().paid.unwrap().contract_id(), roots().free.unwrap()].map(|id| id.to_lower_hex_string())
    }

    /// The directory of the paid and of the free root.
    fn directories(running: &Running) -> [String; 2] {
        ids().map(|id| running.get(&format!("/v1/directory/{id}")).1.as_str().unwrap_or_default().to_owned())
    }

    #[test]
    fn a_mirror_follows_another_publisher_without_a_zone() {
        let source = Running::new(|_| {});
        let mirror = mirror_of(source.address);
        let (alice, free) = (Holder::paid("alice", 2), Holder::free(7));
        for running in [&source, &mirror] {
            running.chain.prove("alice", Ok(alice.proved(FIRST + 100, running.chain.last())));
        }
        assert_eq!(source.post(&alice.proof(&[&source.record(&alice, 1)])).0, 200);
        assert_eq!(source.put(&free, &[&source.record(&free, 1)]).0, 200);
        let path = |holder: &Holder| format!("/v1/names/{}", holder.name);
        for holder in [&alice, &free] {
            mirror.until("the mirror has the proof", |mirror| mirror.get(&path(holder)).0 == 200);
            assert_eq!(mirror.get(&path(holder)), source.get(&path(holder)));
        }
        assert_eq!(directories(&mirror), directories(&source));
        assert!(directories(&mirror).iter().all(|lines| lines.lines().count() == 1));
        // the mirror checked the paid name itself, and shows no zone
        assert!(mirror.chain.reads().contains(&"alice".into()));
        let (_, status) = mirror.get("/v1/names/alice/status");
        assert_eq!((&status["state"], &status["zone"], &status["sent"]), (&json!("good"), &Value::Null, &json!(false)));
        assert_eq!(mirror.get("/.well-known/rgb-names.json").1["domain"], Value::Null);
        assert!(mirror.zone.shown().records.is_empty());

        // later records and withdrawals
        assert_eq!(source.put(&alice, &[&source.record(&alice, 2)]).0, 200);
        for holder in [&alice, &free] {
            mirror.until("the same record", |mirror| mirror.get(&path(holder)) == source.get(&path(holder)));
            assert_eq!(source.put(holder, &[&holder.record(3, 0, &uri("a", None))]).0, 200);
            mirror.until("the withdrawal", |mirror| mirror.get(&path(holder)) == source.get(&path(holder)));
        }
        assert_eq!([directories(&mirror), directories(&source)], [[""; 2], [""; 2]]);
        assert_eq!(mirror.publisher.shared.lock().copies().unwrap(), 0);
    }

    #[test]
    fn a_refused_proof_is_tried_again_and_then_given_up() {
        let folder = tempfile::tempdir().unwrap();
        let clock = folder.path().join("clock");
        let source = Running::new(|_| {});
        let mirror = Running::at(Clock::with_test_offset(clock.clone()), |_| {});
        let alice = Holder::paid("alice", 2);
        let add = |seq| {
            source.chain.prove("alice", Ok(alice.proved(FIRST + 100, source.chain.last())));
            assert_eq!(source.post(&alice.proof(&[&source.record(&alice, seq)])).0, 200);
        };
        let other = other(source.address);
        let tries = |offset: u64| {
            fs::write(&clock, offset.to_string()).unwrap();
            round(&mirror.publisher, &other).unwrap();
            mirror.chain.reads().len()
        };
        let waits = || mirror.publisher.shared.lock().copies().unwrap();
        add(1);
        mirror.chain.reads();
        let refuse = || mirror.chain.prove("alice", Err(NotProved::Refused { check: 5, why: "spent".into() }));
        refuse();
        assert_eq!([0, 0, 58, 62, 120, 184].map(tries), [1, 0, 0, 1, 0, 1]);
        assert_eq!((mirror.get("/v1/names/alice").0, waits()), (404, 1));
        let mut offset = 184;
        for step in 2..TRIES - 1 {
            offset += (FIRST_WAIT << step) + 2;
            assert_eq!(tries(offset), 1, "{step}");
        }
        assert_eq!(waits(), 0);
        assert_eq!(tries(offset + 1_000_000), 0);

        // a source without an answer is no refusal, and a change of the name starts again
        mirror.chain.prove("alice", Err(NotProved::Unknown { check: 3, why: "no connection".into() }));
        add(2);
        for _ in 0..2 * TRIES {
            offset += FIRST_WAIT + 2;
            assert_eq!((tries(offset), waits()), (1, 1));
        }
        mirror.chain.prove("alice", Ok(alice.proved(FIRST + 100, mirror.chain.last())));
        assert_eq!((tries(offset + FIRST_WAIT + 2), waits()), (1, 0));
        assert_eq!(mirror.get("/v1/names/alice"), source.get("/v1/names/alice"));
    }

    /// The document of a publisher with the roots of the tests.
    fn document() -> String {
        let [paid, free] = ids();
        json!({ "interface": "https://publisher.example", "paidRoot": paid, "freeRoot": free }).to_string()
    }

    #[test]
    fn a_wrong_publisher_brings_no_name() {
        let mirror = Running::new(|_| {});
        let (alice, free, foreign) = (Holder::paid("alice", 2), Holder::free(7), Holder::free(8));
        let good = free.proof(&[&mirror.record(&free, 1)]);
        let changed = Proof { texts: vec![good.texts[0].replace("seq:1", "seq:2")], ..good.clone() };
        let stolen = foreign.proof(&[&mirror.record(&free, 1)]);
        let checksum = format!("k1{}", "q".repeat(58));
        let names = [alice.name.as_str(), &free.name, &foreign.name, "../status", "Alice", &checksum, ""];
        let page = |names: &[&str], next: u64| {
            let changes: Vec<_> = names.iter().map(|name| json!({ "place": 1, "name": name })).collect();
            json!({ "feed": "a", "changes": changes, "next": next }).to_string()
        };
        let first = page(&names, 7);
        let end = page(&[], 7);
        let proofs = [
            (alice.name.clone(), good.to_json().unwrap()),
            (free.name.clone(), changed.to_json().unwrap()),
            (foreign.name.clone(), stolen.to_json().unwrap()),
        ];
        let server = Fake::new(move |path| match path {
            "/.well-known/rgb-names.json" => (200, document()),
            "/v1/changes?after=0" => (200, first.clone()),
            "/v1/changes?after=7" => (200, end.clone()),
            path => match proofs.iter().find(|(name, _)| path == format!("/v1/names/{name}")) {
                Some((_, proof)) => (200, proof.clone()),
                None => (500, String::new()),
            },
        });
        round(&mirror.publisher, &other(server.address)).unwrap();
        // it asks only for names that can exist
        assert_eq!(server.requests().iter().filter(|path| path.starts_with("/v1/names/")).count(), 3);
        assert_eq!(directories(&mirror), [""; 2]);
        for holder in [&alice, &free, &foreign] {
            assert_eq!(mirror.get(&format!("/v1/names/{}/status", holder.name)).0, 404);
        }

        let fails = |answer: fn(&str) -> (u16, String)| {
            let server = Fake::new(answer);
            (round(&mirror.publisher, &other(server.address)).unwrap_err(), server.requests().len())
        };
        let (error, _) = fails(|_| (200, json!({ "interface": "", "paidRoot": "00".repeat(32) }).to_string()));
        assert!(matches!(error, CopyError::OtherRoots));
        let (error, _) = fails(|path| (200, if path.starts_with("/v1/c") { "{}".into() } else { document() }));
        assert!(matches!(error, CopyError::Feed));
        let (error, _) = fails(|path| (200, if path.starts_with("/v1/c") { " ".repeat(100_000) } else { document() }));
        assert!(matches!(error, CopyError::Http(HttpError::TooLong(MAX_PAGE))));
        let (error, requests) = fails(|_| (503, String::new()));
        assert!(matches!(error, CopyError::Http(HttpError::Status { status: 503, .. })) && requests == 1);
        // a feed that stands still ends the round
        let still = page(&[], 0);
        let server = Fake::new(move |path| (200, if path.starts_with("/v1/c") { still.clone() } else { document() }));
        round(&mirror.publisher, &other(server.address)).unwrap();
        assert!(server.requests().len() <= 3);
    }

    #[test]
    fn a_new_feed_starts_again() {
        let [first, second] = [(); 2].map(|()| Running::new(|_| {}));
        let mirror = Running::new(|_| {});
        let holders = [7, 8, 9].map(Holder::free);
        let put = |source: &Running, holder: &Holder| {
            assert_eq!(source.put(holder, &[&source.record(holder, 1)]).0, 200);
        };
        let has = |holder: &Holder| mirror.get(&format!("/v1/names/{}", holder.name)).0 == 200;
        holders[..2].iter().for_each(|holder| put(&first, holder));
        put(&second, &holders[2]);
        // both publishers have one address, as after the loss of a database
        let addresses = [first.address, second.address];
        let turn = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let now = turn.clone();
        let front = Fake::new(move |path| {
            let address = addresses[now.load(std::sync::atomic::Ordering::SeqCst)];
            let answer = crate::test_parts::answered(ureq::get(&format!("http://{address}{path}")).call());
            (answer.status(), answer.into_string().unwrap())
        });
        let other = other(front.address);
        round(&mirror.publisher, &other).unwrap();
        assert_eq!(holders.each_ref().map(has), [true, true, false]);
        turn.store(1, std::sync::atomic::Ordering::SeqCst);
        round(&mirror.publisher, &other).unwrap();
        assert_eq!(holders.each_ref().map(has), [true; 3]);
    }

    #[test]
    fn two_mirrors_of_each_other_come_to_rest() {
        let both = [(); 2].map(|()| Running::new(|_| {}));
        let others = both.each_ref().map(|running| other(running.address));
        // the two consignments of one token differ, for example in their history
        let alice = Holder::paid("alice", 2);
        for (running, end) in both.iter().zip(["", " "]) {
            running.chain.prove("alice", Ok(alice.proved(FIRST + 100, running.chain.last())));
            let mut proof = alice.proof(&[&running.record(&alice, 1)]);
            proof.consignment.as_mut().unwrap().extend(end.bytes());
            assert_eq!(running.post(&proof).0, 200);
        }
        let places = || both.each_ref().map(|running| running.get("/v1/changes").1["next"].clone());
        let copy = || {
            round(&both[0].publisher, &others[1]).unwrap();
            round(&both[1].publisher, &others[0]).unwrap();
        };
        copy();
        let before = places();
        copy();
        assert_eq!(places(), before);
        assert_eq!(both.each_ref().map(|running| running.publisher.shared.lock().copies().unwrap()), [0; 2]);
    }
}
