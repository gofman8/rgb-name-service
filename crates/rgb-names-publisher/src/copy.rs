//! Copies the proofs of another publisher through its feed. Every proof goes through the six checks of this publisher,
//! so the other one can only hide a proof.
use std::time::Duration;

use rgb_names::label::has_alias_form;
use rgb_names_resolver::http::{Address, Client, Found, HttpError};
use rgb_names_verify::{Proof, ProofFormError, check};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;

use crate::log::note;
use crate::publisher::{Accepted, Publisher, Refused};
use crate::store::{Store, StoreError, int, number};
use crate::texts::Outcome;

/// So many names of one kind can wait for their first try. The next part of the feed is read when there are fewer.
const WAITING: u64 = 1_000;
/// So many names whose copy failed are tried again. Above it the free names and those with the most tries are given up.
const FAILED: u64 = 10_000;
/// Seconds until the second try. Each later wait is twice as long, but after `MAX_DOUBLE` tries it stays the same.
const FIRST_WAIT: u64 = 60;
const MAX_DOUBLE: u32 = 10;
/// The most parts of the feed in one round, for each kind of names.
const PAGES: usize = 100;
/// The most names in one round. A flood of free names gets a small part of it.
const PAID_NAMES: usize = 1_000;
const FREE_NAMES: usize = 100;
/// The most bytes of one part of the feed.
const MAX_PAGE: u64 = 64 * 1024;
/// The longest pause that the other publisher can ask for, in seconds.
const LONGEST_PAUSE: u64 = 60 * 60;

/// The publisher whose log and proofs this one copies.
pub struct Other {
    pub(crate) address: Address,
    pub(crate) client: Client,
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
    Form(#[from] ProofFormError),
    #[error("it is the proof of another name")]
    OtherName,
    #[error(transparent)]
    Store(#[from] StoreError),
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

/// Copies the proofs whose time has come, the paid names before the free ones. True if the next round has work at once.
///
/// A name that fails waits for its next try and stops no other one. Only a failure of the other publisher as a whole
/// ends the round early, and the next one goes on at the same place of the feed.
pub fn round(publisher: &Publisher, other: &Other) -> Result<bool, CopyError> {
    let document = other.client.document(&other.address)?;
    let same = |own: Option<[u8; 32]>, other| own.is_some() && own == other;
    let paid = same(publisher.roots.paid.as_ref().map(|root| root.contract_id()), document.paid_root);
    let free = same(publisher.roots.free, document.free_root);
    if !paid && !free {
        return Err(CopyError::OtherRoots);
    }
    let mut more = false;
    if paid {
        more |= copy_names(publisher, other, false, PAID_NAMES)?;
    }
    if free {
        more |= copy_names(publisher, other, true, FREE_NAMES)?;
    }
    Ok(more)
}

/// Reads the feed for the names of one kind and copies at most `most` of them. True if some can be left.
fn copy_names(publisher: &Publisher, other: &Other, free: bool, most: usize) -> Result<bool, CopyError> {
    let mut left = most;
    for _ in 0..PAGES {
        if publisher.shared.stops() {
            return Ok(false);
        }
        let more = read_page(publisher, other, free);
        // a failure of the feed does not stop the names that are already noted
        while let Some(name) = {
            let now = publisher.clock.now();
            publisher.shared.lock().next_copy(free, now)?
        } {
            if left == 0 || publisher.shared.stops() {
                return Ok(true);
            }
            left -= 1;
            copy(publisher, other, &name)?;
        }
        if !more? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Notes the names of one kind in the next part of the feed. False at the end of the feed, or if too many names wait.
fn read_page(publisher: &Publisher, other: &Other, free: bool) -> Result<bool, CopyError> {
    let (waiting, (stored, mut after)) = {
        let store = publisher.shared.lock();
        (store.first_copies(free, publisher.clock.now())?, store.copied(free)?)
    };
    if waiting >= WAITING {
        return Ok(false);
    }
    let ask = |after: u64| -> Result<Page, CopyError> {
        let page = other.client.get(&other.address, &format!("/v1/changes?after={after}"), MAX_PAGE)?;
        serde_json::from_slice(&page).map_err(|_| CopyError::Feed)
    };
    let feed = |page: &Page| format!("{} {}", other.address, page.feed);
    let mut page = ask(after)?;
    if feed(&page) != stored && after > 0 {
        after = 0;
        page = ask(after)?;
    }
    let feed = feed(&page);
    // a feed without an end gives higher places and no names
    let more = !page.changes.is_empty() && page.next > after;
    let names = page.changes.into_iter().map(|change| change.name).filter(|name| serves(publisher, free, name));
    let place = if more { page.next } else { after };
    publisher.shared.lock().add_copies(free, &feed, place, &names.collect::<Vec<_>>())?;
    Ok(more)
}

fn serves(publisher: &Publisher, free: bool, name: &str) -> bool {
    let root = publisher.roots.paid.as_ref().filter(|_| !free);
    match has_alias_form(name) {
        true => free && rgb_names::alias::decode(name).is_ok(),
        false => root.is_some_and(|root| root.check_label(name).is_ok()),
    }
}

/// What happens with a name after a try.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// The publisher has what counts of the proof, or the proof brings nothing.
    Done,
    /// The proof can count after this time in seconds.
    After(u64),
    /// The other publisher gives no proof that this one takes now.
    Failed(String),
}

fn copy(publisher: &Publisher, other: &Other, name: &str) -> Result<(), CopyError> {
    let found = fetch(publisher, other, name);
    let next = match &found {
        Ok(None) => Next::Done,
        Ok(Some(proof)) => add(publisher, proof),
        // the limit for the requests of this publisher says nothing about the name
        Err(e @ CopyError::Http(HttpError::Status { status: 429, .. })) => Next::After(e.wait().as_secs()),
        Err(e) => Next::Failed(e.to_string()),
    };
    let now = publisher.clock.now();
    {
        let mut store = publisher.shared.lock();
        match next {
            Next::Done => store.end_copy(name)?,
            Next::After(wait) => store.delay_copy(name, now.saturating_add(wait.max(1)))?,
            Next::Failed(why) => {
                note(format_args!("the proof of {name} from the other publisher: {why}"));
                store.fail_copy(name, now)?;
            }
        }
    }
    match found {
        Err(e @ CopyError::Http(HttpError::Status { status: 429, .. })) => Err(e),
        // only the name fails if the other publisher still answers
        Err(CopyError::Http(HttpError::Connection(_) | HttpError::TimeLimit)) => {
            Ok(other.client.document(&other.address).map(|_| ())?)
        }
        _ => Ok(()),
    }
}

/// The proof of the name. None if this publisher has the same, or if the other one has no good proof now.
fn fetch(publisher: &Publisher, other: &Other, name: &str) -> Result<Option<Proof>, CopyError> {
    let path = format!("/v1/names/{name}");
    let limit = publisher.config.limits.proof_bytes(has_alias_form(name)) as u64;
    let tag = publisher.proof_tag(name)?;
    let found = match tag {
        Some(tag) => other.client.get_new(&other.address, &path, &tag, limit),
        None => other.client.get(&other.address, &path, limit).map(Found::New),
    };
    let json = match found {
        Ok(Found::New(json)) => json,
        Ok(Found::Same) | Err(HttpError::Status { status: 404, .. }) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let proof = Proof::from_json(&json)?;
    if proof.name == name { Ok(Some(proof)) } else { Err(CopyError::OtherName) }
}

fn add(publisher: &Publisher, proof: &Proof) -> Next {
    let accepted = match publisher.add_proof(proof, None) {
        // a withdrawal gives no record, and it has to replace the record that this publisher has
        Err(Refused::Check { check: check::RECORD, .. }) => {
            match publisher.add_texts(&proof.name, &proof.texts, None) {
                Err(Refused::Check { .. } | Refused::NoName) => return Next::Done,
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
            waits.max().map_or(Next::Done, Next::After)
        }
        // the own source has no answer now, or it does not have the last blocks
        Err(Refused::Unknown { .. }) => Next::After(FIRST_WAIT),
        Err(refused) => Next::Failed(refused.to_string()),
    }
}

impl Store {
    /// The feed and the place in it up to which the names of one kind are noted.
    fn copied(&self, free: bool) -> Result<(String, u64), StoreError> {
        let mut query = self.db.prepare_cached("SELECT feed, place FROM copied WHERE free = ?1")?;
        let copied = query.query_row([free], |row| Ok((row.get("feed")?, number(row, "place")?)));
        Ok(copied.optional()?.unwrap_or_default())
    }

    /// The number of names of one kind that wait for their first try. A name with a longer pause does not count.
    fn first_copies(&self, free: bool, now: u64) -> Result<u64, StoreError> {
        let sql = "SELECT count(*) AS n FROM copies WHERE free = ?1 AND tries = 0 AND due <= ?2";
        let soon = int(now.saturating_add(FIRST_WAIT));
        Ok(self.db.prepare_cached(sql)?.query_row(params![free, soon], |row| number(row, "n"))?)
    }

    fn add_copies(&mut self, free: bool, feed: &str, place: u64, names: &[String]) -> Result<(), StoreError> {
        let tx = self.db.transaction()?;
        for name in names {
            tx.prepare_cached("INSERT OR REPLACE INTO copies VALUES (?1, ?2, 0, 0)")?.execute(params![name, free])?;
        }
        let sql = "DELETE FROM copies WHERE name IN
                   (SELECT name FROM copies WHERE tries > 0 ORDER BY free, tries, due LIMIT -1 OFFSET ?1)";
        tx.execute(sql, [int(FAILED)])?;
        tx.execute("INSERT OR REPLACE INTO copied VALUES (?1, ?2, ?3)", params![free, feed, int(place)])?;
        Ok(tx.commit()?)
    }

    /// The names without a try come first.
    fn next_copy(&self, free: bool, now: u64) -> Result<Option<String>, StoreError> {
        let sql = "SELECT name FROM copies WHERE free = ?1 AND due <= ?2 ORDER BY due, name LIMIT 1";
        Ok(self.db.prepare_cached(sql)?.query_row(params![free, int(now)], |row| row.get(0)).optional()?)
    }

    fn end_copy(&mut self, name: &str) -> Result<(), StoreError> {
        self.db.execute("DELETE FROM copies WHERE name = ?1", [name])?;
        Ok(())
    }

    fn delay_copy(&mut self, name: &str, due: u64) -> Result<(), StoreError> {
        self.db.execute("UPDATE copies SET due = ?2 WHERE name = ?1", params![name, int(due)])?;
        Ok(())
    }

    fn fail_copy(&mut self, name: &str, now: u64) -> Result<(), StoreError> {
        let sql = "UPDATE copies SET due = ?2 + (?3 << min(tries, ?4)), tries = tries + 1 WHERE name = ?1";
        self.db.execute(sql, params![name, int(now), int(FIRST_WAIT), MAX_DOUBLE])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;
    use std::{fs, thread};

    use bitcoin::hex::DisplayHex;
    use bitcoin::key::{Keypair, Secp256k1};
    use serde_json::{Value, json};

    use super::*;
    use crate::chain::NotProved;
    use crate::clock::Clock;
    use crate::config::{Config, MirrorConfig};
    use crate::test_parts::{DAY, FIRST, Fake, Holder, Running, digest, roots, store, uri};

    fn mirror_of(address: impl std::fmt::Display, poll_seconds: u64) -> Running {
        Running::new(|config| {
            (config.domain, config.dns) = (None, None);
            config.mirror_of = Some(MirrorConfig { url: format!("http://{address}"), poll_seconds });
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
        let mirror = mirror_of(source.address, 1);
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
        assert_eq!(noted(&mirror), 0);
    }

    #[test]
    fn a_refused_proof_is_tried_again_for_ever() {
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
            assert!(!round(&mirror.publisher, &other).unwrap());
            mirror.chain.reads().len()
        };
        let waits = || noted(&mirror);
        add(1);
        mirror.chain.reads();
        let refuse = || mirror.chain.prove("alice", Err(NotProved::Refused { check: 5, why: "spent".into() }));
        refuse();
        assert_eq!([0, 0, 58, 62, 120, 184].map(tries), [1, 0, 0, 1, 0, 1]);
        assert_eq!((mirror.get("/v1/names/alice").0, waits()), (404, 1));
        let mut offset = 184;
        for step in 2..MAX_DOUBLE + 3 {
            let wait = FIRST_WAIT << step.min(MAX_DOUBLE);
            assert_eq!([wait - 2, wait + 2].map(|wait| tries(offset + wait)), [0, 1], "{step}");
            offset += wait + 2;
        }

        // a source without an answer is no refusal, and a change of the name starts again
        mirror.chain.prove("alice", Err(NotProved::Unknown { check: 3, why: "no connection".into() }));
        add(2);
        for _ in 0..5 {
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
        let still = page(&["alice"], 0);
        let server = Fake::new(move |path| (200, if path.starts_with("/v1/c") { still.clone() } else { document() }));
        round(&mirror.publisher, &other(server.address)).unwrap();
        // the document, and for each kind the end of the old feed and the start of the new one, and alice
        assert_eq!(server.requests().len(), 6);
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
        assert_eq!(both.each_ref().map(noted), [0; 2]);
    }

    /// The names that wait for a copy.
    fn noted(running: &Running) -> i64 {
        let count = "SELECT count(*) FROM copies";
        running.publisher.shared.lock().db.query_row(count, [], |row| row.get(0)).unwrap()
    }

    /// Answers with the document, with this feed of names, and for each name as `proof` says.
    fn publisher(names: Vec<String>, proof: impl Fn(&str) -> (u16, String) + Send + Sync + 'static) -> Fake {
        Fake::new(move |path| {
            if let Some(name) = path.strip_prefix("/v1/names/") {
                return proof(name);
            }
            let Some(after) = path.strip_prefix("/v1/changes?after=") else { return (200, document()) };
            let after: usize = after.parse().unwrap();
            let part = names.iter().enumerate().skip(after).take(100);
            let part: Vec<_> = part.map(|(place, name)| json!({ "place": place + 1, "name": name })).collect();
            (200, json!({ "feed": "a", "next": after + part.len(), "changes": part }).to_string())
        })
    }

    #[test]
    fn a_name_that_fails_stops_no_other() {
        let folder = tempfile::tempdir().unwrap();
        let clock = folder.path().join("clock");
        // a small limit, because a large answer gets more time
        let small = |config: &mut Config| config.limits.consignment_bytes = 1_000;
        let mirror = Running::at(Clock::with_test_offset(clock.clone()), small);
        let limits = mirror.publisher.config.limits.clone();
        let labels = ["a-status", "b-silence", "c-length", "d-form", "e-name", "f-proof", "g-limit", "h-good"];
        let paid = labels.iter().zip(20..).map(|(label, byte)| Holder::paid(label, byte));
        let holders: Vec<_> = [Holder::free(7), Holder::free(8)].into_iter().chain(paid).collect();
        let mut proofs = BTreeMap::new();
        for holder in &holders {
            if holder.name.contains('-') {
                mirror.chain.prove(&holder.name, Ok(holder.proved(FIRST + 100, mirror.chain.last())));
            }
            let proof = holder.proof(&[&holder.record(1, mirror.now + 40 * DAY, &uri("a", None))]);
            proofs.insert(holder.name.clone(), proof.to_json().unwrap());
        }
        mirror.chain.prove("f-proof", Err(NotProved::Refused { check: 5, why: "wrong".into() }));
        let free = holders[0].name.clone();
        let good = Arc::new(AtomicBool::new(false));
        let (repaired, all) = (good.clone(), proofs.clone());
        let server = publisher(holders.iter().map(|holder| holder.name.clone()).collect(), move |name| {
            let proof = all[name].clone();
            if repaired.load(Ordering::SeqCst) {
                return (200, proof);
            }
            match name {
                "a-status" => (500, String::new()),
                name if name == free => (503, String::new()),
                "b-silence" => {
                    thread::sleep(Duration::from_secs(3));
                    (200, proof)
                }
                "c-length" => (200, " ".repeat(limits.proof_bytes(false) + 1)),
                "d-form" => (200, "{}".into()),
                "e-name" => (200, all["h-good"].clone()),
                "g-limit" => (200, json!({ "texts": vec![""; limits.texts + 1] }).to_string()),
                _ => (200, proof),
            }
        });
        let other = Other { client: Client::new(Duration::from_secs(1)), ..other(server.address) };
        let has = || {
            let has = |holder: &&Holder| mirror.get(&format!("/v1/names/{}", holder.name)).0 == 200;
            holders.iter().filter(has).map(|holder| holder.name.clone()).collect::<Vec<_>>()
        };
        assert!(!round(&mirror.publisher, &other).unwrap());
        assert_eq!((has(), noted(&mirror)), (vec![holders[1].name.clone(), "h-good".into()], 8));
        assert_eq!(server.requests().iter().filter(|path| path.starts_with("/v1/names/")).count(), 10);

        // each of them comes with a later try
        good.store(true, Ordering::SeqCst);
        let proof = holders.iter().find(|holder| holder.name == "f-proof").unwrap();
        mirror.chain.prove("f-proof", Ok(proof.proved(FIRST + 100, mirror.chain.last())));
        fs::write(&clock, (FIRST_WAIT + 10).to_string()).unwrap();
        assert!(!round(&mirror.publisher, &other).unwrap());
        assert_eq!((has().len(), noted(&mirror)), (10, 0));
    }

    #[test]
    fn a_publisher_that_asks_for_a_pause_or_does_not_answer() {
        let mirror = Running::new(|_| {});
        let names: Vec<_> = ["alice", "bob"].map(String::from).to_vec();
        let asked = |server: &Fake| server.requests().iter().filter(|path| path.starts_with("/v1/names/")).count();
        let server = publisher(names.clone(), |_| (429, String::new()));
        for _ in &names {
            let error = round(&mirror.publisher, &other(server.address)).unwrap_err();
            assert!(matches!(error, CopyError::Http(HttpError::Status { status: 429, .. })), "{error}");
            assert_eq!(asked(&server), 1);
        }
        // it is no failure of the names
        assert_eq!(mirror.publisher.shared.lock().first_copies(false, mirror.now).unwrap(), 2);
        let wait = |wait| CopyError::from(HttpError::Status { status: 429, word: None, wait }).wait().as_secs();
        assert_eq!([None, Some(7), Some(u64::MAX)].map(wait), [0, 7, LONGEST_PAUSE]);

        // the whole server falls silent with the first name
        let silent = AtomicBool::new(false);
        let server = Fake::new(move |path| {
            if silent.load(Ordering::SeqCst) || path.starts_with("/v1/names/") {
                silent.store(true, Ordering::SeqCst);
                thread::sleep(Duration::from_secs(3));
            }
            let page = json!({ "feed": "a", "next": 1, "changes": [{ "name": "carol" }, { "name": "dave" }] });
            (200, if path.starts_with("/v1/c") { page.to_string() } else { document() })
        });
        let other = Other { client: Client::new(Duration::from_secs(1)), ..other(server.address) };
        let mirror = Running::new(|config| config.limits.consignment_bytes = 1_000);
        let result = round(&mirror.publisher, &other);
        assert!(matches!(result, Err(CopyError::Http(HttpError::TimeLimit))), "{result:?} {:?}", server.requests());
        assert_eq!((asked(&server), noted(&mirror)), (1, 2));
    }

    #[test]
    fn a_flood_of_free_names_stops_no_other() {
        let mirror = Running::new(|config| config.limits.aliases = 10);
        let (known, alice) = (Holder::free(7), Holder::paid("alice", 2));
        assert_eq!(mirror.put(&known, &[&mirror.record(&known, 1)]).0, 200);
        mirror.chain.prove("alice", Ok(alice.proved(FIRST + 100, mirror.chain.last())));
        let flood = (1..=WAITING + 100).map(|number| {
            let mut secret = [9; 32];
            secret[..8].copy_from_slice(&number.to_be_bytes());
            Holder::of_key(Keypair::from_seckey_slice(&Secp256k1::new(), &secret).unwrap())
        });
        let holders: Vec<_> = flood.chain([known.clone(), alice]).collect();
        let proof =
            |holder: &Holder| (holder.name.clone(), holder.proof(&[&mirror.record(holder, 2)]).to_json().unwrap());
        let proofs: BTreeMap<_, _> = holders.iter().map(proof).collect();
        let server =
            publisher(holders.into_iter().map(|holder| holder.name).collect(), move |name| (200, proofs[name].clone()));
        let other = other(server.address);
        assert!(round(&mirror.publisher, &other).unwrap());
        assert_eq!(mirror.get("/v1/names/alice").0, 200);
        let asked: Vec<_> = server.requests().into_iter().filter(|path| path.starts_with("/v1/names/")).collect();
        assert_eq!((asked[0].as_str(), asked.len()), ("/v1/names/alice", 1 + FREE_NAMES));
        // the aliases above the limit do not hold up a change of a known one
        let new = digest(&mirror.record(&known, 2)).to_lower_hex_string();
        let record = || mirror.get(&format!("/v1/names/{}/status", known.name)).1["record"].clone();
        let mut rounds = 1;
        while round(&mirror.publisher, &other).unwrap() {
            rounds += 1;
        }
        assert_eq!((record(), rounds), (json!(new), WAITING as usize / FREE_NAMES + 1));
    }

    #[test]
    fn a_round_with_work_left_has_no_long_pause() {
        let holders: Vec<_> = (0..FREE_NAMES as u8 + 5).map(|byte| Holder::free(byte + 1)).collect();
        let record = |holder: &Holder| holder.record(1, Clock::default().now() + DAY, &uri("a", None));
        let proof = |holder: &Holder| (holder.name.clone(), holder.proof(&[&record(holder)]).to_json().unwrap());
        let proofs: BTreeMap<_, _> = holders.iter().map(proof).collect();
        let last = format!("/v1/names/{}", holders.last().unwrap().name);
        let names = holders.into_iter().map(|holder| holder.name).collect();
        let server = publisher(names, move |name| (200, proofs[name].clone()));
        let mirror = mirror_of(server.address, 3_600);
        mirror.until("the last name is copied", |mirror| mirror.get(&last).0 == 200);
    }

    #[test]
    fn a_source_without_an_answer_stops_the_reading_of_the_feed() {
        // the made-up chain knows no proof of these names
        let mirror = Running::new(|_| {});
        let free = Holder::free(7);
        let (alias, good) = (free.name.clone(), free.proof(&[&mirror.record(&free, 1)]).to_json().unwrap());
        let paid = (0..WAITING + 300).map(|number| format!("n{number}"));
        let server = publisher(paid.chain([alias.clone()]).collect(), move |name| {
            (200, if name == alias { good.clone() } else { Holder::paid(name, 2).proof(&[]).to_json().unwrap() })
        });
        for _ in 0..3 {
            round(&mirror.publisher, &other(server.address)).unwrap();
        }
        let waiting = || {
            let store = mirror.publisher.shared.lock();
            (store.first_copies(false, mirror.publisher.clock.now()).unwrap(), store.copied(false).unwrap().1)
        };
        assert_eq!(waiting(), (WAITING, WAITING));
        // a free name needs no source
        assert_eq!(mirror.get(&format!("/v1/names/{}", free.name)).0, 200);
        // names that wait for the next day do not stop it
        let day = int(mirror.now + DAY);
        mirror.publisher.shared.lock().db.execute("UPDATE copies SET due = ?1", [day]).unwrap();
        round(&mirror.publisher, &other(server.address)).unwrap();
        assert_eq!(waiting(), (300, WAITING + 301));
    }

    #[test]
    fn a_feed_without_an_end() {
        let mirror = Running::new(|_| {});
        let free = Holder::free(7);
        let (name, proof) = (free.name.clone(), free.proof(&[&mirror.record(&free, 1)]).to_json().unwrap());
        let endless = |names: fn(u64) -> Vec<String>| {
            let (name, proof) = (name.clone(), proof.clone());
            Fake::new(move |path| {
                if path.starts_with("/v1/names/") {
                    return if path.ends_with(&name) { (200, proof.clone()) } else { (404, String::new()) };
                }
                let Some(after) = path.strip_prefix("/v1/changes?after=") else { return (200, document()) };
                let after: u64 = after.parse().unwrap();
                let names = if after == 5 { vec![name.clone()] } else { names(after) };
                let changes: Vec<_> = names.into_iter().map(|name| json!({ "place": 1, "name": name })).collect();
                (200, json!({ "feed": "a", "changes": changes, "next": after + 1 }).to_string())
            })
        };
        let empty = endless(|_| vec![]);
        assert!(!round(&mirror.publisher, &other(empty.address)).unwrap());
        assert_eq!(empty.requests().len(), 3);
        let full = endless(|after| vec![format!("n{after}")]);
        assert!(round(&mirror.publisher, &other(full.address)).unwrap());
        assert_eq!(full.requests().len(), 1 + 2 * PAGES + (PAGES - 1) + 1);
        assert_eq!(mirror.get(&format!("/v1/names/{}", free.name)).0, 200);
    }

    #[test]
    fn a_feed_that_fails_stops_no_noted_name() {
        let mirror = Running::new(|_| {});
        let alice = Holder::paid("alice", 2);
        mirror.chain.prove("alice", Ok(alice.proved(FIRST + 100, mirror.chain.last())));
        mirror.publisher.shared.lock().add_copies(false, "a", 0, &["alice".into()]).unwrap();
        let proof = alice.proof(&[&mirror.record(&alice, 1)]).to_json().unwrap();
        let server = Fake::new(move |path| match path {
            "/v1/names/alice" => (200, proof.clone()),
            path if path.starts_with("/v1/changes") => (500, String::new()),
            _ => (200, document()),
        });
        let error = round(&mirror.publisher, &other(server.address)).unwrap_err();
        assert!(matches!(error, CopyError::Http(HttpError::Status { status: 500, .. })), "{error}");
        assert_eq!(mirror.get("/v1/names/alice").0, 200);
    }

    #[test]
    fn a_stop_ends_the_round() {
        let mirror = Running::new(|_| {});
        let stopped = mirror.publisher.clone();
        let server = publisher(["alice", "bob"].map(String::from).to_vec(), move |_| {
            stopped.stop();
            (404, String::new())
        });
        for requests in [3, 1] {
            round(&mirror.publisher, &other(server.address)).unwrap();
            assert_eq!(server.requests().len(), requests);
        }
    }

    #[test]
    fn a_stop_waits_for_no_other_publisher() {
        let server = Fake::new(|_| {
            thread::sleep(Duration::from_secs(5));
            (200, document())
        });
        let mirror = mirror_of(server.address, 1);
        let asked = || !server.requests().is_empty();
        mirror.until("the mirror asks", |_| asked());
        let start = Instant::now();
        assert!(mirror.end());
        assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    }

    #[test]
    fn the_failed_names_have_a_limit() {
        let mut store = store();
        let sql = "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                   INSERT INTO copies SELECT 'f' || i, 1, i, 1 + (i > ?1 - 5) FROM n";
        store.db.execute(sql, [int(FAILED + 5)]).unwrap();
        store.db.execute("INSERT INTO copies VALUES ('alice', 0, 0, 90), ('new', 1, 0, 0)", []).unwrap();
        store.add_copies(true, "a", 1, &["next".into()]).unwrap();
        let count = |sql: &str| store.db.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(count("SELECT count(*) FROM copies WHERE tries > 0"), int(FAILED));
        assert_eq!(count("SELECT count(*) FROM copies WHERE tries = 0 OR name = 'alice'"), 3);
        assert_eq!(count("SELECT max(tries) FROM copies WHERE free = 1"), 1);
    }
}
