//! The publisher: the uploads, the answers and the tasks that run beside them.
use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin::{Amount, TxOut};
use rgb_names::alias;
use rgb_names::audit_log::Id;
use rgb_names::label::has_alias_form;
use rgb_names::select::Context;
use rgb_names::spec::RULE_SET;
use rgb_names_chain::Unspent;
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::{Proof, check, check_record, verify_free};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use tokio::sync::Notify;

use crate::chain::{Chain, NotProved, Remote};
use crate::clock::Clock;
use crate::config::{Config, ConfigError, Roots};
use crate::copy::{self, Other};
use crate::log::{Log, note};
use crate::logs::{Follower, NotTaken, State};
use crate::plan::Planned;
use crate::rate::Rate;
use crate::store::{ChainState, Entry, NotStored, Rules, Store, StoreError, VERSION, free_context, hash_of, number};
use crate::texts::{Checked, Report};
use crate::watch::{WatchError, follow, read_names};
use crate::zone::{self, Server};

const DAY: u64 = 24 * 60 * 60;
/// How often a check starts again after a new block between the check and the store.
const READS: usize = 3;
/// The longest sleep of the task that changes the zone. It bounds the delay of a planned removal.
const TICK: Duration = Duration::from_secs(1);
/// The wait after a failed comparison of the zone.
const COMPARE_AGAIN: Duration = Duration::from_secs(10);
/// The time for the tasks to end. A task that still waits for a server ends with the program.
const LAST_TASKS: Duration = Duration::from_secs(1);

/// The store and the signals between the tasks.
pub(crate) struct Shared {
    store: Mutex<Store>,
    stop: AtomicBool,
    /// Counts the changes that the zone waits for.
    signal: (Mutex<u64>, Condvar),
    stopped: Notify,
}

impl Shared {
    pub fn new(store: Store) -> Self {
        Shared {
            store: Mutex::new(store),
            stop: AtomicBool::new(false),
            signal: Default::default(),
            stopped: Notify::new(),
        }
    }

    /// While the store is locked nobody waits for the network or for a client, and nobody checks a signature of a client.
    pub fn lock(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn stops(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    pub fn wake(&self) {
        *self.signal.0.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.signal.1.notify_all();
    }

    /// Sleeps until the next change after `seen`, or for this time.
    fn sleep(&self, seen: &mut u64, time: Duration) {
        let count = self.signal.0.lock().unwrap_or_else(PoisonError::into_inner);
        let same = |count: &mut u64| *count == *seen && !self.stops();
        let waited = self.signal.1.wait_timeout_while(count, time, same);
        *seen = *waited.unwrap_or_else(PoisonError::into_inner).0;
    }

    /// Sleeps for this time, or until the publisher stops.
    fn pause(&self, time: Duration) {
        let count = self.signal.0.lock().unwrap_or_else(PoisonError::into_inner);
        drop(self.signal.1.wait_timeout_while(count, time, |_| !self.stops()));
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.wake();
        self.stopped.notify_waiters();
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("a task cannot start: {0}")]
    Task(#[from] std::io::Error),
}

/// Why an upload does not count.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("check {check}: {why}")]
    Check { check: u8, why: String },
    #[error("the publisher has no proof of this name that is good now")]
    NoName,
    /// A later try can pass. `check` is the check of the proof that has no result.
    #[error("the state of the name is unknown now: {why}")]
    Unknown { check: Option<u8>, why: String },
    /// The proof can be good, and another publisher can take it.
    #[error("the limit of this publisher is {limit} {what}")]
    TooLarge { limit: usize, what: &'static str },
    #[error("the publisher takes no more free names")]
    Aliases,
    #[error("too many new free names from this address")]
    NewAliases { wait: u64 },
    #[error("the publisher has an internal error")]
    Internal,
}

impl Refused {
    fn check(check: u8, why: impl Display) -> Self {
        Refused::Check { check, why: why.to_string() }
    }
}

impl From<StoreError> for Refused {
    fn from(e: StoreError) -> Self {
        note(e);
        Refused::Internal
    }
}

impl From<NotStored> for Refused {
    fn from(e: NotStored) -> Self {
        match e {
            NotStored::NoName => Refused::NoName,
            NotStored::Unknown | NotStored::Moved => Refused::Unknown { check: None, why: e.to_string() },
            NotStored::Aliases => Refused::Aliases,
            NotStored::Store(e) => e.into(),
        }
    }
}

/// An upload that passed the checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// One report for each text, in the order of the upload.
    pub texts: Vec<Report>,
    /// The name after the upload. None if it was new and the publisher keeps none of the texts.
    pub name: Option<Published>,
}

/// What the publisher knows and shows of one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub name: String,
    /// The signer line of the holder.
    pub holder: String,
    /// False if the proof was no longer good at the last reading, or if the publisher cannot plan the record. None if
    /// the proof was good and the state is unknown now.
    pub good: Option<bool>,
    pub why: Option<String>,
    /// The expiry height of a paid name.
    pub expiry: Option<u64>,
    /// The digest of the record that counts.
    pub record: Option<[u8; 32]>,
    /// The URI, the TTL and the time of the removal of the record in the zone.
    pub shown: Option<(String, u32, u64)>,
    /// True if the server of the zone has the present state.
    pub sent: bool,
}

/// How far the publisher has read the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The height of the last block.
    pub block: Option<u64>,
    /// False until the publisher has every block, and after a failure of the source.
    pub known: bool,
    /// The names whose state was not read since a block that can change it.
    pub waiting: u64,
    /// False if the records for the zone cannot be planned, so that the zone keeps old ones.
    pub plans: bool,
}

pub struct Publisher {
    pub(crate) shared: Shared,
    pub(crate) config: Config,
    pub(crate) roots: Roots,
    chain: Option<Box<dyn Chain>>,
    /// The server of the zone, if the publisher has a zone.
    server: Option<Box<dyn Server>>,
    /// The publisher whose log and proofs this one copies.
    other: Option<Other>,
    /// The public log, if the publisher keeps one.
    pub(crate) log: Option<Follower>,
    pub(crate) clock: Clock,
    new_aliases: Rate,
}

/// The parts of a publisher that reach the network.
pub(crate) struct Remotes {
    pub chain: Option<Box<dyn Chain>>,
    pub server: Option<Box<dyn Server>>,
    pub other: Option<Other>,
    pub log: Option<Follower>,
}

impl Publisher {
    /// Reads every file of the configuration, changes none and asks no server.
    pub fn check_files(config: &Config) -> Result<(), StartError> {
        config.check()?;
        let roots = config.roots()?;
        config.zone()?;
        config.login()?;
        if let (Some(root), Some(first)) = (roots.log, config.first_log()?) {
            State::new(roots.network, RULE_SET, root).add_log(&first).map_err(ConfigError::from)?;
        }
        // a new file would belong to the user who asks
        match config.database.exists() {
            true => Ok(Self::check_database(&config.database, &roots)?),
            false => Ok(config.new_database()?),
        }
    }

    /// Looks if a start can use the database. A start also notes the roots in it, which nobody can undo.
    fn check_database(file: &Path, roots: &Roots) -> Result<(), StoreError> {
        let mut db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        // shows that the file takes a write, which ends with the transaction
        tx.pragma_update(None, "user_version", version)?;
        match version {
            0 => return Ok(()),
            VERSION => {}
            other => return Err(StoreError::Version(other)),
        }
        for (key, id) in roots.ids() {
            let mut query = tx.prepare("SELECT value FROM facts WHERE key = ?1")?;
            let stored: Option<[u8; 32]> = query.query_row([key], |row| row.get(0)).optional()?;
            if id.is_some() && stored.is_some() && stored != id {
                return Err(StoreError::OtherRoot);
            }
        }
        Ok(())
    }

    /// Reads the files of the configuration and opens the database. It asks no server yet.
    pub fn open(config: Config, clock: Clock) -> Result<Arc<Self>, StartError> {
        config.check()?;
        let roots = config.roots()?;
        let chain = match (&roots.paid, &config.source) {
            (Some(_), Some(source)) => {
                let remote = Remote::new(source.clone(), roots.network).map_err(ConfigError::from)?;
                Some(Box::new(remote) as Box<dyn Chain>)
            }
            _ => None,
        };
        let server = config.zone()?.map(|zone| Box::new(zone) as Box<dyn Server>);
        let other = config.other()?.map(Other::new);
        let store = Store::open(&config.database, Self::rules(&config, &roots), clock.now())?;
        let log = Self::open_log(&config, &roots, &store, RULE_SET, clock.clone())?;
        Ok(Self::with(config, roots, store, Remotes { chain, server, other, log }, clock))
    }

    /// The log as the database has it, with the first log of the configuration.
    pub(crate) fn open_log(
        config: &Config,
        roots: &Roots,
        store: &Store,
        rule_set: Id,
        clock: Clock,
    ) -> Result<Option<Follower>, StartError> {
        let (Some(root), Some(node)) = (roots.log, config.node()?) else { return Ok(None) };
        let mut state = store.logs(rule_set, root)?;
        if let Some(first) = config.first_log()? {
            state.add_log(&first).map_err(ConfigError::from)?;
        }
        Ok(Some(Follower::new(node, clock, state)))
    }

    /// A copy of the log, if the publisher keeps one.
    pub fn log_files(&self) -> Option<LogFiles> {
        self.log.as_ref().map(Follower::files)
    }

    /// The address of the HTTP interface.
    pub fn listen(&self) -> SocketAddr {
        self.config.listen
    }

    pub(crate) fn rules(config: &Config, roots: &Roots) -> Rules {
        let (limits, unknown_seconds) = (config.limits.clone(), config.unknown_seconds);
        Rules { roots: roots.clone(), limits, unknown_seconds }
    }

    pub(crate) fn with(config: Config, roots: Roots, store: Store, remotes: Remotes, clock: Clock) -> Arc<Self> {
        let new_aliases = Rate::new(DAY, config.limits.new_aliases_per_day);
        let (Remotes { chain, server, other, log }, shared) = (remotes, Shared::new(store));
        Arc::new(Publisher { shared, config, roots, chain, server, other, log, clock, new_aliases })
    }

    /// Checks a proof and keeps it with its texts. `client` counts for the limit of new free names.
    pub fn add_proof(&self, proof: &Proof, client: Option<IpAddr>) -> Result<Accepted, Refused> {
        self.check_limits(&proof.texts)?;
        if Some(proof.root) == self.roots.free {
            return self.add_free(&proof.name, &proof.texts, client, true);
        }
        let (Some(root), Some(chain)) = (&self.roots.paid, &self.chain) else {
            return Err(Refused::check(check::ROOT, "the publisher does not serve this root"));
        };
        let consignment = proof.consignment.as_deref().unwrap_or_default();
        let limit = self.config.limits.consignment_bytes;
        if consignment.len() > limit {
            return Err(Refused::TooLarge { limit, what: "bytes for a consignment" });
        }
        let hash = hash_of(consignment);
        for _ in 0..READS {
            let now = self.clock.now();
            let known = {
                let store = self.shared.lock();
                let has = proof.root == root.contract_id() && store.has_proof(&proof.name, &hash)?;
                if has { store.name(&proof.name)? } else { None }
            };
            // the same consignment needs no second reading of the chain
            if let Some((outpoint, script_pubkey)) = known.and_then(|name| name.token_output()) {
                let output = TxOut { value: Amount::ZERO, script_pubkey };
                let output = Unspent { outpoint, output, height: 0 };
                check_record(root, &proof.name, &output, &proof.texts, now)
                    .map_err(|refusal| Refused::check(check::RECORD, refusal.reason))?;
                return self.add_texts(&proof.name, &proof.texts, client);
            }
            let proved = chain.verify(root, proof, now).map_err(|e| match e {
                NotProved::Refused { check, why } => Refused::Check { check, why },
                NotProved::Unknown { check, why } => {
                    note(format_args!("a proof has no result: {why}"));
                    Refused::Unknown { check: Some(check), why }
                }
            })?;
            let (network, script) = (self.roots.network, proved.script.clone());
            let holder = Context::paid(proof.root, network, &proof.name, proved.output, script);
            let texts = self.check(&holder, &proof.texts)?;
            let added = self.shared.lock().add_proof(&proof.name, &proved, consignment, &hash, &texts, now);
            match added {
                Err(NotStored::Moved) => {}
                result => return self.accepted(&proof.name, result?),
            }
        }
        Err(NotStored::Moved.into())
    }

    /// Keeps texts of a name whose proof the publisher has, or of a free name.
    pub fn add_texts(&self, name: &str, texts: &[String], client: Option<IpAddr>) -> Result<Accepted, Refused> {
        self.check_limits(texts)?;
        if has_alias_form(name) {
            return self.add_free(name, texts, client, false);
        }
        let Some(root) = &self.roots.paid else {
            return Err(Refused::check(check::ROOT, "the publisher serves no readable names"));
        };
        root.check_label(name).map_err(|e| Refused::check(check::LABEL, e))?;
        let holder = self.shared.lock().holder(name)?.ok_or(Refused::NoName)?;
        let texts = self.check(&holder, texts)?;
        let reports = self.shared.lock().add_texts(name, &texts, self.clock.now())?;
        self.accepted(name, reports)
    }

    /// The limits of all texts of one upload or copy, before the first check of a signature.
    fn check_limits(&self, texts: &[String]) -> Result<(), Refused> {
        let limits = &self.config.limits;
        let bytes = texts.iter().map(String::len).sum();
        for (count, limit, what) in [(texts.len(), limits.texts, "texts"), (bytes, limits.text_bytes, "bytes of texts")]
        {
            if count > limit {
                return Err(Refused::TooLarge { limit, what });
            }
        }
        Ok(())
    }

    /// Checks the signatures of the texts, while the store is not locked.
    fn check(&self, holder: &Context, texts: &[String]) -> Result<Checked, Refused> {
        let delegation = self.shared.lock().delegation(holder)?;
        Ok(Checked::new(holder, delegation, self.roots.network, self.config.limits.uri_bytes, texts))
    }

    /// `whole` asks for a record that counts, as a proof does. A new alias always needs one.
    fn add_free(&self, name: &str, texts: &[String], client: Option<IpAddr>, whole: bool) -> Result<Accepted, Refused> {
        if self.roots.free.is_none() {
            return Err(Refused::check(check::ROOT, "the publisher serves no free names"));
        }
        alias::decode(name).map_err(|e| Refused::check(check::LABEL, e))?;
        let holder = free_context(&self.roots, name).ok_or(Refused::NoName)?;
        let now = self.clock.now();
        let new = self.shared.lock().is_new_alias(name, now)?;
        if new || whole {
            verify_free(self.roots.network, name, texts, now)
                .map_err(|refusal| Refused::check(refusal.check, refusal.reason))?;
        }
        if new && let Some(client) = client {
            self.new_aliases.count(client).map_err(|wait| Refused::NewAliases { wait })?;
        }
        let texts = self.check(&holder, texts)?;
        let reports = self.shared.lock().add_texts(name, &texts, now)?;
        self.accepted(name, reports)
    }

    fn accepted(&self, name: &str, texts: Vec<Report>) -> Result<Accepted, Refused> {
        self.shared.wake();
        Ok(Accepted { texts, name: self.published(name)? })
    }

    pub fn published(&self, name: &str) -> Result<Option<Published>, StoreError> {
        let store = self.shared.lock();
        let Some(row) = store.name(name)? else { return Ok(None) };
        let (plan, sent) = store.zone(name)?.unzip();
        let shown = plan.filter(|plan: &Planned| plan.shown && self.server.is_some());
        let shown = shown.and_then(|plan| Some((plan.wanted?.uri, plan.ttl, plan.until)));
        let fault = store.fault(&row).map(|e| e.to_string());
        let held = row.held && fault.is_none();
        let good = (!held || store.is_known(&row)).then_some(held);
        let (sent, expiry) = (sent.unwrap_or(false), row.expiry);
        Ok(Some(Published {
            name: row.name,
            holder: row.holder,
            good,
            why: fault.or(row.why),
            expiry,
            record: row.record,
            shown,
            sent,
        }))
    }

    /// A value that changes with each change of the proof, or None without a good proof of the name.
    pub fn proof_tag(&self, name: &str) -> Result<Option<[u8; 32]>, StoreError> {
        self.shared.lock().proof_tag(name)
    }

    /// The proof of a name with the texts that can count. Its record can have expired.
    pub fn proof(&self, name: &str) -> Result<Option<Proof>, StoreError> {
        self.shared.lock().proof(name)
    }

    /// The size of the consignment of a name. A free name has none.
    pub(crate) fn consignment_bytes(&self, name: &str) -> Result<u64, StoreError> {
        let store = self.shared.lock();
        let mut query = store.db.prepare_cached("SELECT length(file) AS n FROM consignments WHERE name = ?1")?;
        Ok(query.query_row([name], |row| number(row, "n")).optional()?.unwrap_or(0))
    }

    /// The identity of the feed of changes. The places of another feed mean other changes.
    pub fn feed(&self) -> Result<String, StoreError> {
        self.shared.lock().feed()
    }

    /// The names that changed after this place, with their new places. A mirror asks for the proof of each of them.
    pub fn changes(&self, after: u64, count: u64) -> Result<Vec<(u64, String)>, StoreError> {
        self.shared.lock().changes(after, count)
    }

    /// At most `count` names of a root behind the name `after`. None for a root that the publisher does not serve.
    pub fn directory(&self, root: &[u8; 32], after: &str, count: u64) -> Result<Option<Vec<Entry>>, StoreError> {
        let free = Some(*root) == self.roots.free;
        if !free && Some(*root) != self.roots.paid.as_ref().map(|root| root.contract_id()) {
            return Ok(None);
        }
        self.shared.lock().directory(free, after, count, self.clock.now()).map(Some)
    }

    /// How far the publisher has read the chain.
    pub fn progress(&self) -> Result<Progress, StoreError> {
        let store = self.shared.lock();
        let block = store.blocks()?.first().map(|(height, _)| *height);
        let known = store.chain == ChainState::Known;
        Ok(Progress { block, known, waiting: store.waiting()?, plans: store.plans })
    }

    // the tasks

    /// Starts the watch on the chain, the log, the updates of the zone and the copies from another publisher.
    pub fn start(self: &Arc<Self>) -> Result<Tasks, StartError> {
        let mut tasks = Tasks { publisher: self.clone(), threads: vec![] };
        let compare = self.server.as_ref().map(|_| ("compare", Publisher::compare as fn(&Publisher)));
        let has_names = self.roots.paid.is_some() || self.roots.free.is_some();
        let mirror = self.other.as_ref().filter(|_| has_names);
        let mirror = mirror.map(|_| ("mirror", Publisher::mirror as fn(&Publisher)));
        let log = self.log.as_ref().map(|_| ("log", Publisher::follow_log as fn(&Publisher)));
        let log_copy = self.log.as_ref().and(self.other.as_ref());
        let log_copy = log_copy.map(|_| ("log-copy", Publisher::copy_log as fn(&Publisher)));
        let always: [Task; 3] =
            [("watch", Publisher::watch), ("names", Publisher::read_names), ("zone", Publisher::keep_zone)];
        for (name, run) in always.into_iter().chain(compare).chain(mirror).chain(log).chain(log_copy) {
            let publisher = self.clone();
            let thread = thread::Builder::new().name(name.into()).spawn(move || {
                // a publisher without one of its tasks would serve old records, so it stops as a whole
                let _end = StopAtEnd(&publisher.shared);
                run(&publisher);
            })?;
            tasks.threads.push(thread);
        }
        Ok(tasks)
    }

    /// Ends the tasks and the HTTP interface.
    pub fn stop(&self) {
        self.shared.stop();
    }

    /// Waits for the end of the tasks.
    pub async fn stopped(&self) {
        let stopped = self.shared.stopped.notified();
        tokio::pin!(stopped);
        // registers before the question, so no signal is lost
        stopped.as_mut().enable();
        if !self.shared.stops() {
            stopped.await;
        }
    }

    fn watch(&self) {
        let mut log = Log::default();
        while !self.shared.stops() {
            if let (Some(_), Some(chain)) = (&self.roots.paid, &self.chain) {
                let now = self.clock.now();
                let state = match follow(chain.as_ref(), &self.shared, now) {
                    Ok(tip) => {
                        log.say(format_args!("the chain is read to the block {}", tip.height));
                        ChainState::Known
                    }
                    Err(WatchError::Stopped) => return,
                    Err(e) => {
                        log.say(e);
                        ChainState::Unknown
                    }
                };
                if let Err(e) = self.shared.lock().set_chain(state, now) {
                    log.say(e);
                }
                self.shared.wake();
            }
            self.shared.pause(Duration::from_secs(self.config.poll_seconds));
        }
    }

    /// A reading can take minutes, so it has another task than the blocks.
    fn read_names(&self) {
        let (mut log, mut seen) = (Log::default(), 0);
        while !self.shared.stops() {
            let known = match (&self.roots.paid, &self.chain) {
                (Some(root), Some(chain)) => read_names(chain.as_ref(), root, &self.shared, || self.clock.now()),
                _ => Ok(true),
            };
            match known {
                Ok(true) => self.shared.sleep(&mut seen, TICK),
                Ok(false) => self.shared.pause(Duration::from_secs(self.config.poll_seconds)),
                Err(e) => {
                    log.say(e);
                    self.shared.pause(Duration::from_secs(self.config.poll_seconds));
                }
            }
        }
    }

    fn keep_zone(&self) {
        let (mut log, mut seen) = (Log::default(), 0);
        while !self.shared.stops() {
            match zone::update(self.server.as_deref(), &self.shared, self.clock.now()) {
                Ok(true) => {
                    if self.server.is_some() {
                        log.say("the zone takes the changes");
                    }
                    self.shared.sleep(&mut seen, TICK);
                }
                Ok(false) => {}
                Err(e) => {
                    log.say(e);
                    self.shared.pause(TICK);
                }
            }
        }
    }

    fn mirror(&self) {
        let Some(other) = &self.other else { return };
        let poll = Duration::from_secs(self.config.mirror_of.as_ref().map_or(0, |mirror| mirror.poll_seconds));
        let mut log = Log::default();
        while !self.shared.stops() {
            // before its first reading of the chain the publisher takes no proof of a paid name
            if self.chain.is_some() && self.shared.lock().chain == ChainState::NotRead {
                self.shared.pause(TICK);
                continue;
            }
            let wait = match copy::round(self, other) {
                Ok(true) => TICK,
                Ok(false) => {
                    log.say("the names of the other publisher are read");
                    poll
                }
                Err(e) => {
                    log.say(format_args!("the other publisher: {e}"));
                    poll.max(e.wait())
                }
            };
            self.shared.pause(wait);
        }
    }

    fn follow_log(&self) {
        let Some(follower) = &self.log else { return };
        let mut log = Log::default();
        while !self.shared.stops() {
            match follower.follow(&self.shared) {
                Ok(height) => log.say(format_args!("the log is read to the block {height}")),
                Err(NotTaken::Stopped) => return,
                Err(e) => log.say(format_args!("the log: {e}")),
            }
            self.shared.pause(Duration::from_secs(self.config.poll_seconds));
        }
    }

    fn copy_log(&self) {
        let (Some(follower), Some(other)) = (&self.log, &self.other) else { return };
        let poll = Duration::from_secs(self.config.mirror_of.as_ref().map_or(0, |mirror| mirror.poll_seconds));
        let mut log = Log::default();
        while !self.shared.stops() {
            match follower.copy(&self.shared, other) {
                Ok(0) => log.say("the log of the other publisher is read"),
                Ok(new) => log.say(format_args!("new operations from the other publisher: {new}")),
                Err(e) => log.say(format_args!("the log of the other publisher: {e}")),
            }
            self.shared.pause(poll);
        }
    }

    fn compare(&self) {
        let Some(server) = &self.server else { return };
        let (mut log, mut next, mut seen) = (Log::default(), Instant::now(), 0);
        while !self.shared.stops() {
            if Instant::now() >= next {
                let time = match zone::compare(server.as_ref(), &self.shared) {
                    Ok(differences) => {
                        log.say("the zone is compared with the database");
                        if differences > 0 {
                            note(format_args!("{differences} names differ in the zone and are sent again"));
                            self.shared.wake();
                        }
                        Duration::from_secs(self.config.compare_seconds)
                    }
                    Err(e) => {
                        log.say(e);
                        COMPARE_AGAIN
                    }
                };
                next = Instant::now().checked_add(time).unwrap_or(next);
            }
            self.shared.sleep(&mut seen, TICK);
        }
    }
}

/// The name of a thread and what it does until the publisher stops.
type Task = (&'static str, fn(&Publisher));

struct StopAtEnd<'a>(&'a Shared);

impl Drop for StopAtEnd<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// The running tasks. They end when this value is dropped.
pub struct Tasks {
    publisher: Arc<Publisher>,
    threads: Vec<JoinHandle<()>>,
}

impl Tasks {
    /// Ends the tasks and waits a short time for them. False if one of them had failed.
    pub fn end(mut self) -> bool {
        self.publisher.stop();
        let start = Instant::now();
        while start.elapsed() < LAST_TASKS && !self.threads.iter().all(JoinHandle::is_finished) {
            thread::sleep(Duration::from_millis(10));
        }
        // the database takes each change as a whole, so its file is good without the end of the others
        let ended = self.threads.drain(..).filter(JoinHandle::is_finished);
        ended.map(JoinHandle::join).filter(Result::is_err).count() == 0
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        self.publisher.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::TcpStream;

    use bitcoin::hex::DisplayHex;
    use rgb_names::numbers::Numbers;
    use rgb_names::root::{PaidRoot, Parameters};

    use super::*;
    use crate::chain::Proved;
    use crate::config::{MirrorConfig, RootFile, SourceConfig};
    use crate::test_parts::{FIRST, Holder, NETWORK, NOW, Running, config, pair, roots, rules, uri};

    /// Every later use of this value ends in a panic.
    fn break_lock<T>(lock: impl FnOnce() -> T + Send) {
        let broken = || {
            let _guard = lock();
            panic!("a test");
        };
        thread::scope(|scope| scope.spawn(broken).join().unwrap_err());
    }

    /// What the program turns into its error.
    fn ends_with_an_error(running: Running) {
        running.until("the publisher stops", |running| running.publisher.shared.stops());
        running.until("the interface ends", |running| TcpStream::connect(running.address).is_err());
        assert!(!running.end());
    }

    /// A publisher with one free name in its zone.
    fn with_name(change: impl FnOnce(&mut Config)) -> (Running, Holder) {
        let (running, free) = (Running::new(change), Holder::free(7));
        assert_eq!(running.put(&free, &[&running.record(&free, 1)]).0, 200);
        running.until("the record is in the zone", |running| running.zone.uri(&free.name).is_some());
        (running, free)
    }

    #[test]
    fn a_panic_of_the_watch_ends_the_publisher() {
        let running = Running::new(|_| {});
        break_lock(|| running.chain.made());
        ends_with_an_error(running);
        assert!(Running::new(|_| {}).end());
    }

    #[test]
    fn a_panic_of_the_readings_ends_the_publisher() {
        // the watch asks the chain only at the start
        let running = Running::new(|config| config.poll_seconds = 60 * 60);
        add_alice(&running);
        break_lock(|| running.chain.made());
        thread::sleep(Duration::from_secs(1));
        assert!(!running.publisher.shared.stops());
        // the name is due again
        let last = running.publisher.shared.lock().last().unwrap();
        running.publisher.shared.lock().rewind(last - 1, running.now).unwrap();
        ends_with_an_error(running);
    }

    #[test]
    fn a_panic_of_the_zone_ends_the_publisher() {
        let (running, free) = with_name(|_| {});
        break_lock(|| running.zone.shown());
        let next = free.record(2, running.now + 10_000, &uri("b", None));
        running.publisher.add_texts(&free.name, &[next], None).unwrap();
        ends_with_an_error(running);
    }

    #[test]
    fn a_panic_of_the_comparison_ends_the_publisher() {
        let (running, _) = with_name(|config| config.compare_seconds = 1);
        break_lock(|| running.zone.shown());
        ends_with_an_error(running);
    }

    /// A publisher that takes the names of the other one each second. Its watch asks the chain only at the start.
    fn mirror_of(source: &Running) -> Running {
        Running::new(|config| {
            config.mirror_of = Some(MirrorConfig { url: format!("http://{}", source.address), poll_seconds: 1 });
            config.poll_seconds = 60 * 60;
        })
    }

    /// Gives the publisher the paid name alice.
    fn add_alice(source: &Running) -> Proved {
        let alice = Holder::paid("alice", 2);
        let proved = alice.proved(FIRST + 100, source.chain.last());
        source.chain.prove("alice", Ok(proved.clone()));
        assert_eq!(source.post(&alice.proof(&[&source.record(&alice, 1)])).0, 200);
        proved
    }

    #[test]
    fn a_panic_of_the_mirror_ends_the_publisher() {
        let source = Running::new(|_| {});
        let mirror = mirror_of(&source);
        break_lock(|| mirror.chain.made());
        thread::sleep(Duration::from_secs(2));
        assert!(!mirror.publisher.shared.stops());
        add_alice(&source);
        ends_with_an_error(mirror);
        assert!(source.end());
    }

    #[test]
    fn a_mirror_waits_for_the_first_reading_of_the_chain() {
        let source = Running::new(|_| {});
        let mirror = mirror_of(&source);
        let set = |state| mirror.publisher.shared.lock().set_chain(state, mirror.now).unwrap();
        let asks = |mirror: &Running| mirror.get("/v1/names/alice/status").0;
        set(ChainState::NotRead);
        // a round that has begun ends
        thread::sleep(TICK);
        mirror.chain.prove("alice", Ok(add_alice(&source)));
        thread::sleep(Duration::from_secs(3));
        assert_eq!(asks(&mirror), 404);
        set(ChainState::Known);
        mirror.until("the mirror has the name", |mirror| asks(mirror) == 200);
    }

    #[test]
    fn a_check_reads_each_file_and_changes_none() {
        let folder = tempfile::tempdir().unwrap();
        let path = |file: &str| folder.path().join(file);
        let key = pair(1).x_only_public_key().0.serialize();
        let (_, root) =
            PaidRoot::issue(&Parameters::new(NETWORK, NOW as i64, key, Numbers::regtest()), NETWORK).unwrap();
        fs::write(path("root.rgb"), root).unwrap();
        let id = roots().paid.unwrap().contract_id().to_lower_hex_string();
        let check = |file: &str| {
            let config = Config {
                paid_root: Some(RootFile { file: path("root.rgb"), id: id.clone() }),
                source: Some(SourceConfig::Core { url: "http://127.0.0.1:1".into(), login_file: path("login") }),
                dns: None,
                domain: None,
                database: path(file),
                ..config()
            };
            Publisher::check_files(&config).map_err(|e| e.to_string())
        };
        assert!(check("new.sqlite").unwrap_err().contains("login: No such file"));
        fs::write(path("login"), "user:password").unwrap();
        assert_eq!(check("new.sqlite"), Ok(()));
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 2);
        assert!(check("nowhere/new.sqlite").unwrap_err().contains("nowhere: No such file"));
        assert!(check("").unwrap_err().contains("unable to open database file"));
        fs::write(path("text"), "no database ".repeat(100)).unwrap();
        assert!(check("text").unwrap_err().contains("file is not a database"));

        let make = |file: &str, roots| {
            drop(Store::open(&path(file), Rules { roots, ..rules() }, 0).unwrap());
            Connection::open(path(file)).unwrap()
        };
        make("good.sqlite", roots());
        assert_eq!(check("good.sqlite"), Ok(()));
        // a start with this configuration notes its paid root
        let free = make("free.sqlite", Roots { paid: None, ..roots() });
        assert_eq!(check("free.sqlite"), Ok(()));
        let paid = "SELECT count(*) FROM facts WHERE key = 'paid_root'";
        assert_eq!(free.query_row(paid, [], |row| row.get(0)), Ok(0));
        make("other.sqlite", Roots { free: Some([7; 32]), ..roots() });
        assert!(check("other.sqlite").unwrap_err().contains("belongs to another root"));
        make("later.sqlite", roots()).pragma_update(None, "user_version", VERSION + 1).unwrap();
        assert!(check("later.sqlite").unwrap_err().contains("which this program does not know"));
        let mut permissions = path("good.sqlite").metadata().unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path("good.sqlite"), permissions).unwrap();
        assert!(check("good.sqlite").unwrap_err().contains("readonly database"));
    }
}
