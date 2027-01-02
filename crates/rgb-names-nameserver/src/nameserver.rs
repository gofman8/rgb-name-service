//! The nameserver: the uploads, the answers and the tasks that run beside them.
use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin::Txid;
use rgb_names::alias;
use rgb_names::audit_log::{Id, Tx};
use rgb_names::label::{check_form, has_alias_form};
use rgb_names::select::Context;
use rgb_names::spec::RULE_SET;
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::{Proof, check, verify_free};
use rgbstd::ContractId;
use rgbstd::containers::Transfer;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use tokio::sync::Notify;

use crate::clock::Clock;
use crate::config::{Config, ConfigError, Roots};
use crate::copy::{self, Other};
use crate::dns::{Change, DnsError};
use crate::log::{Log, note};
use crate::logs::{Follower, NotTaken, State};
use crate::names::{NotProved, Reader};
use crate::plan::Planned;
use crate::rate::Rate;
use crate::store::{ChainState, Entry, NotStored, Rules, Store, StoreError, VERSION, free_context, hash_of, number};
use crate::texts::{Checked, Report};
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

    /// Sleeps for this time, or until the nameserver stops.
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
    #[error("{file}: {why}")]
    Database { file: PathBuf, why: StoreError },
    #[error("a task cannot start: {0}")]
    Task(#[from] std::io::Error),
}

impl StartError {
    fn in_database(config: &Config) -> impl Fn(StoreError) -> Self {
        let file = config.database.clone();
        move |why| StartError::Database { file: file.clone(), why }
    }
}

/// Why an upload does not count.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("check {check}: {why}")]
    Check { check: u8, why: String },
    #[error("the nameserver has no proof of this name that is good now")]
    NoName,
    /// A later try can pass. `check` is the check of the proof that has no result.
    #[error("the state of the name is unknown now: {why}")]
    Unknown { check: Option<u8>, why: String },
    /// The proof can be good, and another nameserver can take it.
    #[error("the limit of this nameserver is {limit} {what}")]
    TooLarge { limit: usize, what: &'static str },
    #[error("the nameserver takes no more free names")]
    Aliases,
    #[error("too many new free names from this address")]
    NewAliases { wait: u64 },
    #[error("the nameserver has an internal error")]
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
    /// The name after the upload. None if it was new and the nameserver keeps none of the texts.
    pub name: Option<Published>,
}

/// What the nameserver knows and shows of one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub name: String,
    /// The signer line of the holder.
    pub holder: String,
    /// False if the proof was no longer good at the last reading, or if the nameserver cannot plan the record. None if
    /// the proof was good and the state is unknown now.
    pub good: Option<bool>,
    pub why: Option<String>,
    /// The last height of the term of a readable name.
    pub expiry: Option<u64>,
    /// The digest of the record that counts.
    pub record: Option<[u8; 32]>,
    /// The URI, the TTL and the time of the removal of the record in the zone.
    pub shown: Option<(String, u32, u64)>,
    /// True if the server of the zone has the present state.
    pub sent: bool,
}

/// How far the nameserver has read the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The height of the last block.
    pub block: Option<u64>,
    /// False until the nameserver has every block, and after a failure of the source.
    pub known: bool,
    /// False if the records for the zone cannot be planned, so that the zone keeps old ones.
    pub plans: bool,
    /// The confirmations that a readable name needs here.
    pub confirmations: Option<u8>,
}

pub struct Nameserver {
    pub(crate) shared: Shared,
    pub(crate) config: Config,
    pub(crate) roots: Roots,
    /// What reads the chain for the readable names, if the nameserver serves some.
    names: Option<Arc<dyn Reader>>,
    /// The server of the zone, if the nameserver has a zone.
    server: Option<Box<dyn Server>>,
    /// The nameserver whose log and proofs this one copies.
    other: Option<Other>,
    /// The public log, if the nameserver keeps one. In the program it is also `names`.
    pub(crate) log: Option<Arc<Follower>>,
    pub(crate) clock: Clock,
    new_aliases: Rate,
}

/// The parts of a nameserver that reach the network.
pub(crate) struct Remotes {
    pub names: Option<Arc<dyn Reader>>,
    pub server: Option<Box<dyn Server>>,
    pub other: Option<Other>,
    pub log: Option<Arc<Follower>>,
}

impl Nameserver {
    /// Reads every file of the configuration, changes none and asks no server.
    pub fn check_files(config: &Config) -> Result<(), StartError> {
        config.check()?;
        let roots = config.roots()?;
        config.zone()?;
        config.login()?;
        if let (Some(root), Some(first)) = (roots.log, config.first_log()?) {
            State::new(roots.network, RULE_SET, root, roots.depth).add_log(&first).map_err(ConfigError::from)?;
        }
        // a new file would belong to the user who asks
        match config.database.exists() {
            true => Self::check_database(&config.database, &roots).map_err(StartError::in_database(config)),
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
        let server = config.zone()?.map(|zone| Box::new(zone) as Box<dyn Server>);
        let other = config.other()?.map(Other::new);
        let store = Store::open(&config.database, Self::rules(&config, &roots), clock.now());
        let store = store.map_err(StartError::in_database(&config))?;
        let log = Self::open_log(&config, &roots, &store, RULE_SET, clock.clone())?;
        let names = log.clone().map(|log| log as Arc<dyn Reader>);
        Ok(Self::with(config, roots, store, Remotes { names, server, other, log }, clock))
    }

    /// The log as the database has it, with the first log of the configuration.
    pub(crate) fn open_log(
        config: &Config,
        roots: &Roots,
        store: &Store,
        rule_set: Id,
        clock: Clock,
    ) -> Result<Option<Arc<Follower>>, StartError> {
        let (Some(root), Some(node)) = (roots.log, config.node()?) else { return Ok(None) };
        let mut state = store.logs(rule_set, root).map_err(StartError::in_database(config))?;
        if let Some(first) = config.first_log()? {
            state.add_log(&first).map_err(ConfigError::from)?;
        }
        Ok(Some(Arc::new(Follower::new(node, clock, state))))
    }

    /// A copy of the log, if the nameserver keeps one.
    pub fn log_files(&self) -> Option<LogFiles> {
        self.log.as_ref().map(|log| log.files())
    }

    /// True behind the first look at the chain, as long as the node answers. Before it no operation is taken.
    pub fn has_read(&self) -> bool {
        self.log.as_ref().is_none_or(|log| log.has_read())
    }

    /// The operations of a log behind a transaction, or its first ones. None: the nameserver does not have them.
    pub fn log_part(&self, log: ContractId, after: Option<Txid>) -> Option<Transfer> {
        self.log.as_ref()?.part(log, after)
    }

    /// Takes the new operations of a part of a log, from a client or from the program that this nameserver is a part of.
    /// Gives their number.
    pub fn add_log_part(&self, log: ContractId, part: &Transfer) -> Result<usize, NotTaken> {
        self.log.as_ref().ok_or(NotTaken::NoLog)?.add(&self.shared, log, part)
    }

    /// Takes transactions that spent a log coin and that no log shows. Gives the number of the new ones.
    pub fn add_others(&self, others: &[Tx]) -> Result<usize, NotTaken> {
        self.log.as_ref().ok_or(NotTaken::NoLog)?.add_others(&self.shared, others)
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
        let (Remotes { names, server, other, log }, shared) = (remotes, Shared::new(store));
        Arc::new(Nameserver { shared, config, roots, names, server, other, log, clock, new_aliases })
    }

    /// Checks a proof and keeps it with its texts. `client` counts for the limit of new free names.
    pub fn add_proof(&self, proof: &Proof, client: Option<IpAddr>) -> Result<Accepted, Refused> {
        self.check_limits(&proof.texts)?;
        if Some(proof.root) == self.roots.free {
            return self.add_free(&proof.name, &proof.texts, client, true);
        }
        let Some(names) = self.names.as_ref().filter(|_| self.roots.log_root() == Some(proof.root)) else {
            return Err(Refused::check(check::ROOT, "the nameserver does not serve this root"));
        };
        let consignment = proof.consignment.as_deref();
        let limit = self.config.limits.consignment_bytes;
        if consignment.is_some_and(|file| file.len() > limit) {
            return Err(Refused::TooLarge { limit, what: "bytes for a consignment" });
        }
        let hash = hash_of(consignment.unwrap_or_default());
        for _ in 0..READS {
            let now = self.clock.now();
            let known = {
                let store = self.shared.lock();
                if store.has_proof(&proof.name, &hash)? { store.holder(&proof.name)? } else { None }
            };
            // the same consignment needs no second reading of the chain
            if let Some(holder) = known {
                holder.select(&proof.texts, now).map_err(|why| Refused::check(check::RECORD, why))?;
                return self.add_texts(&proof.name, &proof.texts, client);
            }
            let proved = names.verify(&self.shared, proof).map_err(|e| match e {
                NotProved::Refused { check, why } => Refused::Check { check, why },
                NotProved::Unknown { check, why } => {
                    note(format_args!("a proof has no result: {why}"));
                    Refused::Unknown { check: Some(check), why }
                }
            })?;
            let (network, script) = (self.roots.network, proved.script.clone());
            let holder = Context::readable(proof.root, network, &proof.name, proved.output, script);
            let texts = self.check(&holder, &proof.texts)?;
            let added = self.shared.lock().add_proof(&proof.name, &proved, consignment, &hash, &texts, now);
            match added {
                Err(NotStored::Moved) => {}
                result => return self.accepted(&proof.name, result?),
            }
        }
        Err(NotStored::Moved.into())
    }

    /// Keeps texts of a name whose proof the nameserver has, or of a free name.
    pub fn add_texts(&self, name: &str, texts: &[String], client: Option<IpAddr>) -> Result<Accepted, Refused> {
        self.check_limits(texts)?;
        if has_alias_form(name) {
            return self.add_free(name, texts, client, false);
        }
        if self.names.is_none() {
            return Err(Refused::check(check::ROOT, "the nameserver serves no readable names"));
        }
        check_form(name).map_err(|e| Refused::check(check::LABEL, e))?;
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
            return Err(Refused::check(check::ROOT, "the nameserver serves no free names"));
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

    /// The size of the consignment of a name. A free name and a token that never moved have none.
    pub(crate) fn consignment_bytes(&self, name: &str) -> Result<u64, StoreError> {
        let store = self.shared.lock();
        let mut query =
            store.db.prepare_cached("SELECT coalesce(length(file), 0) AS n FROM consignments WHERE name = ?1")?;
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

    /// At most `count` names of a root behind the name `after`. None for a root that the nameserver does not serve.
    pub fn directory(&self, root: &[u8; 32], after: &str, count: u64) -> Result<Option<Vec<Entry>>, StoreError> {
        let free = Some(*root) == self.roots.free;
        if !free && Some(*root) != self.roots.log_root() {
            return Ok(None);
        }
        self.shared.lock().directory(free, after, count, self.clock.now()).map(Some)
    }

    /// How far the nameserver has read the chain.
    pub fn progress(&self) -> Result<Progress, StoreError> {
        let confirmations = self.log.as_ref().and_then(|log| log.confirmations());
        let store = self.shared.lock();
        let block = store.last()?.map(|(height, _)| height);
        Ok(Progress { block, known: store.chain == ChainState::Known, plans: store.plans, confirmations })
    }

    // the tasks

    /// Starts the reading of the chain, the updates of the zone and the copies from another nameserver.
    pub fn start(self: &Arc<Self>) -> Result<Tasks, StartError> {
        let mut tasks = Tasks { nameserver: self.clone(), threads: vec![] };
        let all: [(Task, bool); 4] = [
            (("log", Nameserver::follow), self.names.is_some()),
            (("zone", Nameserver::keep_zone), true),
            (("compare", Nameserver::compare), self.server.is_some()),
            (("mirror", Nameserver::mirror), self.other.is_some()),
        ];
        for ((name, run), _) in all.into_iter().filter(|(_, runs)| *runs) {
            let nameserver = self.clone();
            let thread = thread::Builder::new().name(name.into()).spawn(move || {
                // a nameserver without one of its tasks would serve old records, so it stops as a whole
                let _end = StopAtEnd(&nameserver.shared);
                run(&nameserver);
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

    fn follow(&self) {
        let Some(names) = &self.names else { return };
        let mut log = Log::default();
        while !self.shared.stops() {
            let now = self.clock.now();
            let state = match names.follow(&self.shared) {
                Ok(height) => {
                    log.say(format_args!("the chain and the log are read to the block {height}"));
                    ChainState::Known
                }
                Err(NotTaken::Stopped) => return,
                Err(e) => {
                    log.say(format_args!("the log: {e}"));
                    ChainState::Unknown
                }
            };
            if let Err(e) = self.shared.lock().set_chain(state, now) {
                log.say(e);
            }
            self.shared.wake();
            self.shared.pause(Duration::from_secs(self.config.poll_seconds));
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
        let (mut log, mut names, mut wait) = (Log::default(), Log::default(), poll);
        while !self.shared.stops() {
            // before its first reading of the chain the nameserver takes no operation and no proof
            if self.names.is_some() && self.shared.lock().chain == ChainState::NotRead {
                self.shared.pause(TICK);
                continue;
            }
            // a proof needs the operations of its log first
            if wait >= poll {
                self.copy_log(other, &mut log);
            }
            wait = match copy::round(self, other) {
                Ok(true) => TICK,
                Ok(false) => {
                    names.say("the names of the other nameserver are read");
                    poll
                }
                Err(e) => {
                    names.say(format_args!("the other nameserver: {e}"));
                    poll.max(e.wait())
                }
            };
            self.shared.pause(wait);
        }
    }

    fn copy_log(&self, other: &Other, log: &mut Log) {
        let Some(follower) = &self.log else { return };
        match follower.copy(&self.shared, other) {
            Ok(0) => log.say("the log of the other nameserver is read"),
            Ok(new) => log.say(format_args!("new operations from the other nameserver: {new}")),
            Err(e) => log.say(format_args!("the log of the other nameserver: {e}")),
        }
    }

    fn compare(&self) {
        let Some(server) = self.server.as_deref() else { return };
        let (mut log, mut names, mut next, mut seen) = (Log::default(), Log::default(), Instant::now(), 0);
        while !self.shared.stops() {
            if Instant::now() >= next {
                let is_done = self.show_address(server, &mut log) & self.compare_names(server, &mut names);
                let time = if is_done { Duration::from_secs(self.config.compare_seconds) } else { COMPARE_AGAIN };
                next = Instant::now().checked_add(time).unwrap_or(next);
            }
            self.shared.sleep(&mut seen, TICK);
        }
    }

    /// Writes the address of this nameserver into the zone. False if the server of the zone does not answer.
    fn show_address(&self, server: &dyn Server, log: &mut Log) -> bool {
        match server.change(&[Change::Address { address: &self.config.url }]) {
            Ok(()) => {
                log.say("the zone has the address of this nameserver");
                true
            }
            Err(e) => {
                log.say(format_args!("the zone does not take the address of this nameserver: {e}"));
                !matches!(e, DnsError::Connection(_) | DnsError::TimeLimit)
            }
        }
    }

    /// False if the server does not give the content of the zone.
    fn compare_names(&self, server: &dyn Server, log: &mut Log) -> bool {
        match zone::compare(server, &self.shared) {
            Ok(differences) => {
                log.say("the zone is compared with the database");
                if differences > 0 {
                    note(format_args!("{differences} names differ in the zone and are sent again"));
                    self.shared.wake();
                }
                true
            }
            Err(e) => {
                log.say(e);
                false
            }
        }
    }
}

/// The name of a thread and what it does until the nameserver stops.
type Task = (&'static str, fn(&Nameserver));

struct StopAtEnd<'a>(&'a Shared);

impl Drop for StopAtEnd<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// The running tasks. They end when this value is dropped.
pub struct Tasks {
    nameserver: Arc<Nameserver>,
    threads: Vec<JoinHandle<()>>,
}

impl Tasks {
    /// Ends the tasks and waits a short time for them. False if one of them had failed.
    pub fn end(mut self) -> bool {
        self.nameserver.stop();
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
        self.nameserver.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::TcpStream;

    use rgb_names::audit_log::{Rules as LogRules, file};
    use rgb_names_check::equal;
    use rgb_names_resolver::logs::id_text;
    use rgb_names_testkit::{Registrar, regtest_rules};

    use super::*;
    use crate::config::{LogRoot, MirrorConfig, SourceConfig};
    use crate::names::Proved;
    use crate::test_parts::{ADDRESS, FIRST, Holder, Running, config, roots, rules, uri};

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
        running.until("the nameserver stops", |running| running.nameserver.shared.stops());
        running.until("the interface ends", |running| TcpStream::connect(running.address).is_err());
        assert!(!running.end());
    }

    /// A nameserver with one free name in its zone.
    fn with_name(change: impl FnOnce(&mut Config)) -> (Running, Holder) {
        let (running, free) = (Running::new(change), Holder::free(7));
        assert_eq!(running.put(&free, &[&running.record(&free, 1)]).0, 200);
        running.until("the record is in the zone", |running| running.zone.uri(&free.name).is_some());
        (running, free)
    }

    #[test]
    fn a_panic_of_the_reading_ends_the_nameserver() {
        let running = Running::new(|_| {});
        break_lock(|| running.chain.made());
        ends_with_an_error(running);
        assert!(Running::new(|_| {}).end());
    }

    #[test]
    fn a_panic_of_the_zone_ends_the_nameserver() {
        let (running, free) = with_name(|_| {});
        break_lock(|| running.zone.shown());
        let next = free.record(2, running.now + 10_000, &uri("b", None));
        running.nameserver.add_texts(&free.name, &[next], None).unwrap();
        ends_with_an_error(running);
    }

    #[test]
    fn a_panic_of_the_comparison_ends_the_nameserver() {
        let (running, _) = with_name(|config| config.compare_seconds = 1);
        break_lock(|| running.zone.shown());
        ends_with_an_error(running);
    }

    #[test]
    fn the_zone_has_the_address_of_the_nameserver() {
        let (running, free) = with_name(|config| config.compare_seconds = 1);
        let address = |running: &Running| running.zone.shown().address.clone();
        let is_own = |running: &Running| address(running).as_deref() == Some("https://nameserver.example");
        running.until("the zone has the address", is_own);
        let other = "https://other.example";
        running.zone.shown().address = Some(other.into());
        // a zone that keeps the other address fails the case below
        let _ = (0..100).any(|_| {
            thread::sleep(Duration::from_millis(100));
            is_own(&running)
        });
        let (found, own) = (address(&running), "https://nameserver.example".to_owned());
        let fact = format!("somebody put {other} there, and behind the next comparison the zone has {found:?}");
        equal("REQ-144", "address-comes-back", found, Some(own), fact);
        // a server that refuses the address still gets back the names that it lost
        {
            let mut shown = running.zone.shown();
            (shown.refuses, shown.address) = (Some(ADDRESS.into()), None);
            shown.records.clear();
        }
        running.until("the zone has the name again", |running| running.zone.uri(&free.name).is_some());
        assert_eq!(address(&running), None);
        // only without an answer it asks again soon
        let is_done = || running.nameserver.show_address(&running.zone, &mut Log::default());
        assert!(is_done());
        running.zone.shown().fault = Some(DnsError::TimeLimit);
        assert!(!is_done());
    }

    /// A nameserver that takes the names of the other one each second. It reads the chain only at the start.
    fn mirror_of(source: &Running) -> Running {
        Running::new(|config| {
            config.mirror_of = Some(MirrorConfig { url: format!("http://{}", source.address), poll_seconds: 1 });
            config.poll_seconds = 60 * 60;
        })
    }

    /// Gives the nameserver the readable name alice.
    fn add_alice(source: &Running) -> Proved {
        let alice = Holder::sold("alice", 2);
        let proved = alice.proved(FIRST + 100, source.chain.last());
        source.chain.prove("alice", Ok(proved.clone()));
        assert_eq!(source.post(&alice.proof(&[&source.record(&alice, 1)])).0, 200);
        proved
    }

    #[test]
    fn a_panic_of_the_mirror_ends_the_nameserver() {
        let source = Running::new(|_| {});
        let mirror = mirror_of(&source);
        break_lock(|| mirror.chain.made());
        thread::sleep(Duration::from_secs(2));
        assert!(!mirror.nameserver.shared.stops());
        add_alice(&source);
        ends_with_an_error(mirror);
        assert!(source.end());
    }

    #[test]
    fn a_mirror_waits_for_the_first_reading_of_the_chain() {
        let source = Running::new(|_| {});
        let mirror = mirror_of(&source);
        let set = |state| mirror.nameserver.shared.lock().set_chain(state, mirror.now).unwrap();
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
        let registrar = Registrar::new(LogRules { rule_set: RULE_SET, ..regtest_rules(2) }, 1_000);
        fs::write(path("log.rgb"), file::save(&registrar.log().file(&registrar.chain)).unwrap()).unwrap();
        let id = id_text(registrar.root());
        let check = |file: &str| {
            let config = Config {
                log_root: Some(LogRoot { id: id.clone(), file: Some(path("log.rgb")) }),
                source: Some(SourceConfig::Core { url: "http://127.0.0.1:1".into(), login_file: path("login") }),
                dns: None,
                domain: None,
                database: path(file),
                ..config()
            };
            Nameserver::check_files(&config).map_err(|e| e.to_string())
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
        let roots = || Roots { log: Some(registrar.root()), ..roots() };
        make("good.sqlite", roots());
        assert_eq!(check("good.sqlite"), Ok(()));
        // a start with this configuration notes its log
        let free = make("free.sqlite", Roots { log: None, ..roots() });
        assert_eq!(check("free.sqlite"), Ok(()));
        let log = "SELECT count(*) FROM facts WHERE key = 'log_root'";
        assert_eq!(free.query_row(log, [], |row| row.get(0)), Ok(0));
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
