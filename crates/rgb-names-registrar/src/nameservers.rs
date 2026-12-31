//! Gives the operations of the logs to the nameservers. Each nameserver has a thread of its own, so a slow one holds up
//! nobody.
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin::Txid;
use rgb_names::audit_log::file::{FileError, assemble, save};
use rgb_names::audit_log::{Log, Tx, has_append};
use rgb_names_nameserver::{Nameserver as Own, NotTaken};
use rgb_names_resolver::http::{Address, Client, HttpError};
use rgb_names_resolver::logs::{FetchError, MAX_PART};
use rgb_names_verify::log_files::LogFiles;
use rgbstd::containers::{SpvProof, Transfer, WitnessBundle};
use rgbstd::{ContractId, Genesis};

use crate::service::say;

/// The longest time that a step waits for a nameserver, and the time for one upload.
const PATIENCE: Duration = Duration::from_secs(30);
/// The time for the answer to a question about what a nameserver has.
const QUESTION: Duration = Duration::from_secs(10);
/// A nameserver that lacks something is asked again after this time. It doubles with each try, up to the longest one.
const PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// A nameserver can lose its database at any time, so after this time it is asked again what it has.
const AGAIN: Duration = Duration::from_secs(60 * 60);
/// The nameserver in this program reads the chain first. Nobody waits longer than this for the end of it.
const FIRST_LOOK: Duration = Duration::from_secs(5);
/// The time between two looks if it has read the chain.
const TICK: Duration = Duration::from_millis(50);
/// The most operations of one upload. With one line in each append it stays far below the limit of a nameserver.
const PART: usize = 100;
/// The word of a nameserver whose Bitcoin Core node does not take a transaction.
const BY_NODE: &str = "refused-by-node";
/// The status of a nameserver that does not have the log.
const NOT_FOUND: u16 = 404;
/// The status of a nameserver that refuses an operation.
const CONFLICT: u16 = 409;

/// The last operation of this log.
pub type Newest = (ContractId, Txid);

/// The operations of a log, each one with its block proof.
type Stand = (ContractId, Vec<(Txid, Option<SpvProof>)>);

enum Work {
    /// The newest logs lie in the slot of the thread.
    Keep,
    Show(Show),
}

/// A nameserver has to have all of this. Its thread tries it until it has.
struct Keep {
    files: Arc<LogFiles>,
    /// It can have lost what it had.
    again: bool,
}

/// A nameserver has to show this operation before it goes to Bitcoin. Its thread tries it once, and not behind this time.
struct Show {
    /// They are gone as soon as nobody waits any more.
    files: Weak<LogFiles>,
    newest: Newest,
    until: Instant,
    done: Sender<Result<(), Missing>>,
}

/// Newer logs take the place of older ones, so a slow nameserver holds no old copies of them.
type Slot = Arc<Mutex<Option<Keep>>>;

/// The thread of one nameserver.
struct Worker {
    address: Address,
    work: Sender<Work>,
    slot: Slot,
    thread: JoinHandle<()>,
}

impl Worker {
    fn start(address: Address, door: impl Door + 'static) -> Self {
        let ((work, next), slot) = (channel(), Slot::default());
        let nameserver = Nameserver::new(address.clone(), Box::new(door), next, slot.clone());
        Worker { address, work, slot, thread: thread::spawn(move || nameserver.run()) }
    }

    fn keep(&self, files: Arc<LogFiles>, again: bool) {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        let again = again || slot.as_ref().is_some_and(|old| old.again);
        *slot = Some(Keep { files, again });
        // a thread that has ended does nothing more
        let _ = self.work.send(Work::Keep);
    }
}

pub struct Nameservers {
    workers: Vec<Worker>,
    /// What each nameserver has to have.
    kept: Vec<Stand>,
    /// The last time that each one was asked for everything, and the time until the next one.
    asked: Instant,
    again: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The nameserver in this program does not take it.
    #[error("{why}")]
    Own { why: String, is_by_node: bool },
    #[error("it still reads the chain")]
    NotRead,
    #[error("{0}")]
    File(String),
    #[error("the operation is not the last one of its log")]
    NotLast,
    #[error("it refuses nothing, and it still lacks an operation")]
    NotShown,
    #[error("the older operations took too long")]
    NoTime,
    /// The thread goes on with this work later.
    #[error("another operation comes first")]
    Stopped,
}

impl Reason {
    /// The nameserver does not answer in time, so another question has no sense.
    fn is_silent(&self) -> bool {
        matches!(self, Reason::NotRead | Reason::NoTime | Reason::Http(HttpError::TimeLimit | HttpError::Connection(_)))
    }

    /// The nameserver answers, and it does not take an operation.
    fn is_refusal(&self) -> bool {
        matches!(self, Reason::Own { .. } | Reason::NotShown | Reason::Http(HttpError::Status { status: CONFLICT, .. }))
    }
}

impl From<NotTaken> for Reason {
    fn from(e: NotTaken) -> Self {
        match e {
            NotTaken::NotRead => Reason::NotRead,
            e => Reason::Own { why: e.to_string(), is_by_node: matches!(e, NotTaken::Node(_)) },
        }
    }
}

impl From<FileError> for Reason {
    fn from(e: FileError) -> Self {
        Reason::File(e.to_string())
    }
}

/// Why a nameserver does not have an operation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the nameserver at {address}: {reason}")]
pub struct Missing {
    pub address: Address,
    pub reason: Reason,
}

impl Missing {
    /// The node of the nameserver does not take the transaction.
    pub fn is_by_node(&self) -> bool {
        match &self.reason {
            Reason::Http(HttpError::Status { word: Some(word), .. }) => word == BY_NODE,
            Reason::Own { is_by_node, .. } => *is_by_node,
            _ => false,
        }
    }

    /// The nameserver in this program still reads the chain, so this says nothing about the operation.
    pub fn is_unread(&self) -> bool {
        self.reason == Reason::NotRead
    }
}

impl Nameservers {
    /// `header`: the first one finds its clients in it.
    pub fn new(addresses: Vec<Address>, header: Option<String>) -> Self {
        let headers = std::iter::once(header).chain(std::iter::repeat(None));
        let start = |(address, header): (Address, Option<String>)| {
            let client = Client::new(PATIENCE).naming(header);
            Worker::start(address.clone(), Http { address, client })
        };
        let workers = addresses.into_iter().zip(headers).map(start).collect();
        Nameservers { workers, kept: vec![], asked: Instant::now(), again: AGAIN }
    }

    /// The first nameserver runs in this program. What goes there needs no connection, and no stranger can use its limits
    /// up.
    pub fn set_own(&mut self, own: Arc<Own>) {
        if let Some(first) = self.workers.first_mut() {
            *first = Worker::start(first.address.clone(), InProgram(own));
            self.kept.clear();
        }
    }

    /// Each nameserver has to have these logs as they stand in the network. One that does not take them now gets them later,
    /// and nobody waits for it.
    pub fn keep(&mut self, files: &LogFiles) {
        // a new nameserver takes an old operation only with its block proof, so a new proof counts too
        let stands = |tx: &Tx| (tx.id(), tx.proof.clone());
        let logs = files.chain().into_iter().filter_map(|log| files.log(log));
        let logs: Vec<_> = logs.map(|log| (log.id(), log.txs().iter().map(stands).collect())).collect();
        let again = self.asked.elapsed() >= self.again;
        if self.kept == logs && !again {
            return;
        }
        if again {
            self.asked = Instant::now();
        }
        let files = Arc::new(files.clone());
        self.workers.iter().for_each(|worker| worker.keep(files.clone(), again));
        self.kept = logs;
    }

    /// Gives a new operation to each nameserver, and before it what the nameserver does not have yet. Ends as soon as one
    /// nameserver has it. An error says why none has it.
    pub fn give(&self, files: &LogFiles, newest: Newest) -> Result<(), Vec<Missing>> {
        let (done, answers) = channel();
        let (files, until) = (Arc::new(files.clone()), Instant::now() + PATIENCE);
        for worker in &self.workers {
            let show = Show { files: Arc::downgrade(&files), newest, until, done: done.clone() };
            // a thread that has ended gives no answer
            let _ = worker.work.send(Work::Show(show));
        }
        drop(done);
        let mut missing = vec![];
        for answer in answers {
            match answer {
                Ok(()) => return Ok(()),
                Err(why) => missing.push(why),
            }
        }
        Err(missing)
    }

    /// Ends when each nameserver has what it was given, or did not take it at the last try.
    pub fn close(self) {
        // this ends the work of all of them, and then each one has its last try
        let threads: Vec<_> = self.workers.into_iter().map(|worker| worker.thread).collect();
        threads.into_iter().for_each(|thread| drop(thread.join()));
    }
}

/// How the program reaches a nameserver.
trait Door: Send {
    /// False: it takes nothing before its first look at the chain.
    fn is_ready(&self) -> bool {
        true
    }

    /// An answer with fewer operations than this holds the last one of the log too.
    fn most(&self) -> usize {
        MAX_PART
    }

    /// The operations behind this one, or the first ones, as many as one answer holds. None: the nameserver does not have
    /// this one.
    fn behind(&self, log: ContractId, tx: Option<Txid>, time: Duration) -> Result<Option<Vec<WitnessBundle>>, Reason>;

    /// Gives the number of new operations that the nameserver took.
    fn add(&self, log: ContractId, part: &Transfer, time: Duration) -> Result<usize, Reason>;
}

/// A nameserver with this address.
struct Http {
    address: Address,
    client: Client,
}

impl Door for Http {
    fn behind(&self, log: ContractId, tx: Option<Txid>, time: Duration) -> Result<Option<Vec<WitnessBundle>>, Reason> {
        match self.client.clone().within(time).log_part(&self.address, log, tx) {
            Ok(part) => Ok(part.map(|part| part.bundles.release())),
            Err(FetchError::Http(HttpError::Status { status: NOT_FOUND, .. })) => Ok(None),
            Err(FetchError::Http(e)) => Err(e.into()),
            Err(e) => Err(Reason::File(e.to_string())),
        }
    }

    fn add(&self, log: ContractId, part: &Transfer, time: Duration) -> Result<usize, Reason> {
        Ok(self.client.clone().within(time).add_log_part(&self.address, log, &save(part)?)? as usize)
    }
}

/// The nameserver in this program.
struct InProgram(Arc<Own>);

impl Door for InProgram {
    fn is_ready(&self) -> bool {
        self.0.has_read()
    }

    fn behind(&self, log: ContractId, tx: Option<Txid>, _time: Duration) -> Result<Option<Vec<WitnessBundle>>, Reason> {
        Ok(self.0.log_part(log, tx).map(|part| part.bundles.release()))
    }

    fn add(&self, log: ContractId, part: &Transfer, _time: Duration) -> Result<usize, Reason> {
        Ok(self.0.add_log_part(log, part)?)
    }
}

/// True if another operation of the file spends an output of this transaction. Then no other version of it can come.
fn is_spent(file: &Transfer, tx: Txid) -> bool {
    let mut inputs = file.bundles.iter().flat_map(|witness| &witness.tx.input);
    inputs.any(|input| input.previous_output.txid == tx)
}

/// What the thread of a nameserver knows.
struct Nameserver {
    address: Address,
    door: Box<dyn Door>,
    work: Receiver<Work>,
    slot: Slot,
    /// Somebody waits for this operation.
    show: Option<Show>,
    /// What the nameserver has to have, if it can lack a part of it.
    wanted: Option<Arc<LogFiles>>,
    /// No try with it has come to an end yet.
    is_new: bool,
    /// The time between the last try and the next one. Zero: the last one was good.
    pause: Duration,
    /// The end of the present work. None: it stops for an operation that somebody waits for.
    until: Option<Instant>,
    /// The logs that the nameserver has completely, and their transactions.
    complete: HashMap<ContractId, Vec<Txid>>,
}

impl Nameserver {
    fn new(address: Address, door: Box<dyn Door>, work: Receiver<Work>, slot: Slot) -> Self {
        let (is_new, pause, complete) = (false, Duration::ZERO, HashMap::new());
        Nameserver { address, door, work, slot, show: None, wanted: None, is_new, pause, until: None, complete }
    }

    fn run(mut self) {
        while self.show.is_some() || self.wait() {
            let Some(show) = self.show.take() else {
                self.until = None;
                self.catch_up();
                continue;
            };
            let Some(files) = show.files.upgrade() else { continue };
            self.until = Some(show.until);
            let answer = self.show(&files, show.newest);
            // nobody waits any more if others were faster
            let _ = show.done.send(answer.map_err(|reason| Missing { address: self.address.clone(), reason }));
        }
        if self.is_new {
            self.until = Some(Instant::now() + PATIENCE);
            self.catch_up();
        }
    }

    /// Waits for more work, or until the next try. False: there will be no more work.
    fn wait(&mut self) -> bool {
        let work = match self.wanted {
            Some(_) => self.work.recv_timeout(if self.is_new { Duration::ZERO } else { self.pause }),
            None => self.work.recv().map_err(RecvTimeoutError::from),
        };
        match work {
            Ok(work) => self.take(work),
            Err(e) => return e == RecvTimeoutError::Timeout,
        }
        true
    }

    /// Takes over more work. Who gives it does not wait for the work before it any more.
    fn take(&mut self, work: Work) {
        self.show = match work {
            Work::Show(show) => Some(show).filter(|show| show.files.strong_count() > 0),
            Work::Keep => None,
        };
        let newest = self.slot.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(Keep { files, again }) = newest {
            (self.wanted, self.is_new) = (Some(files), true);
            if again {
                self.complete.clear();
            }
        }
    }

    /// The time for the next question or upload, and never more than this. An error: the present work ends here.
    fn time(&mut self, most: Duration) -> Result<Duration, Reason> {
        if let Some(until) = self.until {
            let left = until.saturating_duration_since(Instant::now());
            return if left.is_zero() { Err(Reason::NoTime) } else { Ok(left.min(most)) };
        }
        loop {
            match self.work.try_recv() {
                Ok(work) => self.take(work),
                Err(TryRecvError::Empty) if self.show.is_none() => return Ok(most),
                Err(_) => return Err(Reason::Stopped),
            }
        }
    }

    /// Brings what the nameserver lacks. The output of the program says once that it lacks something.
    fn catch_up(&mut self) {
        let Some(files) = self.wanted.take() else { return };
        self.is_new = false;
        match self.bring_all(&files) {
            // newer logs came meanwhile
            Ok(()) if self.wanted.is_some() => {}
            Ok(()) => {
                if !self.pause.is_zero() {
                    say(&format!("the nameserver at {} has everything again", self.address));
                }
                self.pause = Duration::ZERO;
            }
            Err(Reason::Stopped) => {
                self.wanted.get_or_insert(files);
                self.is_new = true;
            }
            Err(reason) => {
                if self.pause.is_zero() {
                    say(&format!("the nameserver at {} does not have everything yet: {reason}", self.address));
                }
                self.wanted.get_or_insert(files);
                self.complete.clear();
                self.pause = (self.pause * 2).clamp(PAUSE, LONGEST_PAUSE);
            }
        }
    }

    fn show(&mut self, files: &LogFiles, (log, tx): Newest) -> Result<(), Reason> {
        let file = files.file(log).ok_or(Reason::NotLast)?;
        let split = file.bundles[..].split_last().filter(|(last, _)| last.witness_id() == tx);
        let (last, front) = split.ok_or(Reason::NotLast)?;
        let front: Vec<_> = front.iter().map(WitnessBundle::witness_id).collect();
        // the new operation can take the place of another version
        let has_front = self.complete.remove(&log).is_some_and(|had| had.starts_with(&front));
        // most of the time only the new operation is missing
        let is_there = match self.send(log, &file.genesis, &[last]) {
            Err(e) if e.is_silent() => return Err(e),
            Ok(1..) => true,
            _ => self.has(log, tx)?,
        };
        if is_there && has_front {
            self.complete.insert(log, [front, vec![tx]].concat());
        }
        if !is_there {
            self.complete.clear();
            let brought = self.bring_all(files);
            // an older operation that it refuses does not matter if it has the new one
            if !self.complete.contains_key(&log) && !self.has(log, tx).unwrap_or(false) {
                return Err(brought.err().unwrap_or(Reason::NotShown));
            }
        }
        // a reader needs the log that a link names as soon as it sees the link
        let next = files.log(log).and_then(Log::link).map(|link| link.next_log);
        next.map_or(Ok(()), |next| self.bring_log(files, next))
    }

    /// Brings all logs. A refused operation holds up no other log. The first problem is the reason: a nameserver that
    /// refuses a link does not know the next log.
    fn bring_all(&mut self, files: &LogFiles) -> Result<(), Reason> {
        let mut result = Ok(());
        for log in files.chain() {
            match self.bring_log(files, log) {
                Err(Reason::Stopped) => return Err(Reason::Stopped),
                Err(e) if !e.is_refusal() => return result.and(Err(e)),
                brought => result = result.and(brought),
            }
        }
        result
    }

    /// Brings the operations of a log that the nameserver does not have. A log has two lines: each append needs the append in
    /// front of it, and each move of the link right, or the link, needs the move in front of it.
    fn bring_log(&mut self, files: &LogFiles, id: ContractId) -> Result<(), Reason> {
        let (Some(file), Some(log)) = (files.file(id), files.log(id)) else { return Ok(()) };
        let all: Vec<_> = log.txs().iter().map(Tx::id).collect();
        if self.complete.get(&id) == Some(&all) {
            return Ok(());
        }
        if all.is_empty() && self.behind(id, None)?.is_none() {
            self.send(id, &file.genesis, &[])?;
        }
        let (appends, others): (Vec<_>, Vec<_>) = file.bundles.iter().partition(|witness| has_append(witness));
        let (mut result, mut has_all) = (Ok(()), true);
        for line in [appends, others] {
            match self.bring_line(id, file, &line) {
                Ok(has_line) => has_all &= has_line,
                // a refused operation holds up only its own line
                Err(refusal) if refusal.is_refusal() => result = result.and(Err(refusal)),
                Err(e) => return Err(e),
            }
        }
        if result.is_ok() && has_all {
            self.complete.insert(id, all);
        }
        result
    }

    /// Brings what the nameserver lacks of a line. False: it keeps a newer version of the last operation.
    fn bring_line(&mut self, log: ContractId, file: &Transfer, line: &[&WitnessBundle]) -> Result<bool, Reason> {
        let ids: Vec<_> = line.iter().map(|witness| witness.witness_id()).collect();
        let count = self.count(log, &ids)?;
        let (own, new) = line.split_at(count);
        if let [last] = new
            && !is_spent(file, last.witness_id())
            && self.has_newer(log, own.last().map(|witness| witness.witness_id()), last)?
        {
            return Ok(false);
        }
        let mut taken = 0;
        for part in new.chunks(PART) {
            taken += self.send(log, &file.genesis, part)?;
        }
        // it can have got the others from somebody else, or it shows another version of them
        let has_all = taken == new.len() || self.count(log, &ids)? == ids.len();
        if has_all { Ok(true) } else { Err(Reason::NotShown) }
    }

    /// True if the nameserver shows a version of a waiting operation with a higher fee, so a lower output 1. The
    /// nameservers get such a version before the network, and the network can refuse it for a while.
    fn has_newer(&mut self, log: ContractId, front: Option<Txid>, own: &WitnessBundle) -> Result<bool, Reason> {
        let rest = |witness: &WitnessBundle| witness.tx.output.get(1).map(|output| output.value);
        let is_newer = |other: &WitnessBundle| other.bundle == own.bundle && rest(other) < rest(own);
        Ok(own.spv_proof.is_none() && self.behind(log, front)?.is_some_and(|next| next.iter().any(is_newer)))
    }

    /// The number of operations of a line that the nameserver has. These are always the first ones.
    fn count(&mut self, log: ContractId, line: &[Txid]) -> Result<usize, Reason> {
        let (mut has, mut lacks, mut step) = (0, line.len() + 1, 1);
        while has + 1 < lacks {
            // most of the time only the newest ones are missing, so the steps back from the end grow
            let number = if has == 0 { lacks.saturating_sub(step).max(1) } else { has.midpoint(lacks) };
            step *= 10;
            let Some(next) = self.behind(log, line.get(number - 1).copied())? else {
                lacks = number;
                continue;
            };
            // the answer shows the next ones that it has
            let ids: HashSet<_> = next.iter().map(WitnessBundle::witness_id).collect();
            has = line.iter().rposition(|tx| ids.contains(tx)).map_or(number, |at| number.max(at + 1));
            if next.len() < self.door.most() {
                break;
            }
        }
        Ok(has)
    }

    fn behind(&mut self, log: ContractId, tx: Option<Txid>) -> Result<Option<Vec<WitnessBundle>>, Reason> {
        let time = self.time(QUESTION)?;
        self.door.behind(log, tx, time)
    }

    fn has(&mut self, log: ContractId, tx: Txid) -> Result<bool, Reason> {
        Ok(self.behind(log, Some(tx))?.is_some())
    }

    /// Gives the number of operations that the nameserver took.
    fn send(&mut self, log: ContractId, genesis: &Genesis, new: &[&WitnessBundle]) -> Result<usize, Reason> {
        let new = new.iter().copied().cloned().collect();
        let (part, start) = (assemble(genesis, new)?, Instant::now());
        while !self.door.is_ready() {
            self.time(TICK)?;
            if start.elapsed() > FIRST_LOOK {
                return Err(Reason::NotRead);
            }
            thread::sleep(TICK);
        }
        let time = self.time(PATIENCE)?;
        self.door.add(log, &part, time)
    }
}

#[cfg(test)]
mod tests;
