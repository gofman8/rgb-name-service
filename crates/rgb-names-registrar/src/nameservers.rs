//! Gives the operations of the logs to the nameservers. Each nameserver has a thread of its own, so a slow one holds up
//! nobody.
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin::Txid;
use rgb_names::audit_log::file::{FileError, assemble, save};
use rgb_names_nameserver::{Nameserver as Own, NotTaken};
use rgb_names_resolver::http::{Address, Client, HttpError};
use rgb_names_resolver::logs::FetchError;
use rgb_names_verify::log_files::LogFiles;
use rgbstd::ContractId;
use rgbstd::containers::{Transfer, WitnessBundle};

use crate::service::say;

/// The time for an upload to a nameserver, and for the answer to a question about what it has.
const PATIENCE: Duration = Duration::from_secs(30);
const QUESTION: Duration = Duration::from_secs(10);
/// A nameserver that lacks something is asked again after this time. It doubles with each try, up to the longest one.
const PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// The time between two looks at the nameserver in this program, which reads the chain first.
const TICK: Duration = Duration::from_millis(50);
/// The most operations of one upload. With one line in each append it stays far below the limit of a nameserver.
const PART: usize = 100;
/// The word of a nameserver whose Bitcoin Core node does not take a transaction.
const BY_NODE: &str = "refused-by-node";

/// The last operation of this log.
pub type Newest = (ContractId, Txid);

/// The transactions of the operations of a log.
fn ids(file: &Transfer) -> Vec<Txid> {
    file.bundles.iter().map(WitnessBundle::witness_id).collect()
}

enum Work {
    /// The nameserver has to have all of this. The thread tries it until it has.
    Keep(Arc<LogFiles>),
    Show(Show),
}

/// A nameserver has to show this operation before it goes to Bitcoin. The thread tries it once.
struct Show {
    files: Arc<LogFiles>,
    newest: Newest,
    done: Sender<Result<(), Missing>>,
}

/// The thread of one nameserver.
struct Worker {
    address: Address,
    work: Sender<Work>,
    thread: JoinHandle<()>,
}

impl Worker {
    fn start(address: Address, door: Door) -> Self {
        let (work, next) = channel();
        let nameserver = Nameserver { address: address.clone(), door, lacks: None, complete: HashMap::new() };
        Worker { address, work, thread: thread::spawn(move || nameserver.run(&next)) }
    }
}

pub struct Nameservers {
    workers: Vec<Worker>,
    /// What each nameserver has to have.
    kept: Vec<(ContractId, Vec<Txid>)>,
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
    #[error("it takes no operation")]
    NothingTaken,
}

impl Reason {
    /// The nameserver does not answer at all, so another question has no sense.
    fn is_silent(&self) -> bool {
        matches!(self, Reason::NotRead | Reason::Http(HttpError::TimeLimit | HttpError::Connection(_)))
    }

    /// The same question can get another answer later.
    fn comes_later(&self) -> bool {
        self.is_silent() || matches!(self, Reason::Http(HttpError::Status { status: 429 | 503, .. }))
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
}

impl Nameservers {
    /// `header`: the first one finds its clients in it.
    pub fn new(addresses: Vec<Address>, header: Option<String>) -> Self {
        let headers = std::iter::once(header).chain(std::iter::repeat(None));
        let start = |(address, header): (Address, Option<String>)| {
            let [uploads, questions] = [PATIENCE, QUESTION].map(|time| Client::new(time).naming(header.clone()));
            Worker::start(address, Door::Http { uploads, questions })
        };
        Nameservers { workers: addresses.into_iter().zip(headers).map(start).collect(), kept: vec![] }
    }

    /// The first nameserver runs in this program. What goes there needs no connection, and no stranger can use its limits
    /// up.
    pub fn set_own(&mut self, own: Arc<Own>) {
        if let Some(first) = self.workers.first_mut() {
            *first = Worker::start(first.address.clone(), Door::Own(own));
            self.kept.clear();
        }
    }

    /// Each nameserver has to have these logs as they stand in the network. One that does not take them now gets them later,
    /// and nobody waits for it.
    pub fn keep(&mut self, files: &LogFiles) {
        let logs: Vec<_> = files.chain().into_iter().filter_map(|log| Some((log, ids(files.file(log)?)))).collect();
        if self.kept == logs {
            return;
        }
        let files = Arc::new(files.clone());
        for worker in &self.workers {
            // a thread that has ended does nothing more
            let _ = worker.work.send(Work::Keep(files.clone()));
        }
        self.kept = logs;
    }

    /// Gives a new operation to each nameserver, and before it what the nameserver does not have yet. Ends as soon as one
    /// nameserver has it. An error says why none has it.
    pub fn give(&self, files: &LogFiles, newest: Newest) -> Result<(), Vec<Missing>> {
        let (done, answers) = channel();
        let files = Arc::new(files.clone());
        for worker in &self.workers {
            // a thread that has ended gives no answer
            let _ = worker.work.send(Work::Show(Show { files: files.clone(), newest, done: done.clone() }));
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
        for Worker { work, thread, .. } in self.workers {
            drop(work);
            let _ = thread.join();
        }
    }
}

/// How the program reaches a nameserver.
enum Door {
    Http { uploads: Client, questions: Client },
    Own(Arc<Own>),
}

/// What a nameserver has to have and lacks, and the time until the next try.
struct Lacks {
    files: Arc<LogFiles>,
    pause: Duration,
    is_told: bool,
}

struct Nameserver {
    address: Address,
    door: Door,
    lacks: Option<Lacks>,
    /// The logs that it has completely, and their transactions.
    complete: HashMap<ContractId, Vec<Txid>>,
}

impl Nameserver {
    fn run(mut self, next: &Receiver<Work>) {
        loop {
            let work = match &self.lacks {
                Some(lacks) => next.recv_timeout(lacks.pause),
                None => next.recv().map_err(RecvTimeoutError::from),
            };
            let show = match work {
                Ok(work) => self.sort(std::iter::once(work).chain(next.try_iter())),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => {
                    // what came last had no try yet
                    if self.lacks.as_ref().is_some_and(|lacks| lacks.pause.is_zero()) {
                        self.catch_up();
                    }
                    return;
                }
            };
            let Some(show) = show else {
                self.catch_up();
                continue;
            };
            let answer = self.show(&show.files, show.newest);
            let is_silent = answer.as_ref().is_err_and(Reason::is_silent);
            let answer = answer.map_err(|reason| Missing { address: self.address.clone(), reason });
            // nobody waits any more if others were faster
            let _ = show.done.send(answer.clone());
            if !is_silent {
                self.catch_up();
            } else if let Some(later) = self.sort(next.try_iter()) {
                // what came while it was silent has the same answer
                let _ = later.done.send(answer);
            }
        }
    }

    /// Takes over what the nameserver has to have. Gives the operation that somebody waits for: who gives more work does
    /// not wait for the work before it any more.
    fn sort(&mut self, works: impl Iterator<Item = Work>) -> Option<Show> {
        let mut last = None;
        for work in works {
            last = match work {
                Work::Show(show) => Some(show),
                Work::Keep(files) => {
                    let old = self.lacks.take();
                    let (pause, is_told) = old.map_or((Duration::ZERO, false), |old| (old.pause, old.is_told));
                    self.lacks = Some(Lacks { files, pause, is_told });
                    None
                }
            };
        }
        last
    }

    /// Brings what the nameserver lacks. The output of the program says once that it lacks something.
    fn catch_up(&mut self) {
        let Some(lacks) = self.lacks.take() else { return };
        match self.bring_all(&lacks.files) {
            Ok(()) if lacks.is_told => say(&format!("the nameserver at {} has everything again", self.address)),
            Ok(()) => {}
            Err(reason) => {
                if !lacks.is_told {
                    say(&format!("the nameserver at {} does not have everything yet: {reason}", self.address));
                }
                self.complete.clear();
                let pause = (lacks.pause * 2).clamp(PAUSE, LONGEST_PAUSE);
                self.lacks = Some(Lacks { pause, is_told: true, ..lacks });
            }
        }
    }

    fn show(&mut self, files: &LogFiles, (log, tx): Newest) -> Result<(), Reason> {
        let file = files.file(log).ok_or(Reason::NotLast)?;
        let last = file.bundles.last().filter(|witness| witness.witness_id() == tx).ok_or(Reason::NotLast)?;
        // most of the time only the new operation is missing
        let is_there = match self.send(log, file, std::slice::from_ref(last)) {
            Err(e) if e.is_silent() => return Err(e),
            taken => matches!(taken, Ok(1..)) || self.has(log, tx)?,
        };
        if !is_there {
            self.complete.clear();
            return self.bring_all(files);
        }
        // a reader needs the log that a link names as soon as it sees the link
        let next = files.log(log).and_then(|log| log.link()).map(|link| link.next_log);
        next.map_or(Ok(()), |next| self.bring_log(files, next))
    }

    fn bring_all(&mut self, files: &LogFiles) -> Result<(), Reason> {
        files.chain().into_iter().try_for_each(|log| self.bring_log(files, log))
    }

    /// Brings a log to the nameserver from the first operation on that it does not have.
    fn bring_log(&mut self, files: &LogFiles, id: ContractId) -> Result<(), Reason> {
        let (Some(file), Some(log)) = (files.file(id), files.log(id)) else { return Ok(()) };
        let (all, known) = (ids(file), self.complete.get(&id));
        if known == Some(&all) {
            return Ok(());
        }
        // an append says nothing about a move of the link right before it, and a link needs the newest one
        let is_new = |tx: &Txid| log.moves().contains(tx) && !known.is_some_and(|known| known.contains(tx));
        let moves = file.bundles.iter().zip(&all).filter(|(_, tx)| is_new(tx));
        let moved = self.send_all(id, file, &moves.map(|(witness, _)| witness.clone()).collect::<Vec<_>>());
        self.bring_rest(id, file, &all)?;
        moved?;
        self.complete.insert(id, all);
        Ok(())
    }

    /// Brings the operations behind the last one that the nameserver has.
    fn bring_rest(&self, log: ContractId, file: &Transfer, ids: &[Txid]) -> Result<(), Reason> {
        // the steps back double, because most of the time only the newest operations are missing
        let steps = std::iter::successors(Some(1), |step: &usize| step.checked_mul(2));
        let places = steps.map_while(|step| ids.len().checked_sub(step)).map(|place| (place + 1, ids.get(place)));
        let mut found = None;
        for (start, tx) in places.chain([(0, None)]) {
            found = self.behind(log, tx.copied())?.map(|theirs| (start, theirs));
            if found.is_some() {
                break;
            }
        }
        if found.is_none() && ids.is_empty() {
            return self.send(log, file, &[]).map(|_| ());
        }
        let (start, theirs) = found.unwrap_or_default();
        let same = theirs.iter().zip(ids.iter().skip(start)).take_while(|(their, own)| their == own).count();
        let new = file.bundles.get(start + same..).unwrap_or_default();
        let taken = self.send_all(log, file, new)?;
        // it can have got the others from somebody else, or it shows another version of them
        match ids.last() {
            Some(last) if taken < new.len() && !self.has(log, *last)? => Err(Reason::NothingTaken),
            _ => Ok(()),
        }
    }

    /// The operations of the nameserver behind this one, or all. None: it does not have this one.
    fn behind(&self, log: ContractId, tx: Option<Txid>) -> Result<Option<Vec<Txid>>, Reason> {
        let part = match &self.door {
            Door::Own(own) => own.log_part(log, tx),
            Door::Http { questions, .. } => match questions.log_part(&self.address, log, tx) {
                Err(FetchError::Http(e)) if Reason::from(e.clone()).comes_later() => return Err(e.into()),
                // it does not have the log
                found => found.unwrap_or_default(),
            },
        };
        Ok(part.map(|part| part.bundles.iter().map(WitnessBundle::witness_id).collect()))
    }

    fn has(&self, log: ContractId, tx: Txid) -> Result<bool, Reason> {
        Ok(self.behind(log, Some(tx))?.is_some())
    }

    /// Gives the number of operations that the nameserver took.
    fn send_all(&self, log: ContractId, file: &Transfer, new: &[WitnessBundle]) -> Result<usize, Reason> {
        new.chunks(PART).map(|part| self.send(log, file, part)).sum()
    }

    fn send(&self, log: ContractId, file: &Transfer, new: &[WitnessBundle]) -> Result<usize, Reason> {
        let part = assemble(&file.genesis, new.to_vec())?;
        Ok(match &self.door {
            Door::Own(own) => {
                // behind a start of the program it takes nothing before its first look at the chain
                let start = Instant::now();
                while !own.has_read() && start.elapsed() < PATIENCE {
                    thread::sleep(TICK);
                }
                own.add_log_part(log, &part)?
            }
            Door::Http { uploads, .. } => uploads.add_log_part(&self.address, log, &save(&part)?)? as usize,
        })
    }
}
