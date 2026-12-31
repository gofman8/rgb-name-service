//! Gives the operations of the logs to the nameservers. Each nameserver has a thread of its own, so a slow one holds up
//! nobody.
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin::Txid;
use rgb_names::audit_log::file::{FileError, assemble, save};
use rgb_names_nameserver::{Nameserver as Own, NotTaken};
use rgb_names_resolver::http::{Address, Client, HttpError};
use rgb_names_resolver::logs::FetchError;
use rgb_names_verify::log_files::LogFiles;
use rgbstd::ContractId;
use rgbstd::containers::{Transfer, WitnessBundle};

/// The time for one answer of a nameserver.
const PATIENCE: Duration = Duration::from_secs(30);
/// A nameserver that lacks something is asked again after this time. It doubles with each try, up to the longest one.
const PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// The most operations of one upload. With one line in each append it stays far below the limit of a nameserver.
const PART: usize = 100;
/// The word of a nameserver whose Bitcoin Core node does not take a transaction.
const BY_NODE: &str = "refused-by-node";

/// The last operation of this log. A nameserver has to have it.
pub type Newest = (ContractId, Txid);

#[derive(Clone)]
struct Work {
    files: Arc<LogFiles>,
    /// None: only what the nameserver does not have goes there.
    newest: Option<Newest>,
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
        let nameserver = Nameserver { address: address.clone(), door };
        Worker { address, work, thread: thread::spawn(move || nameserver.run(&next)) }
    }
}

pub struct Nameservers(Vec<Worker>);

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The nameserver in this program does not take it.
    #[error("{why}")]
    Own { why: String, is_by_node: bool },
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
        matches!(self, Reason::Http(HttpError::TimeLimit | HttpError::Connection(_)))
    }
}

impl From<NotTaken> for Reason {
    fn from(e: NotTaken) -> Self {
        Reason::Own { why: e.to_string(), is_by_node: matches!(e, NotTaken::Node(_)) }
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
        let start = |(address, header)| Worker::start(address, Door::Http(Client::new(PATIENCE).naming(header)));
        Nameservers(addresses.into_iter().zip(headers).map(start).collect())
    }

    /// The first nameserver runs in this program. What goes there needs no connection, and no stranger can use its limits
    /// up.
    pub fn set_own(&mut self, own: Arc<Own>) {
        if let Some(first) = self.0.first_mut() {
            *first = Worker::start(first.address.clone(), Door::Own(own));
        }
    }

    /// Gives a new operation to each nameserver, and before it what the nameserver does not have yet. The caller can wait
    /// for the answers or not.
    pub fn bring(&self, files: &LogFiles, newest: Option<Newest>) -> Receiver<Result<(), Missing>> {
        let (done, answers) = channel();
        let work = Work { files: Arc::new(files.clone()), newest, done };
        for worker in &self.0 {
            // a thread that has ended gives no answer
            let _ = worker.work.send(work.clone());
        }
        answers
    }

    /// The same, and ends as soon as one nameserver has everything. The others get it afterwards. An error says why none
    /// has it.
    pub fn give(&self, files: &LogFiles, newest: Option<Newest>) -> Result<(), Vec<Missing>> {
        let mut missing = vec![];
        for answer in self.bring(files, newest) {
            match answer {
                Ok(()) => return Ok(()),
                Err(why) => missing.push(why),
            }
        }
        Err(missing)
    }

    /// Ends when each nameserver has what it was given, or did not take it at the last try.
    pub fn close(self) {
        for Worker { work, thread, .. } in self.0 {
            drop(work);
            let _ = thread.join();
        }
    }
}

/// How the program reaches a nameserver.
enum Door {
    Http(Client),
    Own(Arc<Own>),
}

struct Nameserver {
    address: Address,
    door: Door,
}

/// What a nameserver lacks, and the time until the next try.
struct Lacks {
    files: Arc<LogFiles>,
    pause: Duration,
}

impl Nameserver {
    fn run(&self, next: &Receiver<Work>) {
        let mut lacks: Option<Lacks> = None;
        loop {
            let work = match &lacks {
                Some(lacks) => next.recv_timeout(lacks.pause),
                None => next.recv().map_err(RecvTimeoutError::from),
            };
            match work {
                Ok(work) => lacks = self.answer(work, next).map(|files| Lacks { files, pause: PAUSE }),
                Err(RecvTimeoutError::Timeout) => {
                    lacks = lacks.filter(|lacks| self.bring_all(&lacks.files).is_err());
                    if let Some(lacks) = &mut lacks {
                        lacks.pause = (lacks.pause * 2).min(LONGEST_PAUSE);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// Brings the newest work and answers everybody who waits. Gives the files again if the nameserver lacks something.
    fn answer(&self, work: Work, next: &Receiver<Work>) -> Option<Arc<LogFiles>> {
        // the newest files hold everything that the older ones hold
        let work = next.try_iter().last().unwrap_or(work);
        let answer = self.bring(&work).map_err(|reason| Missing { address: self.address.clone(), reason });
        // what came while it was silent has the same answer
        let is_silent = answer.as_ref().is_err_and(|missing| missing.reason.is_silent());
        let meanwhile: Vec<_> = if is_silent { next.try_iter().collect() } else { vec![] };
        for work in [&work].into_iter().chain(&meanwhile) {
            // nobody waits any more if others were faster
            let _ = work.done.send(answer.clone());
        }
        answer.is_err().then(|| meanwhile.last().unwrap_or(&work).files.clone())
    }

    fn bring(&self, Work { files, newest, .. }: &Work) -> Result<(), Reason> {
        let Some((log, tx)) = newest else { return self.bring_all(files) };
        let file = files.file(*log).ok_or(Reason::NotLast)?;
        let last = file.bundles.last().filter(|witness| witness.witness_id() == *tx).ok_or(Reason::NotLast)?;
        // most of the time only the new operation is missing
        let is_there = match self.send(*log, file, std::slice::from_ref(last)) {
            Err(e) if e.is_silent() => return Err(e),
            taken => matches!(taken, Ok(1..)) || self.has(*log, *tx)?,
        };
        if !is_there {
            return self.bring_all(files);
        }
        // a reader needs the log that a link names as soon as it sees the link
        let next = files.log(*log).and_then(|log| log.link()).map(|link| link.next_log);
        next.map_or(Ok(()), |next| self.bring_log(files, next))
    }

    fn bring_all(&self, files: &LogFiles) -> Result<(), Reason> {
        files.chain().into_iter().try_for_each(|log| self.bring_log(files, log))
    }

    /// Brings a log to the nameserver from the first operation on that it does not have.
    fn bring_log(&self, files: &LogFiles, log: ContractId) -> Result<(), Reason> {
        let Some(file) = files.file(log) else { return Ok(()) };
        let ids: Vec<_> = file.bundles.iter().map(WitnessBundle::witness_id).collect();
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
        let mut taken = 0;
        for part in new.chunks(PART) {
            taken += self.send(log, file, part)?;
        }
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
            Door::Http(client) => match client.log_part(&self.address, log, tx) {
                Err(FetchError::Http(e)) if Reason::from(e.clone()).is_silent() => return Err(e.into()),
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
    fn send(&self, log: ContractId, file: &Transfer, new: &[WitnessBundle]) -> Result<usize, Reason> {
        let part = assemble(&file.genesis, new.to_vec())?;
        Ok(match &self.door {
            Door::Own(own) => own.add_log_part(log, &part)?,
            Door::Http(client) => client.add_log_part(&self.address, log, &save(&part)?)? as usize,
        })
    }
}
