//! Gives the operations of the logs to the nameservers. Each nameserver has a thread of its own, so a slow one holds up
//! nobody.
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin::Txid;
use rgb_names::audit_log::file::{FileError, assemble, save};
use rgb_names_resolver::http::{Address, Client, HttpError};
use rgb_names_resolver::logs::FetchError;
use rgb_names_verify::log_files::LogFiles;
use rgbstd::ContractId;
use rgbstd::containers::{Transfer, WitnessBundle};

/// The time for one answer of a nameserver.
const PATIENCE: Duration = Duration::from_secs(30);
/// The most operations of one upload. With one line in each append it stays far below the limit of a nameserver.
const PART: usize = 100;
/// The word of a nameserver whose Bitcoin Core node does not take a transaction.
const BY_NODE: &str = "refused-by-node";

/// The logs with the operation that a nameserver has to have, which is the last one of this log.
#[derive(Clone)]
struct Work {
    files: Arc<LogFiles>,
    log: ContractId,
    tx: Txid,
    done: Sender<Result<(), Missing>>,
}

/// The thread of one nameserver.
struct Worker {
    work: Sender<Work>,
    thread: JoinHandle<()>,
}

pub struct Nameservers(Vec<Worker>);

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    #[error(transparent)]
    Http(#[from] HttpError),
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
        matches!(&self.reason, Reason::Http(HttpError::Status { word: Some(word), .. }) if word == BY_NODE)
    }
}

impl Nameservers {
    pub fn new(addresses: Vec<Address>) -> Self {
        let client = Client::new(PATIENCE);
        let start = |address| {
            let (work, next) = channel();
            let nameserver = Nameserver { client: client.clone(), address };
            Worker { work, thread: thread::spawn(move || nameserver.run(&next)) }
        };
        Nameservers(addresses.into_iter().map(start).collect())
    }

    /// Gives the last operation of a log to each nameserver, and before it what the nameserver does not have yet. The
    /// caller can wait for the answers or not.
    pub fn bring(&self, files: &LogFiles, log: ContractId, tx: Txid) -> Receiver<Result<(), Missing>> {
        let (done, answers) = channel();
        let work = Work { files: Arc::new(files.clone()), log, tx, done };
        for worker in &self.0 {
            // a thread that has ended gives no answer
            let _ = worker.work.send(work.clone());
        }
        answers
    }

    /// The same, and ends as soon as so many nameservers have the operation. The others get it afterwards. An error
    /// says why too few have it.
    pub fn give(&self, files: &LogFiles, log: ContractId, tx: Txid, enough: usize) -> Result<(), Vec<Missing>> {
        let (mut count, mut missing) = (0, vec![]);
        for answer in self.bring(files, log, tx) {
            match answer {
                Ok(()) => count += 1,
                Err(why) => missing.push(why),
            }
            if count >= enough {
                return Ok(());
            }
        }
        Err(missing)
    }

    /// Ends when each nameserver has what it was given, or has not answered in time.
    pub fn close(self) {
        for Worker { work, thread } in self.0 {
            drop(work);
            let _ = thread.join();
        }
    }
}

struct Nameserver {
    client: Client,
    address: Address,
}

impl Nameserver {
    fn run(&self, next: &Receiver<Work>) {
        while let Ok(work) = next.recv() {
            // the newest files hold everything that the older ones hold
            let work = next.try_iter().last().unwrap_or(work);
            let answer = self.bring(&work).map_err(|reason| Missing { address: self.address.clone(), reason });
            // what came while it was silent has the same answer
            let is_silent = answer.as_ref().is_err_and(|missing| missing.reason.is_silent());
            let meanwhile: Vec<_> = if is_silent { next.try_iter().collect() } else { vec![] };
            for work in [work].iter().chain(&meanwhile) {
                // nobody waits any more if others were faster
                let _ = work.done.send(answer.clone());
            }
        }
    }

    fn bring(&self, Work { files, log, tx, .. }: &Work) -> Result<(), Reason> {
        let file = files.file(*log).ok_or(Reason::NotLast)?;
        let last = file.bundles.last().filter(|witness| witness.witness_id() == *tx).ok_or(Reason::NotLast)?;
        // most of the time only the new operation is missing
        let is_there = match self.send(*log, file, std::slice::from_ref(last)) {
            Err(e) if e.is_silent() => return Err(e),
            taken => matches!(taken, Ok(1..)) || self.has(*log, *tx)?,
        };
        if !is_there {
            files.chain().into_iter().try_for_each(|log| self.bring_log(files, log))?;
            if !self.has(*log, *tx)? {
                return Err(Reason::NothingTaken);
            }
        }
        // a reader needs the log that a link names as soon as it sees the link
        let next = files.log(*log).and_then(|log| log.link()).map(|link| link.next_log);
        next.map_or(Ok(()), |next| self.bring_log(files, next))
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
        new.chunks(PART).try_for_each(|part| self.send(log, file, part).map(|_| ()))
    }

    /// The operations of the nameserver behind this one, or all. None: it does not have this one.
    fn behind(&self, log: ContractId, tx: Option<Txid>) -> Result<Option<Vec<Txid>>, Reason> {
        match self.client.log_part(&self.address, log, tx) {
            Err(FetchError::Http(e)) if Reason::from(e.clone()).is_silent() => Err(e.into()),
            // it does not have the log
            Err(_) => Ok(None),
            Ok(part) => Ok(part.map(|part| part.bundles.iter().map(WitnessBundle::witness_id).collect())),
        }
    }

    fn has(&self, log: ContractId, tx: Txid) -> Result<bool, Reason> {
        Ok(self.behind(log, Some(tx))?.is_some())
    }

    /// Gives the number of operations that the nameserver took.
    fn send(&self, log: ContractId, file: &Transfer, new: &[WitnessBundle]) -> Result<u32, Reason> {
        let part = save(&assemble(&file.genesis, new.to_vec())?)?;
        Ok(self.client.add_log_part(&self.address, log, &part)?)
    }
}
