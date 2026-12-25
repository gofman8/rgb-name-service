//! Gives the operations of the logs to the publishers.
use std::thread;
use std::time::Duration;

use bitcoin::Txid;
use rgb_names::audit_log::file::{FileError, assemble, save};
use rgb_names_resolver::http::{Address, Client, HttpError};
use rgb_names_verify::log_files::LogFiles;
use rgbstd::ContractId;
use rgbstd::containers::{Transfer, WitnessBundle};

/// The time for one answer of a publisher.
const PATIENCE: Duration = Duration::from_secs(30);
/// The most operations of one upload. With one line in each append it stays far below the limit of a publisher.
const PART: usize = 100;
/// The word of a publisher whose Bitcoin Core node does not take a transaction.
const BY_NODE: &str = "refused-by-node";

#[derive(Clone, Debug)]
pub struct Publishers {
    client: Client,
    addresses: Vec<Address>,
}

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
    #[error("no answer")]
    Silent,
}

impl From<FileError> for Reason {
    fn from(e: FileError) -> Self {
        Reason::File(e.to_string())
    }
}

/// Why a publisher does not have an operation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the publisher at {address}: {reason}")]
pub struct Missing {
    pub address: Address,
    pub reason: Reason,
}

impl Missing {
    /// The node of the publisher does not take the transaction.
    pub fn is_by_node(&self) -> bool {
        matches!(&self.reason, Reason::Http(HttpError::Status { word: Some(word), .. }) if word == BY_NODE)
    }
}

impl Publishers {
    pub fn new(addresses: Vec<Address>) -> Self {
        Publishers { client: Client::new(PATIENCE), addresses }
    }

    pub fn count(&self) -> usize {
        self.addresses.len()
    }

    /// Gives the last operation of a log to each publisher, and before it what the publisher does not have yet. Gives
    /// those that do not have it at the end.
    pub fn give(&self, files: &LogFiles, log: ContractId, tx: Txid) -> Vec<Missing> {
        let bring = |address: &Address| {
            self.bring(address, files, log, tx).and_then(|()| self.bring_next(address, files, log)).err()
        };
        thread::scope(|scope| {
            let threads: Vec<_> = self.addresses.iter().map(|address| scope.spawn(move || bring(address))).collect();
            let reasons = threads.into_iter().map(|thread| thread.join().unwrap_or(Some(Reason::Silent)));
            let missing =
                |(address, reason): (&Address, _)| Some(Missing { address: address.clone(), reason: reason? });
            self.addresses.iter().zip(reasons).filter_map(missing).collect()
        })
    }

    fn bring(&self, address: &Address, files: &LogFiles, log: ContractId, tx: Txid) -> Result<(), Reason> {
        let file = files.file(log).ok_or(Reason::NotLast)?;
        let last = file.bundles.last().filter(|witness| witness.witness_id() == tx).ok_or(Reason::NotLast)?;
        // most of the time only the new operation is missing
        if matches!(self.send(address, log, file, std::slice::from_ref(last)), Ok(1..)) || self.has(address, log, tx) {
            return Ok(());
        }
        files.chain().into_iter().try_for_each(|log| self.bring_log(address, files, log))?;
        if self.has(address, log, tx) { Ok(()) } else { Err(Reason::NothingTaken) }
    }

    /// Brings the log that a link names. A reader needs it as soon as it sees the link.
    fn bring_next(&self, address: &Address, files: &LogFiles, log: ContractId) -> Result<(), Reason> {
        let next = files.log(log).and_then(|log| log.link()).map(|link| link.next_log);
        next.map_or(Ok(()), |next| self.bring_log(address, files, next))
    }

    /// Brings a log to a publisher from the first operation on that it does not have.
    fn bring_log(&self, address: &Address, files: &LogFiles, log: ContractId) -> Result<(), Reason> {
        let Some(file) = files.file(log) else { return Ok(()) };
        let ids: Vec<_> = file.bundles.iter().map(WitnessBundle::witness_id).collect();
        // the steps back double, because most of the time only the newest operations are missing
        let steps = std::iter::successors(Some(1), |step: &usize| step.checked_mul(2));
        let places = steps.map_while(|step| ids.len().checked_sub(step)).map(|place| (place + 1, ids.get(place)));
        let mut places = places.chain([(0, None)]);
        let found = places.find_map(|(start, tx)| Some((start, self.behind(address, log, tx.copied())?)));
        if found.is_none() && ids.is_empty() {
            return self.send(address, log, file, &[]).map(|_| ());
        }
        let (start, theirs) = found.unwrap_or_default();
        let same = theirs.iter().zip(ids.iter().skip(start)).take_while(|(their, own)| their == own).count();
        let new = file.bundles.get(start + same..).unwrap_or_default();
        new.chunks(PART).try_for_each(|part| self.send(address, log, file, part).map(|_| ()))
    }

    /// The operations of the publisher behind this one, or all. None: it does not have this one.
    fn behind(&self, address: &Address, log: ContractId, tx: Option<Txid>) -> Option<Vec<Txid>> {
        let part = self.client.log_part(address, log, tx).ok()??;
        Some(part.bundles.iter().map(WitnessBundle::witness_id).collect())
    }

    fn has(&self, address: &Address, log: ContractId, tx: Txid) -> bool {
        self.behind(address, log, Some(tx)).is_some()
    }

    /// Gives the number of operations that the publisher took.
    fn send(&self, address: &Address, log: ContractId, file: &Transfer, new: &[WitnessBundle]) -> Result<u32, Reason> {
        let part = save(&assemble(&file.genesis, new.to_vec())?)?;
        Ok(self.client.add_log_part(address, log, &part)?)
    }
}
