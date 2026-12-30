//! The border between the writer and the part of the program that sells names.
use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use bitcoin::Txid;
use rgb_names::audit_log::{Id, Line};
use rgb_names_verify::logs::Names;

use crate::effect::{self, NoEffect};

/// A paid line that waits for its append.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paid {
    /// The digest of the offer.
    pub offer: Id,
    pub line: Line,
    /// The last append block of the offer.
    pub append_until: u32,
    /// The part of the log with the append that the payer built and that holds the payment.
    pub ready: Option<Vec<u8>>,
}

/// The append of an offer as the buyer gets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Append {
    pub txid: Txid,
    /// The part of the log with this append.
    pub file: Vec<u8>,
}

/// The seller could not do what the writer asked. The step ends, and the next one asks again.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SalesError(pub String);

/// What the writer asks the seller. Each question can come again after a stop.
pub trait Sales {
    /// The paid lines whose payment and first coin have their confirmations, in their order. A line whose append has
    /// begun can be among them or not.
    fn paid(&mut self, names: &Names) -> Result<Vec<Paid>, SalesError>;
    /// Keeps this version of the append as the answer for the buyer, on the disk before the call ends.
    fn answer(&mut self, offer: &Id, append: &Append) -> Result<(), SalesError>;
    /// The line gets no append any more: the payment goes back.
    fn give_back(&mut self, offer: &Id, reason: &str) -> Result<(), SalesError>;
    /// The append that holds the payment of this offer gives way, so nothing was paid. The offer is over.
    fn void(&mut self, offer: &Id, reason: &str) -> Result<(), SalesError>;
    /// The append of this offer is the last one of the log, and somebody waits until it is final.
    fn needs_next(&mut self, _offer: &Id) -> Result<bool, SalesError> {
        Ok(false)
    }
}

/// A program that sells nothing. It still writes the lines of a person.
#[derive(Clone, Copy, Debug)]
pub struct NoSales;

impl Sales for NoSales {
    fn paid(&mut self, _names: &Names) -> Result<Vec<Paid>, SalesError> {
        Ok(vec![])
    }

    fn answer(&mut self, _offer: &Id, _append: &Append) -> Result<(), SalesError> {
        Err(SalesError("the append belongs to an offer, and this command does not answer a buyer".into()))
    }

    fn give_back(&mut self, _offer: &Id, _reason: &str) -> Result<(), SalesError> {
        Err(SalesError("a payment has to go back, and this command gives none back".into()))
    }

    fn void(&mut self, _offer: &Id, _reason: &str) -> Result<(), SalesError> {
        Err(SalesError("an offer ends, and this command knows no offers".into()))
    }
}

/// What the log can do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LogState {
    /// No step has read the log yet, or the node cannot answer.
    #[default]
    Unknown,
    Open,
    /// A link waits for its first block.
    Link,
    /// Somebody else spent a coin of the log. The program writes nothing more into it.
    Alarm(String),
    /// The log has ended for good without a link of the registrar.
    Ended(String),
}

/// How far the append of an offer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Begun {
    /// The newest version, or the one in the chain.
    pub tx: Txid,
    /// The height of its block.
    pub block: Option<u32>,
    /// No other append of the log stands behind it in the network.
    pub is_last: bool,
}

/// The log as the last step left it.
#[derive(Clone, Debug, Default)]
pub struct Status {
    /// None: no step has read the names yet.
    pub names: Option<Names>,
    pub state: LogState,
    /// The appends that the log coin can still pay at the fee rate of the settings, with the refills that a person
    /// named. An append that has begun does not count.
    pub can_pay: u64,
    /// An append has begun on the last log coin and is not in the network yet, or a line without a payment waits: a lost
    /// one, or one of a person. So the append of a payer comes later.
    pub is_busy: bool,
    pub(crate) offers: HashMap<Id, Begun>,
    /// The offers whose append gave way, with the height of the block in which another one has its log coin.
    pub(crate) overtaken: HashMap<Id, u32>,
}

impl Status {
    /// Ok if the line would do exactly what it says in an append behind all waiting ones.
    pub fn check(&self, line: &Line) -> Option<Result<(), NoEffect>> {
        self.names.as_ref().map(|names| effect::check(names, line, names.tip))
    }

    /// The append of an offer. None: the program has not begun it.
    pub fn append(&self, offer: &Id) -> Option<Begun> {
        self.offers.get(offer).copied()
    }
}

/// Holds the status for every thread of the program. A reader waits only for the exchange of a pointer.
#[derive(Clone, Debug, Default)]
pub struct Board(Arc<RwLock<Arc<Status>>>);

impl Board {
    pub fn status(&self) -> Arc<Status> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn set(&self, status: Status) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(status);
    }
}
