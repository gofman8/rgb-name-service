//! What the programs ask a source of Bitcoin data, and why an answer does not count.
use std::cell::Cell;
use std::time::{Duration, Instant};

use bitcoin::{BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_names::address::NameAddresses;
use rgb_names::replay::Payment;

use crate::headers::HeaderError;
use crate::proof::ProofError;

/// A tip with a time further behind the clock is too old, in seconds.
pub const MAX_TIP_AGE: u64 = 3 * 60 * 60;
/// A tip with a time further ahead of the clock does not count, in seconds. Bitcoin Core has the same limit.
pub const MAX_TIP_LEAD: u64 = 2 * 60 * 60;
/// How often a read starts again before the new blocks count as a failure.
const READS: usize = 10;
/// The highest fee rate that counts as an estimate. Bitcoin Core refuses to send above it by default.
const MAX_FEE: u64 = 10_000_000;

/// Bounds for the answers of a source.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Bytes of one answer.
    pub answer: usize,
    /// Headers of the chain.
    pub headers: u64,
    /// Bytes of the transactions of an Electrum server that the program keeps.
    pub kept: usize,
    /// Time for one complete answer.
    pub call: Duration,
    /// Time for the complete read of one state from an Electrum server.
    pub read: Duration,
    /// Time for one scan of Bitcoin Core.
    pub scan: Duration,
    /// Time to wait while Bitcoin Core runs the scan of another program.
    pub busy: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            answer: 32 << 20,
            headers: 2_000_000,
            kept: 16 << 20,
            call: Duration::from_secs(30),
            read: Duration::from_secs(15 * 60),
            scan: Duration::from_secs(15 * 60),
            busy: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("no connection to the source: {0}")]
    Connection(String),
    #[error("the source gave no complete answer within the time limit")]
    TimeOut,
    #[error("the answer of the source is longer than the limit")]
    TooLong,
    #[error("the answer of the source ends too early")]
    Cut,
    #[error("the answer of the source has a wrong form: {0}")]
    Form(String),
    #[error("the source answers with the error {code}: {message}")]
    Refused { code: i64, message: String },
    #[error("the source serves another network")]
    Network,
    #[error(
        "the program cannot check every rule for the blocks of this network, and the user does not trust the server"
    )]
    NeedsTrust,
    #[error("the headers of this network cannot be checked")]
    NoHeaderRules,
    #[error("the server does not give a transaction with its block hash and its confirmations")]
    NoVerboseForm,
    #[error("the node still loads the block chain")]
    InitialDownload,
    #[error("the node has {blocks} blocks and {headers} headers")]
    MissingBlocks { blocks: u64, headers: u64 },
    #[error("the chain tip is too old: its time is {0} s behind the clock")]
    OldTip(u64),
    #[error("the time of the chain tip is {0} s ahead of the clock")]
    FutureTip(u64),
    #[error("the block filter index has not reached the chain tip: {0}")]
    FilterIndex(String),
    #[error("the node runs the scan of another program")]
    ScanBusy,
    #[error("the scan of the node did not reach the chain tip")]
    ScanCut,
    #[error("the history does not have the status that the server gives for it")]
    HistoryCut,
    #[error("the source does not give the transaction {0} of a history")]
    NoTransaction(Txid),
    #[error("the server does not list the output {0} as unspent and shows no transaction that spends it")]
    NoSpender(OutPoint),
    #[error(
        "the server does not tell if the output {output} is spent: {why}; each payment of a stranger to its script \
         makes the history longer, and a server can refuse a long one: another server or an own node can show it"
    )]
    LongHistory { output: OutPoint, why: Box<SourceError> },
    #[error(
        "the server does not show the payments to the script {script}: {why}; each payment of a stranger to a script \
         makes its history longer, and a server can refuse a long one: another server or an own node can show it"
    )]
    LongScript { script: ScriptBuf, why: Box<SourceError> },
    #[error("the answer belongs to another chain tip")]
    OtherTip,
    #[error("new blocks arrived during each read")]
    NewBlocks,
    #[error(transparent)]
    Header(#[from] HeaderError),
    #[error(transparent)]
    Proof(#[from] ProofError),
}

/// The last block of the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip {
    pub hash: BlockHash,
    pub height: u64,
    /// The time of the header in Unix seconds.
    pub time: u64,
}

impl Tip {
    /// The height of a block that has this number of confirmations.
    pub(crate) fn height_of(&self, confirmations: u64) -> Result<u64, SourceError> {
        let height = self.height.checked_sub(confirmations.saturating_sub(1));
        height.filter(|_| confirmations > 0).ok_or(SourceError::Proof(ProofError::Height))
    }
}

/// The checked place of a transaction in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    pub height: u64,
    pub index: u32,
}

/// A confirmed output that no confirmed transaction spends. A transaction in the mempool can spend it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unspent {
    pub outpoint: OutPoint,
    pub output: TxOut,
    pub height: u64,
}

/// What a source shows about one output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputState {
    Unspent(Unspent),
    /// A confirmed transaction spends it. A server has to name this transaction and to prove its place in the chain.
    /// An own node names none.
    Spent(Option<Txid>),
    /// The transaction has no such output, or no transaction can spend it. The transaction ID proves this.
    NoOutput,
    /// The source shows no confirmed transaction with this ID. A server can leave it out, so this proves nothing.
    NotConfirmed,
}

/// A source of Bitcoin data. Call a function that takes a tip inside `at_one_tip`.
pub trait Source: Send + Sync {
    /// The network that the user chose for the source.
    fn network(&self) -> Network;

    /// The server that can hide a payment or a spend, and outside of regtest also invent one. None for an own node.
    fn server(&self) -> Option<&str>;

    /// True if the user trusts the source to show that a name is free.
    fn is_trusted(&self) -> bool;

    /// The chain tip. `now` is the clock in Unix seconds; on regtest the time of the tip does not matter.
    fn tip(&self, now: u64) -> Result<Tip, SourceError>;

    /// Every confirmed payment to the two addresses from the height on, without the commit ages.
    fn payments(&self, addresses: &NameAddresses, from: u64, tip: &Tip) -> Result<Vec<Payment>, SourceError>;

    /// A transaction by its ID. None if the source does not know it. A server is not asked twice for one transaction:
    /// `place` and `spender` tell if it is still in the chain or the mempool.
    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, SourceError>;

    /// The proven place of a transaction. None if it is not confirmed.
    fn place(&self, txid: &Txid, tip: &Tip) -> Result<Option<Place>, SourceError>;

    /// The unspent outputs with one of the scripts. A server stops after `gap` scripts in a row without a history,
    /// and an own node looks for every script. A script whose history a server refuses gives
    /// [`SourceError::LongScript`].
    fn unspent(&self, scripts: &[ScriptBuf], gap: usize, tip: &Tip) -> Result<Vec<Unspent>, SourceError>;

    /// What the source shows about one output. A server that leaves a known output out without a reason gives an error.
    fn output(&self, outpoint: &OutPoint, tip: &Tip) -> Result<OutputState, SourceError>;

    /// One unspent output. None if it is spent or not confirmed.
    fn unspent_output(&self, outpoint: &OutPoint, tip: &Tip) -> Result<Option<Unspent>, SourceError> {
        match self.output(outpoint, tip)? {
            OutputState::Unspent(output) => Ok(Some(output)),
            _ => Ok(None),
        }
    }

    /// The transaction in the mempool that spends the output.
    fn spender(&self, outpoint: &OutPoint) -> Result<Option<Txid>, SourceError>;

    /// The estimate for the next block. None if the source has none.
    fn fee_rate(&self) -> Result<Option<FeeRate>, SourceError>;

    fn broadcast(&self, tx: &Transaction) -> Result<(), SourceError>;
}

thread_local! {
    /// The start of the complete read that runs in this thread.
    static START: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// The time limit of a read counts from here. A call outside of a complete read is a read of its own.
pub(crate) fn read_start() -> Instant {
    START.get().unwrap_or_else(Instant::now)
}

/// A complete read until it is dropped. A read inside another one belongs to the outer one.
struct Running {
    outer: Option<Instant>,
}

impl Running {
    fn start() -> Self {
        let outer = START.get();
        START.set(Some(read_start()));
        Running { outer }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        START.set(self.outer);
    }
}

/// Runs `read` again until the chain tip is the same before and after it. An error counts only with an unchanged tip.
pub fn at_one_tip<T, E: From<SourceError>>(
    source: &dyn Source,
    now: u64,
    mut read: impl FnMut(&Tip) -> Result<T, E>,
) -> Result<(Tip, T), E> {
    let _running = Running::start();
    let mut tip = source.tip(now)?;
    for _ in 0..READS {
        let result = read(&tip);
        let after = source.tip(now)?;
        if after.hash == tip.hash {
            return Ok((tip, result?));
        }
        tip = after;
    }
    Err(SourceError::NewBlocks.into())
}

/// An output of a transaction that a later transaction can spend.
pub(crate) fn spendable(tx: &Transaction, vout: u32) -> Option<&TxOut> {
    let output = usize::try_from(vout).ok().and_then(|vout| tx.output.get(vout));
    output.filter(|output| !output.script_pubkey.is_op_return())
}

/// Checks the time of the tip against the clock on both sides. A tip far ahead of the clock would never get too old.
pub(crate) fn check_age(tip: &Tip, now: u64) -> Result<(), SourceError> {
    match (now.saturating_sub(tip.time), tip.time.saturating_sub(now)) {
        (age, _) if age > MAX_TIP_AGE => Err(SourceError::OldTip(age)),
        (_, lead) if lead > MAX_TIP_LEAD => Err(SourceError::FutureTip(lead)),
        _ => Ok(()),
    }
}

/// The fee rate of an estimate in bitcoin for 1,000 virtual bytes.
pub(crate) fn fee_rate(estimate: f64) -> Result<FeeRate, SourceError> {
    let sat = (estimate * 1e8).round();
    if !(1.0..=MAX_FEE as f64).contains(&sat) {
        return Err(SourceError::Form(format!("a fee rate of {estimate} BTC for 1,000 vB")));
    }
    // 1,000 virtual bytes are 4,000 weight units
    Ok(FeeRate::from_sat_per_kwu((sat as u64).div_ceil(4)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use std::thread;

    #[test]
    fn fee_rates() {
        let rate = |estimate| fee_rate(estimate).map(|r| r.to_sat_per_vb_ceil());
        assert_eq!((rate(0.00001), rate(0.0001234), rate(0.1)), (Ok(1), Ok(13), Ok(10_000)));
        for wrong in [0.0, -1.0, 0.11, 1e300, f64::NAN, f64::INFINITY] {
            assert!(rate(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn heights_from_confirmations() {
        let tip = |height| Tip { hash: BlockHash::all_zeros(), height, time: 0 };
        assert_eq!((tip(7).height_of(1), tip(7).height_of(8)), (Ok(7), Ok(0)));
        assert_eq!(tip(u64::MAX).height_of(1), Ok(u64::MAX));
        for wrong in [0, 9, u64::MAX] {
            assert_eq!(tip(7).height_of(wrong), Err(ProofError::Height.into()));
        }
    }

    #[test]
    fn the_age_of_the_tip() {
        let time = 1_800_000_000;
        let check = |now| check_age(&Tip { hash: BlockHash::all_zeros(), height: 1, time }, now);
        assert_eq!((check(time), check(time + MAX_TIP_AGE), check(time - MAX_TIP_LEAD)), (Ok(()), Ok(()), Ok(())));
        assert_eq!(check(time + MAX_TIP_AGE + 1), Err(SourceError::OldTip(MAX_TIP_AGE + 1)));
        assert_eq!(check(time - MAX_TIP_LEAD - 1), Err(SourceError::FutureTip(MAX_TIP_LEAD + 1)));
        assert_eq!(check(0), Err(SourceError::FutureTip(time)));
    }

    #[test]
    fn one_start_for_a_complete_read() {
        let start = {
            let _outer = Running::start();
            let start = read_start();
            drop(Running::start());
            thread::sleep(Duration::from_millis(2));
            assert_eq!(read_start(), start);
            // a read of another thread has its own start
            assert!(thread::spawn(read_start).join().expect("a start") > start);
            start
        };
        assert!(read_start() > start);
    }
}
