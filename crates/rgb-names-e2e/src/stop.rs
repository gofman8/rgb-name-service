//! Stops of the wallet at one write or one broadcast. The wallet gets an error there and does nothing more.
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bitcoin::{FeeRate, Network, OutPoint, ScriptBuf, Transaction, Txid};
use rgb_names::address::NameAddresses;
use rgb_names::replay::Payment;
use rgb_names_chain::{OutputState, Place, Source, SourceError, Tip, Unspent};
use rgb_names_wallet::store::StateFile;
use rgb_names_wallet::{State, Store, WalletError};

/// A source that breaks at one broadcast, counted from 1.
pub struct StoppingSource<S> {
    inner: S,
    at: usize,
    sends_first: bool,
    broadcasts: AtomicUsize,
}

impl<S: Source> StoppingSource<S> {
    /// The transaction does not arrive.
    pub fn before(inner: S, at: usize) -> Self {
        StoppingSource { inner, at, sends_first: false, broadcasts: AtomicUsize::new(0) }
    }

    /// The transaction arrives, but the wallet does not get to know it.
    pub fn after(inner: S, at: usize) -> Self {
        StoppingSource { sends_first: true, ..Self::before(inner, at) }
    }

    /// The number of broadcasts that the wallet asked for.
    pub fn broadcasts(&self) -> usize {
        self.broadcasts.load(Ordering::SeqCst)
    }
}

impl<S: Source> Source for StoppingSource<S> {
    fn network(&self) -> Network {
        self.inner.network()
    }

    fn server(&self) -> Option<&str> {
        self.inner.server()
    }

    fn is_trusted(&self) -> bool {
        self.inner.is_trusted()
    }

    fn tip(&self, now: u64) -> Result<Tip, SourceError> {
        self.inner.tip(now)
    }

    fn payments(&self, addresses: &NameAddresses, from: u64, tip: &Tip) -> Result<Vec<Payment>, SourceError> {
        self.inner.payments(addresses, from, tip)
    }

    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, SourceError> {
        self.inner.transaction(txid)
    }

    fn place(&self, txid: &Txid, tip: &Tip) -> Result<Option<Place>, SourceError> {
        self.inner.place(txid, tip)
    }

    fn unspent(&self, scripts: &[ScriptBuf], gap: usize, tip: &Tip) -> Result<Vec<Unspent>, SourceError> {
        self.inner.unspent(scripts, gap, tip)
    }

    fn output(&self, outpoint: &OutPoint, tip: &Tip) -> Result<OutputState, SourceError> {
        self.inner.output(outpoint, tip)
    }

    fn spender(&self, outpoint: &OutPoint) -> Result<Option<Txid>, SourceError> {
        self.inner.spender(outpoint)
    }

    fn fee_rate(&self) -> Result<Option<FeeRate>, SourceError> {
        self.inner.fee_rate()
    }

    fn broadcast(&self, tx: &Transaction) -> Result<(), SourceError> {
        let stops = self.broadcasts.fetch_add(1, Ordering::SeqCst) + 1 == self.at;
        if !stops || self.sends_first {
            self.inner.broadcast(tx)?;
        }
        if stops { Err(SourceError::Connection("the scenario stops here".into())) } else { Ok(()) }
    }
}

/// The one write of the state, counted from 1 over all starts of a wallet, at which it stops.
pub struct WriteStop {
    at: usize,
    writes_first: bool,
    writes: AtomicUsize,
}

impl WriteStop {
    /// The state file keeps its old content.
    pub fn before(at: usize) -> Arc<Self> {
        Arc::new(WriteStop { at, writes_first: false, writes: AtomicUsize::new(0) })
    }

    /// The state file has the new content.
    pub fn after(at: usize) -> Arc<Self> {
        Arc::new(WriteStop { at, writes_first: true, writes: AtomicUsize::new(0) })
    }

    /// The number of writes that the wallet asked for.
    pub fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
}

/// A state file with a stop.
pub(crate) struct StoppingStore {
    pub file: PathBuf,
    pub stop: Arc<WriteStop>,
}

impl Store for StoppingStore {
    fn save(&mut self, state: &State) -> Result<(), WalletError> {
        let stops = self.stop.writes.fetch_add(1, Ordering::SeqCst) + 1 == self.stop.at;
        if !stops || self.stop.writes_first {
            StateFile(self.file.clone()).save(state)?;
        }
        if stops {
            return Err(WalletError::Save { path: self.file.clone(), error: "the scenario stops here".into() });
        }
        Ok(())
    }
}
