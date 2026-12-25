//! The made-up chain as a source of Bitcoin data, with the ways in which a source can fail.
use std::sync::{Mutex, MutexGuard};

use bitcoin::block::Header;
use bitcoin::{FeeRate, Network, OutPoint, ScriptBuf, Transaction, Txid};
use rgb_names::address::NameAddresses;
use rgb_names::replay::Payment;
use rgb_names_chain::chain::Chain;
use rgb_names_chain::{OutputState, Place, Source, SourceError, Tip, Unspent};
use rgbstd::validation::{ResolveWitness, WitnessStatus};

use crate::chain::TestChain;

/// A question that a source got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    Newest,
    Header(u64),
    Place(Txid),
    Output(OutPoint),
    Unspent { coin: OutPoint, waiting: bool },
}

/// An own node with an index of transactions, if no field says something else.
#[derive(Debug)]
pub struct TestSource {
    pub chain: Mutex<TestChain>,
    pub network: Network,
    /// The source is this server.
    pub server: Option<String>,
    /// The user does not trust the server.
    pub no_trust: bool,
    /// The node has no index of transactions.
    pub pruned: bool,
    /// The source does not show this transaction and its outputs.
    pub hidden: Option<Txid>,
    /// The transaction that a server names as the spender of an output.
    pub spender: Option<Txid>,
    /// The question with this number fails, counted from 0.
    pub fails_at: Option<usize>,
    /// A new block comes behind each question with one of these numbers.
    pub blocks_behind: Vec<usize>,
    /// The new block has the waiting transactions and these.
    pub next: Vec<Transaction>,
    asked: Mutex<Vec<Asked>>,
}

fn no_index() -> SourceError {
    SourceError::Refused { code: -5, message: "No such mempool transaction".into() }
}

impl TestSource {
    pub fn new(chain: &TestChain) -> Self {
        TestSource {
            chain: Mutex::new(chain.clone()),
            network: Network::Regtest,
            server: None,
            no_trust: false,
            pruned: false,
            hidden: None,
            spender: None,
            fails_at: None,
            blocks_behind: vec![],
            next: vec![],
            asked: Mutex::default(),
        }
    }

    /// The questions since the last call.
    pub fn asked(&self) -> Vec<Asked> {
        std::mem::take(&mut self.asked.lock().expect("no check failed"))
    }

    fn ask<T>(&self, question: Asked, answer: impl FnOnce(&TestChain) -> T) -> Result<T, SourceError> {
        let (mut asked, mut chain) = (self.asked.lock().expect("no check failed"), self.chain());
        let number = asked.len();
        asked.push(question);
        if self.fails_at == Some(number) {
            return Err(SourceError::TimeOut);
        }
        let answer = answer(&chain);
        if self.blocks_behind.contains(&number) {
            for tx in &self.next {
                // only the first new block can take it
                let _ = chain.send(tx);
            }
            chain.mine();
        }
        Ok(answer)
    }

    fn chain(&self) -> MutexGuard<'_, TestChain> {
        self.chain.lock().expect("no check failed")
    }

    /// The transaction and its block, if it has one and the source shows it.
    fn find(&self, chain: &TestChain, txid: Txid) -> Option<(Transaction, u64)> {
        let height = chain.place(&txid).filter(|_| self.hidden != Some(txid))?;
        match chain.resolve_witness(txid) {
            Ok(WitnessStatus::Resolved(tx, _)) => Some((tx, height.into())),
            _ => None,
        }
    }
}

impl Source for TestSource {
    fn network(&self) -> Network {
        self.network
    }

    fn server(&self) -> Option<&str> {
        self.server.as_deref()
    }

    fn is_trusted(&self) -> bool {
        !self.no_trust
    }

    fn tip(&self, now: u64) -> Result<Tip, SourceError> {
        let (tip, fault) = self.newest(now)?;
        fault.map_or(Ok(tip), Err)
    }

    fn newest(&self, _: u64) -> Result<(Tip, Option<SourceError>), SourceError> {
        self.ask(Asked::Newest, |chain| {
            let header = Chain::header(chain, chain.height())?.expect("the newest block");
            let tip = Tip { hash: header.block_hash(), height: chain.height().into(), time: header.time.into() };
            Ok((tip, chain.is_old.then_some(SourceError::InitialDownload)))
        })?
    }

    fn header(&self, height: u64, _: &Tip) -> Result<Option<Header>, SourceError> {
        self.ask(Asked::Header(height), |chain| Chain::header(chain, height as u32))?
    }

    fn payments(&self, _: &NameAddresses, _: u64, _: &Tip) -> Result<Vec<Payment>, SourceError> {
        unreachable!("no check asks for payments")
    }

    fn transaction(&self, _: &Txid) -> Result<Option<Transaction>, SourceError> {
        unreachable!("each check has its transactions")
    }

    fn place(&self, txid: &Txid, _: &Tip) -> Result<Option<Place>, SourceError> {
        self.ask(Asked::Place(*txid), |chain| {
            let place = |(_, height)| Place { height, index: chain.proof(txid).expect("a block").pos };
            if self.pruned { Err(no_index()) } else { Ok(self.find(chain, *txid).map(place)) }
        })?
    }

    fn unspent(&self, _: &[ScriptBuf], _: usize, _: &Tip) -> Result<Vec<Unspent>, SourceError> {
        unreachable!("no check asks for scripts")
    }

    fn output(&self, outpoint: &OutPoint, _: &Tip) -> Result<OutputState, SourceError> {
        self.ask(Asked::Output(*outpoint), |chain| {
            let is_unspent = Chain::unspent(chain, *outpoint, false)?;
            if self.pruned && !is_unspent {
                return Err(no_index());
            }
            let Some((tx, height)) = self.find(chain, outpoint.txid) else { return Ok(OutputState::NotConfirmed) };
            let Some(output) = tx.output.get(outpoint.vout as usize).cloned() else {
                return Ok(OutputState::NoOutput);
            };
            let unspent = OutputState::Unspent(Unspent { outpoint: *outpoint, output, height });
            Ok(if is_unspent { unspent } else { OutputState::Spent(self.spender) })
        })?
    }

    fn spender(&self, _: &OutPoint) -> Result<Option<Txid>, SourceError> {
        unreachable!("no check asks for the spender")
    }

    fn is_unspent(&self, coin: &OutPoint, waiting: bool, _: &Tip) -> Result<bool, SourceError> {
        if self.no_trust {
            return Err(SourceError::NoTrust(self.server.clone().unwrap_or_default()));
        }
        let is_hidden = self.hidden == Some(coin.txid);
        self.ask(Asked::Unspent { coin: *coin, waiting }, |chain| {
            Ok(!is_hidden && Chain::unspent(chain, *coin, waiting)?)
        })?
    }

    fn fee_rate(&self) -> Result<Option<FeeRate>, SourceError> {
        unreachable!("no check asks for a fee")
    }

    fn broadcast(&self, _: &Transaction) -> Result<(), SourceError> {
        unreachable!("no check sends a transaction")
    }
}
