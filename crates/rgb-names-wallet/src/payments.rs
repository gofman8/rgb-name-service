//! Payments of bitcoin. The wallet spends only confirmed outputs, because an unconfirmed one can disappear with its
//! transaction. Each payment is on the disk before it is sent, and stays there until it has the confirmation depth.
use std::collections::BTreeSet;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_names_chain::{OutputState, Source, SourceError, Tip, at_one_tip};

use crate::error::WalletError;
use crate::report::{End, News, Wait};
use crate::store::Sent;
use crate::transactions::{self, BuildError, Coin};
use crate::wallet::Wallet;

/// A script as long as those of the wallet, for a choice of coins before the script is known.
pub(crate) fn placeholder() -> ScriptBuf {
    ScriptBuf::from(vec![0; 34])
}

/// The version of a transaction that is confirmed, with its height.
pub(crate) fn confirmed(source: &dyn Source, sent: &Sent, tip: &Tip) -> Result<Option<(Txid, u64)>, SourceError> {
    for txid in sent.versions() {
        if let Some(place) = source.place(&txid, tip)? {
            return Ok(Some((txid, place.height)));
        }
    }
    Ok(None)
}

/// True if the output is spent in the chain, or if its transaction is neither there nor in the mempool.
fn is_gone(source: &dyn Source, output: &OutPoint, tip: &Tip) -> Result<bool, SourceError> {
    Ok(match source.output(output, tip)? {
        OutputState::Unspent(_) => false,
        OutputState::Spent(_) | OutputState::NoOutput => true,
        OutputState::NotConfirmed => match source.transaction(&output.txid)? {
            // a node takes a transaction again that waits in its mempool
            Some(parent) => match source.broadcast(&parent) {
                Err(SourceError::Refused { .. }) => true,
                sent => sent.map(|()| false)?,
            },
            None => true,
        },
    })
}

impl Wallet {
    /// The transactions of all open work.
    fn open_transactions(&self) -> impl Iterator<Item = &Sent> {
        let names = self.state.names.values();
        let named = names.flat_map(|name| {
            let attempt = name.attempt.iter();
            let attempt = attempt.flat_map(|a| [&a.commit].into_iter().chain(&a.claim).chain(&a.cancel));
            attempt.chain(name.renewal.iter().filter_map(|renewal| Some(&renewal.payment.as_ref()?.tx)))
        });
        named.chain(&self.state.sends)
    }

    /// The confirmed bitcoin that no open transaction spends.
    pub(crate) fn free_coins(&mut self) -> Result<Vec<Coin>, WalletError> {
        let mut coins = self.rgb.coins()?;
        let used: BTreeSet<OutPoint> =
            self.open_transactions().flat_map(|sent| &sent.tx.input).map(|input| input.previous_output).collect();
        coins.retain(|coin| !used.contains(&coin.outpoint));
        Ok(coins)
    }

    /// The outputs that a transaction spends.
    pub(crate) fn coins_of(&mut self, tx: &Transaction) -> Result<Vec<Coin>, WalletError> {
        let source = self.source()?;
        let coin = |output: OutPoint| {
            let parent = source.transaction(&output.txid)?.ok_or(SourceError::NoTransaction(output.txid))?;
            Coin::of(&parent, output.vout).ok_or(WalletError::Psbt)
        };
        tx.input.iter().map(|input| coin(input.previous_output)).collect()
    }

    /// The coins for a payment to the outputs: those of the version before, and more only if they do not suffice.
    pub(crate) fn coins_for(
        &mut self,
        outputs: &[TxOut],
        rate: Option<FeeRate>,
        before: Option<&Sent>,
    ) -> Result<Vec<Coin>, WalletError> {
        let inputs = before.map(|before| self.coins_of(&before.tx)).transpose()?.unwrap_or_default();
        let replaced = before.map(|before| before.fee);
        let build = |inputs: &[Coin]| transactions::payment(inputs, outputs, &placeholder(), rate, replaced);
        Ok(transactions::select(inputs, self.free_coins()?, rate, build)?)
    }

    /// Signs a payment to the outputs. Without outputs all bitcoin of the version before goes back to the wallet.
    pub(crate) fn pay(
        &mut self,
        outputs: &[TxOut],
        rate: Option<FeeRate>,
        tip: u64,
        before: Option<&Sent>,
    ) -> Result<Sent, WalletError> {
        self.before_building()?;
        let coins = self.coins_for(outputs, rate, before)?;
        let change = match before.and_then(Sent::change) {
            Some(change) => change.clone(),
            None => self.script()?,
        };
        let tx = transactions::payment(&coins, outputs, &change, rate, before.map(|before| before.fee))?;
        self.sign(tx, outputs.len(), &coins, None, tip, before)
    }

    /// The next version of a payment. None if it has no inputs any more, or if they do not hold a higher fee.
    pub(crate) fn next_version(
        &mut self,
        outputs: &[TxOut],
        rate: Option<FeeRate>,
        tip: u64,
        before: &Sent,
    ) -> Result<Option<Sent>, WalletError> {
        match self.pay(outputs, rate, tip, Some(before)) {
            Err(WalletError::Build(BuildError::Funds { .. }) | WalletError::Source(SourceError::NoTransaction(_))) => {
                Ok(None)
            }
            next => next.map(Some),
        }
    }

    /// Signs all inputs. An input that spends the output of a commit is the first one, and the commit key signs it.
    pub(crate) fn sign(
        &self,
        tx: Transaction,
        paid: usize,
        coins: &[Coin],
        commit_key: Option<u32>,
        tip: u64,
        before: Option<&Sent>,
    ) -> Result<Sent, WalletError> {
        let fee = transactions::fee(&tx, coins).ok_or(BuildError::Amount)?;
        let mut tx = self.rgb.sign(tx, coins)?;
        if let Some(index) = commit_key {
            tx = transactions::sign_first(tx, coins, &self.keys.commit(index)?)?;
        }
        if tx.input.iter().any(|input| input.witness.is_empty()) {
            return Err(WalletError::Psbt);
        }
        let replaced = before.map(|before| before.versions().collect()).unwrap_or_default();
        Ok(Sent { tx, fee, paid, tip, replaced })
    }

    /// The rate for the next version of a transaction, if its fee has to rise.
    pub(crate) fn raised(&mut self, fee_rate: Option<u64>, sent: &Sent) -> Option<FeeRate> {
        let rate = self.fee_rate(fee_rate).ok().flatten();
        rate.filter(|rate| sent.is_raised_by(*rate))
    }

    /// Sends a transaction again. True if it can never confirm, because since the confirmation depth an input is gone.
    pub(crate) fn repeat(&mut self, tx: &Transaction, now: u64) -> Result<bool, WalletError> {
        let txid = tx.compute_txid();
        let refused = match self.broadcast(tx) {
            Err(e @ WalletError::Source(SourceError::Refused { .. })) => e,
            result => {
                result?;
                return self.change(|state| _ = state.gone.remove(&txid)).map(|()| false);
            }
        };
        let source = self.source()?;
        let (tip, gone) = at_one_tip(&*source, now, |tip| {
            if source.place(&txid, tip)?.is_some() {
                return Ok(None);
            }
            for input in &tx.input {
                if is_gone(&*source, &input.previous_output, tip)? {
                    return Ok(Some(true));
                }
            }
            Ok::<_, SourceError>(Some(false))
        })?;
        match gone {
            None => return Ok(false),
            Some(false) => self.change(|state| _ = state.gone.remove(&txid))?,
            Some(true) => {
                let since = self.state.gone.get(&txid).copied().unwrap_or(tip.height);
                if tip.height >= self.depth(since) {
                    self.rgb.evict(txid)?;
                    return self.change(|state| _ = state.gone.remove(&txid)).map(|()| true);
                }
                self.change(|state| _ = state.gone.insert(txid, since))?;
            }
        }
        Err(refused)
    }

    /// The chain tip at which a transaction of this height has the confirmation depth.
    pub(crate) fn depth(&self, height: u64) -> u64 {
        height.saturating_add(self.root.numbers().confirmations.saturating_sub(1))
    }

    /// Pays bitcoin to an address. While the same payment has no confirmation, a second call only raises its fee.
    /// [`Wallet::advance`] sends it again until it has the confirmation depth.
    pub fn send(&mut self, address: &str, value: u64, fee_rate: Option<u64>, now: u64) -> Result<Sent, WalletError> {
        Self::check_fee_rate(fee_rate)?;
        let address: Address<NetworkUnchecked> = address.parse().map_err(|_| WalletError::Address)?;
        let address = address.require_network(Network::from(self.network)).map_err(|_| WalletError::Address)?;
        let output = TxOut { value: Amount::from_sat(value), script_pubkey: address.script_pubkey() };
        let least = output.script_pubkey.minimal_non_dust();
        if output.value < least {
            return Err(WalletError::Dust(least.to_sat()));
        }
        let source = self.source()?;
        let mut before = None;
        for sent in self.state.sends.clone().into_iter().filter(|sent| sent.paid == 1) {
            if sent.tx.output.first() == Some(&output)
                && at_one_tip(&*source, now, |tip| confirmed(&*source, &sent, tip))?.1.is_none()
            {
                before = Some(sent);
            }
        }
        let rate = self.fee_rate(fee_rate)?.ok_or(WalletError::NoFeeRate)?;
        if let Some(sent) = &before
            && (fee_rate.is_none() || !sent.is_raised_by(rate))
        {
            return Err(WalletError::PaymentRuns(sent.txid()));
        }
        self.send_version(&[output], Some(rate), before.as_ref(), now)
    }

    /// Takes a payment without a confirmation back: one with the same inputs and a higher fee pays the wallet.
    pub fn take_back(&mut self, txid: &Txid, fee_rate: Option<u64>, now: u64) -> Result<Sent, WalletError> {
        Self::check_fee_rate(fee_rate)?;
        let open = self.state.sends.iter().find(|sent| sent.versions().any(|version| version == *txid));
        let open = open.cloned().ok_or(WalletError::NoPayment(*txid))?;
        let rate = self.fee_rate(fee_rate)?;
        self.send_version(&[], rate, Some(&open), now)
    }

    fn send_version(
        &mut self,
        outputs: &[TxOut],
        rate: Option<FeeRate>,
        before: Option<&Sent>,
        now: u64,
    ) -> Result<Sent, WalletError> {
        let tip = self.tip(now)?.height;
        let sent = self.pay(outputs, rate, tip, before)?;
        self.change(|state| {
            state.sends.retain(|open| Some(open) != before);
            state.sends.push(sent.clone());
        })?;
        let why = |why| WalletError::PaymentUnsure { txid: sent.txid(), why: Box::new(why) };
        self.broadcast(&sent.tx).map_err(why)?;
        Ok(sent)
    }

    /// Sends the open payments again, and those transactions of rgb-lib that only spend bitcoin.
    pub(crate) fn advance_payments(&mut self, now: u64) -> Result<Vec<News>, WalletError> {
        let mut news = vec![];
        let mut add = |result: Result<Option<News>, WalletError>| {
            news.extend(result.or_else(|e| if e.stops_all() { Err(e) } else { Ok(Some(News::Failed(e))) })?);
            Ok::<_, WalletError>(())
        };
        for sent in self.state.sends.clone() {
            add(self.advance_payment(&sent, now))?;
        }
        if !self.rgb.unconfirmed().is_empty() {
            // the sync shows which of them are confirmed now
            self.rgb.coins()?;
            let known: BTreeSet<Txid> = self.open_transactions().flat_map(Sent::versions).collect();
            for tx in self.rgb.unconfirmed() {
                let txid = tx.compute_txid();
                if !known.contains(&txid) {
                    add(self.repeat(&tx, now).map(|gone| gone.then_some(News::Ended(End::Gone(txid)))))?;
                }
            }
        }
        Ok(news)
    }

    fn advance_payment(&mut self, sent: &Sent, now: u64) -> Result<Option<News>, WalletError> {
        let source = self.source()?;
        let (tip, place) = at_one_tip(&*source, now, |tip| confirmed(&*source, sent, tip))?;
        let news = match place {
            Some((_, height)) if tip.height < self.depth(height) => {
                return Ok(Some(News::Waits(Wait::Depth { at: self.depth(height) })));
            }
            Some(_) => None,
            None if self.repeat(&sent.tx, now)? => Some(News::Ended(End::Gone(sent.txid()))),
            None => return Ok(Some(News::Waits(Wait::Cancel(sent.txid())))),
        };
        self.change(|state| state.sends.retain(|open| open != sent))?;
        Ok(news)
    }
}
