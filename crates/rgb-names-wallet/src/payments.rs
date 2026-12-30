//! Payments of bitcoin. The wallet spends only confirmed outputs, because an unconfirmed one can disappear with its
//! transaction. Each payment is on the disk before it is sent, and stays there until it has the confirmation depth.
use std::collections::BTreeSet;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use rgb_lib::TransferStatus;
use rgb_names_chain::{OutputState, Source, SourceError, Tip, at_one_tip};

use crate::error::WalletError;
use crate::order::{Order, PaidFrom};
use crate::report::{Deed, End, News, Wait};
use crate::rgb::Rgb;
use crate::store::{Fate, Gone, Sent};
use crate::transactions::{self, BuildError, Coin};
use crate::wallet::Wallet;

/// A script as long as those of the wallet, for a choice of coins before the script is known.
pub(crate) fn placeholder() -> ScriptBuf {
    ScriptBuf::from(vec![0; 34])
}

/// The version of a transaction that is confirmed, with its height.
fn confirmed(source: &dyn Source, sent: &Sent, tip: &Tip) -> Result<Option<(Txid, u64)>, SourceError> {
    for txid in sent.versions() {
        if let Some(height) = source.height(&txid, tip)? {
            return Ok(Some((txid, height)));
        }
    }
    Ok(None)
}

/// What the state of an input means for a transaction of which the source shows no confirmed version.
pub(crate) fn fate_of(
    source: &dyn Source,
    rgb: &Rgb,
    is_version: impl Fn(Txid) -> bool,
    input: &OutPoint,
    tip: &Tip,
) -> Result<Fate, SourceError> {
    match source.output(input, tip)? {
        // the source contradicts itself: a version is confirmed
        OutputState::Spent(Some(by)) if is_version(by) => return Ok(Fate::Open),
        OutputState::Unspent(_) => return Ok(Fate::Open),
        OutputState::Spent(_) | OutputState::NoOutput => return Ok(Fate::Spent),
        OutputState::NotConfirmed => (),
    }
    let Some(parent) = source.transaction(&input.txid)?.or_else(|| rgb.transaction(&input.txid)) else {
        return Ok(Fate::Unknown);
    };
    // a node takes a transaction again that waits in its mempool
    match source.broadcast(&parent) {
        Err(SourceError::Refused { .. }) => (),
        sent => return sent.map(|()| Fate::Open),
    }
    for before in &parent.input {
        match source.output(&before.previous_output, tip)? {
            OutputState::Spent(by) if by != Some(input.txid) => return Ok(Fate::Spent),
            _ => (),
        }
    }
    Ok(Fate::Unknown)
}

impl Wallet {
    /// The confirmed bitcoin that no open transaction spends.
    pub(crate) fn free_coins(&mut self) -> Result<Vec<Coin>, WalletError> {
        let coins = self.rgb.coins()?;
        self.unused(coins, None)
    }

    /// The same with the bitcoin that the payment of this order holds.
    pub(crate) fn free_coins_for(&mut self, number: u32) -> Result<Vec<Coin>, WalletError> {
        let coins = self.rgb.coins()?;
        self.unused(coins, Some(number))
    }

    /// The same with the change of the own transactions that have no confirmation. A payment that only the other side
    /// can complete may spend it.
    pub(crate) fn free_coins_and_change(&mut self) -> Result<Vec<Coin>, WalletError> {
        let coins = self.rgb.coins_and_change()?;
        self.unused(coins, None)
    }

    /// Those of the coins that no open transaction spends. The payment of the order `of` does not count as one.
    fn unused(&self, mut coins: Vec<Coin>, of: Option<u32>) -> Result<Vec<Coin>, WalletError> {
        let mut bought = vec![];
        for exchange in self.state.names.values().filter_map(|name| name.purchase.as_ref()?.exchange.as_ref()) {
            // an exchange that the seller did not sign in time has ended for rgb-lib
            if self.rgb.status(exchange.send)? != Some(TransferStatus::Failed) {
                bought.push(&exchange.tx);
            }
        }
        let sends = self.state.sends.iter().map(|sent| &sent.tx);
        let others = self.orders.iter().filter(|(number, _)| of != Some(**number));
        let used = sends.chain(others.filter_map(|(_, order)| order.held_transaction())).chain(bought);
        let used: BTreeSet<OutPoint> = used.flat_map(|tx| &tx.input).map(|input| input.previous_output).collect();
        coins.retain(|coin| !used.contains(&coin.outpoint));
        Ok(coins)
    }

    /// The outputs that the inputs spend.
    fn coins_of(&mut self, inputs: &[TxIn]) -> Result<Vec<Coin>, WalletError> {
        let source = self.source()?;
        let coin = |output: OutPoint| {
            let parent = source.transaction(&output.txid)?.ok_or(SourceError::NoTransaction(output.txid))?;
            Coin::of(&parent, output.vout).ok_or(WalletError::Psbt)
        };
        inputs.iter().map(|input| coin(input.previous_output)).collect()
    }

    /// The coins for a payment to the outputs: `inputs`, and more only if they do not suffice.
    pub(crate) fn coins_for(
        &mut self,
        outputs: &[TxOut],
        rate: Option<FeeRate>,
        inputs: Vec<Coin>,
        replaced: Option<u64>,
    ) -> Result<Vec<Coin>, WalletError> {
        let build = |inputs: &[Coin]| transactions::payment(inputs, outputs, &placeholder(), rate, replaced);
        Ok(transactions::select(inputs, self.free_coins()?, rate, build)?)
    }

    /// Signs a payment to the outputs. Without outputs all bitcoin of the version before goes back to the wallet. The
    /// new version has the inputs of the one before, or if one is unknown those that every version has.
    fn pay(
        &mut self,
        outputs: &[TxOut],
        rate: Option<FeeRate>,
        tip: u64,
        before: Option<&Sent>,
    ) -> Result<Sent, WalletError> {
        let Some(before) = before else {
            return self.pay_from(vec![], outputs, rate, tip, None);
        };
        match self.coins_of(&before.tx.input) {
            Err(WalletError::Source(SourceError::NoTransaction(_))) => {
                let inputs = self.coins_of(before.shared_inputs())?;
                self.pay_from(inputs, outputs, rate, tip, Some((before, before.shared_fee)))
            }
            inputs => self.pay_from(inputs?, outputs, rate, tip, Some((before, before.fee))),
        }
    }

    /// Signs a payment that spends at least the inputs. It takes the place of a version that pays the given fee.
    fn pay_from(
        &mut self,
        inputs: Vec<Coin>,
        outputs: &[TxOut],
        rate: Option<FeeRate>,
        tip: u64,
        before: Option<(&Sent, u64)>,
    ) -> Result<Sent, WalletError> {
        self.check()?;
        let (before, replaced) = before.unzip();
        let coins = self.coins_for(outputs, rate, inputs, replaced)?;
        let change = match before.and_then(Sent::change) {
            Some(change) => change.clone(),
            None => self.script()?,
        };
        let tx = transactions::payment(&coins, outputs, &change, rate, replaced)?;
        self.sign(tx, outputs.len(), &coins, tip, before)
    }

    /// A new script of the wallet for bitcoin.
    fn script(&mut self) -> Result<ScriptBuf, WalletError> {
        let address: Address<NetworkUnchecked> = self.rgb.address()?.parse().map_err(|_| WalletError::Address)?;
        Ok(address.assume_checked().script_pubkey())
    }

    /// The same payment without the inputs that only the last versions have. It conflicts with every version. If the
    /// bitcoin does not pay the same fee rate any more, the fee is the lowest one that a node takes.
    fn rebuild(&mut self, sent: &Sent, tip: u64) -> Result<Sent, WalletError> {
        let inputs = self.coins_of(sent.shared_inputs())?;
        let before = Some((sent, sent.shared_fee));
        match self.pay_from(inputs.clone(), sent.outputs(), Some(sent.rate()), tip, before) {
            Err(WalletError::Build(BuildError::Funds { .. })) => {
                self.pay_from(inputs, sent.outputs(), None, tip, before)
            }
            next => next,
        }
    }

    /// Signs all inputs.
    fn sign(
        &self,
        tx: Transaction,
        paid: usize,
        coins: &[Coin],
        tip: u64,
        before: Option<&Sent>,
    ) -> Result<Sent, WalletError> {
        let fee = transactions::fee(&tx, coins).ok_or(BuildError::Amount)?;
        let tx = self.rgb.sign(tx, coins)?;
        if tx.input.iter().any(|input| input.witness.is_empty()) {
            return Err(WalletError::Psbt);
        }
        let shared = before.map_or(tx.input.len(), |before| {
            let pairs = before.shared_inputs().iter().zip(&tx.input);
            pairs.take_while(|(old, new)| old.previous_output == new.previous_output).count()
        });
        let shared_fee = before.filter(|_| shared < tx.input.len()).map_or(fee, |before| before.shared_fee);
        let replaced = before.map(|before| before.versions().collect()).unwrap_or_default();
        let old = before.is_some_and(|before| before.old);
        Ok(Sent { tx, fee, paid, tip, replaced, shared, shared_fee, old })
    }

    /// Sends a transaction again. Another fate than [`Fate::Open`] is final: the source showed it up to the
    /// confirmation depth.
    fn repeat(&mut self, sent: &Sent, now: u64) -> Result<Fate, WalletError> {
        let txid = sent.txid();
        let refused = match self.broadcast(&sent.tx) {
            Err(e @ WalletError::Source(SourceError::Refused { .. })) => e,
            result => {
                result?;
                return self.change(|state| _ = state.gone.remove(&txid)).map(|()| Fate::Open);
            }
        };
        let (source, rgb) = (self.source()?, &self.rgb);
        let (tip, fate) = at_one_tip(&*source, now, |tip| {
            if confirmed(&*source, sent, tip)?.is_some() {
                return Ok(None);
            }
            let mut worst = Fate::Open;
            for (index, input) in sent.tx.input.iter().enumerate() {
                let is_version = |by| sent.versions().any(|version| version == by);
                let fate = fate_of(&*source, rgb, is_version, &input.previous_output, tip)?;
                worst = worst.max(if index < sent.shared { fate } else { fate.min(Fate::Rebuild) });
            }
            Ok::<_, SourceError>(Some(worst))
        })?;
        let Some(fate) = fate else {
            return Ok(Fate::Open);
        };
        if fate == Fate::Open {
            self.change(|state| _ = state.gone.remove(&txid))?;
            return Err(refused);
        }
        let before = self.state.gone.get(&txid).filter(|gone| gone.fate == fate);
        let since = before.map_or(tip.height, |gone| gone.since);
        if tip.height >= self.depth(since) {
            return Ok(fate);
        }
        self.change(|state| _ = state.gone.insert(txid, Gone { since, fate }))?;
        Err(refused)
    }

    /// Forgets every version of a transaction that can never confirm, so that rgb-lib counts none of them.
    pub(crate) fn evict(&mut self, sent: &Sent) -> Result<(), WalletError> {
        sent.versions().try_for_each(|txid| self.forget(txid))?;
        self.change(|state| _ = state.gone.remove(&sent.txid()))
    }

    /// rgb-lib counts the transaction only if its server shows it again.
    fn forget(&mut self, txid: Txid) -> Result<(), WalletError> {
        if self.rgb.transaction(&txid).is_some() {
            self.rgb.evict(txid)?;
        }
        Ok(())
    }

    /// The chain tip at which a transaction of this height has the confirmation depth.
    pub(crate) fn depth(&self, height: u64) -> u64 {
        height.saturating_add(self.confirmations().saturating_sub(1))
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

    /// Takes a payment without a confirmation back: one with the same inputs and a higher fee pays the wallet. Without
    /// a rate the fee rises only as far as a node asks for a replacement.
    pub fn take_back(&mut self, txid: &Txid, fee_rate: Option<u64>, now: u64) -> Result<Sent, WalletError> {
        Self::check_fee_rate(fee_rate)?;
        let open = self.state.sends.iter().find(|sent| sent.versions().any(|version| version == *txid));
        let open = open.cloned().ok_or(WalletError::NoPayment(*txid))?;
        let source = self.source()?;
        let (tip, place) = at_one_tip(&*source, now, |tip| confirmed(&*source, &open, tip))?;
        if let Some((txid, height)) = place {
            let confirmations = tip.height.saturating_sub(height).saturating_add(1);
            return Err(WalletError::PaymentConfirmed { txid, confirmations });
        }
        self.send_version(&[], fee_rate.and_then(FeeRate::from_sat_per_vb), Some(&open), now)
    }

    /// Takes back a payment that has no signature of the other side: another transaction spends one of its coins, and
    /// then nobody can send it any more. The other side can still be faster until this one has the confirmation depth.
    pub(crate) fn end_unsigned(&mut self, tx: &Transaction, now: u64) -> Result<(), WalletError> {
        let fee = |wallet: &mut Self| {
            let coins = wallet.coins_of(&tx.input)?;
            Ok(transactions::fee(tx, &coins).ok_or(BuildError::Amount)?)
        };
        self.spend_coin_of(std::slice::from_ref(tx), fee, now)
    }

    /// The same for payments inside appends of the log. One coin that each of them spends ends all.
    pub(crate) fn end_appends(&mut self, appends: &[Transaction], now: u64) -> Result<(), WalletError> {
        let highest = |wallet: &mut Self| {
            let mut highest = 0;
            for tx in appends {
                // the output behind the commitment has the value of the log coin, so the payer pays the whole fee
                let own = wallet.coins_of(tx.input.get(1..).unwrap_or_default())?;
                let given = tx.output.iter().skip(2).map(|output| output.value.to_sat()).sum::<u64>();
                highest = highest.max(own.iter().map(Coin::value).sum::<u64>().saturating_sub(given));
            }
            Ok(highest)
        };
        self.spend_coin_of(appends, highest, now)
    }

    /// Spends the largest coin of this wallet that each of the payments spends, for a higher fee than `replaced` gives.
    fn spend_coin_of(
        &mut self,
        payments: &[Transaction],
        replaced: impl FnOnce(&mut Self) -> Result<u64, WalletError>,
        now: u64,
    ) -> Result<(), WalletError> {
        if payments.is_empty() || self.state.sends.iter().any(|sent| payments.iter().all(|tx| sent.conflicts(tx))) {
            return Ok(());
        }
        // rgb-lib can still count a payment that the network has dropped, and then its coins are no coins
        payments.iter().try_for_each(|tx| self.forget(tx.compute_txid()))?;
        let spends =
            |tx: &Transaction, coin: &Coin| tx.input.iter().any(|input| input.previous_output == coin.outpoint);
        let own = self.free_coins()?.into_iter().filter(|coin| payments.iter().all(|tx| spends(tx, coin)));
        let Some(coin) = own.max_by_key(|coin| coin.output.value) else { return Ok(()) };
        // a node that gets both transactions keeps the one with the higher fee, and a miner wants the usual rate
        let (fee, rate) = (replaced(self)?, self.fee_rate(None)?);
        let (coins, rate) = match self.coins_for(&[], rate, vec![coin.clone()], Some(fee)) {
            Err(WalletError::Build(BuildError::Funds { .. })) => {
                (self.coins_for(&[], None, vec![coin], Some(fee))?, None)
            }
            coins => (coins?, rate),
        };
        let back = transactions::payment(&coins, &[], &self.script()?, rate, Some(fee))?;
        let tip = self.tip(now)?.height;
        let sent = self.sign(back, 0, &coins, tip, None)?;
        self.save_and_send(&sent, None)
    }

    /// The other side can sign a payment while the wallet takes it back. If the network has it then, the wallet goes on
    /// with it.
    pub(crate) fn keep_signed(&mut self, now: u64) -> Result<(), WalletError> {
        let payments = self.orders.values().flat_map(Order::payments);
        let has_other_side = |from: &PaidFrom| matches!(from, PaidFrom::Exchange(_) | PaidFrom::Append { .. });
        let exchanges = payments.filter(|payment| has_other_side(&payment.paid_from));
        let purchases = self.state.names.values().filter_map(|name| name.purchase.as_ref()?.exchange.as_ref());
        let signed = exchanges.map(|payment| &payment.transaction).chain(purchases.map(|exchange| &exchange.tx));
        for tx in signed.cloned().collect::<Vec<_>>() {
            let ends = self.state.sends.iter().filter(|sent| sent.paid == 0 && sent.conflicts(&tx));
            let ends: Vec<Sent> = ends.cloned().collect();
            if ends.is_empty() || self.whole_exchange(&tx.compute_txid(), now)?.is_none() {
                continue;
            }
            for sent in ends {
                self.evict(&sent)?;
                self.change(|state| state.sends.retain(|open| *open != sent))?;
            }
        }
        Ok(())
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
        self.save_and_send(&sent, before)?;
        Ok(sent)
    }

    fn save_and_send(&mut self, sent: &Sent, before: Option<&Sent>) -> Result<(), WalletError> {
        self.change(|state| {
            state.sends.retain(|open| Some(open) != before);
            state.sends.push(sent.clone());
        })?;
        let why = |why| WalletError::PaymentUnsure { txid: sent.txid(), why: Box::new(why) };
        self.broadcast(&sent.tx).map_err(why)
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
            let sends = self.state.sends.iter().flat_map(Sent::versions);
            let orders = self.orders.values().flat_map(Order::payments).map(|payment| payment.txid);
            let known: BTreeSet<Txid> = sends.chain(orders).collect();
            for tx in self.rgb.unconfirmed() {
                if !known.contains(&tx.compute_txid()) {
                    add(self.advance_unknown(Sent::of_rgb_lib(tx), now))?;
                }
            }
        }
        Ok(news)
    }

    fn advance_unknown(&mut self, sent: Sent, now: u64) -> Result<Option<News>, WalletError> {
        let fate = self.repeat(&sent, now)?;
        if fate == Fate::Open {
            return Ok(None);
        }
        self.evict(&sent)?;
        Ok(Some(News::Ended(gone(&sent, fate))))
    }

    fn advance_payment(&mut self, sent: &Sent, now: u64) -> Result<Option<News>, WalletError> {
        let source = self.source()?;
        let (tip, place) = at_one_tip(&*source, now, |tip| confirmed(&*source, sent, tip))?;
        if let Some((txid, height)) = place {
            let at = self.depth(height);
            if tip.height < at {
                return Ok(Some(News::Waits(Wait::Depth { at })));
            }
            let news = if sent.paid == 0 {
                let tx = source.transaction(&txid)?.ok_or(SourceError::NoTransaction(txid))?;
                // each version that takes the bitcoin back pays the same script
                let to = |tx: &Transaction| tx.output.first().map(|output| output.script_pubkey.clone());
                let is_back = to(&tx) == to(&sent.tx);
                Some(if is_back { News::Did(Deed::Back(txid)) } else { News::Ended(End::Paid(txid)) })
            } else {
                None
            };
            self.change(|state| state.sends.retain(|open| open != sent))?;
            return Ok(news);
        }
        let fate = self.repeat(sent, now)?;
        match fate {
            Fate::Open if sent.paid == 0 => return Ok(Some(News::Waits(Wait::Back(sent.txid())))),
            Fate::Open => return Ok(Some(News::Waits(Wait::Payment(sent.txid())))),
            Fate::Rebuild => {
                let next = self.rebuild(sent, tip.height)?;
                self.evict(sent)?;
                self.save_and_send(&next, Some(sent))?;
                return Ok(Some(News::Did(Deed::Rebuilt { txid: next.txid(), before: sent.txid(), fee: next.fee })));
            }
            Fate::Unknown | Fate::Spent => (),
        }
        self.evict(sent)?;
        self.change(|state| state.sends.retain(|open| open != sent))?;
        Ok(Some(News::Ended(if sent.old { End::OldPayment(sent.txid()) } else { gone(sent, fate) })))
    }
}

/// The end of a transaction with this final fate.
fn gone(sent: &Sent, fate: Fate) -> End {
    if fate == Fate::Spent { End::Gone(sent.txid()) } else { End::Unseen(sent.txid()) }
}
