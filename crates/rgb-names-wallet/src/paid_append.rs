//! A renewal whose payment stands in the append with its line. The wallet builds this append on the last log coin and
//! signs its own inputs, and the registrar signs last. So nobody pays without the line.
//!
//! The registrar can keep such a payment and use it later, when its line does not count any more. So every payment for one
//! offer spends the bitcoin of the one before, and the wallet takes this bitcoin back when it gives an order up.
use bitcoin::address::NetworkUnchecked;
use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::{Address, Amount, FeeRate, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_lib::{Error, TransferStatus};
use rgb_names::audit_log::{Line, Log, Tx, file, write_entry};
use rgb_names::offer::Currency;
use rgb_names_chain::{SourceError, at_one_tip};
use rgb_names_verify::logs::{Names, Says};
use rgbstd::ContractId;

use crate::buy::{Stop, last_block, output_value, transfer_file};
use crate::error::WalletError;
use crate::exchange::{back_coin, is_whole, recipient};
use crate::offer::check_offer;
use crate::order::{Answer, Offered, Order, PaidFrom, Payment, Step, Way};
use crate::payments::placeholder;
use crate::report::{Deed, End, News, Wait};
use crate::rgb::append::{AppendOrder, BuiltAppend, MOST_IN_FILE, parts, size_in_file};
use crate::rgb::check::asset_id;
use crate::rgb::exchange::Price;
use crate::service::{Reason, Said};
use crate::store::{Sent, write_file};
use crate::trade::Chance;
use crate::transactions::Coin;
use crate::wallet::{Wallet, whole};

fn wait(news: &mut Vec<News>, wait: Wait) -> Result<bool, WalletError> {
    news.push(News::Waits(wait));
    Ok(false)
}

/// The coin that pays the fee of a payment in units. The bitcoin of the payment before it comes along, and often it is
/// enough.
fn fee_coin<'a>(before: &'a [Coin], coins: &'a [Coin], rate: FeeRate) -> Result<&'a Coin, WalletError> {
    let sum = before.iter().map(Coin::value).fold(0, u64::saturating_add);
    let largest = before.iter().max_by_key(|coin| coin.value());
    largest.filter(|_| sum >= 2 * output_value(rate)).map_or_else(|| back_coin(coins, rate), Ok)
}

/// The coins of the payment before, all of which the next one spends too. None if one of them is not free, because then
/// both payments could count.
fn coins_before(spent: &[OutPoint], free: &[Coin]) -> Option<Vec<Coin>> {
    spent.iter().map(|spent| free.iter().find(|coin| coin.outpoint == *spent).cloned()).collect()
}

/// The registrar can still use a payment that it refused, so its money is not free yet.
pub(crate) fn refused_append(txid: Txid, why: &Reason) -> Deed {
    Deed::Over { txid, why: format!("the registrar refused it: {why}") }
}

impl Wallet {
    /// Fails if the wallet has too little for this price and for the fee of the append.
    pub(crate) fn check_append(&mut self, currency: &Currency, price: u64, rate: FeeRate) -> Result<(), WalletError> {
        match currency {
            Currency::Bitcoin => {
                let price = TxOut { value: Amount::from_sat(price), script_pubkey: placeholder() };
                parts(&[], &self.free_coins()?, &price, &placeholder(), whole(rate))?;
                Ok(())
            }
            Currency::Asset(_) => {
                self.check_money(currency, price)?;
                back_coin(&self.free_coins()?, rate).map(|_| ())
            }
        }
    }

    /// The payment of another order for this name that got no yes and that can still count. A renewal waits for its end,
    /// so that the user never pays twice for one wish.
    pub(crate) fn earlier_append(&self, number: u32, order: &Order) -> Option<Txid> {
        let is_open = |(other, earlier): &(&u32, &Order)| {
            let is_same = **other != number && earlier.name == order.name && earlier.way == Way::Append;
            is_same && earlier.end.is_none() && earlier.answer != Some(Answer::Yes)
        };
        let mut open = self.orders.iter().filter(is_open).filter_map(|(_, earlier)| earlier.payment.as_ref());
        open.next().filter(|_| order.way.is_renewal()).map(|payment| payment.txid)
    }

    /// Builds the append with the payment of an offer and signs its own inputs. Nobody has it before the next step.
    pub(crate) fn pay_append(
        &mut self,
        number: u32,
        order: &Order,
        names: &Names,
        rate: FeeRate,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<bool, WalletError> {
        match self.build_append(number, order, names, rate, now, news)? {
            Err(why) => wait(news, why),
            Ok(payment) => {
                self.change_order(number, |order| order.payment = Some(payment))?;
                Ok(true)
            }
        }
    }

    /// Builds the append of the same offer on the next log coin, because another line took the one before.
    pub(crate) fn pay_again(
        &mut self,
        number: u32,
        order: &Order,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<bool, WalletError> {
        let (Some(Offered(signed)), Some(question), Some(payment)) = (&order.offer, &order.question, &order.payment)
        else {
            return Err(WalletError::Psbt);
        };
        if let Some(found) = self.append_in_network(order, now)? {
            return self.take_up(number, order, found, news);
        }
        let (txid, until) = (payment.txid, last_block(order, signed.offer()));
        if self.tip(now)?.height >= u64::from(until) {
            return self.end_payment(number, txid, format!("the last payment block {until} has passed"), news);
        }
        let Some(rate) = self.rate_of(order)? else {
            return wait(news, Wait::FeeRate);
        };
        let names = match self.look(order, now)? {
            Ok(names) => names,
            Err(Stop::Wait(why)) => return wait(news, why),
            Err(Stop::End(end)) => return self.end_payment(number, txid, end.to_string(), news),
        };
        let wanted = self.wanted(order, order.token.as_ref(), question);
        if let Err(fault) = check_offer(signed, &wanted, &names, names.tip, self.network.into()) {
            return self.end_payment(number, txid, End::Offer(fault).to_string(), news);
        }
        if names.coin == payment.transaction.input.first().map(|input| input.previous_output) {
            // the line that came first can be lost, and then this payment is good again
            return self.hand_in(number, order, now, news);
        }
        match self.build_append(number, order, &names, rate, now, news)? {
            Err(why) => wait(news, why),
            Ok(next) => {
                // one write: the file always names each payment that somebody else can have
                self.change_order(number, |order| {
                    order.moved.extend(order.payment.replace(next));
                    order.answer = None;
                })?;
                Ok(true)
            }
        }
    }

    /// The log that goes on, as the network has it, and the value of its last log coin.
    pub(crate) fn last_log(&mut self, names: &Names) -> Result<Option<(Log, Amount)>, WalletError> {
        let (Some(id), Some(coin)) = (names.log, names.coin) else { return Ok(None) };
        let Some(log) = self.log_up_to(id, coin) else { return Ok(None) };
        let known = log.txs().iter().find(|tx| tx.id() == coin.txid).map(|tx| tx.tx().clone());
        let parent = match known {
            Some(tx) => tx,
            None => self.source()?.transaction(&coin.txid)?.ok_or(SourceError::NoTransaction(coin.txid))?,
        };
        let coin = Coin::of(&parent, coin.vout).ok_or(WalletError::LogEnded)?;
        Ok(Some((log, coin.output.value)))
    }

    /// The log up to this log coin, which nothing in the network has spent. The nameservers can show an append behind it for
    /// ever that never gets a block, because its payer spent a coin of it elsewhere.
    fn log_up_to(&self, id: ContractId, coin: OutPoint) -> Option<Log> {
        let mut log = self.logs.log(id)?.clone();
        if let Some(at) = log.txs().iter().position(|tx| tx.spends(coin)) {
            log.cut(at);
        }
        (log.append_coin() == Some(coin)).then_some(log)
    }

    /// An append on the last log coin with the payment of the order, or why the wallet waits. It spends all bitcoin of the
    /// payment before it.
    fn build_append(
        &mut self,
        number: u32,
        order: &Order,
        names: &Names,
        rate: FeeRate,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<Result<Payment, Wait>, WalletError> {
        let Some(Offered(signed)) = &order.offer else { return Err(WalletError::Psbt) };
        let offer = signed.offer();
        self.before_moving(now)?;
        let Some((log, value)) = self.last_log(names)? else { return Ok(Err(Wait::Log(Says::NotProven))) };
        let line = Line::Renewal { label: offer.label.clone().into_bytes(), token: offer.token, end: offer.end };
        let entry = write_entry(&[line])?;
        let (mut asset, mut to) = (None, ScriptBuf::new());
        match &offer.currency {
            Currency::Asset(contract) => asset = Some(asset_id(contract)),
            Currency::Bitcoin => {
                let address: Address<NetworkUnchecked> = offer.pay_to.parse().map_err(|_| WalletError::Address)?;
                to = address.assume_checked().script_pubkey();
            }
        }
        // nobody has an append that stands in no order file
        self.free_appends(order)?;
        let last = order.payment.as_ref().and_then(|payment| match &payment.paid_from {
            PaidFrom::Append { coins, .. } => Some((payment.txid, coins)),
            _ => None,
        });
        let confirmations = self.depth_for_rgb();
        let build = |wallet: &mut Self| {
            let coins = wallet.free_coins_for(number)?;
            let mut before = vec![];
            if let Some((txid, spent)) = last {
                let Some(found) = coins_before(spent, &coins) else { return Ok(Err(Wait::Earlier(txid))) };
                before = found;
            }
            let price = match &asset {
                Some(asset_id) => {
                    let back = fee_coin(&before, &coins, rate)?;
                    Price::Units { asset_id, units: offer.amount, invoice: &offer.pay_to, back }
                }
                None => Price::Satoshis { to: &to, amount: offer.amount, from: &coins },
            };
            let order = AppendOrder {
                log: &log,
                value,
                entry: &entry,
                newest_block: names.tip,
                always: &before,
                price,
                confirmations,
                fee_rate: whole(rate),
            };
            wallet.rgb.begin_append(&order, now).map(Ok)
        };
        let built = match build(self) {
            // many small outputs with units do not pay for their own size
            Err(WalletError::Rgb(Error::InsufficientAllocationSlots)) => {
                let (_, fee) = self.make_outputs(1, output_value(rate), false, rate)?;
                news.push(News::Did(Deed::Spare { fee }));
                build(self)
            }
            built => built,
        };
        let built = match (built, &asset) {
            (Err(WalletError::Rgb(Error::InsufficientAssignments { .. })), Some(asset)) => {
                return Err(self.missing_units(asset)?);
            }
            (built, _) => match built? {
                Ok(built) => built,
                Err(why) => return Ok(Err(why)),
            },
        };
        self.keep_append(number, order, &log, built, asset.as_deref()).map(Ok)
    }

    /// The new append as the order file keeps it. Its transfer file is on the disk before.
    fn keep_append(
        &mut self,
        number: u32,
        order: &Order,
        log: &Log,
        built: BuiltAppend,
        asset: Option<&str>,
    ) -> Result<Payment, WalletError> {
        let BuiltAppend { witness, coins, keys, psbt } = built;
        let size = size_in_file(&witness);
        if size > MOST_IN_FILE {
            // the next call frees what this one began
            return Err(WalletError::ManyCoins { size, most: MOST_IN_FILE });
        }
        let transaction = witness.tx.clone();
        let txid = transaction.compute_txid();
        let genesis = &self.logs.file(log.id()).ok_or(WalletError::LogEnded)?.genesis;
        let part = file::save(&file::assemble(genesis, vec![witness])?)?;
        let mut batch = None;
        if let (Some(asset), Some(psbt)) = (asset, &psbt) {
            let Some(Offered(signed)) = &order.offer else { return Err(WalletError::Psbt) };
            self.rgb.end_payment(psbt)?;
            let sent = self.rgb.payment_to(&recipient(&signed.offer().pay_to)?)?.ok_or(WalletError::Psbt)?;
            write_file(&transfer_file(&self.folder, number, &order.name), &self.rgb.exchange_file(asset, &txid)?)?;
            batch = Some(sent.batch);
        }
        let paid_from = PaidFrom::Append { part: STANDARD.encode(part), keys, coins, batch };
        Ok(Payment { txid, transaction, paid_from })
    }

    /// Frees the bitcoin or the units of a payment inside an append. The units of a sent one stay in it.
    fn free_append(&mut self, payment: &Payment) -> Result<(), WalletError> {
        match payment.paid_from {
            PaidFrom::Append { batch: Some(batch), .. } => _ = self.rgb.end_unsent(batch)?,
            _ => self.rgb.free_bitcoin(payment.txid)?,
        }
        Ok(())
    }

    /// The same for each append that the wallet signed for this order.
    fn free_appends(&mut self, order: &Order) -> Result<(), WalletError> {
        order.payments().try_for_each(|payment| self.free_append(payment))?;
        // a wallet that was stopped can have begun one more
        if let Some(Offered(signed)) = &order.offer
            && let Currency::Asset(_) = signed.offer().currency
            && let Some(sent) = self.rgb.payment_to(&recipient(&signed.offer().pay_to)?)?
        {
            self.rgb.end_unsent(sent.batch)?;
        }
        self.free_unknown_payments()
    }

    /// The payment of the order that the network has with every signature.
    pub(crate) fn append_in_network(&mut self, order: &Order, now: u64) -> Result<Option<Payment>, WalletError> {
        for payment in order.payments().rev() {
            if let Some(transaction) = self.whole_exchange(&payment.txid, now)? {
                return Ok(Some(Payment { transaction, ..payment.clone() }));
            }
        }
        Ok(None)
    }

    /// Goes on with the payment that the network has. It can be one that the registrar refused before.
    pub(crate) fn take_up(
        &mut self,
        number: u32,
        order: &Order,
        found: Payment,
        news: &mut Vec<News>,
    ) -> Result<bool, WalletError> {
        let txid = found.txid;
        let others: Vec<Payment> = order.payments().filter(|payment| payment.txid != txid).cloned().collect();
        for payment in &others {
            self.free_append(payment)?;
        }
        if let Currency::Asset(contract) = order.currency {
            // a later payment has its own file in the same place
            let file = self.rgb.exchange_file(&asset_id(&contract), &txid)?;
            write_file(&transfer_file(&self.folder, number, &order.name), &file)?;
        }
        let is_known = order.answer == Some(Answer::Yes) && order.payment.as_ref().is_some_and(|it| it.txid == txid);
        // with the yes on the disk nothing would hold them back after a stop
        self.end_waiting(&order.name, txid, news)?;
        self.change_order(number, |order| {
            (order.payment, order.moved, order.answer) = (Some(found), others, Some(Answer::Yes));
        })?;
        if !is_known {
            news.push(News::Did(Deed::Accepted(txid)));
        }
        Ok(true)
    }

    /// Ends the orders that waited for the end of this payment. They would pay for the name once more.
    fn end_waiting(&mut self, name: &str, paid: Txid, news: &mut Vec<News>) -> Result<(), WalletError> {
        let is_same = |other: &Order| other.name == name && other.way.is_renewal();
        let is_unpaid = |other: &Order| matches!(other.next(), Some(Step::Ask | Step::Pay));
        let waiting = self.orders.iter().filter(|(_, other)| is_same(other) && is_unpaid(other));
        for number in waiting.map(|(number, _)| *number).collect::<Vec<_>>() {
            self.end_order(number, End::Earlier(paid), news)?;
        }
        Ok(())
    }

    /// The payment of an order that got no line. The next step takes its bitcoin back.
    fn end_payment(&mut self, number: u32, txid: Txid, why: String, news: &mut Vec<News>) -> Result<bool, WalletError> {
        self.change_order(number, |order| order.answer = Some(Answer::Over))?;
        news.push(News::Did(Deed::Over { txid, why }));
        Ok(true)
    }

    /// The user gives up a payment that the network does not have.
    pub(crate) fn give_up_append(&mut self, number: u32, order: &Order, now: u64) -> Result<(), WalletError> {
        if self.append_in_network(order, now)?.is_some() {
            return Err(WalletError::OrderRuns(number));
        }
        self.change_order(number, |order| order.answer = Some(Answer::Over))
    }

    /// Waits until the network has an accepted payment, and keeps the whole transaction. None: the log shows what comes
    /// next.
    pub(crate) fn follow_append(
        &mut self,
        number: u32,
        order: &Order,
        payment: &Payment,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<Option<bool>, WalletError> {
        let Some(Offered(signed)) = &order.offer else { return Err(WalletError::Psbt) };
        let (offer, txid) = (signed.offer(), payment.txid);
        let found = match self.append_in_network(order, now)? {
            // the network can drop a payment, and then the wallet sends it again if it has all signatures
            None if is_whole(&payment.transaction) => {
                self.send_exchange(&payment.transaction, now)?.is_ok().then(|| payment.clone())
            }
            found => found,
        };
        let Some(found) = found else {
            if self.chance_of(&payment.transaction, now)? != Chance::Open {
                let why = "another transaction spent one of its coins".into();
                return self.end_payment(number, txid, why, news).map(Some);
            }
            return self.wait_for_append(number, order, txid, offer.append_until, now, news).map(Some);
        };
        if found != *payment {
            return self.take_up(number, order, found, news).map(Some);
        }
        match found.paid_from {
            PaidFrom::Append { batch: Some(_), .. } => {
                self.rgb.complete_send(&found.transaction, &offer.pay_to)?;
                self.rgb.follow()?;
            }
            _ => self.rgb.free_bitcoin(txid)?,
        }
        Ok(None)
    }

    /// True while the server of rgb-lib does not show the confirmations of an append with units. Without them the change
    /// of the units would stay blocked behind the end of the order.
    pub(crate) fn moves_units(&self, payment: &Payment) -> Result<bool, WalletError> {
        let PaidFrom::Append { batch: Some(batch), .. } = payment.paid_from else { return Ok(false) };
        Ok(self.rgb.status(batch)?.is_some_and(|status| status != TransferStatus::Settled))
    }

    /// Asks the registrar for news about a payment that it accepted and that the network does not have yet.
    fn wait_for_append(
        &mut self,
        number: u32,
        order: &Order,
        txid: Txid,
        until: u32,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<bool, WalletError> {
        let height = self.tip(now)?.height;
        match self.ask_about(number, order)? {
            Ok(Said { no: Some(why), .. }) => {
                let deed = if why.is_moved() { Deed::Moved(txid) } else { refused_append(txid, &why) };
                self.change_order(number, |order| order.answer = Some(Answer::No(why)))?;
                news.push(News::Did(deed));
                Ok(true)
            }
            _ if height > u64::from(until) => {
                self.end_payment(number, txid, format!("its line did not come up to block {until}"), news)
            }
            Err(why) => {
                news.push(News::Waits(Wait::Registrar(why)));
                wait(news, Wait::Entry { until })
            }
            Ok(_) => wait(news, Wait::Entry { until }),
        }
    }

    /// Takes the money of an append back that the log does not have. The registrar can use it until this has a block, and
    /// then the renewal counts. The order ends when none of its payments can count any more.
    pub(crate) fn watch_append(
        &mut self,
        number: u32,
        order: &Order,
        payment: &Payment,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<bool, WalletError> {
        let Some(Offered(signed)) = &order.offer else { return Err(WalletError::Psbt) };
        self.free_appends(order)?;
        // a server without the newest blocks would hide the payment
        self.check_server()?;
        if let Some(found) = self.append_in_network(order, now)? {
            return self.take_up(number, order, found, news);
        }
        let all: Vec<Transaction> = order.payments().map(|payment| payment.transaction.clone()).collect();
        // a line that waits behind the last block of the offer can wait for ever
        let is_late = self.tip(now)?.height > u64::from(signed.offer().append_until);
        let (mut is_over, mut can_count) = (true, false);
        for tx in &all {
            let chance = self.chance_of(tx, now)?;
            is_over &= chance == Chance::Dead;
            can_count |= chance == Chance::Open && (is_late || !self.is_overtaken(tx)?);
        }
        if is_over {
            for tx in all {
                self.end_dead(&tx.compute_txid())?;
                self.evict(&Sent::of_rgb_lib(tx))?;
            }
            let end = if order.old { End::OldOrder } else { End::Free(payment.txid) };
            return self.end_order(number, end, news);
        }
        let takes_back = self.state.sends.iter().any(|sent| all.iter().all(|tx| sent.conflicts(tx)));
        if !can_count && !takes_back {
            return wait(news, Wait::Overtaken(payment.txid));
        }
        self.end_appends(&all, now)?;
        wait(news, Wait::TakesBack(payment.txid))
    }

    /// True if another transaction in the mempool spends the log coin of the payment, so that nobody has to take the money
    /// back.
    fn is_overtaken(&mut self, tx: &Transaction) -> Result<bool, WalletError> {
        let Some(coin) = tx.input.first() else { return Ok(false) };
        let spender = self.source()?.spender(&coin.previous_output)?;
        Ok(spender.is_some_and(|other| other != tx.compute_txid()))
    }

    /// True if the transaction has the confirmation depth.
    pub(crate) fn is_deep(&mut self, txid: &Txid, now: u64) -> Result<bool, WalletError> {
        let source = self.source()?;
        let (tip, height) = at_one_tip(&*source, now, |tip| source.height(txid, tip))?;
        Ok(height.is_some_and(|height| tip.height >= self.depth(height)))
    }

    /// True if the log of the nameservers has no block behind the log coin of this append, which has one. The registrar has
    /// kept its promise then.
    pub(crate) fn is_unshown(&self, names: &Names, append: &Transaction) -> bool {
        let (Some(id), Some(input)) = (names.log, append.input.first()) else { return false };
        let Some(log) = self.logs.log(id) else { return false };
        let is_other = |tx: &Tx| tx.spends(input.previous_output) && tx.proof.is_some();
        !log.txs().iter().any(is_other) && self.log_up_to(id, input.previous_output).is_some()
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash;

    use super::*;

    fn coin(byte: u8, value: u64) -> Coin {
        let output = TxOut { value: Amount::from_sat(value), script_pubkey: ScriptBuf::new() };
        Coin { outpoint: OutPoint::new(Txid::from_byte_array([byte; 32]), 0), output }
    }

    #[test]
    fn the_coin_of_the_payment_before_pays_the_fee_if_it_can() {
        let rate = FeeRate::from_sat_per_vb(1).unwrap();
        let enough = 2 * output_value(rate);
        let coins = [coin(1, enough), coin(2, 3 * enough), coin(3, enough - 1)];
        // all of them stand in the next payment in any case
        assert_eq!(fee_coin(&coins[1..2], &coins, rate), Ok(&coins[1]));
        assert_eq!(fee_coin(&[coin(4, 1), coin(3, enough - 1)], &coins, rate), Ok(&coin(3, enough - 1)));
        assert_eq!(fee_coin(&coins[2..], &coins, rate), Ok(&coins[0]));
        assert_eq!(fee_coin(&[], &coins, rate), Ok(&coins[0]));
        assert!(fee_coin(&[], &[], rate).is_err());
    }

    /// Without one of these coins the next payment could count beside the one before.
    #[test]
    fn the_next_payment_spends_every_coin_of_the_one_before() {
        let free = [coin(1, 10), coin(2, 20), coin(3, 30)];
        let before = |bytes: &[u8]| {
            let spent: Vec<_> = bytes.iter().map(|byte| coin(*byte, 0).outpoint).collect();
            coins_before(&spent, &free)
        };
        assert_eq!(before(&[3, 1]), Some(vec![coin(3, 30), coin(1, 10)]));
        assert_eq!(before(&[3, 4]), None);
        assert_eq!(before(&[]), Some(vec![]));
    }
}
