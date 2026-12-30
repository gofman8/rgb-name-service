//! The purchase of a name in one transaction. The registrar writes the entry for a token of its own. When the log shows
//! the entry as final, this wallet builds the transaction that moves the payment and the token, and signs its inputs.
//! The registrar signs last, so either both sides get what the offer says or nobody gets anything.
use std::collections::HashSet;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, FeeRate, OutPoint, ScriptBuf, Transaction, Txid};
use rgb_lib::{Error, TransferStatus};
use rgb_names::offer::Currency;
use rgb_names::token::Sale;
use rgb_names_chain::{SourceError, at_one_tip};
use rgb_names_verify::logs::{Names, Says};

use crate::buy::{last_block, output_value, transfer_file};
use crate::error::WalletError;
use crate::order::{Answer, Asked, Entry, Offered, Order, PaidFrom, Payment, append_of, entry};
use crate::report::{Deed, End, News, Wait};
use crate::rgb::check::{SaleInvoice, asset_id};
use crate::rgb::exchange::{ExchangeOrder, Price, costs};
use crate::rgb::sale::Sent;
use crate::service::{NoAnswer, Said};
use crate::store::write_file;
use crate::trade::Chance;
use crate::transactions::Coin;
use crate::wallet::{Wallet, is_waiting, whole};

/// The recipient of an invoice. The exchange with the own invoice for the token is a transfer to it.
pub(crate) fn recipient(invoice: &str) -> Result<String, WalletError> {
    Ok(SaleInvoice::parse(invoice)?.recipient_id)
}

fn wait(news: &mut Vec<News>, wait: Wait) -> Result<bool, WalletError> {
    news.push(News::Waits(wait));
    Ok(false)
}

/// True if each input has a signature. Only the network shows if it is a good one.
pub(crate) fn is_whole(tx: &Transaction) -> bool {
    tx.input.iter().all(|input| !input.witness.is_empty())
}

/// The smallest coin that pays the fee of an exchange in units, and also of the transaction which takes it back. It stays
/// locked until the exchange ends.
pub(crate) fn back_coin(coins: &[Coin], rate: FeeRate) -> Result<&Coin, WalletError> {
    let (needed, value) = (2 * output_value(rate), |coin: &&Coin| coin.output.value.to_sat());
    let good = coins.iter().filter(|coin| value(coin) >= needed).min_by_key(value);
    let largest = coins.iter().map(|coin| value(&coin)).max().unwrap_or_default();
    good.ok_or(WalletError::BackCoin { needed, largest })
}

/// An exchange in which this wallet pays.
pub(crate) struct Trade<'a> {
    pub label: &'a str,
    /// The first coin of the token and its other values.
    pub first: &'a Sale,
    /// The output of the seller with the token.
    pub coin: OutPoint,
    /// The invoice of this wallet for the token.
    pub own: &'a str,
    pub currency: &'a Currency,
    pub amount: u64,
    /// The address or the invoice of the seller.
    pub pay_to: &'a str,
}

impl Wallet {
    /// Fails if the wallet has too little for this price in an exchange and for its fee.
    pub(crate) fn check_exchange(&mut self, currency: &Currency, price: u64, rate: FeeRate) -> Result<(), WalletError> {
        match currency {
            Currency::Bitcoin => self.check_money(currency, price.saturating_add(costs(whole(rate)))),
            Currency::Asset(_) => {
                self.check_money(currency, price)?;
                back_coin(&self.free_coins()?, rate).map(|_| ())
            }
        }
    }

    /// Waits for the final entry and signs the payment. Without the signature of the registrar nobody can send it.
    pub(crate) fn pay_exchange(
        &mut self,
        number: u32,
        order: &Order,
        names: &Names,
        rate: FeeRate,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<bool, WalletError> {
        let (Some(Offered(signed)), Some(question)) = (&order.offer, &order.question) else {
            return Err(WalletError::Psbt);
        };
        let offer = signed.offer();
        let found = entry(names, &self.logs, offer, order.term, order.append);
        if found.is_right() {
            let append = append_of(&self.logs, offer);
            self.change_order(number, |order| order.append = append.or(order.append))?;
        }
        match found {
            Entry::Final => {}
            Entry::Works | Entry::Waiting => return wait(news, Wait::Written { until: last_block(order, offer) }),
            Entry::Missing => return wait(news, Wait::Entry { until: offer.append_until }),
            wrong => return wait(news, Wait::WrongEntry(wrong)),
        }
        let held = match names.says(offer.label.as_bytes()) {
            Says::Held(held) => held,
            says => return wait(news, Wait::Log(says)),
        };
        self.before_moving(now)?;
        let trade = Trade {
            label: &offer.label,
            first: &held.first,
            coin: held.first.first_coin,
            own: &question.own,
            currency: &offer.currency,
            amount: offer.amount,
            pay_to: &offer.pay_to,
        };
        let sent = match self.begun_exchange(question)? {
            Some(sent) => sent,
            None => self.begin_exchange(&trade, rate, now)?,
        };
        let transaction = self.rgb.exchange_transaction(&sent)?;
        let txid = transaction.compute_txid();
        if let Currency::Asset(contract) = &offer.currency {
            let file = self.rgb.exchange_file(&asset_id(contract), &txid)?;
            write_file(&transfer_file(&self.folder, number, &order.name), &file)?;
        }
        let payment = Payment { txid, transaction, paid_from: PaidFrom::Exchange(sent.batch) };
        self.change_order(number, |order| order.payment = Some(payment))?;
        Ok(true)
    }

    /// The exchange that a stopped wallet signed. One without a signature ends.
    fn begun_exchange(&mut self, question: &Asked) -> Result<Option<Sent>, WalletError> {
        let mut begun = self.rgb.payment_to(&recipient(&question.own)?)?;
        if let Some(sent) = begun.take_if(|sent| sent.status == TransferStatus::Initiated) {
            self.rgb.end_unsent(sent.batch)?;
        }
        Ok(begun)
    }

    /// Ends each exchange that stands in no file, because the program stopped while it began. Nobody else has it.
    pub(crate) fn free_unknown_exchanges(&mut self) -> Result<(), WalletError> {
        let questions = self.orders.values().filter_map(|order| Some(&order.question.as_ref()?.own));
        let offers = self.orders.values().filter_map(|order| Some(&order.offer.as_ref()?.0.offer().pay_to));
        let purchases = self.state.names.values().filter_map(|name| Some(&name.purchase.as_ref()?.invoice.text));
        let invoices = questions.chain(offers).chain(purchases);
        let known: HashSet<String> = invoices.filter_map(|invoice| recipient(invoice).ok()).collect();
        for (batch, recipients) in self.rgb.open_exchanges()? {
            if !recipients.iter().any(|recipient| known.contains(recipient)) {
                self.rgb.end_unsent(batch)?;
            }
        }
        Ok(())
    }

    /// Imports the contract of a token of another wallet if this one does not know it. Gives the asset ID.
    pub(crate) fn know_token(&mut self, label: &str, first: &Sale) -> Result<String, WalletError> {
        let (contract, token) = self.write_contract(label, first)?;
        if self.rgb.check_asset(&token).is_err() {
            self.rgb.import_contract(&contract)?;
        }
        Ok(token)
    }

    /// Builds the payment and signs the inputs of this wallet.
    pub(crate) fn begin_exchange(&mut self, trade: &Trade, rate: FeeRate, now: u64) -> Result<Sent, WalletError> {
        let Trade { label, first, coin, own, currency, amount, pay_to } = *trade;
        let token = self.know_token(label, first)?;
        let parent = self.source()?.transaction(&coin.txid)?.ok_or(SourceError::NoTransaction(coin.txid))?;
        let coin = Coin::of(&parent, coin.vout).ok_or(WalletError::Psbt)?;
        let (mut asset, mut to) = (None, ScriptBuf::new());
        match currency {
            Currency::Asset(contract) => asset = Some(asset_id(contract)),
            Currency::Bitcoin => {
                let address: Address<NetworkUnchecked> = pay_to.parse().map_err(|_| WalletError::Address)?;
                to = address.assume_checked().script_pubkey();
            }
        }
        let confirmations = self.depth_for_rgb();
        let build = |wallet: &mut Self, from: &[Coin]| {
            let price = match &asset {
                Some(asset_id) => {
                    Price::Units { asset_id, units: amount, invoice: pay_to, back: back_coin(from, rate)? }
                }
                None => Price::Satoshis { to: &to, amount, from },
            };
            let fee_rate = whole(rate);
            let order = ExchangeOrder { token: &token, coin: &coin, invoice: own, price, confirmations, fee_rate };
            wallet.rgb.begin_exchange(&order, now)
        };
        self.free_unknown_payments()?;
        let coins = self.free_coins()?;
        let psbt = match build(self, &coins) {
            // many small outputs with units do not pay for their own size
            Err(WalletError::Rgb(Error::InsufficientAllocationSlots)) => {
                self.make_outputs(1, output_value(rate), false, rate)?;
                let coins = self.free_coins_and_change()?;
                build(self, &coins)
            }
            begun => begun,
        };
        let psbt = match (psbt, &asset) {
            (Err(WalletError::Rgb(Error::InsufficientAssignments { .. })), Some(asset)) => {
                return Err(self.missing_units(asset)?);
            }
            (psbt, _) => psbt?,
        };
        self.rgb.end_payment(&psbt)?;
        self.rgb.payment_to(&recipient(own)?)?.ok_or(WalletError::Psbt)
    }

    /// Ends an exchange that nobody else has.
    pub(crate) fn drop_exchange(&mut self, question: &Asked) -> Result<(), WalletError> {
        if let Some(sent) = self.rgb.payment_to(&recipient(&question.own)?)? {
            self.rgb.end_unsent(sent.batch)?;
        }
        Ok(())
    }

    /// The transaction of a yes, which the network has now. A yes without a good one says nothing.
    pub(crate) fn send_whole(
        &mut self,
        said: &Said,
        payment: &Payment,
        now: u64,
    ) -> Result<Result<Transaction, NoAnswer>, WalletError> {
        let is_it = |tx: &&Transaction| tx.compute_txid() == payment.txid && is_whole(tx);
        let Some(tx) = said.transaction.as_ref().filter(is_it) else { return Ok(Err(NoAnswer::Form)) };
        let sent = self.send_exchange(tx, now)?;
        Ok(sent.map(|()| tx.clone()).map_err(|why| NoAnswer::Transaction(why.to_string())))
    }

    /// Sends the whole transaction of an exchange. The inner error says why the network refuses it.
    pub(crate) fn send_exchange(&mut self, tx: &Transaction, now: u64) -> Result<Result<(), WalletError>, WalletError> {
        let why = match self.broadcast(tx) {
            Err(why @ WalletError::Source(SourceError::Refused { .. })) => why,
            sent => return sent.map(Ok),
        };
        let (source, txid) = (self.source()?, tx.compute_txid());
        let (_, height) = at_one_tip(&*source, now, |tip| source.height(&txid, tip))?;
        Ok(if height.is_some() { Ok(()) } else { Err(why) })
    }

    /// The transaction of an exchange with every signature, if the network has it. A source also shows one whose block has
    /// left the chain.
    pub(crate) fn whole_exchange(&mut self, txid: &Txid, now: u64) -> Result<Option<Transaction>, WalletError> {
        let source = self.source()?;
        let Some(tx) = source.transaction(txid)?.filter(is_whole) else { return Ok(None) };
        let (_, height) = at_one_tip(&*source, now, |tip| source.height(txid, tip))?;
        Ok((height.is_some() || is_waiting(&*source, &tx)?).then_some(tx))
    }

    /// Takes the token of an accepted exchange, until its transaction has the confirmation depth.
    pub(crate) fn follow_exchange(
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
        let (offer, txid) = (signed.offer(), payment.txid);
        let (Some(receive), token) = (question.receive, asset_id(&offer.token)) else {
            return Err(WalletError::Psbt);
        };
        if self.chance_of(&payment.transaction, now)? != Chance::Open {
            self.change_order(number, |order| order.answer = Some(Answer::Over))?;
            return Ok(true);
        }
        let mut invoices = vec![question.own.as_str()];
        if offer.currency != Currency::Bitcoin {
            invoices.push(&offer.pay_to);
        }
        self.rgb.complete_exchange(&payment.transaction, &token, &invoices, receive)?;
        self.rgb.follow()?;
        if self.rgb.status(receive)? != Some(TransferStatus::Settled) {
            return wait(news, Wait::Exchange(txid));
        }
        let end = self.names(now)?.now.names.get(offer.label.as_bytes()).map_or(offer.end, |held| held.end);
        self.keep_name(order, end, news)?;
        let deed = Deed::Final { end };
        self.change_order(number, |order| order.end = Some(deed.to_string()))?;
        news.push(News::Did(deed));
        Ok(false)
    }

    /// Takes the money of an exchange back that got no yes. The registrar can sign it until this has the confirmation
    /// depth, and then the exchange counts.
    pub(crate) fn watch_exchange(
        &mut self,
        number: u32,
        payment: &Payment,
        batch: i32,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<bool, WalletError> {
        let txid = payment.txid;
        self.rgb.end_unsent(batch)?;
        self.check_server()?;
        if let Some(whole) = self.whole_exchange(&txid, now)? {
            self.change_order(number, |order| {
                order.answer = Some(Answer::Yes);
                order.payment = Some(Payment { transaction: whole, ..payment.clone() });
            })?;
            news.push(News::Did(Deed::Accepted(txid)));
            return Ok(true);
        }
        match self.chance_of(&payment.transaction, now)? {
            Chance::Open => self.end_unsigned(&payment.transaction, now)?,
            Chance::Outspent => return wait(news, Wait::Outspent(txid)),
            Chance::Dead => {
                self.end_dead(&txid)?;
                return self.end_order(number, End::Free(txid), news);
            }
        }
        wait(news, Wait::Unsigned(txid))
    }
}
