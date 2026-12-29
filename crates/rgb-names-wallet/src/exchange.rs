//! The purchase of a name in one transaction. The registrar writes the entry for a token of its own. When the log shows
//! the entry as final, this wallet builds the transaction that moves the payment and the token, and signs its inputs.
//! The registrar signs last, so either both sides get what the offer says or nobody gets anything.
use std::collections::HashSet;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, FeeRate, OutPoint, ScriptBuf, Transaction};
use rgb_lib::{Error, TransferStatus};
use rgb_names::offer::Currency;
use rgb_names::token::Sale;
use rgb_names_chain::SourceError;
use rgb_names_verify::logs::Names;

use crate::buy::{output_value, transfer_file};
use crate::error::WalletError;
use crate::order::{Answer, Asked, Entry, Offered, Order, PaidFrom, Payment, append_of, entry};
use crate::report::{Deed, End, News, Wait};
use crate::rgb::check::{SaleInvoice, asset_id};
use crate::rgb::exchange::{ExchangeOrder, Price};
use crate::rgb::sale::Sent;
use crate::service::{NoAnswer, Said};
use crate::store::write_file;
use crate::transactions::Coin;
use crate::wallet::{Wallet, whole};

/// The recipient of an invoice. The exchange with the own invoice for the token is a transfer to it.
fn recipient(invoice: &str) -> Result<String, WalletError> {
    Ok(SaleInvoice::parse(invoice)?.recipient_id)
}

fn wait(news: &mut Vec<News>, wait: Wait) -> Result<bool, WalletError> {
    news.push(News::Waits(wait));
    Ok(false)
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
            Entry::Works | Entry::Waiting => return wait(news, Wait::Written { until: offer.pay_until }),
            Entry::Missing => return wait(news, Wait::Entry { until: offer.append_until }),
            wrong => return wait(news, Wait::WrongEntry(wrong)),
        }
        let held = names.now.names.get(offer.label.as_bytes()).ok_or(WalletError::Psbt)?;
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
                self.free_unknown_payments()?;
                let address: Address<NetworkUnchecked> = pay_to.parse().map_err(|_| WalletError::Address)?;
                to = address.assume_checked().script_pubkey();
            }
        }
        let price = match &asset {
            Some(asset_id) => Price::Units { asset_id, units: amount, invoice: pay_to },
            None => Price::Satoshis { to: &to, amount },
        };
        let order = ExchangeOrder {
            token: &token,
            coin: &coin,
            invoice: own,
            price,
            confirmations: self.depth_for_rgb(),
            fee_rate: whole(rate),
        };
        let psbt = match self.rgb.begin_exchange(&order, now) {
            Err(WalletError::Rgb(Error::InsufficientAllocationSlots)) => {
                self.make_outputs(1, output_value(rate), false, rate)?;
                self.rgb.begin_exchange(&order, now)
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

    /// The transaction with every signature, if the registrar gave one for this exchange.
    pub(crate) fn whole_exchange(said: &Said, payment: &Payment) -> Result<Transaction, NoAnswer> {
        let is_whole = |tx: &&Transaction| {
            tx.compute_txid() == payment.txid && tx.input.iter().all(|input| !input.witness.is_empty())
        };
        said.transaction.as_ref().filter(is_whole).cloned().ok_or(NoAnswer::Form)
    }

    /// Takes the token of an accepted exchange, until its transaction has the confirmation depth.
    pub(crate) fn follow_exchange(
        &mut self,
        number: u32,
        order: &Order,
        batch: i32,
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
        let mut invoices = vec![question.own.as_str()];
        if offer.currency != Currency::Bitcoin {
            invoices.push(&offer.pay_to);
        }
        self.rgb.complete_exchange(&payment.transaction, &token, &invoices, receive)?;
        self.rgb.follow()?;
        match (self.rgb.status(receive)?, self.rgb.status(batch)?) {
            (Some(TransferStatus::Settled), _) => {
                let end = self.names(now)?.now.names.get(offer.label.as_bytes()).map_or(offer.end, |held| held.end);
                self.keep_name(order, end, news)?;
                let deed = Deed::Final { end };
                self.change_order(number, |order| order.end = Some(deed.to_string()))?;
                news.push(News::Did(deed));
                Ok(false)
            }
            // another transaction spent a coin of it
            (_, Some(TransferStatus::Failed)) => {
                self.change_order(number, |order| order.answer = Some(Answer::Silence))?;
                Ok(true)
            }
            _ => wait(news, Wait::Exchange(txid)),
        }
    }

    /// Looks for an exchange that got no yes, until it can never confirm. The registrar can sign it later too.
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
        if self.rgb.height_of(txid)?.is_some() {
            // the network has the signature of the registrar
            let whole = self.source()?.transaction(&txid)?.ok_or(SourceError::NoTransaction(txid))?;
            self.change_order(number, |order| {
                order.answer = Some(Answer::Yes);
                order.payment = Some(Payment { transaction: whole, ..payment.clone() });
            })?;
            news.push(News::Did(Deed::Accepted(txid)));
            return Ok(true);
        }
        if self.is_outspent(&payment.transaction, now)? {
            return self.end_order(number, End::Free(txid), news);
        }
        wait(news, Wait::Refused(txid))
    }
}
