//! The sale of a name for a price between two holders. The seller writes what the name costs into a file. The buyer
//! checks the name, builds the transaction that moves the token and the price, and signs its own inputs. The seller
//! signs last, so either both sides get what the file says or nobody gets anything.
use bitcoin::address::NetworkUnchecked;
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::serde::{Hex, With};
use bitcoin::{Address, OutPoint, ScriptBuf, Transaction, TxOut};
use rgb_lib::TransferStatus;
use rgb_names::offer::Currency;
use rgb_names_chain::{SourceError, at_one_tip};
use rgb_names_verify::{Proof, readable};
use serde::{Deserialize, Serialize};

use crate::assets::SentAsset;
use crate::error::WalletError;
use crate::exchange::Trade;
use crate::report::{End, News, Wait};
use crate::rgb::Moving;
use crate::rgb::check::{SaleInvoice, TransferCheck, asset_id};
use crate::store::{Ask, Exchange, Invoice, Name, Purchase, Sold, hex_id};
use crate::transactions::gives;
use crate::wallet::Wallet;

/// Why a sale of a name between two wallets cannot go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SaleFault {
    #[error("the file is for a name of another registrar")]
    Root,
    #[error("the currency or the amount in the file has a wrong form")]
    Form,
    #[error("the price is {price}, and your limit is {most}")]
    TooHigh { price: u64, most: u64 },
    #[error("a transfer file in the file has a wrong form")]
    TransferForm,
    #[error("the entry of the name in the log is not final yet")]
    NotFinal,
    #[error("the token of the name is not on the output that the file names")]
    Moved,
    #[error("the sale ended with block {0}")]
    Late(u32),
    #[error("this wallet asks no price for the name")]
    NoPrice,
    #[error("an input of the payment is spent, or it has no block yet: then sign the payment after the next block")]
    Input,
    #[error("the payment does not take the token of the name")]
    NoToken,
    #[error("the payment spends another output of this wallet")]
    OwnInput,
    #[error("the payment does not give the price")]
    Amount,
    #[error("the payment has no transfer file")]
    NoTransfer,
    #[error("the units of the payment have too few confirmations: take the same file again some blocks later")]
    Young,
    #[error("the payment lacks a signature of the buyer")]
    Signature,
}

/// What the holder of a name asks for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AskRequest {
    pub currency: Currency,
    /// In satoshis or in the smallest unit of the asset.
    pub amount: u64,
    /// The wallet signs a payment only before so many blocks have passed.
    pub blocks: u32,
}

/// The file of the seller. It has no signature: only the holder of the token can sign its output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaleFile {
    /// The ID of the first log.
    #[serde(with = "hex_id")]
    pub root: [u8; 32],
    pub name: String,
    /// The output of the seller with the token.
    pub coin: OutPoint,
    /// `bitcoin` or the contract ID of an asset.
    pub currency: String,
    pub amount: String,
    /// An address or an invoice of the seller.
    pub pay_to: String,
    /// The seller signs below this height.
    pub until: u32,
    /// The transfer file with the history of the token in Base64. A token that never moved has none.
    pub history: Option<String>,
}

/// The file of the buyer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaymentFile {
    #[serde(with = "hex_id")]
    pub root: [u8; 32],
    pub name: String,
    /// It has the signatures of the buyer.
    #[serde(with = "With::<Hex>")]
    pub transaction: Transaction,
    /// The transfer file of a price in an asset in Base64.
    pub transfer: Option<String>,
}

/// What a buyer pays at most.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuyRequest {
    pub at_most: u64,
    /// In sat/vB.
    pub fee_rate: Option<u64>,
}

/// A payment for a name that only the seller can send, and the last height of the term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamePayment {
    pub file: PaymentFile,
    pub end: u32,
}

fn decode(text: &str) -> Result<Vec<u8>, SaleFault> {
    BASE64_STANDARD.decode(text).map_err(|_| SaleFault::TransferForm)
}

fn is_whole(tx: &Transaction) -> bool {
    tx.input.iter().all(|input| !input.witness.is_empty())
}

impl Wallet {
    /// Asks a price for an own name. A new price takes the place of the old one.
    pub fn offer_name(&mut self, label: &str, request: &AskRequest, now: u64) -> Result<SaleFile, WalletError> {
        if request.amount == 0 {
            return Err(WalletError::NoAmount);
        }
        let held = self.own(label, now)?;
        held.check_depth()?;
        let Name { purchase, ask: old, .. } = self.state.names.get(label).cloned().unwrap_or_default();
        if purchase.is_some() {
            return Err(WalletError::PurchaseRuns);
        }
        let is_moving = self.rgb.moves_of(&held.asset_id)?.iter().any(|moved| !moved.incoming && moved.is_open());
        if is_moving || old.as_ref().is_some_and(|ask| ask.sold.is_some()) {
            return Err(WalletError::SaleRuns);
        }
        if !self.fresh_names(now)?.names.is_final(label.as_bytes()) {
            return Err(SaleFault::NotFinal.into());
        }
        let (pay_to, receive) = match &request.currency {
            Currency::Bitcoin => (self.rgb.address()?, None),
            Currency::Asset(_) => {
                let (invoice, receive) = self.rgb.any_invoice(self.depth_for_rgb(), now)?;
                (invoice, Some(receive))
            }
        };
        let tip = u32::try_from(held.tip).unwrap_or(u32::MAX);
        let ask = Ask {
            coin: held.output,
            currency: request.currency.to_string(),
            amount: request.amount,
            pay_to,
            receive,
            until: tip.saturating_add(request.blocks).min(held.end),
            sold: None,
        };
        let history = self.consignment(&held, now)?.map(|history| BASE64_STANDARD.encode(history));
        let file = SaleFile {
            root: self.settings.root_id,
            name: label.into(),
            coin: ask.coin,
            currency: ask.currency.clone(),
            amount: ask.amount.to_string(),
            pay_to: ask.pay_to.clone(),
            until: ask.until,
            history,
        };
        self.change_name(label, |name| name.ask = Some(ask))?;
        self.forget_ask(old.as_ref())?;
        Ok(file)
    }

    /// Nobody can pay an old price without the signature of this wallet, so its invoice can end.
    fn forget_ask(&mut self, old: Option<&Ask>) -> Result<(), WalletError> {
        if let Some(receive) = old.and_then(|ask| ask.receive) {
            self.rgb.end_unsent(receive)?;
        }
        Ok(())
    }

    /// Checks the name of a sale file in the log and the history of its token, and builds the payment, which moves
    /// nothing without the signature of the seller. The same file again gives the same payment.
    pub fn buy_name(&mut self, file: &SaleFile, request: &BuyRequest, now: u64) -> Result<NamePayment, WalletError> {
        Self::check_fee_rate(request.fee_rate)?;
        if file.root != self.settings.root_id {
            return Err(SaleFault::Root.into());
        }
        let label = file.name.as_str();
        let currency = Currency::parse(&file.currency).map_err(|_| SaleFault::Form)?;
        let price: u64 = file.amount.parse().map_err(|_| SaleFault::Form)?;
        if price > request.at_most {
            return Err(SaleFault::TooHigh { price, most: request.at_most }.into());
        }
        self.check()?;
        let (held, token) = self.holder(label, now)?;
        if let Some(purchase) = self.state.names.get(label).and_then(|name| name.purchase.clone()) {
            let same = purchase.exchange.filter(|exchange| exchange.pay_to == file.pay_to);
            let exchange = same.ok_or(WalletError::PurchaseRuns)?;
            return Ok(NamePayment { file: self.payment_file(label, &exchange)?, end: held.end });
        }
        if self.token_output(&token)?.is_some() {
            return Err(WalletError::Known);
        }
        if !self.fresh_names(now)?.names.is_final(label.as_bytes()) {
            return Err(SaleFault::NotFinal.into());
        }
        if self.tip(now)?.height >= u64::from(file.until) {
            return Err(SaleFault::Late(file.until).into());
        }
        let consignment = file.history.as_deref().map(decode).transpose()?;
        let proof = Proof { root: self.settings.root_id, name: label.into(), consignment, texts: vec![] };
        let source = self.source()?;
        if readable::holder(&*source, &self.logs(), &proof, now)?.output.outpoint != file.coin {
            return Err(SaleFault::Moved.into());
        }
        self.check_money(&currency, price)?;
        self.before_moving(now)?;
        self.know_token(label, &held.first)?;
        if let Some(history) = &proof.consignment {
            self.rgb.learn_history(history, file.coin)?;
        }
        self.free_unknown_exchanges()?;
        let rate = self.fee_rate(request.fee_rate)?.ok_or(WalletError::NoFeeRate)?;
        let (invoice, receive) = self.rgb.any_invoice(self.depth_for_rgb(), now)?;
        let trade = Trade {
            label,
            first: &held.first,
            coin: file.coin,
            own: &invoice,
            currency: &currency,
            amount: price,
            pay_to: &file.pay_to,
        };
        let sent = self.begin_exchange(&trade, rate, now)?;
        let exchange = Exchange {
            tx: self.rgb.exchange_transaction(&sent)?,
            send: sent.batch,
            currency: file.currency.clone(),
            pay_to: file.pay_to.clone(),
            until: file.until,
        };
        let payment = self.payment_file(label, &exchange)?;
        let invoice = Invoice { text: invoice, expires: u64::MAX };
        let purchase = Purchase { token, invoice, receive, exchange: Some(exchange) };
        self.change_name(label, |name| (name.purchase, name.end) = (Some(purchase), None))?;
        Ok(NamePayment { file: payment, end: held.end })
    }

    fn payment_file(&self, label: &str, exchange: &Exchange) -> Result<PaymentFile, WalletError> {
        let transfer = match Currency::parse(&exchange.currency) {
            Ok(Currency::Asset(contract)) => {
                Some(self.rgb.exchange_file(&asset_id(&contract), &exchange.tx.compute_txid())?)
            }
            _ => None,
        };
        Ok(PaymentFile {
            root: self.settings.root_id,
            name: label.into(),
            transaction: exchange.tx.clone(),
            transfer: transfer.map(|file| BASE64_STANDARD.encode(file)),
        })
    }

    /// Checks that a payment gives the asked price for the token, signs it last and sends it. The buyer pays the fee.
    pub fn sign_sale(&mut self, file: &PaymentFile, now: u64) -> Result<SentAsset, WalletError> {
        if file.root != self.settings.root_id {
            return Err(SaleFault::Root.into());
        }
        let (label, txid) = (file.name.as_str(), file.transaction.compute_txid());
        let ask = self.state.names.get(label).and_then(|name| name.ask.clone()).ok_or(SaleFault::NoPrice)?;
        if let Some(sold) = &ask.sold {
            let is_same = sold.tx.compute_txid() == txid;
            return if is_same { Ok(SentAsset { txid, fee: None }) } else { Err(WalletError::SaleRuns) };
        }
        let held = self.held(label, now)?;
        if held.output != ask.coin {
            return Err(SaleFault::Moved.into());
        }
        if held.tip >= u64::from(ask.until) {
            return Err(SaleFault::Late(ask.until).into());
        }
        self.before_moving(now)?;
        let transfer = file.transfer.as_deref().map(decode).transpose()?;
        let (tx, fee) = self.signed_sale(&ask, &file.transaction, transfer.as_deref(), now)?;
        let ask = Ask { sold: Some(Sold { tx, transfer: file.transfer.clone() }), ..ask };
        // the transaction counts as soon as somebody else has it, so the file comes first
        self.change_name(label, |name| name.ask = Some(ask.clone()))?;
        self.follow_sale(label, &held.asset_id, &ask)?;
        Ok(SentAsset { txid, fee: Some(fee) })
    }

    /// The transaction with every signature and its fee, if it takes only the token of this wallet and gives the price
    /// for it. The network judges the rest.
    fn signed_sale(
        &mut self,
        ask: &Ask,
        tx: &Transaction,
        transfer: Option<&[u8]>,
        now: u64,
    ) -> Result<(Transaction, u64), WalletError> {
        let source = self.source()?;
        let (_, spent) = at_one_tip(&*source, now, |tip| {
            let found = tx.input.iter().map(|input| source.unspent_output(&input.previous_output, tip));
            found.collect::<Result<Option<Vec<_>>, _>>()
        })?;
        let spent: Vec<TxOut> = spent.ok_or(SaleFault::Input)?.into_iter().map(|found| found.output).collect();
        let place = tx.input.iter().position(|input| input.previous_output == ask.coin).ok_or(SaleFault::NoToken)?;
        let others = spent.iter().enumerate().filter(|(n, _)| *n != place);
        let others: Vec<ScriptBuf> = others.map(|(_, output)| output.script_pubkey.clone()).collect();
        if self.rgb.owns_any(&others)? {
            return Err(SaleFault::OwnInput.into());
        }
        let currency = Currency::parse(&ask.currency).map_err(|_| SaleFault::Form)?;
        let (to, price) = match currency {
            Currency::Bitcoin => {
                let to: Address<NetworkUnchecked> = ask.pay_to.parse().map_err(|_| WalletError::Address)?;
                (to.assume_checked().script_pubkey(), ask.amount)
            }
            Currency::Asset(_) => (SaleInvoice::parse(&ask.pay_to)?.script.ok_or(SaleFault::Form)?, 0),
        };
        if !spent.get(place).is_some_and(|token| gives(tx, &to, token, price)) {
            return Err(SaleFault::Amount.into());
        }
        if let Currency::Asset(contract) = currency {
            self.check_units(&contract, ask.amount, tx, &to, transfer.ok_or(SaleFault::NoTransfer)?)?;
        }
        let whole = match self.rgb.sign_exchange(tx, &spent) {
            Err(WalletError::Psbt) => return Err(SaleFault::Signature.into()),
            whole => whole?,
        };
        let sum = |outputs: &[TxOut]| outputs.iter().map(|output| output.value.to_sat()).fold(0, u64::saturating_add);
        let fee = sum(&spent).saturating_sub(sum(&whole.output));
        Ok((whole, fee))
    }

    fn check_units(
        &self,
        contract: &[u8; 32],
        amount: u64,
        tx: &Transaction,
        to: &ScriptBuf,
        transfer: &[u8],
    ) -> Result<(), WalletError> {
        let check = TransferCheck {
            network: self.settings.network.try_into().map_err(|_| WalletError::Network)?,
            electrum: self.settings.electrum.clone(),
            chains: self.settings.chains.clone().into_iter().collect(),
            confirmations: self.depth_for_rgb(),
        };
        let kept = tempfile::NamedTempFile::new_in(&self.folder).map_err(|_| WalletError::TransferFile)?;
        std::fs::write(kept.path(), transfer).map_err(|_| WalletError::TransferFile)?;
        let found = check.read(kept.path(), contract, tx, to)?;
        if !found.young.is_empty() {
            return Err(SaleFault::Young.into());
        }
        if found.units == amount { Ok(()) } else { Err(SaleFault::Amount.into()) }
    }

    /// Sends a signed sale and takes its price. The same call again changes nothing. A payment that the network refuses
    /// leaves the name for sale. Gives the state of the transfer of the token.
    fn follow_sale(&mut self, label: &str, token: &str, ask: &Ask) -> Result<Option<TransferStatus>, WalletError> {
        let Some(sold) = &ask.sold else { return Ok(None) };
        let txid = sold.tx.compute_txid();
        let is_it = |moved: &Moving| !moved.incoming && moved.txid.as_deref() == Some(&*txid.to_string());
        if !self.rgb.moves_of(token)?.iter().any(is_it) {
            match self.broadcast(&sold.tx) {
                Err(why @ WalletError::Source(SourceError::Refused { .. })) => {
                    if self.rgb.height_of(txid)?.is_none() {
                        self.change_name(label, |name| name.ask = Some(Ask { sold: None, ..ask.clone() }))?;
                        return Err(why);
                    }
                }
                sent => sent?,
            }
        }
        let send = self.rgb.save_exchange(&sold.tx, token, self.depth_for_rgb())?;
        if let (Some(receive), Some(transfer)) = (ask.receive, &sold.transfer)
            && self.rgb.status(receive)? == Some(TransferStatus::WaitingCounterparty)
        {
            self.rgb.take_transfer(&decode(transfer)?, receive)?;
        }
        self.rgb.follow()?;
        Ok(self.rgb.status(send)?)
    }

    /// Follows a signed sale, and ends a price that nobody has paid in time.
    pub(crate) fn advance_ask(&mut self, label: &str, now: u64) -> Result<Vec<News>, WalletError> {
        let name = self.state.names.get(label).cloned().unwrap_or_default();
        let (Some(ask), Some(token)) = (name.ask, name.token) else { return Ok(vec![]) };
        let Some(sold) = &ask.sold else {
            if self.tip(now)?.height < u64::from(ask.until) {
                return Ok(vec![]);
            }
            self.change_name(label, |name| name.ask = None)?;
            self.forget_ask(Some(&ask))?;
            return Ok(vec![News::Ended(End::NoBuyer)]);
        };
        let txid = sold.tx.compute_txid();
        let status = self.follow_sale(label, &token, &ask)?;
        let price = ask.receive.map(|receive| self.rgb.status(receive)).transpose()?.flatten();
        match status {
            // `advance_sale` closes the name when the price is here too
            Some(TransferStatus::Settled) if ask.receive.is_none() || price == Some(TransferStatus::Settled) => {
                self.change_name(label, |name| name.ask = None)?;
                Ok(vec![])
            }
            Some(TransferStatus::Failed) => {
                self.change_name(label, |name| name.ask = None)?;
                self.forget_ask(Some(&ask))?;
                Ok(vec![News::Ended(End::Unsold(txid))])
            }
            _ => Ok(vec![News::Waits(Wait::Exchange(txid))]),
        }
    }

    /// Takes the token of a purchase in one transaction as soon as the seller has signed it. None: the purchase goes on
    /// like one with an invoice.
    pub(crate) fn advance_exchange(&mut self, label: &str, now: u64) -> Result<Option<Vec<News>>, WalletError> {
        let purchase = self.state.names.get(label).and_then(|name| name.purchase.clone());
        let Some(Purchase { token, invoice, receive, exchange: Some(exchange) }) = purchase else { return Ok(None) };
        let (mut tx, txid) = (exchange.tx.clone(), exchange.tx.compute_txid());
        if !is_whole(&tx) {
            let found = self.source()?.transaction(&txid)?.filter(is_whole);
            let Some(whole) = found else { return self.wait_for_seller(label, &tx, &exchange, now).map(Some) };
            self.change_name(label, |name| {
                if let Some(exchange) = name.purchase.as_mut().and_then(|purchase| purchase.exchange.as_mut()) {
                    exchange.tx = whole.clone();
                }
            })?;
            tx = whole;
        }
        let mut invoices = vec![invoice.text.as_str()];
        if exchange.currency != Currency::Bitcoin.to_string() {
            invoices.push(&exchange.pay_to);
        }
        self.rgb.complete_exchange(&tx, &token, &invoices, receive)?;
        self.rgb.follow()?;
        Ok(match self.rgb.status(receive)? {
            Some(TransferStatus::Settled | TransferStatus::Failed) | None => None,
            Some(_) => Some(vec![News::Waits(Wait::Exchange(txid))]),
        })
    }

    /// What the wallet says about a payment without the signature of the seller. Behind the last block its coins are free
    /// again, but the seller can still sign it.
    fn wait_for_seller(
        &mut self,
        label: &str,
        tx: &Transaction,
        exchange: &Exchange,
        now: u64,
    ) -> Result<Vec<News>, WalletError> {
        let txid = tx.compute_txid();
        if self.is_outspent(tx, now)? {
            self.rgb.end_unsent(exchange.send)?;
            return self.end_purchase(label, End::Unsigned(txid));
        }
        if self.tip(now)?.height < u64::from(exchange.until) {
            return Ok(vec![News::Waits(Wait::Seller { until: exchange.until })]);
        }
        self.rgb.end_unsent(exchange.send)?;
        Ok(vec![News::Waits(Wait::Unsigned(txid))])
    }
}
