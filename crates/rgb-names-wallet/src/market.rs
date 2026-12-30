//! The sale of a name for a price between two holders. The seller writes what the name costs into a file. The buyer
//! checks the name, builds the transaction that moves the token and the price, and signs its own inputs. The seller
//! signs last, so either both sides get what the file says or nobody gets anything.
use bitcoin::address::NetworkUnchecked;
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::serde::{Hex, With};
use bitcoin::{Address, OutPoint, ScriptBuf, Transaction, TxOut};
use rgb_lib::TransferStatus;
use rgb_names::offer::Currency;
use rgb_names_chain::at_one_tip;
use rgb_names_verify::{Proof, readable};
use serde::{Deserialize, Serialize};

use crate::assets::SentAsset;
use crate::error::WalletError;
use crate::exchange::{Trade, is_whole};
use crate::offer::MAX_WAIT;
use crate::report::{End, News, Wait};
use crate::rgb::Moving;
use crate::rgb::check::{SaleInvoice, TransferCheck, asset_id};
use crate::rgb::sale::Received;
use crate::store::{Ask, Exchange, Invoice, Name, Purchase, Sold, hex_id};
use crate::trade::Chance;
use crate::transactions::gives;
use crate::wallet::Wallet;

/// Why a sale of a name between two wallets cannot go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SaleFault {
    #[error("the file is for a name of another registrar")]
    Root,
    #[error("the currency or the amount in the file has a wrong form")]
    Form,
    #[error("the price is in another currency: {0}")]
    Currency(Currency),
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
    #[error("the payment lacks a good signature of the buyer")]
    Signature,
    #[error("another transfer has used the invoice for the price, so nobody can pay it any more: ask the price again")]
    UsedInvoice,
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
    pub currency: Currency,
    /// In satoshis or in the smallest unit of the asset.
    pub at_most: u64,
    /// In sat/vB.
    pub fee_rate: Option<u64>,
}

/// A payment for a name that only the seller can send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamePayment {
    pub file: PaymentFile,
    /// The last height of the term.
    pub end: u32,
    /// The wallet waits for the seller below this height.
    pub until: u32,
}

fn decode(text: &str) -> Result<Vec<u8>, SaleFault> {
    BASE64_STANDARD.decode(text).map_err(|_| SaleFault::TransferForm)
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
        if currency != request.currency {
            return Err(SaleFault::Currency(currency).into());
        }
        if price > request.at_most {
            return Err(SaleFault::TooHigh { price, most: request.at_most }.into());
        }
        self.check()?;
        let (held, token) = self.holder(label, now)?;
        let sale = SaleFile { history: None, ..file.clone() };
        let tip = u32::try_from(self.tip(now)?.height).unwrap_or(u32::MAX);
        if let Some(purchase) = self.state.names.get(label).and_then(|name| name.purchase.clone()) {
            // the wallet takes a payment back that is not signed in time
            let same = |exchange: &Exchange| exchange.sale == sale && tip < exchange.until;
            let exchange = purchase.exchange.filter(same).ok_or(WalletError::PurchaseRuns)?;
            let payment = self.payment_file(label, &exchange)?;
            return Ok(NamePayment { file: payment, end: held.end, until: exchange.until });
        }
        if self.token_output(&token)?.is_some() {
            return Err(WalletError::Known);
        }
        if !self.fresh_names(now)?.names.is_final(label.as_bytes()) {
            return Err(SaleFault::NotFinal.into());
        }
        if tip >= file.until {
            return Err(SaleFault::Late(file.until).into());
        }
        // the seller decides when to sign, so half of the rest of the term has to be left then
        let half = tip.saturating_add(held.end.saturating_sub(tip) / 2);
        let until = file.until.min(tip.saturating_add(MAX_WAIT)).min(half);
        let consignment = file.history.as_deref().map(decode).transpose()?;
        let proof = Proof { root: self.settings.root_id, name: label.into(), consignment, texts: vec![] };
        let source = self.source()?;
        if readable::holder(&*source, &self.logs(), &proof, now)?.output.outpoint != file.coin {
            return Err(SaleFault::Moved.into());
        }
        self.free_unknown_exchanges()?;
        let rate = self.fee_rate(request.fee_rate)?.ok_or(WalletError::NoFeeRate)?;
        self.check_exchange(&currency, price, rate)?;
        self.before_moving(now)?;
        self.know_token(label, &held.first)?;
        if let Some(history) = &proof.consignment {
            self.rgb.learn_history(history, file.coin)?;
        }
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
        let exchange = Exchange { tx: self.rgb.exchange_transaction(&sent)?, send: sent.batch, sale, until };
        let payment = self.payment_file(label, &exchange)?;
        let invoice = Invoice { text: invoice, expires: u64::MAX };
        let purchase = Purchase { token, invoice, receive, exchange: Some(exchange) };
        self.change_name(label, |name| (name.purchase, name.end) = (Some(purchase), None))?;
        Ok(NamePayment { file: payment, end: held.end, until })
    }

    /// The next step takes back the payment for a name whose seller has not signed it. False: there is none.
    pub(crate) fn end_exchange(&mut self, label: &str) -> Result<bool, WalletError> {
        let mut name = self.state.names.get(label).cloned().unwrap_or_default();
        let exchange = name.purchase.as_mut().and_then(|purchase| purchase.exchange.as_mut());
        let Some(exchange) = exchange.filter(|exchange| !is_whole(&exchange.tx)) else { return Ok(false) };
        exchange.until = 0;
        self.change_name(label, |old| *old = name).map(|()| true)
    }

    fn payment_file(&self, label: &str, exchange: &Exchange) -> Result<PaymentFile, WalletError> {
        let transfer = match Currency::parse(&exchange.sale.currency) {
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
        let Name { ask, token, .. } = self.state.names.get(label).cloned().unwrap_or_default();
        let ask = ask.ok_or(SaleFault::NoPrice)?;
        if let Some(sold) = &ask.sold {
            let token = token.filter(|_| sold.tx.compute_txid() == txid).ok_or(WalletError::SaleRuns)?;
            self.follow_sale(label, &token, &ask, now)?;
            return Ok(SentAsset { txid, fee: None });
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
        self.follow_sale(label, &held.asset_id, &ask, now)?;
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

    /// Takes the price of a signed sale, sends the sale and gives the state of the transfer of the token. The same call
    /// again changes nothing. The name stays here if the price does not arrive or the network refuses the payment.
    fn follow_sale(
        &mut self,
        label: &str,
        token: &str,
        ask: &Ask,
        now: u64,
    ) -> Result<Option<TransferStatus>, WalletError> {
        let Some(sold) = &ask.sold else { return Ok(None) };
        let txid = sold.tx.compute_txid();
        let is_it = |moved: &Moving| {
            let is_open = !moved.incoming && moved.status != TransferStatus::Failed;
            is_open && moved.txid.as_deref() == Some(&*txid.to_string())
        };
        if !self.rgb.moves_of(token)?.iter().any(is_it) {
            // nobody else has the signature of this wallet yet
            if self.tip(now)?.height >= u64::from(ask.until) {
                self.end_ask(label, ask)?;
                return Err(SaleFault::Late(ask.until).into());
            }
            if !self.take_price(ask, sold)? {
                self.end_ask(label, ask)?;
                return Err(SaleFault::UsedInvoice.into());
            }
            // rgb-lib does not open a wallet again if the network has a transaction with a coin of it that it does not know
            self.rgb.save_exchange(&sold.tx, token, self.depth_for_rgb())?;
            if let Err(why) = self.send_exchange(&sold.tx, now)? {
                self.rgb.end_exchange(&txid)?;
                if ask.receive.is_some() {
                    // the invoice belongs to this payment now
                    self.end_ask(label, ask)?;
                } else {
                    self.change_name(label, |name| name.ask = Some(Ask { sold: None, ..ask.clone() }))?;
                }
                return Err(why);
            }
        }
        let send = self.rgb.save_exchange(&sold.tx, token, self.depth_for_rgb())?;
        self.rgb.follow()?;
        Ok(self.rgb.status(send)?)
    }

    /// The wallet takes the transfer file with the units of a sale. False: its invoice has got another transfer.
    fn take_price(&mut self, ask: &Ask, sold: &Sold) -> Result<bool, WalletError> {
        let (Some(receive), Some(transfer)) = (ask.receive, &sold.transfer) else { return Ok(true) };
        if self.rgb.status(receive)? == Some(TransferStatus::WaitingCounterparty) {
            self.rgb.take_transfer(&decode(transfer)?, receive)?;
        }
        let txid = Some(sold.tx.compute_txid());
        let is_it = |found: Received| found.is_taken() && found.txid == txid && found.units == ask.amount;
        Ok(self.rgb.receive_of(receive)?.is_some_and(is_it))
    }

    fn end_ask(&mut self, label: &str, ask: &Ask) -> Result<(), WalletError> {
        self.change_name(label, |name| name.ask = None)?;
        self.forget_ask(Some(ask))
    }

    /// Follows a signed sale, and ends a price that nobody has paid in time.
    pub(crate) fn advance_ask(&mut self, label: &str, now: u64) -> Result<Vec<News>, WalletError> {
        let name = self.state.names.get(label).cloned().unwrap_or_default();
        let (Some(ask), Some(token)) = (name.ask, name.token) else { return Ok(vec![]) };
        let Some(sold) = &ask.sold else {
            if self.tip(now)?.height < u64::from(ask.until) {
                return Ok(vec![]);
            }
            self.end_ask(label, &ask)?;
            return Ok(vec![News::Ended(End::NoBuyer)]);
        };
        let txid = sold.tx.compute_txid();
        let status = self.follow_sale(label, &token, &ask, now)?;
        let price = ask.receive.map(|receive| self.rgb.status(receive)).transpose()?.flatten();
        match status {
            // `advance_sale` closes the name when the price is here too
            Some(TransferStatus::Settled) if ask.receive.is_none() || price == Some(TransferStatus::Settled) => {
                self.change_name(label, |name| name.ask = None)?;
                Ok(vec![])
            }
            // until then the sale can still count, and the wallet needs the units that it brings
            Some(TransferStatus::WaitingConfirmations) if self.chance_of(&sold.tx, now)? == Chance::Dead => {
                self.end_dead(&txid)?;
                self.end_ask(label, &ask)?;
                Ok(vec![News::Ended(End::Unsold(txid))])
            }
            _ => Ok(vec![News::Waits(Wait::Exchange(txid))]),
        }
    }

    /// Takes the token of a purchase in one transaction as soon as the seller has signed it. None: the purchase goes on
    /// like one with an invoice.
    pub(crate) fn advance_exchange(&mut self, label: &str, now: u64) -> Result<Option<Vec<News>>, WalletError> {
        let purchase = self.state.names.get(label).and_then(|name| name.purchase.clone());
        let Some(Purchase { token, invoice, receive, exchange: Some(mut exchange) }) = purchase else {
            return Ok(None);
        };
        let txid = exchange.tx.compute_txid();
        match self.chance_of(&exchange.tx, now)? {
            Chance::Open => {}
            Chance::Outspent => return Ok(Some(vec![News::Waits(Wait::Outspent(txid))])),
            Chance::Dead => {
                self.end_dead(&txid)?;
                return self.end_purchase(label, End::Unsigned(txid)).map(Some);
            }
        }
        if !is_whole(&exchange.tx) {
            let Some(whole) = self.whole_exchange(&txid, now)? else {
                return self.wait_for_seller(&exchange, now).map(|news| Some(vec![news]));
            };
            exchange.tx = whole;
            self.change_name(label, |name| {
                name.purchase.iter_mut().for_each(|purchase| purchase.exchange = Some(exchange.clone()));
            })?;
        }
        let mut invoices = vec![invoice.text.as_str()];
        if exchange.sale.currency != Currency::Bitcoin.to_string() {
            invoices.push(&exchange.sale.pay_to);
        }
        self.rgb.complete_exchange(&exchange.tx, &token, &invoices, receive)?;
        self.rgb.follow()?;
        Ok(match self.rgb.status(receive)? {
            Some(TransferStatus::Settled | TransferStatus::Failed) | None => None,
            Some(_) => Some(vec![News::Waits(Wait::Exchange(txid))]),
        })
    }

    /// Takes a payment back that the seller has not signed in time.
    fn wait_for_seller(&mut self, exchange: &Exchange, now: u64) -> Result<News, WalletError> {
        if self.tip(now)?.height < u64::from(exchange.until) {
            return Ok(News::Waits(Wait::Seller { until: exchange.until }));
        }
        self.rgb.end_unsent(exchange.send)?;
        self.check_server()?;
        self.end_unsigned(&exchange.tx, now)?;
        Ok(News::Waits(Wait::Unsigned(exchange.tx.compute_txid())))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{Amount, Sequence, TxIn, Witness, absolute, transaction};
    use rgb_names::token::sold_token_id;
    use rgb_names_check::holds;
    use rgb_names_testkit::{NETWORK, Registrar, first_coin};

    use super::*;
    use crate::buy::tests::{ADDRESS, Case, NOW, START, sold};

    /// Another address.
    const OTHER: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
    const PRICE: u64 = 900_000;

    fn file(registrar: &Registrar) -> SaleFile {
        SaleFile {
            root: registrar.root().to_byte_array(),
            name: "alice".into(),
            coin: first_coin(1).first_coin,
            currency: "bitcoin".into(),
            amount: PRICE.to_string(),
            pay_to: ADDRESS.into(),
            until: START + 20,
            history: None,
        }
    }

    /// The purchase of the file with a payment that lacks the signature of the seller.
    fn purchase(registrar: &Registrar) -> Purchase {
        let input = |previous_output, witness| TxIn {
            previous_output,
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness,
            ..Default::default()
        };
        let own = Witness::from_slice(&[[7; 64]]);
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![input(first_coin(1).first_coin, Witness::new()), input(first_coin(9).first_coin, own)],
            output: vec![TxOut { value: Amount::from_sat(PRICE), script_pubkey: ScriptBuf::new() }],
        };
        let root = registrar.root().to_byte_array();
        let token = asset_id(&sold_token_id(&root, NETWORK, "alice", &first_coin(1)).unwrap());
        let exchange = Exchange { tx, send: 1, sale: file(registrar), until: START + 10 };
        let invoice = Invoice { text: "own".into(), expires: u64::MAX };
        Purchase { token, invoice, receive: 1, exchange: Some(exchange) }
    }

    #[test]
    fn only_the_same_file_gives_the_same_payment() {
        let registrar = sold(START + 60);
        let mut case = Case::new(&registrar);
        let (good, open) = (file(&registrar), purchase(&registrar));
        case.wallet.change_name("alice", |name| name.purchase = Some(open.clone())).unwrap();
        let request = BuyRequest { currency: Currency::Bitcoin, at_most: PRICE, fee_rate: Some(5) };
        let mut buy = |file: &SaleFile| case.wallet.buy_name(file, &request, NOW).map(|paid| paid.file.transaction);
        // the history of a token has more than one form
        let again = [good.clone(), SaleFile { history: Some("AAAA".into()), ..good.clone() }].map(|file| buy(&file));
        let is_same = again.iter().all(|paid| paid.as_ref() == Ok(&open.exchange.as_ref().unwrap().tx));
        let others = [
            SaleFile { amount: "500000".into(), ..good.clone() },
            SaleFile { pay_to: OTHER.into(), ..good.clone() },
            SaleFile { until: START + 21, ..good.clone() },
        ];
        let others = others.map(|file| buy(&file));
        let is_other = others.iter().all(|paid| *paid == Err(WalletError::PurchaseRuns));
        let fact = format!("the same payment {is_same}; {others:?}");
        holds("REQ-136", "changed-file-not-paid", is_same && is_other, fact);

        let units = SaleFile { currency: Currency::Asset([7; 32]).to_string(), ..good.clone() };
        let found = buy(&units);
        let is_refused = found == Err(SaleFault::Currency(Currency::Asset([7; 32])).into());
        holds("REQ-136", "other-currency-refused", is_refused, format!("{found:?}"));

        case.source.chain.lock().unwrap().mine_to(START + 10);
        let late = case.wallet.buy_name(&good, &request, NOW);
        let is_late = matches!(late, Err(WalletError::PurchaseRuns));
        holds("REQ-136", "late-payment-not-given-again", is_late, format!("{late:?}"));
    }

    #[test]
    fn a_purchase_can_be_given_up_until_the_seller_signs() {
        let registrar = sold(START + 60);
        let mut case = Case::new(&registrar);
        let open = purchase(&registrar);
        let mut signed = open.clone();
        signed.exchange.as_mut().unwrap().tx.input[0].witness = Witness::from_slice(&[[8; 64]]);
        let mut give_up = |purchase: Purchase| {
            case.wallet.change_name("alice", |name| name.purchase = Some(purchase)).unwrap();
            let found = case.wallet.give_up("alice", NOW);
            (found, case.wallet.state.names["alice"].purchase.clone().unwrap().exchange.unwrap().until)
        };
        let found = [give_up(open), give_up(signed)];
        let is_good = found == [(Ok(false), 0), (Err(WalletError::NoOrder), START + 10)];
        holds("REQ-136", "purchase-given-up", is_good, format!("{found:?}"));
    }
}
