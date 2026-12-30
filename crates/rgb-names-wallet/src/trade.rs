//! The sale of a name between two holders: the buyer makes an invoice for exactly the token of the name, and the seller sends the token.
use bitcoin::{Transaction, Txid};
use rgb_lib::wallet::Invoice as RgbInvoice;
use rgb_lib::{Assignment, ReceiveAmountPolicy, TransferStatus};
use rgb_names_chain::{SourceError, Tip, at_one_tip};
use rgb_names_verify::check;
use rgb_names_verify::logs::Says;

use crate::assets::{INVOICE_MARGIN, LEAST_TIME, Payment, SentAsset};
use crate::error::WalletError;
use crate::payments::fate_of;
use crate::report::{Deed, End, News, Wait};
use crate::rgb::{Moving, ReceiveOrder, SPARE_VALUE, Target};
use crate::store::{Fate, Invoice, Place, Purchase, Record};
use crate::wallet::Wallet;

/// What the chain says about a transaction that it does not have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Chance {
    /// It can confirm.
    Open,
    /// A confirmed transaction has spent an input of it. Another chain can still bring it.
    Outspent,
    /// The same up to the confirmation depth, so it never counts.
    Dead,
}

/// An invoice for the token of a name, with what the log says about the name now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenInvoice {
    pub token: String,
    pub invoice: Invoice,
    pub end: u32,
    /// The entry of the seller is final.
    pub is_final: bool,
}

/// What the buyer of a name wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurchaseRequest {
    /// The token goes to a free coloured output that the wallet has, and the invoice hides this output.
    pub hidden: bool,
    /// How long the invoice is valid, in seconds.
    pub valid: u64,
    /// In sat/vB, for a free coloured output if the wallet has to create one.
    pub fee_rate: Option<u64>,
}

impl Wallet {
    /// Gives an invoice for the token of a name that another wallet holds now. [`Wallet::advance`] takes the token and
    /// checks the name again. A second call reads the log again and gives the same invoice while it is valid. It gives
    /// none if the name has another token since then.
    pub fn token_invoice(
        &mut self,
        label: &str,
        request: &PurchaseRequest,
        now: u64,
    ) -> Result<TokenInvoice, WalletError> {
        Self::check_fee_rate(request.fee_rate)?;
        let proxy = self.settings.rgb_proxy.clone().ok_or(WalletError::NoProxy)?;
        self.check()?;
        let is_final = self.fresh_names(now)?.names.is_final(label.as_bytes());
        let (held, token) = self.holder(label, now)?;
        if self.token_output(&token)?.is_some() {
            return Err(WalletError::Known);
        }
        let name = self.state.names.get(label).cloned().unwrap_or_default();
        if name.purchase.as_ref().is_some_and(|purchase| purchase.exchange.is_some()) {
            return Err(WalletError::PurchaseRuns);
        }
        if let Some(purchase) = name.purchase {
            // nobody can pay the invoice of a failed receive any more
            let open = self.payment(&purchase)?.filter(|payment| payment.status != TransferStatus::Failed);
            let is_paid = open.as_ref().is_some_and(|payment| payment.txid.is_some());
            let is_open = open.is_some() && now < purchase.invoice.expires;
            if purchase.token != token && (is_paid || is_open) {
                // a paid purchase ends when its token arrives
                if !is_paid {
                    self.end_purchase(label, End::OldInvoice(token.clone()))?;
                }
                return Err(WalletError::NewToken(token));
            }
            if is_paid {
                return Err(WalletError::PurchaseRuns);
            }
            if is_open {
                return Ok(TokenInvoice { token, invoice: purchase.invoice, end: held.end, is_final });
            }
        }
        if request.valid < INVOICE_MARGIN + LEAST_TIME {
            return Err(WalletError::InvoiceTime);
        }
        // rgb-lib imports a contract only once, so after this call the token of an own sale could never follow
        if self.rgb.free_outputs(false)?.contains(&held.first.first_coin) {
            return Err(WalletError::OwnToken);
        }

        let target = if request.hidden { Target::Hidden } else { Target::New };
        // only a hidden output can hold another asset already
        if request.hidden {
            self.before_moving(now)?;
        } else {
            self.check()?;
        }
        if self.rgb.check_asset(&token).is_err() {
            let (file, _) = self.write_contract(label, &held.first)?;
            self.rgb.import_contract(&file)?;
        }
        let expires = now.saturating_add(request.valid);
        let order = ReceiveOrder {
            asset_id: Some(token.clone()),
            assignment: Assignment::NonFungible,
            policy: ReceiveAmountPolicy::Whatever,
            expiry: expires,
            proxy,
        };
        let received = self.rgb.receive(order, target);
        let (text, receive) = self.with_free_output(received, request.fee_rate, SPARE_VALUE)?;
        let invoice = Invoice { text, expires };
        let purchase = Purchase { token: token.clone(), invoice: invoice.clone(), receive, exchange: None };
        self.change_name(label, |name| (name.purchase, name.end) = (Some(purchase), None))?;
        Ok(TokenInvoice { token, invoice, end: held.end, is_final })
    }

    /// Sends the token of an own name to an invoice that names exactly this token. The transaction follows when the
    /// buyer has accepted it. An open renewal goes on and pays for the buyer.
    pub fn sell(
        &mut self,
        label: &str,
        invoice: &str,
        fee_rate: Option<u64>,
        now: u64,
    ) -> Result<SentAsset, WalletError> {
        Self::check_fee_rate(fee_rate)?;
        let invoice = RgbInvoice::new(invoice.to_owned())?.invoice_data();
        let held = self.own(label, now)?;
        match &invoice.asset_id {
            None => return Err(WalletError::NoAsset),
            Some(asset_id) if *asset_id != held.asset_id => return Err(WalletError::OtherAsset(asset_id.clone())),
            Some(_) => (),
        }
        // the last check of a purchase needs the token
        if self.state.names.get(label).is_some_and(|name| name.purchase.is_some()) {
            return Err(WalletError::PurchaseRuns);
        }
        let transfers = self.rgb.moves_of(&held.asset_id)?;
        if transfers.iter().any(|transfer| !transfer.incoming && transfer.is_open()) {
            return Err(WalletError::SaleRuns);
        }
        let payment = Payment { asset_id: held.asset_id, assignment: Assignment::NonFungible, invoice, fee_rate };
        self.transfer(payment, now)
    }

    /// Checks a bought name again when its token has arrived, and closes the purchase.
    pub(crate) fn advance_purchase(&mut self, label: &str, now: u64) -> Result<Vec<News>, WalletError> {
        if let Some(news) = self.advance_exchange(label, now)? {
            return Ok(news);
        }
        let Some(purchase) = self.state.names.get(label).and_then(|name| name.purchase.clone()) else {
            return Ok(vec![]);
        };
        let payment = self.payment(&purchase)?;
        let Purchase { token, invoice, .. } = purchase;
        // the token can also arrive on an older invoice
        let arrived = self.token_output(&token)?.is_some();
        // only a receive with an accepted transaction has its ID
        let accepted = payment.as_ref().and_then(|payment| payment.txid.clone());
        let ended = payment.as_ref().is_some_and(|payment| !payment.is_open());
        if let (Some(payment), Some(txid)) = (payment.as_ref().filter(|_| ended && !arrived), &accepted)
            && let Some(tx) = payment.received_transaction()
            && self.chance_of(&tx, now)? == Chance::Dead
        {
            self.end_dead(&tx.compute_txid())?;
            return self.end_purchase(label, End::Outspent(txid.clone()));
        }
        match payment.as_ref().map(|payment| payment.status) {
            _ if arrived => (),
            Some(TransferStatus::Settled) => (),
            Some(TransferStatus::Failed) | None => {
                if let Some(txid) = accepted {
                    return Ok(vec![News::Waits(Wait::LateToken(txid))]);
                }
                let found = payment.as_ref().and_then(Moving::received_contract);
                let end = match found.filter(|found| *found != token) {
                    None if now >= invoice.expires => End::NoToken,
                    found => End::Refused { found, expected: token },
                };
                return self.end_purchase(label, end);
            }
            // the report of the transfers says what it waits for
            Some(_) => return Ok(vec![]),
        }
        let held = match self.held(label, now) {
            Ok(held) => held,
            Err(WalletError::NotHeld(Says::Free)) => {
                return self.end_purchase(label, End::BoughtLate(Says::Free));
            }
            // a renewal can still save a name in its grace period
            Err(WalletError::NotHeld(says)) => return Ok(vec![News::Waits(Wait::Log(says))]),
            Err(WalletError::OtherHolder(other)) if other != token => {
                return self.end_purchase(label, End::NewToken(other));
            }
            Err(WalletError::OtherHolder(_)) => return Ok(vec![News::Waits(Wait::TokenOutput)]),
            Err(e) => return Err(e),
        };
        if held.check_depth().is_err() {
            return Ok(vec![News::Waits(Wait::Depth { at: held.deep_at })]);
        }
        // nameservers and payers accept the holder only with this proof
        if let Err(refusal) = self.check_token(&held, now)? {
            if refusal.is_unknown() || refusal.check != check::TOKEN {
                return Ok(vec![News::Waits(Wait::NoLog(refusal.to_string()))]);
            }
            let end = End::NoProof(refusal.to_string());
            let text = Some(end.to_string());
            self.change_name(label, |name| (name.purchase, name.token, name.end) = (None, Some(token), text))?;
            return Ok(vec![News::Ended(end)]);
        }
        let (asset_id, end) = (held.asset_id, held.end);
        self.change_name(label, |name| (name.purchase, name.token, name.end) = (None, Some(token), None))?;
        Ok(vec![News::Did(Deed::Bought { asset_id, end })])
    }

    /// The receive of the invoice of a purchase.
    fn payment(&self, purchase: &Purchase) -> Result<Option<Moving>, WalletError> {
        let transfers = self.rgb.moves_of(&purchase.token)?;
        Ok(transfers.into_iter().find(|transfer| transfer.batch == purchase.receive))
    }

    /// Looks if a confirmed transaction spends an input of this one, which another party can have too. The count of its
    /// blocks starts again if the first one has left the chain.
    pub(crate) fn chance_of(&mut self, tx: &Transaction, now: u64) -> Result<Chance, WalletError> {
        let txid = tx.compute_txid();
        let before = self.state.outspent.get(&txid).copied();
        let (tip, since) = self.outspent_since(tx, before, now)?;
        if since != before {
            self.change(|state| {
                state.outspent.remove(&txid);
                state.outspent.extend(since.map(|since| (txid, since)));
            })?;
        }
        Ok(match since {
            None => Chance::Open,
            Some((height, _)) if tip.height >= self.depth(height) => Chance::Dead,
            Some(_) => Chance::Outspent,
        })
    }

    /// The wallet has everything again that it gave in a transaction, because this one can never count any more.
    pub(crate) fn end_dead(&mut self, txid: &Txid) -> Result<(), WalletError> {
        self.rgb.end_exchange(txid)?;
        self.change(|state| _ = state.outspent.remove(txid))
    }

    /// The newest block, and the first one at which the wallet saw that a confirmed transaction spends an input of this
    /// one. `before` is the answer of the last call.
    fn outspent_since(
        &mut self,
        tx: &Transaction,
        before: Option<Place>,
        now: u64,
    ) -> Result<(Tip, Option<Place>), WalletError> {
        let (source, rgb, txid) = (self.source()?, &self.rgb, tx.compute_txid());
        at_one_tip(&*source, now, |tip| {
            let is_there = |(height, hash): &Place| {
                let header = if *height > tip.height { None } else { source.header(*height, tip)? };
                Ok::<_, SourceError>(header.is_some_and(|header| header.block_hash() == *hash))
            };
            if source.height(&txid, tip)?.is_some() {
                return Ok(None);
            }
            // the first input can be the log coin, and a server gives the whole history of its address
            for input in tx.input.iter().rev() {
                if fate_of(&*source, rgb, |by| by == txid, &input.previous_output, tip)? == Fate::Spent {
                    let kept = before.map(|place| is_there(&place)).transpose()? == Some(true);
                    return Ok(before.filter(|_| kept).or(Some((tip.height, tip.hash))));
                }
            }
            Ok::<_, WalletError>(None)
        })
    }

    pub(crate) fn end_purchase(&mut self, label: &str, end: End) -> Result<Vec<News>, WalletError> {
        self.change_name(label, |name| (name.purchase, name.end) = (None, Some(end.to_string())))?;
        Ok(vec![News::Ended(end)])
    }

    /// Closes the name in this wallet when its token has left. The wallet signs no more records for it.
    pub(crate) fn advance_sale(&mut self, label: &str) -> Result<Vec<News>, WalletError> {
        let name = self.state.names.get(label).cloned().unwrap_or_default();
        let Some(token) = name.token.filter(|_| !name.ask.is_some_and(|ask| ask.sold.is_some())) else {
            return Ok(vec![]);
        };
        // a sale that failed can be later than the one that confirmed
        let mut last = self.rgb.moves_of(&token)?.into_iter();
        let last = last.rfind(|transfer| transfer.status != TransferStatus::Failed);
        let Some(last) = last.filter(|last| !last.incoming && last.status == TransferStatus::Settled) else {
            return Ok(vec![]);
        };
        // a transfer can go to an own invoice
        if self.token_output(&token)?.is_some() {
            return Ok(vec![]);
        }
        let deed = Deed::Sold { txid: last.txid.unwrap_or_default() };
        self.change(|state| {
            let name = state.names.entry(label.to_owned()).or_default();
            (name.token, name.ask, name.end) = (None, None, Some(deed.to_string()));
            if let Some(record) = state.records.remove(label) {
                // a payer can still have the invoice
                let invoices = record.invoices;
                state.records.insert(label.to_owned(), Record { invoices, ..Record::default() });
            }
        })?;
        Ok(vec![News::Did(deed)])
    }
}
