//! The sale of a name between two holders: the buyer makes an invoice for exactly the token of the name, and the seller sends the token.
use bitcoin::Transaction;
use rgb_lib::wallet::Invoice as RgbInvoice;
use rgb_lib::{Assignment, ReceiveAmountPolicy, TransferStatus};
use rgb_names_chain::{OutputState, at_one_tip};
use rgb_names_verify::check;
use rgb_names_verify::logs::Says;

use crate::assets::{INVOICE_MARGIN, LEAST_TIME, Payment, SentAsset};
use crate::error::WalletError;
use crate::report::{Deed, End, News, Wait};
use crate::rgb::{Moving, ReceiveOrder, SPARE_VALUE, Target};
use crate::store::{Invoice, Purchase, Record};
use crate::wallet::Wallet;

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
            && self.is_outspent(&tx, now)?
        {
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

    /// True if the transaction can never confirm, because a confirmed one spends one of its inputs.
    pub(crate) fn is_outspent(&mut self, tx: &Transaction, now: u64) -> Result<bool, WalletError> {
        let source = self.source()?;
        let (_, outspent) = at_one_tip(&*source, now, |tip| {
            if source.height(&tx.compute_txid(), tip)?.is_some() {
                return Ok(false);
            }
            for input in &tx.input {
                if matches!(source.output(&input.previous_output, tip)?, OutputState::Spent(_)) {
                    return Ok(true);
                }
            }
            Ok::<_, WalletError>(false)
        })?;
        Ok(outspent)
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
