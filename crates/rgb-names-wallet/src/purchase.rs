//! The sale of a name: the buyer makes an invoice for exactly the token of the name, and the seller sends the token.
use rgb_lib::wallet::Invoice as RgbInvoice;
use rgb_lib::{Assignment, ConsignmentExt, ReceiveAmountPolicy, TransferStatus};
use rgb_names::replay::{Holder, NameState};
use rgb_names::token::name_token;
use rgb_names_chain::{OutputState, at_one_tip};
use rgb_names_verify::{check, read_name};

use crate::assets::{INVOICE_MARGIN, LEAST_TIME, Payment, SentAsset};
use crate::error::WalletError;
use crate::holding::holder;
use crate::report::{Deed, End, News, Wait};
use crate::rgb::{Moving, ReceiveOrder, SPARE_VALUE, Target};
use crate::store::{Invoice, Purchase, Record, Token};
use crate::wallet::Wallet;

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
    /// checks the name again. A second call gives the same invoice while it is valid.
    pub fn buy(&mut self, label: &str, request: &PurchaseRequest, now: u64) -> Result<Purchase, WalletError> {
        self.root.check_label(label)?;
        Self::check_fee_rate(request.fee_rate)?;
        let proxy = self.settings.rgb_proxy.clone().ok_or(WalletError::NoProxy)?;
        let name = self.state.names.get(label).cloned().unwrap_or_default();
        if name.wanted || name.attempt.is_some() {
            return Err(WalletError::Known);
        }
        self.check()?;
        let source = self.source()?;
        let reading = read_name(&*source, &self.root, label, now)?;
        let Holder { owner: claim, expiry, .. } = holder(&reading)?;
        let contract = name_token(&self.root, label, claim.outpoint)?.contract_id();
        let token = Token { holder: claim.outpoint, asset_id: contract.to_string() };
        if self.token_output(&token.asset_id)?.is_some() {
            return Err(WalletError::Known);
        }
        if let Some(purchase) = name.purchase.filter(|purchase| purchase.token == token) {
            // nobody can pay the invoice of a failed receive any more
            let open = self.payment(&purchase)?.filter(|payment| payment.status != TransferStatus::Failed);
            if open.as_ref().is_some_and(|payment| payment.txid.is_some()) {
                return Err(WalletError::PurchaseRuns);
            }
            if open.is_some() && now < purchase.invoice.expires {
                return Ok(purchase);
            }
        }
        if request.valid < INVOICE_MARGIN + LEAST_TIME {
            return Err(WalletError::InvoiceTime);
        }
        // rgb-lib imports a contract only once, so after this call the token of an own claim could never follow
        let output = at_one_tip(&*source, now, |tip| source.output(&claim.outpoint, tip))?.1;
        if !matches!(output, OutputState::Spent(_)) && self.rgb.script_index(&claim.script)?.is_some() {
            return Err(WalletError::OwnClaim);
        }

        let target = if request.hidden { Target::Hidden } else { Target::New };
        // only a hidden output can hold another asset already
        if request.hidden {
            self.before_moving(now)?;
        } else {
            self.before_building()?;
        }
        if !self.rgb.knows(contract)? {
            let file = self.write_contract(label, claim.outpoint)?;
            self.rgb.import_contract(&file)?;
        }
        let expires = now.saturating_add(request.valid);
        let order = ReceiveOrder {
            asset_id: Some(token.asset_id.clone()),
            assignment: Assignment::NonFungible,
            policy: ReceiveAmountPolicy::Whatever,
            expiry: expires,
            proxy,
        };
        let received = self.rgb.receive(order, target);
        let (text, receive) = self.with_free_output(received, request.fee_rate, SPARE_VALUE)?;
        let purchase = Purchase { token, invoice: Invoice { text, expires }, expiry: *expiry, receive };
        self.change_name(label, |name| (name.purchase, name.end) = (Some(purchase.clone()), None))?;
        Ok(purchase)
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
        let transfers = self.rgb.transfers_of(&held.asset_id)?;
        if transfers.iter().any(|transfer| !transfer.incoming && transfer.is_open()) {
            return Err(WalletError::SaleRuns);
        }
        let payment = Payment { asset_id: held.asset_id, assignment: Assignment::NonFungible, invoice, fee_rate };
        self.transfer(payment, now)
    }

    /// Checks a bought name again when its token has arrived, and closes the purchase.
    pub(crate) fn advance_purchase(&mut self, label: &str, now: u64) -> Result<Vec<News>, WalletError> {
        let Some(purchase) = self.state.names.get(label).and_then(|name| name.purchase.clone()) else {
            return Ok(vec![]);
        };
        let payment = self.payment(&purchase)?;
        let Purchase { token, invoice, .. } = purchase;
        // the token can also arrive on an older invoice
        let arrived = self.token_output(&token.asset_id)?.is_some();
        // only a receive with an accepted transaction has its ID
        let accepted = payment.as_ref().and_then(|payment| payment.txid.clone());
        let ended = payment.as_ref().is_some_and(|payment| !payment.is_open());
        if let (Some(payment), Some(txid)) = (payment.as_ref().filter(|_| ended && !arrived), &accepted)
            && self.is_outspent(payment, now)?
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
                let end = match found.filter(|found| *found != token.asset_id) {
                    None if now >= invoice.expires => End::NoToken,
                    found => End::Refused { found, expected: token.asset_id },
                };
                return self.end_purchase(label, end);
            }
            // the report of the transfers says what it waits for
            Some(_) => return Ok(vec![]),
        }
        let held = match self.held(label, now) {
            Ok(held) => held,
            Err(WalletError::Unknown(why)) => return Ok(vec![News::Waits(Wait::Unknown(why.to_string()))]),
            Err(WalletError::NotHeld(NameState::Free)) => {
                return self.end_purchase(label, End::BoughtLate(NameState::Free));
            }
            // a renewal can still save a name in its grace period
            Err(WalletError::NotHeld(state)) => return Ok(vec![News::Waits(Wait::State(state))]),
            Err(WalletError::OtherHolder(claim)) if claim != token.holder => {
                return self.end_purchase(label, End::BoughtLate(NameState::Held));
            }
            Err(WalletError::OtherHolder(_)) => return Ok(vec![News::Waits(Wait::OwnerOutput)]),
            Err(e) => return Err(e),
        };
        if held.check_depth().is_err() {
            return Ok(vec![News::Waits(Wait::Depth { at: held.deep_at })]);
        }
        // publishers and payers accept the holder only with this proof
        if let Err(refusal) = self.check_token(&held, now)? {
            if refusal.is_unknown() || refusal.check != check::TOKEN {
                return Ok(vec![News::Waits(Wait::Unknown(refusal.to_string()))]);
            }
            let end = End::NoProof(refusal.to_string());
            let text = Some(end.to_string());
            self.change_name(label, |name| (name.purchase, name.token, name.end) = (None, Some(token), text))?;
            return Ok(vec![News::Ended(end)]);
        }
        let (asset_id, expiry) = (held.asset_id, held.expiry);
        self.change_name(label, |name| (name.purchase, name.token, name.end) = (None, Some(token), None))?;
        Ok(vec![News::Did(Deed::Bought { asset_id, expiry })])
    }

    /// The receive of the invoice of a purchase.
    fn payment(&self, purchase: &Purchase) -> Result<Option<Moving>, WalletError> {
        let transfers = self.rgb.transfers_of(&purchase.token.asset_id)?;
        Ok(transfers.into_iter().find(|transfer| transfer.batch == purchase.receive))
    }

    /// True if the accepted transaction can never confirm, because a confirmed one spends one of its inputs.
    fn is_outspent(&mut self, payment: &Moving, now: u64) -> Result<bool, WalletError> {
        let Some(tx) = payment.received_transaction() else {
            return Ok(false);
        };
        let source = self.source()?;
        let (_, outspent) = at_one_tip(&*source, now, |tip| {
            if source.place(&tx.compute_txid(), tip)?.is_some() {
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

    fn end_purchase(&mut self, label: &str, end: End) -> Result<Vec<News>, WalletError> {
        self.change_name(label, |name| (name.purchase, name.end) = (None, Some(end.to_string())))?;
        Ok(vec![News::Ended(end)])
    }

    /// Closes the name in this wallet when its token has left. The wallet signs no more records for it.
    pub(crate) fn advance_sale(&mut self, label: &str) -> Result<Vec<News>, WalletError> {
        let Some(token) = self.state.names.get(label).and_then(|name| name.token.clone()) else {
            return Ok(vec![]);
        };
        // a sale that failed can be later than the one that confirmed
        let mut last = self.rgb.transfers_of(&token.asset_id)?.into_iter();
        let last = last.rfind(|transfer| transfer.status != TransferStatus::Failed);
        let Some(last) = last.filter(|last| !last.incoming && last.status == TransferStatus::Settled) else {
            return Ok(vec![]);
        };
        // a transfer can go to an own invoice
        if self.token_output(&token.asset_id)?.is_some() {
            return Ok(vec![]);
        }
        let deed = Deed::Sold { txid: last.txid.unwrap_or_default() };
        self.change(|state| {
            let name = state.names.entry(label.to_owned()).or_default();
            (name.token, name.end) = (None, Some(deed.to_string()));
            if let Some(record) = state.records.remove(label) {
                // a payer can still have the invoice
                let invoices = record.invoices;
                state.records.insert(label.to_owned(), Record { invoices, ..Record::default() });
            }
        })?;
        Ok(vec![News::Did(deed)])
    }
}
