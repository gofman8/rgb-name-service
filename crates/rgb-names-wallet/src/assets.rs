//! Other RGB assets: what the wallet holds, and how it receives and sends them. The token of a name stays where it is.
use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{Amount, Psbt, Txid};
use rgb_lib::no_wallet::script_buf_from_recipient_id;
use rgb_lib::wallet::{Balance, Invoice, InvoiceData, Recipient, WitnessData};
use rgb_lib::{Assignment, ReceiveAmountPolicy, TransferStatus};
use rgb_names::{label, token};

use crate::error::WalletError;
use crate::report::{Deed, Move, News, Report, Wait};
use crate::rgb::{Moving, ReceiveOrder, SPARE_VALUE, Target};
use crate::store::Spare;
use crate::transactions::ASSET_VALUE;
use crate::wallet::{Wallet, whole};

/// The details of the token of a name start with this text, for every root.
const NAME_DETAILS: &str = "rgb-names:";
/// How long the other wallet can take to accept a transfer, in seconds.
const TRANSFER_TIME: u64 = 60 * 60;
/// The time between the end of a transfer and the end of its invoice that rgb-lib asks for, in seconds.
pub(crate) const INVOICE_MARGIN: u64 = 10 * 60;
/// The size of a transfer in virtual bytes that spends the output with the asset and one free output.
const TRANSFER_SIZE: u64 = 300;
/// The shortest time for a transfer: rgb-lib asks for 5 minutes, and one more passes until it has built it.
pub(crate) const LEAST_TIME: u64 = 6 * 60;

/// An asset that is not the token of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub asset_id: String,
    pub ticker: Option<String>,
    pub name: String,
    /// The number of decimals of an amount.
    pub precision: u8,
    /// The asset exists once and has no amount.
    pub single: bool,
    /// The confirmed amount in the smallest unit.
    pub settled: u64,
    /// The part that no open transfer uses.
    pub spendable: u64,
}

/// What the wallet asks another one for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiveRequest {
    /// An asset that the wallet knows. None for any asset.
    pub asset_id: Option<String>,
    /// In the smallest unit of the asset. None leaves the amount to the sender.
    pub amount: Option<u64>,
    /// The asset goes to a free coloured output that the wallet has, and the invoice hides this output.
    pub blind: bool,
    /// How long the invoice is valid, in seconds.
    pub valid: u64,
    /// In sat/vB, for a free coloured output if the wallet has to create one.
    pub fee_rate: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendRequest<'a> {
    pub invoice: &'a str,
    /// Needed if the invoice names no asset.
    pub asset_id: Option<&'a str>,
    /// In the smallest unit of the asset. Needed if the invoice has no amount.
    pub amount: Option<u64>,
    /// In sat/vB.
    pub fee_rate: Option<u64>,
}

/// A transfer that waits for the other wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentAsset {
    pub txid: Txid,
    /// In satoshis.
    pub fee: Option<u64>,
}

/// One transfer to an invoice.
pub(crate) struct Payment {
    pub asset_id: String,
    pub assignment: Assignment,
    pub invoice: InvoiceData,
    pub fee_rate: Option<u64>,
}

impl Wallet {
    /// The assets of the wallet without the tokens of names.
    pub fn assets(&self) -> Result<Vec<Asset>, WalletError> {
        let known = self.rgb.assets()?;
        let asset = |asset_id, ticker, name, precision, single, balance: Balance| Asset {
            asset_id,
            ticker,
            name,
            precision,
            single,
            settled: balance.settled,
            spendable: balance.spendable,
        };
        let mut assets = vec![];
        for nia in known.nia.unwrap_or_default() {
            assets.push(asset(nia.asset_id, Some(nia.ticker), nia.name, nia.precision, false, nia.balance));
        }
        for bfa in known.bfa.unwrap_or_default() {
            assets.push(asset(bfa.asset_id, bfa.ticker, bfa.name, bfa.precision, false, bfa.balance));
        }
        for uda in known.uda.unwrap_or_default() {
            if name_details(uda.details.as_deref()).is_none() {
                assets.push(asset(uda.asset_id, Some(uda.ticker), uda.name, uda.precision, true, uda.balance));
            }
        }
        Ok(assets)
    }

    /// The labels of received assets that look like tokens of names of the root and that no work of this wallet asked
    /// for. Anybody can issue such an asset, so only [`Wallet::accept`] tells if one is the token of the name.
    pub fn unchecked_labels(&self) -> Result<BTreeSet<String>, WalletError> {
        let own = token::details(&self.settings.root_id, "");
        let tokens = self.rgb.assets()?.uda.unwrap_or_default();
        let mut labels = BTreeSet::new();
        for uda in tokens {
            let Some(label) = uda.details.as_deref().and_then(|details| details.strip_prefix(&own)) else { continue };
            let is_ordered = self.orders.values().any(|order| order.name == label);
            // the wallet makes a token before the log gives it a name
            let is_known = self.state.names.contains_key(label) || is_ordered;
            if !is_known && label::check_form(label).is_ok() && uda.balance.settled > 0 {
                labels.insert(label.to_owned());
            }
        }
        Ok(labels)
    }

    /// Gives an invoice for another asset. [`Wallet::advance`] takes the transfer further.
    pub fn receive_asset(&mut self, request: &ReceiveRequest, now: u64) -> Result<String, WalletError> {
        let ReceiveRequest { asset_id, amount, blind, valid, fee_rate } = request.clone();
        Self::check_fee_rate(fee_rate)?;
        let proxy = self.settings.rgb_proxy.clone().ok_or(WalletError::NoProxy)?;
        // only a blind receive puts the asset on an output that can hold another one already
        if blind {
            self.before_moving(now)?
        } else {
            self.check()?
        }
        // for the output that the wallet creates when the asset arrives
        self.change(|state| state.receive_rate = fee_rate.or(state.receive_rate))?;
        let (assignment, policy) = match amount {
            Some(amount) => (Assignment::Fungible(amount), ReceiveAmountPolicy::AtLeast),
            None => (Assignment::Any, ReceiveAmountPolicy::Whatever),
        };
        let expiry = now.saturating_add(valid);
        let order = ReceiveOrder { asset_id, assignment, policy, expiry, proxy };
        let result = self.rgb.receive(order, if blind { Target::Hidden } else { Target::New });
        Ok(self.with_free_output(result, fee_rate, SPARE_VALUE)?.0)
    }

    /// Sends another asset to an invoice. The transaction follows when the other wallet has accepted the transfer.
    pub fn send_asset(&mut self, request: &SendRequest, now: u64) -> Result<SentAsset, WalletError> {
        Self::check_fee_rate(request.fee_rate)?;
        let invoice = Invoice::new(request.invoice.to_owned())?.invoice_data();
        let asset_id = match (request.asset_id, &invoice.asset_id) {
            (Some(asked), Some(asset_id)) if asked != asset_id => {
                return Err(WalletError::OtherAsset(asset_id.clone()));
            }
            (asked, asset_id) => asked.or(asset_id.as_deref()).ok_or(WalletError::NoAsset)?.to_owned(),
        };
        let tokens = self.rgb.assets()?.uda.unwrap_or_default();
        let token = tokens.iter().find(|uda| uda.asset_id == asset_id);
        if let Some(details) = token.and_then(|uda| name_details(uda.details.as_deref())) {
            let label = details.rsplit(':').next().unwrap_or_default();
            return Err(WalletError::NameToken(label.to_owned()));
        }
        let assignment = if token.is_some() {
            if request.amount.is_some() {
                return Err(WalletError::Single);
            }
            Assignment::NonFungible
        } else {
            let asked = match invoice.assignment {
                Assignment::Fungible(amount) if amount > 0 => Some(amount),
                _ => None,
            };
            match (request.amount, asked) {
                (Some(amount), Some(asked)) if amount != asked => return Err(WalletError::OtherAmount(asked)),
                (amount, asked) => Assignment::Fungible(amount.or(asked).ok_or(WalletError::NoAmount)?),
            }
        };
        self.transfer(Payment { asset_id, assignment, invoice, fee_rate: request.fee_rate }, now)
    }

    /// Sends an asset. Nothing leaves the wallet before a restore has found the names.
    pub(crate) fn transfer(&mut self, payment: Payment, now: u64) -> Result<SentAsset, WalletError> {
        let Payment { asset_id, assignment, invoice, fee_rate } = payment;
        let proxy = self.settings.rgb_proxy.clone().ok_or(WalletError::NoProxy)?;
        if invoice.transport_endpoints.is_empty() {
            return Err(WalletError::NoEndpoint);
        }
        let last = invoice.expiration_timestamp.unwrap_or(u64::MAX).saturating_sub(INVOICE_MARGIN);
        let expiry = now.saturating_add(TRANSFER_TIME).min(last);
        if expiry < now.saturating_add(LEAST_TIME) {
            return Err(WalletError::InvoiceTime);
        }
        let rate = self.fee_rate(fee_rate)?.ok_or(WalletError::NoFeeRate)?;
        self.before_moving(now)?;
        let witness = script_buf_from_recipient_id(invoice.recipient_id.clone())?;
        let to = Recipient {
            recipient_id: invoice.recipient_id,
            witness_data: witness.map(|_| WitnessData { amount_sat: ASSET_VALUE, blinding: None }),
            assignment,
            transport_endpoints: invoice.transport_endpoints,
            public_key: invoice.public_key,
            encryption: invoice.encryption,
            expiration_timestamp: invoice.expiration_timestamp,
        };
        let rate = whole(rate);
        let needed = TRANSFER_SIZE.saturating_mul(rate).saturating_add(ASSET_VALUE).max(SPARE_VALUE);
        let begun = self.rgb.begin_transfer(asset_id.clone(), to, expiry, proxy, rate);
        if matches!(begun, Err(rgb_lib::Error::InsufficientAssignments { .. })) {
            return Err(self.missing_units(&asset_id)?);
        }
        let psbt = self.with_free_output(begun, fee_rate, needed)?;
        // from the next call on the receiver can send the transaction
        self.change(|state| {
            state.unsent.push(psbt.clone());
            // the transfer can have used the last free output
            let value = state.spare.as_ref().and_then(|spare| spare.value);
            state.spare = Some(Spare { fee_rate, value });
        })?;
        self.finish_transfer(&psbt)?;
        let psbt = read_psbt(&psbt)?;
        Ok(SentAsset { txid: psbt.unsigned_tx.compute_txid(), fee: psbt.fee().ok().map(Amount::to_sat) })
    }

    /// Why the wallet cannot send so many units of an asset now.
    pub(crate) fn missing_units(&self, asset_id: &str) -> Result<WalletError, WalletError> {
        let (free, all) = self.rgb.units(asset_id)?;
        let transfers = self.rgb.transfers_of(asset_id)?;
        let mut open = transfers.iter().filter(|transfer| transfer.is_open() && transfer.txid.is_some());
        let sent = open.all(|transfer| transfer.status == TransferStatus::WaitingConfirmations);
        Ok(WalletError::Units { free, waiting: all.saturating_sub(free), sent })
    }

    /// The transfers during which the program stopped. The next [`Wallet::advance`] goes on with them.
    pub fn stopped_transfers(&self) -> Result<Vec<Txid>, WalletError> {
        self.state.unsent.iter().map(|psbt| unsigned_txid(psbt)).collect()
    }

    /// Sends a signed transfer. After an error it is over, or the next [`Wallet::advance`] sends it again.
    fn finish_transfer(&mut self, psbt: &str) -> Result<(), WalletError> {
        let ended = self.rgb.end_transfer(psbt);
        if let Err(why) = &ended {
            let txid = unsigned_txid(psbt)?;
            let batch = self.rgb.unsent()?.into_iter().find(|unsent| unsent.txid == Some(txid.to_string()));
            if !batch.is_none_or(|unsent| self.rgb.end_unsent(unsent.batch).unwrap_or(false)) {
                return Err(WalletError::PaymentUnsure { txid, why: Box::new(why.clone().into()) });
            }
        }
        self.change(|state| state.unsent.retain(|unsent| unsent != psbt))?;
        Ok(ended?)
    }

    /// Goes on with the transfers during which the program stopped. One whose signature is not on the disk is over.
    fn finish_transfers(&mut self) -> Result<Vec<News>, WalletError> {
        let mut news = vec![];
        for psbt in self.state.unsent.clone() {
            match self.finish_transfer(&psbt) {
                Err(e) if !e.stops_all() => news.push(News::Failed(e)),
                result => result?,
            }
        }
        let signed = self.state.unsent.iter().map(|psbt| Ok(unsigned_txid(psbt)?.to_string()));
        let signed: BTreeSet<String> = signed.collect::<Result<_, WalletError>>()?;
        for unsent in self.rgb.unsent()? {
            if unsent.txid.is_none_or(|txid| !signed.contains(&txid))
                && let Err(e) = self.rgb.end_unsent(unsent.batch)
            {
                news.push(News::Failed(e.into()));
            }
        }
        Ok(news)
    }

    /// Orders one more free coloured output of this value if the call lacks one.
    pub(crate) fn with_free_output<T>(
        &mut self,
        result: Result<T, rgb_lib::Error>,
        fee_rate: Option<u64>,
        value: u64,
    ) -> Result<T, WalletError> {
        if !matches!(result, Err(rgb_lib::Error::InsufficientAllocationSlots)) {
            return Ok(result?);
        }
        self.change(|state| {
            let before = state.spare.take();
            let rate = fee_rate.or(before.as_ref().and_then(|spare| spare.fee_rate));
            let value = before.and_then(|spare| spare.value).unwrap_or_default().max(value);
            state.spare = Some(Spare { fee_rate: rate, value: Some(value) });
        })?;
        Err(if value > SPARE_VALUE { WalletError::SmallOutputs(value) } else { WalletError::NoFreeOutput })
    }

    /// Takes each open transfer of an asset one step further, and each failed one whose transaction can still confirm.
    /// It calls no RGB proxy if there is none and no published invoice. A send of a backup file goes on, because its
    /// receiver has the signed transaction already.
    pub(crate) fn advance_transfers(&mut self, now: u64) -> Result<Vec<Report>, WalletError> {
        let unsent = self.finish_transfers()?;
        let mut reports: Vec<Report> = unsent.into_iter().map(|news| Report { label: None, news }).collect();
        let before = self.rgb.transfers()?;
        let records = self.state.records.iter();
        let published: BTreeMap<String, String> = records
            .flat_map(|(name, record)| {
                let live = record.invoices.iter().filter(|invoice| invoice.takes_payments(now));
                live.map(|invoice| (invoice.text.clone(), name.clone()))
            })
            .collect();
        if published.is_empty() && !before.iter().any(Moving::can_confirm) {
            return Ok(reports);
        }
        // a wrong clock would end an open transfer too early
        self.tip(now)?;
        let result = self.rgb.refresh()?;
        let labels = self.labels_of_transfers()?;
        // a payment to a published invoice is a new transfer
        for after in self.rgb.transfers()? {
            let label = after.invoice.as_ref().and_then(|invoice| published.get(invoice));
            let known = before.iter().find(|before| before.idx == after.idx).map(|before| before.status);
            let (changed, open) = (known != Some(after.status), after.is_open());
            let failure = result.get(&after.batch).and_then(|result| result.failure.clone());
            // the receive that waits for the first payment to a published invoice, also at its end
            let idle = label.is_some() && after.txid.is_none() && after.consignment.is_none();
            if (!changed && !open) || (idle && failure.is_none()) {
                continue;
            }
            // the first payment with the asset needs a free output for the rest
            let arrived = changed && after.incoming && after.status == TransferStatus::Settled;
            if arrived && !labels.contains_key(&after.batch) {
                self.change(|state| {
                    let fee_rate = state.receive_rate;
                    state.spare.get_or_insert(Spare { fee_rate, value: None });
                })?;
            }
            let label = label.or_else(|| labels.get(&after.batch)).cloned();
            let moved = Move::from(after);
            let news = match failure {
                Some(failure) if !changed => News::Failed(failure.into()),
                _ if changed => News::Did(Deed::Transfer(moved)),
                _ => News::Waits(Wait::Transfer(moved)),
            };
            reports.push(Report { label, news });
        }
        Ok(reports)
    }

    /// The names whose tokens move, by the number of the transfer.
    fn labels_of_transfers(&self) -> Result<BTreeMap<i32, String>, WalletError> {
        let mut labels = BTreeMap::new();
        for (label, name) in &self.state.names {
            let bought = name.purchase.as_ref().map(|purchase| &purchase.token);
            for token in name.token.iter().chain(bought) {
                let transfers = self.rgb.transfers_of(token)?;
                labels.extend(transfers.into_iter().map(|transfer| (transfer.batch, label.clone())));
            }
        }
        Ok(labels)
    }
}

/// The ID of the transaction of a PSBT.
fn unsigned_txid(psbt: &str) -> Result<Txid, WalletError> {
    Ok(read_psbt(psbt)?.unsigned_tx.compute_txid())
}

fn read_psbt(psbt: &str) -> Result<Psbt, WalletError> {
    psbt.parse().map_err(|_| WalletError::Psbt)
}

/// The details of an asset that looks like the token of a name.
fn name_details(details: Option<&str>) -> Option<&str> {
    details.filter(|details| details.starts_with(NAME_DETAILS))
}
