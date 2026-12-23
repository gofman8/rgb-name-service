//! Renewals: one payment to the renewal address of a name, which any wallet can make.
use bitcoin::{OutPoint, Txid};
use rgb_names::address::NameAddresses;
use rgb_names_chain::{Reading, SourceError, Unknown, at_one_tip};
use rgb_names_verify::read_name;

use crate::error::WalletError;
use crate::report::{Deed, End, News, Wait};
use crate::rgb::{self, signed};
use crate::rules::{RenewalOrder, RenewalQuote, RenewalRefusal, quote_renewal};
use crate::store::{Payment, Renewal};
use crate::wallet::{Wallet, is_waiting, whole};

/// What the user wants to pay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenewalRequest {
    pub units: u64,
    /// The holder that the user means. None for a name of this wallet.
    pub holder: Option<OutPoint>,
    /// The user accepts that the payment can confirm too late and is lost then.
    pub accept_late: bool,
    /// In sat/vB.
    pub fee_rate: Option<u64>,
}

impl Renewal {
    fn order(&self, units: u64) -> RenewalOrder {
        RenewalOrder { units, holder: self.holder, accept_late: self.accept_late }
    }
}

impl Wallet {
    /// Orders a renewal that the present state allows, and gives its amount. [`Wallet::advance`] pays it.
    pub fn renew(&mut self, label: &str, request: &RenewalRequest, now: u64) -> Result<RenewalQuote, WalletError> {
        self.root.check_label(label)?;
        Self::check_fee_rate(request.fee_rate)?;
        let name = self.state.names.get(label).cloned().unwrap_or_default();
        if name.renewal.is_some_and(|renewal| renewal.payment.is_some()) {
            return Err(WalletError::RenewalRuns);
        }
        let source = self.source()?;
        let standing = read_name(&*source, &self.root, label, now)?.standing;
        let state = &standing.confirmed.state;
        let holder = match (request.holder.or(name.token.map(|token| token.holder)), &state.holder) {
            (Some(holder), _) => holder,
            (None, Some(holder)) => return Err(WalletError::NameHolder(holder.owner.outpoint)),
            (None, None) => return Err(RenewalRefusal::NoHolder.into()),
        };
        let RenewalRequest { units, accept_late, fee_rate, .. } = *request;
        let renewal = Renewal { units, holder, accept_late, fee_rate, payment: None };
        let quote = quote_renewal(self.root.numbers(), label, state, standing.tip, &renewal.order(units))?;
        self.change_name(label, |name| (name.renewal, name.end) = (Some(renewal), None))?;
        Ok(quote)
    }

    pub(crate) fn advance_renewal(&mut self, label: &str, now: u64) -> Result<Vec<News>, WalletError> {
        let Some(renewal) = self.state.names.get(label).and_then(|name| name.renewal.clone()) else {
            return Ok(vec![]);
        };
        let source = self.source()?;
        let paid = renewal.payment.as_ref().map(|payment| payment.txid);
        let (tip, (reading, height)) = at_one_tip(&*source, now, |tip| {
            let place = paid.map(|txid| source.place(&txid, tip)).transpose()?.flatten();
            Ok::<_, SourceError>((read_name(&*source, &self.root, label, now), place.map(|place| place.height)))
        })?;
        let reading = match reading {
            Ok(reading) => reading,
            Err(e) => return Ok(vec![News::Waits(Wait::Unknown(e.to_string()))]),
        };
        let numbers = self.root.numbers().clone();
        let quote = |units| {
            let state = &reading.standing.confirmed.state;
            quote_renewal(&numbers, label, state, tip.height, &renewal.order(units))
        };
        let Some(payment) = &renewal.payment else {
            return match quote(renewal.units) {
                Ok(quote) => self.pay(label, &renewal, &quote),
                Err(refusal) => self.refuse(label, refusal),
            };
        };
        let quoted = quote(payment.units);
        if let Some(height) = height {
            let at = height.saturating_add(numbers.confirmations.saturating_sub(1));
            if !payment.sent {
                self.finish_payment(label, payment)?;
            }
            return if tip.height < at {
                Ok(vec![News::Waits(Wait::Depth { at })])
            } else {
                self.settle(label, payment.txid, &reading)
            };
        }
        let known = payment.sent || is_waiting(&*source, &signed(&payment.psbt)?)?;
        match quoted {
            // the same transaction again never pays twice
            Ok(quote) if known || quote.units == payment.units => {
                if payment.sent {
                    self.broadcast(&signed(&payment.psbt)?)?;
                    return Ok(vec![News::Waits(Wait::Renewal(payment.txid))]);
                }
                self.finish_payment(label, payment)?;
                let Payment { txid, units, value, .. } = *payment;
                Ok(vec![News::Did(Deed::Renewal { txid, units, value })])
            }
            // nobody can take a sent payment back
            _ if known => Ok(vec![News::Waits(Wait::Renewal(payment.txid))]),
            quoted => {
                self.drop_payment(label)?;
                match quoted.and_then(|_| quote(renewal.units)) {
                    Ok(quote) => self.pay(label, &renewal, &quote),
                    Err(refusal) => self.refuse(label, refusal),
                }
            }
        }
    }

    /// Signs the payment, writes it to the disk and sends it.
    fn pay(&mut self, label: &str, renewal: &Renewal, quote: &RenewalQuote) -> Result<Vec<News>, WalletError> {
        let Some(rate) = self.fee_rate(renewal.fee_rate)? else {
            return Ok(vec![News::Waits(Wait::FeeRate)]);
        };
        self.before_payment()?;
        let addresses = NameAddresses::new(self.root.key(), &self.root.contract_id(), label).map_err(Unknown::from)?;
        let address = rgb::address(&addresses.renewal, self.network)?;
        let psbt = match self.rgb.sign_payment(address, quote.value, whole(rate)) {
            Err(rgb_lib::Error::InsufficientBitcoins { needed, available }) => {
                return Ok(vec![News::Waits(Wait::Money { needed, available })]);
            }
            psbt => psbt?,
        };
        let (txid, units, value) = (signed(&psbt)?.compute_txid(), quote.units, quote.value);
        let payment = Payment { psbt, txid, units, value, sent: false };
        self.change_payment(label, Some(payment.clone()))?;
        self.finish_payment(label, &payment)?;
        Ok(vec![News::Did(Deed::Renewal { txid, units, value })])
    }

    fn finish_payment(&mut self, label: &str, payment: &Payment) -> Result<(), WalletError> {
        self.rgb.send_payment(&payment.psbt)?;
        self.change_payment(label, Some(Payment { sent: true, ..payment.clone() }))
    }

    /// Frees the inputs of a payment that was never sent.
    fn drop_payment(&mut self, label: &str) -> Result<(), WalletError> {
        self.change_payment(label, None)?;
        let names = self.state.names.values();
        let signed = names.filter_map(|name| Some(name.renewal.as_ref()?.payment.as_ref()?.txid));
        Ok(self.rgb.drop_payments(&signed.collect::<Vec<Txid>>())?)
    }

    fn change_payment(&mut self, label: &str, payment: Option<Payment>) -> Result<(), WalletError> {
        self.change_name(label, |name| {
            if let Some(renewal) = &mut name.renewal {
                renewal.payment = payment;
            }
        })
    }

    fn refuse(&mut self, label: &str, refusal: RenewalRefusal) -> Result<Vec<News>, WalletError> {
        if let RenewalRefusal::NeedsConfirmation { left, last } = refusal {
            return Ok(vec![News::Waits(Wait::Confirmation { left, last })]);
        }
        self.close(label, End::Renewal(refusal))
    }

    fn close(&mut self, label: &str, end: End) -> Result<Vec<News>, WalletError> {
        self.change_name(label, |name| (name.renewal, name.end) = (None, Some(end.to_string())))?;
        Ok(vec![News::Ended(end)])
    }

    /// Closes a renewal that has the confirmation depth.
    fn settle(&mut self, label: &str, txid: Txid, reading: &Reading) -> Result<Vec<News>, WalletError> {
        let at = reading.payments.iter().find(|payment| payment.txid == txid).map(|payment| payment.at);
        let effects = &reading.standing.settled.effects;
        match effects.iter().find(|(position, _)| Some(*position) == at) {
            Some((_, Ok(rgb_names::replay::Effect::Renewal { expiry }))) => {
                self.change_name(label, |name| (name.renewal, name.end) = (None, None))?;
                Ok(vec![News::Did(Deed::Renewed { expiry: *expiry })])
            }
            Some((_, Err(why))) => self.close(label, End::RenewalLost(*why)),
            // the source shows the payment and its history at two different tips
            _ => Ok(vec![News::Waits(Wait::Renewal(txid))]),
        }
    }
}
