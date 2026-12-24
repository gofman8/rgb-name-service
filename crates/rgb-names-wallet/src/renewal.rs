//! Renewals: one payment to the renewal address of a name, which any wallet can make.
use bitcoin::{Amount, OutPoint, TxOut, Txid};
use rgb_names::address::NameAddresses;
use rgb_names_chain::{Reading, SourceError, Unknown, at_one_tip};
use rgb_names_verify::read_name;

use crate::error::WalletError;
use crate::payments::{confirmed, gone};
use crate::report::{Deed, End, News, Wait};
use crate::rules::{RenewalOrder, RenewalQuote, RenewalRefusal, quote_renewal, renewal_fee_limit};
use crate::store::{Fate, Payment, Renewal, Sent};
use crate::transactions::BuildError;
use crate::wallet::{Wallet, is_waiting};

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

impl Payment {
    fn deed(&self) -> Deed {
        Deed::Renewal { txid: self.tx.txid(), units: self.units, value: self.value, fee: self.tx.fee }
    }
}

impl Wallet {
    /// Orders a renewal that the present state allows, and gives its amount. [`Wallet::advance`] pays it. The same
    /// order with a fee rate raises the fee of a payment that has no confirmation.
    pub fn renew(&mut self, label: &str, request: &RenewalRequest, now: u64) -> Result<RenewalQuote, WalletError> {
        self.root.check_label(label)?;
        Self::check_fee_rate(request.fee_rate)?;
        let name = self.state.names.get(label).cloned().unwrap_or_default();
        let open = name.renewal.filter(|renewal| renewal.payment.is_some());
        let source = self.source()?;
        let standing = read_name(&*source, &self.root, label, now)?.standing;
        let state = &standing.confirmed.state;
        let holder = match (request.holder.or(name.token.map(|token| token.holder)), &state.holder) {
            (Some(holder), _) => holder,
            (None, Some(holder)) => return Err(WalletError::NameHolder(holder.owner.outpoint)),
            (None, None) => return Err(RenewalRefusal::NoHolder.into()),
        };
        let RenewalRequest { units, accept_late, fee_rate, .. } = *request;
        if open.as_ref().is_some_and(|open| fee_rate.is_none() || (open.units, open.holder) != (units, holder)) {
            return Err(WalletError::RenewalRuns);
        }
        let payment = open.and_then(|open| open.payment);
        if let Some(Payment { tx, .. }) = &payment {
            let is_confirmed = at_one_tip(&*source, now, |tip| confirmed(&*source, tx, tip))?.1.is_some();
            if is_confirmed || !self.fee_rate(fee_rate)?.is_some_and(|rate| tx.is_raised_by(rate)) {
                return Err(WalletError::RenewalRuns);
            }
        }
        let renewal = Renewal { units, holder, accept_late, fee_rate, payment };
        let quote = quote_renewal(self.root.numbers(), label, state, standing.tip, &renewal.order(units))?;
        self.change_name(label, |name| (name.renewal, name.end) = (Some(renewal), None))?;
        Ok(quote)
    }

    pub(crate) fn advance_renewal(&mut self, label: &str, now: u64) -> Result<Vec<News>, WalletError> {
        let Some(renewal) = self.state.names.get(label).and_then(|name| name.renewal.clone()) else {
            return Ok(vec![]);
        };
        let source = self.source()?;
        let paid = renewal.payment.as_ref().map(|payment| &payment.tx);
        let (tip, (reading, place)) = at_one_tip(&*source, now, |tip| {
            let place = paid.map(|paid| confirmed(&*source, paid, tip)).transpose()?.flatten();
            Ok::<_, SourceError>((read_name(&*source, &self.root, label, now), place))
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
            return self.pay_quoted(label, &renewal, quote(renewal.units), tip.height);
        };
        if let Some((txid, height)) = place {
            let at = self.depth(height);
            return if tip.height < at {
                Ok(vec![News::Waits(Wait::Depth { at })])
            } else {
                self.settle(label, txid, &reading)
            };
        }
        let known = payment.sent || is_waiting(&*source, &payment.tx.tx)?;
        let quoted = quote(payment.units);
        match quoted {
            // the same transaction again never pays twice
            Ok(quote) if known || quote.units == payment.units => (),
            Err(RenewalRefusal::NeedsConfirmation { .. }) if known => (),
            quoted => {
                let back = if known { Some(self.back(payment, tip.height)?) } else { None };
                self.change(|state| {
                    state.sends.extend(back.clone());
                    if let Some(renewal) = state.names.get_mut(label).and_then(|name| name.renewal.as_mut()) {
                        renewal.payment = None;
                    }
                })?;
                if let Some(back) = back {
                    // the next call sends it again
                    self.broadcast(&back.tx).ok();
                }
                return self.pay_quoted(label, &renewal, quoted.and_then(|_| quote(renewal.units)), tip.height);
            }
        }
        let most = renewal_fee_limit(&reading.standing.confirmed.state, tip.height, payment.value);
        let mut waits = vec![News::Waits(Wait::Renewal(payment.tx.txid()))];
        match self.raised(renewal.fee_rate, &payment.tx, most) {
            Err(wait) => waits = vec![News::Waits(wait)],
            Ok(None) => (),
            Ok(rate) => match self.next_version(payment.tx.outputs(), rate, tip.height, &payment.tx) {
                Err(WalletError::Build(BuildError::Funds { needed, available })) => {
                    waits.push(News::Waits(Wait::Money { needed, available }));
                }
                next => {
                    if let Some(tx) = next? {
                        return self.send_renewal(label, Payment { tx, ..payment.clone() });
                    }
                }
            },
        }
        match self.repeat(&payment.tx, now)? {
            Fate::Open => (),
            Fate::Rebuild => {
                let tx = self.rebuild(&payment.tx, tip.height)?;
                self.evict(&payment.tx)?;
                return self.send_renewal(label, Payment { tx, ..payment.clone() });
            }
            fate => {
                self.evict(&payment.tx)?;
                if payment.tx.old {
                    return self.close(label, End::OldOrder);
                }
                // only a proven spend excludes that the payment still confirms
                if fate == Fate::Unknown {
                    return self.close(label, gone(&payment.tx, fate));
                }
                self.change_payment(label, None)?;
                return self.pay_quoted(label, &renewal, quote(renewal.units), tip.height);
            }
        }
        if payment.sent {
            return Ok(waits);
        }
        let deed = payment.deed();
        self.change_payment(label, Some(Payment { sent: true, ..payment.clone() }))?;
        Ok(vec![News::Did(deed)])
    }

    /// The next version of a payment that buys nothing any more: it goes back to the wallet with the lowest fee that a
    /// node takes, unless that costs more than it saves.
    fn back(&mut self, payment: &Payment, tip: u64) -> Result<Sent, WalletError> {
        let back = match self.next_version(&[], None, tip, &payment.tx) {
            Err(WalletError::Build(BuildError::Funds { .. })) => None,
            back => back?,
        };
        let saves = |back: &Sent| back.fee.saturating_sub(payment.tx.fee) < payment.value;
        Ok(back.filter(saves).unwrap_or_else(|| payment.tx.clone()))
    }

    /// Signs the payment, writes it to the disk and sends it.
    fn pay_quoted(
        &mut self,
        label: &str,
        renewal: &Renewal,
        quote: Result<RenewalQuote, RenewalRefusal>,
        tip: u64,
    ) -> Result<Vec<News>, WalletError> {
        let quote = match quote {
            Ok(quote) => quote,
            Err(refusal) => return self.refuse(label, refusal),
        };
        let Some(rate) = self.fee_rate(renewal.fee_rate)? else {
            return Ok(vec![News::Waits(Wait::FeeRate)]);
        };
        let addresses = NameAddresses::new(self.root.key(), &self.root.contract_id(), label).map_err(Unknown::from)?;
        let output = TxOut { value: Amount::from_sat(quote.value), script_pubkey: addresses.renewal };
        let tx = match self.pay(&[output], Some(rate), tip, None) {
            Err(WalletError::Build(BuildError::Funds { needed, available })) => {
                return Ok(vec![News::Waits(Wait::Money { needed, available })]);
            }
            tx => tx?,
        };
        self.send_renewal(label, Payment { tx, units: quote.units, value: quote.value, sent: false })
    }

    fn send_renewal(&mut self, label: &str, payment: Payment) -> Result<Vec<News>, WalletError> {
        self.change_payment(label, Some(payment.clone()))?;
        self.broadcast(&payment.tx.tx)?;
        let deed = payment.deed();
        self.change_payment(label, Some(Payment { sent: true, ..payment }))?;
        Ok(vec![News::Did(deed)])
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
