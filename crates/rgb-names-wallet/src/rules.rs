//! The rules of the wallet for the time and the amount of its payments. They use no network and no file.
use bitcoin::OutPoint;
use rgb_names::numbers::Numbers;
use rgb_names::replay::State;

/// The largest number of blocks that the wallet keeps free before a bound.
const MAX_MARGIN: u64 = 6;

/// The number of blocks before the maximum commit age in which the wallet sends no claim.
pub fn claim_margin(numbers: &Numbers) -> u64 {
    (numbers.commit_max.saturating_sub(numbers.commit_min) / 2).clamp(1, MAX_MARGIN)
}

/// The number of blocks before the end of the grace period in which a renewal needs a confirmation of the user.
pub fn renewal_margin(numbers: &Numbers) -> u64 {
    (numbers.grace / 2).clamp(1, MAX_MARGIN)
}

/// The highest fee to which the wallet raises a renewal without a rate of the user: before the expiry the payment, and
/// none in the grace period, in which the name is at stake.
pub fn renewal_fee_limit(state: &State, tip: u64, payment: u64) -> u64 {
    if state.holder.as_ref().is_some_and(|holder| tip < holder.expiry) { payment } else { u64::MAX }
}

/// The first tip at which Bitcoin accepts the claim, for a commit that is confirmed at this height.
pub fn first_claim_tip(numbers: &Numbers, commit: u64) -> u64 {
    commit.saturating_add(numbers.commit_min).saturating_sub(1)
}

/// The last tip at which the wallet sends the claim.
pub fn last_claim_tip(numbers: &Numbers, commit: u64) -> u64 {
    commit.saturating_add(numbers.commit_max).saturating_sub(claim_margin(numbers)).saturating_sub(1)
}

/// The premium and the price of one term unit for a claim in the block at `height`. The premium never rises while
/// the name stays free, so the value is also enough in a later block.
pub fn claim_value(numbers: &Numbers, label: &str, state: &State, height: u64) -> Option<u64> {
    let free_blocks = height.checked_sub(state.free_since)?;
    numbers.price(label).checked_add(numbers.premium_after(free_blocks))
}

/// The highest value that a claim can need if its commit confirms above the tip.
pub fn highest_claim_value(numbers: &Numbers, label: &str, state: &State, tip: u64) -> Option<u64> {
    let first = tip.checked_add(1)?.checked_add(numbers.commit_min)?;
    claim_value(numbers, label, state, first)
}

/// What the user wants to pay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenewalOrder {
    pub units: u64,
    /// The output of the holder that the user means.
    pub holder: OutPoint,
    /// The user accepts that the payment can confirm too late and is lost then.
    pub accept_late: bool,
}

/// A renewal that buys what it pays if it confirms in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenewalQuote {
    /// At most the units of the order: more units buy nothing.
    pub units: u64,
    pub value: u64,
    /// The expiry height after the renewal, if it confirms in the next block.
    pub expiry: u64,
    /// The number of blocks that the maximum term ahead cuts from the last unit.
    pub cut: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RenewalRefusal {
    #[error("the renewal has no term unit")]
    NoUnit,
    #[error("the name already has the maximum term ahead")]
    Full,
    #[error("the name has no holder, so a renewal buys nothing")]
    NoHolder,
    #[error("the grace period ended at height {0}, so a renewal confirms too late")]
    AfterGrace(u64),
    #[error("the holder of the name is now {found}, not {named}")]
    OtherHolder { found: OutPoint, named: OutPoint },
    #[error("only {left} blocks can still confirm the renewal: after height {last} the payment is lost. Confirm it")]
    NeedsConfirmation { left: u64, last: u64 },
    #[error("the amount is too large")]
    Amount,
}

/// Checks a renewal against the state after every confirmed payment at the tip.
pub fn quote_renewal(
    numbers: &Numbers,
    label: &str,
    state: &State,
    tip: u64,
    order: &RenewalOrder,
) -> Result<RenewalQuote, RenewalRefusal> {
    let next = tip.checked_add(1).ok_or(RenewalRefusal::Amount)?;
    let holder = state.holder.as_ref().ok_or(RenewalRefusal::NoHolder)?;
    let last = state.free_since.saturating_sub(1);
    if next > last {
        return Err(RenewalRefusal::AfterGrace(last));
    }
    if holder.owner.outpoint != order.holder {
        return Err(RenewalRefusal::OtherHolder { found: holder.owner.outpoint, named: order.holder });
    }
    if next.saturating_add(renewal_margin(numbers)) > last && !order.accept_late {
        return Err(RenewalRefusal::NeedsConfirmation { left: last.saturating_sub(tip), last });
    }
    if order.units == 0 {
        return Err(RenewalRefusal::NoUnit);
    }
    let limit = next.checked_add(numbers.max_ahead).ok_or(RenewalRefusal::Amount)?;
    let useful = limit.saturating_sub(holder.expiry).div_ceil(numbers.term_unit.max(1));
    let units = order.units.min(useful);
    if units == 0 {
        return Err(RenewalRefusal::Full);
    }
    let paid_until = units.checked_mul(numbers.term_unit).and_then(|blocks| holder.expiry.checked_add(blocks));
    let paid_until = paid_until.ok_or(RenewalRefusal::Amount)?;
    Ok(RenewalQuote {
        units,
        value: units.checked_mul(numbers.price(label)).ok_or(RenewalRefusal::Amount)?,
        expiry: paid_until.min(limit),
        cut: paid_until.saturating_sub(limit),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::{ScriptBuf, Txid};
    use rgb_names::replay::{Holder, Kind, Owner, Payment, Position, State, replay};

    const LABEL: &str = "alice";

    fn output(byte: u8) -> OutPoint {
        OutPoint::new(Txid::from_byte_array([byte; 32]), 1)
    }

    fn held(expiry: u64) -> State {
        let owner = Owner { outpoint: output(1), script: ScriptBuf::new() };
        let claimed_at = Position { height: 176, index: 1, vout: 0 };
        State { holder: Some(Holder { owner, claimed_at, expiry }), free_since: expiry + Numbers::regtest().grace + 1 }
    }

    fn order(units: u64) -> RenewalOrder {
        RenewalOrder { units, holder: output(1), accept_late: false }
    }

    fn quote(expiry: u64, tip: u64, order: RenewalOrder) -> Result<RenewalQuote, RenewalRefusal> {
        quote_renewal(&Numbers::regtest(), LABEL, &held(expiry), tip, &order)
    }

    #[test]
    fn margins() {
        assert_eq!(
            [Numbers::regtest(), Numbers::signet(1), Numbers::unit_tests()].map(|n| claim_margin(&n)),
            [3, 6, 1]
        );
        assert_eq!([Numbers::regtest(), Numbers::signet(1)].map(|n| renewal_margin(&n)), [4, 6]);
        assert_eq!(renewal_margin(&Numbers { grace: 0, ..Numbers::regtest() }), 1);
    }

    #[test]
    fn a_renewal_costs_at_most_twice_its_payment_before_the_expiry() {
        assert_eq!([199, 200, 201].map(|tip| renewal_fee_limit(&held(200), tip, 1_000)), [1_000, u64::MAX, u64::MAX]);
        assert_eq!(renewal_fee_limit(&State::start(&Numbers::regtest()), 199, 1_000), u64::MAX);
    }

    #[test]
    fn a_claim_has_the_ages_between_the_minimum_and_the_margin() {
        for numbers in [Numbers::regtest(), Numbers::signet(1), Numbers::unit_tests()] {
            let (first, last) = (first_claim_tip(&numbers, 1_000), last_claim_tip(&numbers, 1_000));
            assert!(first <= last, "{numbers:?}");
            // the claim confirms at the earliest one block above the tip
            assert_eq!(first + 1 - 1_000, numbers.commit_min);
            assert_eq!(last + 1 - 1_000, numbers.commit_max - claim_margin(&numbers));
        }
        assert_eq!(last_claim_tip(&Numbers::regtest(), 0), 6);
    }

    #[test]
    fn a_claim_pays_the_premium_of_the_next_block() {
        let (numbers, start) = (Numbers::regtest(), State::start(&Numbers::regtest()));
        let value = |height| claim_value(&numbers, LABEL, &start, height);
        assert_eq!(
            [149, 150, 153, 154, 165, 166].map(value),
            [None, Some(5_000), Some(5_000), Some(3_000), Some(1_500), Some(1_000)]
        );
        // the commit confirms at 151 or later, so the claim confirms at 154 or later
        assert_eq!(highest_claim_value(&numbers, LABEL, &start, 150), Some(3_000));
        assert_eq!(highest_claim_value(&numbers, LABEL, &start, 149), Some(5_000));
        assert_eq!(highest_claim_value(&numbers, LABEL, &start, u64::MAX), None);
        let dear = Numbers { prices: vec![u64::MAX], ..numbers };
        assert_eq!(claim_value(&dear, LABEL, &start, 150), None);
    }

    #[test]
    fn a_renewal_buys_no_useless_unit() {
        // the maximum term ahead ends at 201 + 55
        let quoted = |units| quote(220, 200, order(units)).expect("a renewal");
        assert_eq!(quoted(1), RenewalQuote { units: 1, value: 1_000, expiry: 240, cut: 0 });
        assert_eq!(quoted(2), RenewalQuote { units: 2, value: 2_000, expiry: 256, cut: 4 });
        for units in [3, 1_000, u64::MAX] {
            assert_eq!(quoted(units), quoted(2), "{units}");
        }
        assert_eq!(quote(220, 200, order(0)), Err(RenewalRefusal::NoUnit));
        // directly after a renewal up to the maximum one block is left
        assert_eq!(quote(255, 200, order(9)).map(|q| (q.units, q.expiry, q.cut)), Ok((1, 256, 19)));
        assert_eq!(quote(256, 200, order(1)), Err(RenewalRefusal::Full));
    }

    #[test]
    fn the_quote_equals_the_replay() {
        let numbers = Numbers::regtest();
        for (expiry, tip) in (210..=255).flat_map(|expiry| (expiry - 55..expiry + 8).map(move |tip| (expiry, tip))) {
            for units in 1..=5 {
                let accepted = RenewalOrder { accept_late: true, ..order(units) };
                let quote = quote(expiry, tip, accepted).expect("a renewal in time");
                let at = Position { height: tip + 1, index: 1, vout: 0 };
                let pay = |value| {
                    let mut state = held(expiry);
                    let payment = Payment { at, txid: Txid::all_zeros(), value, kind: Kind::Renewal };
                    state.apply(&numbers, LABEL, &payment).expect("a renewal with an effect");
                    state.holder.expect("a holder").expiry
                };
                assert_eq!(pay(quote.value), quote.expiry);
                // the whole order buys no more, and one unit less buys less
                assert_eq!(pay(units * 1_000), quote.expiry);
                assert!(quote.units == 1 || pay(quote.value - 1_000) < quote.expiry);
            }
        }
        assert_eq!(replay(&numbers, LABEL, &[]).state, State::start(&numbers));
    }

    #[test]
    fn the_end_of_the_grace_period() {
        // the last block that takes a renewal is 228, and the margin is 4 blocks
        assert!(quote(220, 223, order(1)).is_ok());
        let asks = quote(220, 224, order(1));
        assert_eq!(asks, Err(RenewalRefusal::NeedsConfirmation { left: 4, last: 228 }));
        let accepted = RenewalOrder { accept_late: true, ..order(1) };
        assert_eq!(quote(220, 227, accepted).map(|q| q.expiry), Ok(240));
        assert_eq!(quote(220, 228, accepted), Err(RenewalRefusal::AfterGrace(228)));
        assert_eq!(quote(220, u64::MAX, accepted), Err(RenewalRefusal::Amount));
    }

    #[test]
    fn another_holder_and_no_holder() {
        let rival = RenewalOrder { holder: output(2), accept_late: true, units: 1 };
        let refusal = RenewalRefusal::OtherHolder { found: output(1), named: output(2) };
        assert_eq!(quote(220, 200, rival), Err(refusal));
        let numbers = Numbers::regtest();
        let free = quote_renewal(&numbers, LABEL, &State::start(&numbers), 200, &order(1));
        assert_eq!(free, Err(RenewalRefusal::NoHolder));
    }

    #[test]
    fn amounts_that_do_not_fit() {
        let numbers = Numbers { prices: vec![u64::MAX / 2], ..Numbers::regtest() };
        let quote = |units| quote_renewal(&numbers, LABEL, &held(205), 200, &order(units)).map(|q| q.units);
        assert_eq!((quote(1), quote(2), quote(3)), (Ok(1), Ok(2), Err(RenewalRefusal::Amount)));
    }
}
