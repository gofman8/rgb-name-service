//! The replay of the payments to the two addresses of one label.
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};

use crate::address::NameAddresses;
use crate::numbers::Numbers;

/// The place of an output in the chain. Payments apply in the order of the fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    pub height: u64,
    pub index: u32,
    pub vout: u32,
}

/// The output directly after the payment of a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub outpoint: OutPoint,
    pub script: ScriptBuf,
}

/// The address that the output pays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `commit_ages` has the age of each commit for this label and this owner script that an input spends.
    Claim {
        owner: Option<Owner>,
        commit_ages: Vec<u64>,
    },
    Renewal,
}

/// One output to one of the two addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    pub at: Position,
    pub txid: Txid,
    pub value: u64,
    pub kind: Kind,
}

impl Payment {
    /// The place in the order of the chain. Only the same output gives the same key.
    /// A block has one transaction at each place. If a source gives two, the transaction ID decides, not their order.
    fn key(&self) -> (Position, Txid) {
        (self.at, self.txid)
    }
}

/// The payments of one transaction. The commit ages of its claims stay empty.
pub fn payments(tx: &Transaction, height: u64, index: u32, addresses: &NameAddresses) -> Vec<Payment> {
    let txid = tx.compute_txid();
    let mut outputs = (0..).zip(&tx.output).peekable();
    let mut found = Vec::new();
    while let Some((vout, output)) = outputs.next() {
        let kind = if output.script_pubkey == addresses.claim {
            let owner = outputs
                .peek()
                .map(|&(vout, next)| Owner { outpoint: OutPoint { txid, vout }, script: next.script_pubkey.clone() });
            Kind::Claim { owner, commit_ages: Vec::new() }
        } else if output.script_pubkey == addresses.renewal {
            Kind::Renewal
        } else {
            continue;
        };
        let at = Position { height, index, vout };
        found.push(Payment { at, txid, value: output.value.to_sat(), kind });
    }
    found
}

/// What a payment did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Claim { expiry: u64 },
    Renewal { expiry: u64 },
}

/// Why a payment has no effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoEffect {
    #[error("the payment is below the start height of the root")]
    BelowStart,
    #[error("the claim has no output after the payment")]
    NoOwner,
    #[error("the name is not free at the height of the claim")]
    NotFree,
    #[error("the claim does not pay the release premium and one term unit")]
    ClaimValue,
    #[error("no input of the claim spends a commit for this label and this owner output")]
    NoCommit,
    #[error("the commit is younger than the minimum commit age")]
    CommitTooYoung,
    #[error("the commit is older than the maximum commit age")]
    CommitTooOld,
    #[error("the renewal does not pay one term unit")]
    RenewalValue,
    #[error("the name is free at the height of the renewal")]
    Free,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    pub owner: Owner,
    pub claimed_at: Position,
    /// The last height at which the name resolves.
    pub expiry: u64,
}

/// The last holder of a name and the first height at which a claim can take it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub holder: Option<Holder>,
    /// The start height without a holder, else the block after the grace period.
    pub free_since: u64,
}

impl State {
    pub fn start(numbers: &Numbers) -> Self {
        State { holder: None, free_since: numbers.start_height }
    }

    /// The holder whose term or grace period covers the height.
    pub fn holder_at(&self, height: u64) -> Option<&Holder> {
        self.holder.as_ref().filter(|_| height < self.free_since)
    }

    /// True for a claim that takes effect if an input spends a good commit. Only such a claim needs its parents.
    pub fn needs_commit(&self, numbers: &Numbers, label: &str, payment: &Payment) -> bool {
        match &payment.kind {
            Kind::Claim { owner, .. } => self.claim(numbers, label, payment, owner.as_ref()).is_ok(),
            Kind::Renewal => false,
        }
    }

    /// Applies the next payment in the order of the chain.
    pub fn apply(&mut self, numbers: &Numbers, label: &str, payment: &Payment) -> Result<Effect, NoEffect> {
        let holder = match &payment.kind {
            Kind::Claim { owner, commit_ages } => {
                let holder = self.claim(numbers, label, payment, owner.as_ref())?;
                check_commit(numbers, commit_ages)?;
                holder
            }
            Kind::Renewal => self.renewal(numbers, label, payment)?,
        };
        let expiry = holder.expiry;
        self.free_since = expiry.saturating_add(numbers.grace).saturating_add(1);
        self.holder = Some(holder);
        Ok(match payment.kind {
            Kind::Claim { .. } => Effect::Claim { expiry },
            Kind::Renewal => Effect::Renewal { expiry },
        })
    }

    /// The holder after the claim, if its commit is good.
    fn claim(
        &self,
        numbers: &Numbers,
        label: &str,
        payment: &Payment,
        owner: Option<&Owner>,
    ) -> Result<Holder, NoEffect> {
        let height = payment.at.height;
        if height < numbers.start_height {
            return Err(NoEffect::BelowStart);
        }
        let owner = owner.ok_or(NoEffect::NoOwner)?.clone();
        let free_blocks = height.checked_sub(self.free_since).ok_or(NoEffect::NotFree)?;
        let paid = payment.value.checked_sub(numbers.premium_after(free_blocks)).ok_or(NoEffect::ClaimValue)?;
        let expiry = add_units(numbers, label, paid, height, height).ok_or(NoEffect::ClaimValue)?;
        Ok(Holder { owner, claimed_at: payment.at, expiry })
    }

    /// The holder after the renewal, which counts from the old expiry height.
    fn renewal(&self, numbers: &Numbers, label: &str, payment: &Payment) -> Result<Holder, NoEffect> {
        let height = payment.at.height;
        if height < numbers.start_height {
            return Err(NoEffect::BelowStart);
        }
        let holder = self.holder_at(height).ok_or(NoEffect::Free)?;
        let expiry = add_units(numbers, label, payment.value, holder.expiry, height).ok_or(NoEffect::RenewalValue)?;
        Ok(Holder { expiry, ..holder.clone() })
    }
}

/// The expiry height after a payment at `height` that adds its whole term units to `from`. None below one unit.
fn add_units(numbers: &Numbers, label: &str, paid: u64, from: u64, height: u64) -> Option<u64> {
    let units = paid.checked_div(numbers.price(label)).filter(|units| *units >= 1)?;
    let limit = height.saturating_add(numbers.max_ahead);
    let expiry = u128::from(from) + u128::from(units) * u128::from(numbers.term_unit);
    Some(u64::try_from(expiry).map_or(limit, |expiry| expiry.min(limit)))
}

fn check_commit(numbers: &Numbers, ages: &[u64]) -> Result<(), NoEffect> {
    if ages.iter().any(|age| numbers.is_commit_age(*age)) {
        return Ok(());
    }
    match ages.iter().min() {
        None => Err(NoEffect::NoCommit),
        Some(youngest) if *youngest < numbers.commit_min => Err(NoEffect::CommitTooYoung),
        Some(_) => Err(NoEffect::CommitTooOld),
    }
}

/// The state after the last payment, and what each payment did, in the order of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    pub state: State,
    pub effects: Vec<(Position, Result<Effect, NoEffect>)>,
}

/// Replays the payments from the start height. Their order does not matter, and a repeated output counts once.
pub fn replay(numbers: &Numbers, label: &str, payments: &[Payment]) -> Replay {
    replay_until(numbers, label, payments, u64::MAX)
}

fn replay_until(numbers: &Numbers, label: &str, payments: &[Payment], last: u64) -> Replay {
    let mut sorted: Vec<_> = payments.iter().filter(|p| p.at.height <= last).collect();
    sorted.sort_by_key(|p| p.key());
    sorted.dedup_by_key(|p| p.key());
    let mut state = State::start(numbers);
    let effects = sorted.into_iter().map(|p| (p.at, state.apply(numbers, label, p))).collect();
    Replay { state, effects }
}

/// Sorts the payments, drops a repeated output and sets the commit ages of each claim that needs its parents.
/// `read` gives these ages. It runs for no other payment.
pub fn fill_commit_ages<E>(
    numbers: &Numbers,
    label: &str,
    payments: &mut Vec<Payment>,
    mut read: impl FnMut(&Payment) -> Result<Vec<u64>, E>,
) -> Result<(), E> {
    payments.sort_by_key(|p| p.key());
    payments.dedup_by_key(|p| p.key());
    let mut state = State::start(numbers);
    for payment in payments.iter_mut() {
        if state.needs_commit(numbers, label, payment) {
            let ages = read(payment)?;
            if let Kind::Claim { commit_ages, .. } = &mut payment.kind {
                *commit_ages = ages;
            }
        }
        // a payment without effect leaves the state as it is
        state.apply(numbers, label, payment).ok();
    }
    Ok(())
}

/// The state of a name for a reader who trusts the source of the payments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameState {
    /// The name resolves.
    Held,
    /// The tip is in the grace period. A renewal takes effect only below the height `State::free_since`.
    Grace,
    /// The name looks free, but a payment waits for the confirmation depth, or the root has not started.
    Pending,
    /// A claim in the next block can take the name.
    Free,
}

/// The state of a name at one tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    pub tip: u64,
    /// The replay of the payments that have the confirmation depth.
    pub settled: Replay,
    /// The replay of every confirmed payment.
    pub confirmed: Replay,
    pub state: NameState,
}

/// `payments` holds every confirmed payment from the start height on. Payments above the tip do not count.
pub fn standing(numbers: &Numbers, label: &str, payments: &[Payment], tip: u64) -> Standing {
    let waiting = numbers.confirmations.saturating_sub(1);
    let settled = match tip.checked_sub(waiting) {
        Some(last) => replay_until(numbers, label, payments, last),
        None => replay(numbers, label, &[]),
    };
    let confirmed = replay_until(numbers, label, payments, tip);
    let next = tip.saturating_add(1);
    let state = match settled.state.holder_at(tip) {
        Some(holder) if tip <= holder.expiry => NameState::Held,
        Some(_) => NameState::Grace,
        None if confirmed.state.holder_at(tip).is_some() || next < numbers.start_height => NameState::Pending,
        None => NameState::Free,
    };
    Standing { tip, settled, confirmed, state }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    const LABEL: &str = "alice";

    fn payment(height: u64, value: u64, kind: Kind) -> Payment {
        let at = Position { height, index: 1, vout: 0 };
        Payment { at, txid: Txid::all_zeros(), value, kind }
    }

    fn claim(height: u64, value: u64, commit_ages: &[u64]) -> Payment {
        let owner = Owner { outpoint: OutPoint::null(), script: ScriptBuf::new() };
        payment(height, value, Kind::Claim { owner: Some(owner), commit_ages: commit_ages.to_vec() })
    }

    fn renewal(height: u64, value: u64) -> Payment {
        payment(height, value, Kind::Renewal)
    }

    fn states(confirmations: u64, payments: &[Payment], tips: impl IntoIterator<Item = u64>) -> Vec<NameState> {
        let numbers = Numbers { confirmations, ..Numbers::regtest() };
        tips.into_iter().map(|tip| standing(&numbers, LABEL, payments, tip).state).collect()
    }

    #[test]
    fn a_claim_counts_from_the_confirmation_depth_on() {
        use NameState::{Free, Held, Pending};
        let claims = [claim(176, 1_000, &[3])];
        assert_eq!(states(2, &claims, 175..=178), [Free, Pending, Held, Held]);
        assert_eq!(states(6, &claims, 175..=182), [Free, Pending, Pending, Pending, Pending, Pending, Held, Held]);
        assert_eq!(states(1, &claims, 175..=176), [Free, Held]);

        let numbers = Numbers::regtest();
        let waiting = standing(&numbers, LABEL, &claims, 176);
        assert_eq!((waiting.settled.state.holder, waiting.settled.effects.len()), (None, 0));
        let effect = Effect::Claim { expiry: 196 };
        assert_eq!(waiting.confirmed.effects, [(claims[0].at, Ok(effect))]);
    }

    #[test]
    fn a_renewal_in_the_last_grace_block_waits_for_the_depth() {
        use NameState::{Free, Grace, Held, Pending};
        let payments = [claim(176, 1_000, &[3]), renewal(204, 1_000)];
        // with the greater depth the grace period ends before the renewal counts
        assert_eq!(states(6, &payments, 203..=209), [Grace, Grace, Pending, Pending, Pending, Pending, Held]);
        assert_eq!(states(2, &payments, 203..=209), [Grace, Grace, Held, Held, Held, Held, Held]);
        assert_eq!(states(6, &payments[..1], 203..=209), [Grace, Grace, Free, Free, Free, Free, Free]);
        assert_eq!(states(6, &payments, [216, 217, 224, 225]), [Held, Grace, Grace, Free]);
    }

    #[test]
    fn a_payment_without_effect_changes_no_state() {
        use NameState::Free;
        let without_effect = [claim(176, 1_000, &[]), claim(177, 999, &[3]), renewal(178, 9_000)];
        for confirmations in [2, 6] {
            assert_eq!(states(confirmations, &without_effect, 175..=190), [Free; 16]);
        }
    }

    #[test]
    fn a_root_that_has_not_started_sells_nothing() {
        use NameState::{Free, Pending};
        // a claim at the start height confirms after the tip before it
        for confirmations in [2, 6] {
            assert_eq!(states(confirmations, &[], [0, 4, 148, 149, 150]), [Pending, Pending, Pending, Free, Free]);
        }
    }

    #[test]
    fn only_a_claim_that_could_take_effect_needs_its_commit() {
        let numbers = Numbers::regtest();
        let mut no_owner = claim(177, 1_000, &[]);
        no_owner.kind = Kind::Claim { owner: None, commit_ages: vec![] };
        let mut payments = vec![
            claim(149, 9_000, &[]),
            claim(176, 999, &[]),
            no_owner,
            claim(178, 1_000, &[]),
            claim(179, 1_000, &[]),
            claim(180, 1_000, &[]),
            renewal(181, 1_000),
            renewal(181, 1_000),
            claim(227, 5_000, &[]),
            claim(228, 5_000, &[]),
        ];
        let mut asked = vec![];
        let read = |p: &Payment| {
            asked.push(p.at.height);
            Ok::<_, ()>(if p.at.height == 178 { vec![2] } else { vec![3] })
        };
        assert_eq!(fill_commit_ages(&numbers, LABEL, &mut payments, read), Ok(()));
        // the second renewal is the same output, so it adds no term unit
        assert_eq!((asked, payments.len()), (vec![178, 179, 228], 9));
        assert_eq!(replay(&numbers, LABEL, &payments).state.holder.map(|h| h.expiry), Some(248));

        let failing = fill_commit_ages(&numbers, LABEL, &mut payments, |_| Err("no answer"));
        assert_eq!(failing, Err("no answer"));
    }

    #[test]
    fn two_payments_at_one_place_do_not_depend_on_the_order_of_the_source() {
        let numbers = Numbers::regtest();
        let by = |n: u8, value| Payment { txid: Txid::from_byte_array([n; 32]), ..claim(176, value, &[]) };
        let result = |mut payments: Vec<Payment>| {
            fill_commit_ages(&numbers, LABEL, &mut payments, |_| Ok::<_, ()>(vec![3])).unwrap();
            let sorted = replay(&numbers, LABEL, &payments);
            payments.reverse();
            assert_eq!(replay(&numbers, LABEL, &payments), sorted);
            (sorted.state.holder.map(|h| h.expiry), sorted.effects.into_iter().map(|(_, e)| e).collect::<Vec<_>>())
        };
        let expected = (Some(196), vec![Ok(Effect::Claim { expiry: 196 }), Err(NoEffect::NotFree)]);
        assert_eq!(result(vec![by(1, 1_000), by(2, 2_000)]), expected);
        assert_eq!(result(vec![by(2, 2_000), by(1, 1_000), by(2, 2_000)]), expected);
    }

    #[test]
    fn the_largest_values_do_not_overflow() {
        let numbers = Numbers { term_unit: u64::MAX, max_ahead: u64::MAX, prices: vec![1], ..Numbers::regtest() };
        let payments = [claim(176, u64::MAX, &[3]), renewal(177, u64::MAX)];
        assert_eq!(replay(&numbers, LABEL, &payments).state.holder.map(|h| h.expiry), Some(u64::MAX));
        assert_eq!(standing(&numbers, LABEL, &payments, u64::MAX - 1).state, NameState::Held);
        let late = [claim(u64::MAX - 1, u64::MAX, &[3])];
        assert_eq!(standing(&Numbers::regtest(), LABEL, &late, u64::MAX - 1).state, NameState::Pending);
    }
}
