//! The next step of a registration by the present state of the chain. It uses no network and no file.
use std::fmt;

use bitcoin::Script;
use rgb_names::numbers::Numbers;
use rgb_names::replay::{NameState, Standing};
use serde::{Deserialize, Serialize};

use crate::rules::{claim_value, first_claim_tip, last_claim_tip};

/// The confirmed transaction that spends the output of a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spender {
    Claim,
    Cancel,
    /// Another program with the same seed.
    Other,
}

/// Why the wallet takes the bitcoin of a commit back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reason {
    /// Another claim took effect.
    Rival,
    /// A claim could confirm only behind the maximum commit age.
    Age,
    /// The claim of another program already gave the name to this wallet.
    Own,
    /// The user gave the registration up.
    User,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Reason::Rival => "another claim took the name first",
            Reason::Age => "the commit is almost too old for a claim",
            Reason::Own => "a transaction of someone else already gave the name to this wallet",
            Reason::User => "you gave the registration up",
        })
    }
}

/// What the chain shows about one commit at one tip.
#[derive(Clone, Copy, Debug)]
pub struct Sight<'a> {
    pub tip: u64,
    /// None if the state of the name is unknown.
    pub standing: Option<&'a Standing>,
    /// The owner script of the commit.
    pub owner: &'a Script,
    /// The height of the commit, if it is confirmed.
    pub commit: Option<u64>,
    /// The confirmed spend of the commit output with its height.
    pub spend: Option<(Spender, u64)>,
    /// The payment of the claim that is on the disk.
    pub claim: Option<u64>,
    /// Why the wallet cancels, if it decided so before.
    pub cancel: Option<Reason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Sends the commit, also if it was sent before, or its next version.
    Commit,
    /// The claim is possible from the tip `from` on.
    WaitForAge {
        from: u64,
    },
    /// The name is not free, or its state is unknown.
    WaitForState,
    /// Signs and sends a claim with this payment.
    Claim {
        value: u64,
    },
    /// Sends the claim on the disk, also if it was sent before, or a version with a higher fee.
    RepeatClaim,
    Cancel(Reason),
    /// The spend has its confirmation depth at the tip `at`.
    WaitForDepth {
        by: Spender,
        at: u64,
    },
    End(Spender),
}

pub fn decide(numbers: &Numbers, label: &str, sight: &Sight) -> Step {
    let Sight { tip, standing, .. } = *sight;
    if let Some((by, height)) = sight.spend {
        let at = height.saturating_add(numbers.confirmations.saturating_sub(1));
        return if tip < at { Step::WaitForDepth { by, at } } else { Step::End(by) };
    }
    let Some(commit) = sight.commit else {
        return Step::Commit;
    };
    match standing.and_then(|standing| standing.confirmed.state.holder_at(tip)) {
        Some(holder) if *holder.owner.script == *sight.owner => return Step::Cancel(Reason::Own),
        Some(_) => return Step::Cancel(Reason::Rival),
        None => (),
    }
    if tip > last_claim_tip(numbers, commit) {
        return Step::Cancel(Reason::Age);
    }
    if let Some(reason) = sight.cancel {
        return Step::Cancel(reason);
    }
    let from = first_claim_tip(numbers, commit);
    if tip < from {
        return Step::WaitForAge { from };
    }
    let free = standing.filter(|standing| standing.state == NameState::Free);
    let value = free.zip(tip.checked_add(1)).and_then(|(standing, next)| {
        // the free-since height comes from every confirmed payment
        claim_value(numbers, label, &standing.confirmed.state, next)
    });
    match (value, sight.claim) {
        (None, _) => Step::WaitForState,
        (Some(value), Some(paid)) if value <= paid => Step::RepeatClaim,
        (Some(value), _) => Step::Claim { value },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::{OutPoint, ScriptBuf, Txid};
    use rgb_names::replay::{Kind, Owner, Payment, Position, standing};

    const LABEL: &str = "alice";
    /// The height of the commit in each test.
    const COMMIT: u64 = 200;

    fn script(byte: u8) -> ScriptBuf {
        ScriptBuf::from(vec![byte; 34])
    }

    fn claim(height: u64, owner: u8) -> Payment {
        let owner = Owner { outpoint: OutPoint::null(), script: script(owner) };
        let kind = Kind::Claim { owner: Some(owner), commit_ages: vec![3] };
        Payment { at: Position { height, index: 1, vout: 0 }, txid: Txid::all_zeros(), value: 1_000, kind }
    }

    fn at(tip: u64, payments: &[Payment], change: impl Fn(&mut Sight)) -> Step {
        let numbers = Numbers::regtest();
        let standing = standing(&numbers, LABEL, payments, tip);
        let owner = script(1);
        let mut sight = Sight {
            tip,
            standing: Some(&standing),
            owner: &owner,
            commit: Some(COMMIT),
            spend: None,
            claim: None,
            cancel: None,
        };
        change(&mut sight);
        decide(&numbers, LABEL, &sight)
    }

    #[test]
    fn a_claim_between_the_ages() {
        let steps: Vec<_> = (200..=208).map(|tip| at(tip, &[], |_| ())).collect();
        let (wait, claim) = (Step::WaitForAge { from: 202 }, Step::Claim { value: 1_000 });
        let cancel = Step::Cancel(Reason::Age);
        assert_eq!(steps, [wait, wait, claim, claim, claim, claim, claim, cancel, cancel]);
        assert_eq!(at(300, &[], |s| s.commit = None), Step::Commit);
    }

    #[test]
    fn no_claim_in_another_state() {
        for tip in 200..=206 {
            let step = at(tip, &[], |s| s.standing = None);
            let expected = if tip < 202 { Step::WaitForAge { from: 202 } } else { Step::WaitForState };
            assert_eq!(step, expected, "{tip}");
            // a claim on the disk is not sent either
            let step = at(tip, &[], |s| (s.standing, s.claim) = (None, Some(1_000)));
            assert_eq!(step, expected, "{tip}");
        }
        // held, and pending below the depth
        for height in [201, 202, 203] {
            assert_eq!(at(203, &[claim(height, 2)], |_| ()), Step::Cancel(Reason::Rival));
            assert_eq!(at(203, &[claim(height, 2)], |s| s.claim = Some(1_000)), Step::Cancel(Reason::Rival));
        }
        // the grace period of a claim whose term ended at 200
        assert_eq!(at(203, &[claim(180, 2)], |_| ()), Step::Cancel(Reason::Rival));
        // the root starts later
        let later = Numbers { start_height: 206, ..Numbers::regtest() };
        let standing = standing(&later, LABEL, &[], 203);
        let owner = script(1);
        let sight = Sight {
            tip: 203,
            standing: Some(&standing),
            owner: &owner,
            commit: Some(COMMIT),
            spend: None,
            claim: None,
            cancel: None,
        };
        assert_eq!((standing.state, decide(&later, LABEL, &sight)), (NameState::Pending, Step::WaitForState));
    }

    #[test]
    fn a_claim_on_the_disk_is_sent_again_until_the_margin() {
        let sent = |tip| at(tip, &[], |s| s.claim = Some(1_000));
        assert_eq!([203, 206, 207].map(sent), [Step::RepeatClaim, Step::RepeatClaim, Step::Cancel(Reason::Age)]);
        // after a shorter chain the premium is higher than the payment on the disk
        let dear = Numbers { start_height: 201, ..Numbers::regtest() };
        let standing = standing(&dear, LABEL, &[], 203);
        let owner = script(1);
        let sight = |claim| Sight {
            tip: 203,
            standing: Some(&standing),
            owner: &owner,
            commit: Some(COMMIT),
            spend: None,
            claim,
            cancel: None,
        };
        assert_eq!(decide(&dear, LABEL, &sight(Some(3_000))), Step::Claim { value: 5_000 });
        assert_eq!(decide(&dear, LABEL, &sight(Some(5_000))), Step::RepeatClaim);
    }

    #[test]
    fn a_cancel_stays_a_cancel() {
        for tip in 200..=206 {
            assert_eq!(at(tip, &[], |s| s.cancel = Some(Reason::Rival)), Step::Cancel(Reason::Rival), "{tip}");
        }
        // unknown state: only the age counts
        assert_eq!(at(207, &[], |s| s.standing = None), Step::Cancel(Reason::Age));
    }

    #[test]
    fn a_claim_of_someone_else_with_the_own_script() {
        assert_eq!(at(204, &[claim(204, 1)], |s| s.claim = Some(1_000)), Step::Cancel(Reason::Own));
    }

    #[test]
    fn a_spend_needs_the_depth() {
        for by in [Spender::Claim, Spender::Cancel, Spender::Other] {
            let step = |tip| at(tip, &[claim(204, 1)], |s| s.spend = Some((by, 204)));
            assert_eq!([204, 205, 250].map(step), [Step::WaitForDepth { by, at: 205 }, Step::End(by), Step::End(by)]);
        }
    }
}
