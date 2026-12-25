//! Decides the next step of an offer. It looks only at what stands on the disk and in the chain, so a start behind a stop
//! at any place takes the same step.

/// The answer for the payment of an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// No payment came.
    Nothing,
    /// The yes stands on the disk, and the payment is not sent. The wallet does not know the yes yet.
    YesOnDisk,
    Yes,
    No,
}

/// The first coin of the token of a sale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstCoinState {
    /// It has the confirmations of the settings, or the offer is a renewal.
    Good,
    /// It has too few confirmations, or a transaction without a block spends it.
    Young,
    /// A block spends it.
    Spent,
}

/// What is known about an offer at the newest block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The height of the newest block.
    pub tip: u32,
    /// The confirmations of the settings.
    pub confirmations: u32,
    pub pay_until: u32,
    pub append_until: u32,
    pub said: Said,
    /// The height of the block with the payment, which the own node has too.
    pub paid_at: Option<u32>,
    pub first_coin: FirstCoinState,
    /// The append of the offer stands in the journal, or this is not known.
    pub has_append: bool,
    /// The program has decided before that the payment goes back.
    pub goes_back: bool,
}

/// Why a payment goes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    #[error("the answer was a no")]
    AfterNo,
    #[error("its block came behind the last payment block")]
    Late,
    #[error("the last append block came before the append")]
    NoAppend,
    #[error("the first coin of the token is spent")]
    FirstCoin,
    /// The entry says why.
    #[error("the program decided it before")]
    Before,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// There is nothing to do at this block.
    Wait,
    /// The wallet takes the payment, and the network gets it.
    Send,
    /// The yes becomes a no, because the last payment block came first. Nobody sends the payment.
    TurnToNo,
    /// The line can stand in the next append.
    Append,
    /// The payment goes back.
    GiveBack(Why),
}

impl Facts {
    /// The payment is in time if it gets a block now.
    pub fn is_payable(&self) -> bool {
        self.tip < self.pay_until
    }

    /// An accepted payment holds its name. Without a block it does so only until its last payment block has passed.
    pub fn holds_name(&self) -> bool {
        let is_in_time = self.paid_at.map_or(self.is_payable(), |height| height <= self.pay_until);
        matches!(self.said, Said::Yes | Said::YesOnDisk) && !self.goes_back && is_in_time
    }

    pub fn next(&self) -> Next {
        match self.said {
            Said::Nothing => return Next::Wait,
            Said::YesOnDisk if self.is_payable() => return Next::Send,
            Said::YesOnDisk => return Next::TurnToNo,
            Said::Yes | Said::No => {}
        }
        let Some(height) = self.paid_at else { return Next::Wait };
        let is_deep = self.tip.saturating_add(1) >= height.saturating_add(self.confirmations);
        let why = match self.said {
            _ if self.goes_back => Some(Why::Before),
            Said::No => Some(Why::AfterNo),
            // nothing goes back while the line can still come into the log
            _ if self.has_append => return Next::Wait,
            _ if height > self.pay_until => Some(Why::Late),
            _ if self.first_coin == FirstCoinState::Spent => Some(Why::FirstCoin),
            _ if self.tip >= self.append_until => Some(Why::NoAppend),
            _ => None,
        };
        match why {
            _ if !is_deep => Next::Wait,
            Some(why) => Next::GiveBack(why),
            None if self.first_coin == FirstCoinState::Good => Next::Append,
            None => Next::Wait,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sale whose payment has the block 101 and 3 confirmations.
    const PAID: Facts = Facts {
        tip: 103,
        confirmations: 3,
        pay_until: 106,
        append_until: 112,
        said: Said::Yes,
        paid_at: Some(101),
        first_coin: FirstCoinState::Good,
        has_append: false,
        goes_back: false,
    };

    #[test]
    fn the_append_waits_for_the_confirmations() {
        assert_eq!(PAID.next(), Next::Append);
        assert_eq!(Facts { tip: 102, ..PAID }.next(), Next::Wait);
        assert_eq!(Facts { confirmations: 4, ..PAID }.next(), Next::Wait);
        assert_eq!(Facts { confirmations: 4, tip: 104, ..PAID }.next(), Next::Append);
        assert_eq!(Facts { first_coin: FirstCoinState::Young, ..PAID }.next(), Next::Wait);
        assert_eq!(Facts { paid_at: None, ..PAID }.next(), Next::Wait);
        assert_eq!(Facts { has_append: true, ..PAID }.next(), Next::Wait);
        // a payment in its last block still gets its append
        assert_eq!(Facts { paid_at: Some(106), tip: 108, ..PAID }.next(), Next::Append);
    }

    #[test]
    fn a_yes_on_the_disk_is_no_answer_yet() {
        let fresh = Facts { said: Said::YesOnDisk, paid_at: None, tip: 105, ..PAID };
        assert_eq!(fresh.next(), Next::Send);
        assert_eq!(Facts { tip: 106, ..fresh }.next(), Next::TurnToNo);
        assert_eq!(Facts { said: Said::Nothing, ..fresh }.next(), Next::Wait);
    }

    #[test]
    fn what_goes_back() {
        for (facts, why) in [
            (Facts { said: Said::No, ..PAID }, Why::AfterNo),
            (Facts { paid_at: Some(107), tip: 109, ..PAID }, Why::Late),
            (Facts { first_coin: FirstCoinState::Spent, ..PAID }, Why::FirstCoin),
            (Facts { tip: 112, ..PAID }, Why::NoAppend),
            (Facts { tip: 112, first_coin: FirstCoinState::Young, ..PAID }, Why::NoAppend),
            (Facts { goes_back: true, has_append: true, ..PAID }, Why::Before),
        ] {
            assert_eq!(facts.next(), Next::GiveBack(why), "{facts:?}");
            // one confirmation less, or no block
            let height = facts.paid_at.unwrap();
            assert_eq!(Facts { confirmations: facts.tip + 2 - height, ..facts }.next(), Next::Wait, "{facts:?}");
            assert_eq!(Facts { paid_at: None, ..facts }.next(), Next::Wait, "{facts:?}");
        }
        assert_eq!(Facts { tip: 111, first_coin: FirstCoinState::Young, ..PAID }.next(), Next::Wait);
        // the append has begun, so nothing goes back
        for facts in [
            Facts { tip: 112, ..PAID },
            Facts { first_coin: FirstCoinState::Spent, ..PAID },
            Facts { paid_at: Some(107), tip: 112, ..PAID },
        ] {
            assert_eq!(Facts { has_append: true, ..facts }.next(), Next::Wait, "{facts:?}");
        }
    }

    #[test]
    fn who_holds_the_name() {
        let waits = Facts { paid_at: None, tip: 105, ..PAID };
        assert!(PAID.holds_name() && waits.holds_name());
        assert!(Facts { said: Said::YesOnDisk, ..waits }.holds_name());
        assert!(!Facts { tip: 106, ..waits }.holds_name());
        assert!(Facts { paid_at: Some(106), tip: 106, ..PAID }.holds_name());
        assert!(!Facts { paid_at: Some(107), tip: 107, ..PAID }.holds_name());
        assert!(!Facts { said: Said::No, ..waits }.holds_name());
        assert!(!Facts { said: Said::Nothing, ..waits }.holds_name());
        assert!(!Facts { goes_back: true, ..PAID }.holds_name());
    }
}
