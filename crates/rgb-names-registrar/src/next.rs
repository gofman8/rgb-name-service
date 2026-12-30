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
    /// The payment comes behind the append, in the transaction that also moves the token.
    pub is_exchange: bool,
    /// The append itself holds the payment.
    pub is_inside: bool,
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
    /// The program has decided before that the payment goes back, or that the exchange has ended.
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
    /// The wallet takes the payment, and the network gets it. If the last payment block came first and the network does
    /// not have it yet, the yes becomes a no.
    Send,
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

    /// An exchange that waits for its append or for its payment.
    pub fn is_open(&self) -> bool {
        let is_in_time = self.is_payable() && (self.has_append || self.tip < self.append_until);
        self.is_exchange && self.said == Said::Nothing && !self.goes_back && is_in_time
    }

    /// An accepted payment holds its name. Without a block it does so only until its last payment block has passed. An
    /// exchange holds its name from the offer on, and the transaction that also moves the token keeps it.
    pub fn holds_name(&self) -> bool {
        if self.is_exchange {
            return self.is_open() || matches!(self.said, Said::Yes | Said::YesOnDisk) && !self.goes_back;
        }
        let is_paid_in_time = self.paid_at.map_or(self.is_payable(), |height| height <= self.pay_until);
        // the writer says when such an append gives way
        let is_in_time = self.is_inside || is_paid_in_time;
        matches!(self.said, Said::Yes | Said::YesOnDisk) && !self.goes_back && is_in_time
    }

    /// An exchange that counts for the limit of open orders: until its payment has a block, the registrar can keep a
    /// name that it wrote for nothing.
    pub fn takes_place(&self) -> bool {
        self.is_exchange && self.holds_name() && self.paid_at.is_none()
    }

    pub fn next(&self) -> Next {
        match self.said {
            Said::Nothing => {
                let is_ready = self.is_open() && !self.has_append && self.first_coin == FirstCoinState::Good;
                return if is_ready { Next::Append } else { Next::Wait };
            }
            Said::YesOnDisk => return Next::Send,
            // nobody has paid without the token
            Said::Yes | Said::No if self.is_exchange => return Next::Wait,
            Said::Yes if self.is_inside && !self.goes_back && !self.has_append => return Next::Append,
            // nobody has paid without the line. Only the writer knows a line in the chain that never counts
            Said::Yes | Said::No if self.is_inside && !self.goes_back => return Next::Wait,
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
    use rgb_names_check::equal;

    use super::*;

    /// A sale whose payment has the block 101 and 3 confirmations.
    const PAID: Facts = Facts {
        is_exchange: false,
        is_inside: false,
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
        assert_eq!(Facts { tip: 106, ..fresh }.next(), Next::Send);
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

    /// The entry comes first, and nothing ever goes back.
    #[test]
    fn an_exchange_waits_for_its_payment_behind_the_append() {
        let fresh = Facts {
            is_exchange: true,
            append_until: 106,
            pay_until: 112,
            said: Said::Nothing,
            paid_at: None,
            tip: 100,
            ..PAID
        };
        assert_eq!((fresh.next(), fresh.is_open(), fresh.holds_name()), (Next::Append, true, true));
        assert_eq!(Facts { first_coin: FirstCoinState::Young, ..fresh }.next(), Next::Wait);
        let late = Facts { tip: 106, ..fresh };
        assert_eq!((late.next(), late.is_open(), late.holds_name()), (Next::Wait, false, false));
        let written = Facts { has_append: true, tip: 111, ..fresh };
        assert_eq!((written.next(), written.is_open(), written.holds_name()), (Next::Wait, true, true));
        let over = Facts { tip: 112, ..written };
        assert_eq!((over.next(), over.is_open(), over.holds_name()), (Next::Wait, false, false));
        assert_eq!(Facts { said: Said::YesOnDisk, ..over }.next(), Next::Send);
        let sold = Facts { said: Said::Yes, tip: 200, ..written };
        assert_eq!((sold.next(), sold.is_open(), sold.holds_name()), (Next::Wait, false, true));
        let gone = Facts { goes_back: true, ..sold };
        assert_eq!((gone.next(), gone.holds_name()), (Next::Wait, false));
        assert_eq!(Facts { said: Said::No, paid_at: Some(101), ..written }.next(), Next::Wait);
        // a payment that comes first needs no open exchange
        assert!(!PAID.is_open() && !Facts { said: Said::Nothing, ..PAID }.is_open());
    }

    /// Nobody has paid without the line, so only the writer ends such an append or gives its payment back.
    #[test]
    fn an_append_that_holds_its_payment() {
        let fresh = Facts { is_inside: true, paid_at: None, ..PAID };
        for tip in [103, 106, 112, 200] {
            let ready = Facts { tip, ..fresh };
            assert_eq!((ready.next(), ready.holds_name()), (Next::Append, true), "{tip}");
            let begun = Facts { has_append: true, ..ready };
            assert_eq!((begun.next(), begun.holds_name()), (Next::Wait, true), "{tip}");
            let written = Facts { paid_at: Some(tip), tip: tip + 9, ..begun };
            assert_eq!((written.next(), written.holds_name()), (Next::Wait, true), "{tip}");
        }
        assert!(!fresh.is_open() && !fresh.takes_place());
        // it gave way, and somebody can still send it
        let void = Facts { said: Said::No, ..fresh };
        assert_eq!((void.next(), void.holds_name()), (Next::Wait, false));
        let sent = [false, true].map(|has_append| Facts { paid_at: Some(101), tip: 200, has_append, ..void }.next());
        equal(
            "REQ-142",
            "paid-line-gives-nothing-back",
            sent,
            [Next::Wait; 2],
            "the line and its payment have a block",
        );
        // its line never counts
        for said in [Said::Yes, Said::No] {
            let lost = Facts { said, goes_back: true, paid_at: Some(101), has_append: true, ..fresh };
            assert_eq!((lost.next(), lost.holds_name()), (Next::GiveBack(Why::Before), false));
            assert_eq!(Facts { tip: 102, ..lost }.next(), Next::Wait);
            assert_eq!(Facts { paid_at: None, ..lost }.next(), Next::Wait);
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
