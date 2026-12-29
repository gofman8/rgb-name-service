//! What the registrar sells, for how much and until when. It asks nobody, so every thread can answer a question for a
//! price.
use std::collections::{BTreeMap, BTreeSet};

use bitcoin::OutPoint;
use bitcoin::hashes::Hash;
use rgb_names::audit_log::{FirstCoin, Id, Line};
use rgb_names::label::label_ok;
use rgb_names::offer::Currency;

use crate::effect::NoEffect;
use crate::sales::{LogState, Status};

/// The reason of a no as the wallet gets it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum No {
    #[error("other-root")]
    OtherRoot,
    #[error("label")]
    Label,
    #[error("refused-name")]
    RefusedName,
    #[error("taken")]
    Taken,
    #[error("not-held")]
    NotHeld,
    #[error("other-token")]
    OtherToken,
    #[error("term-unit {0}")]
    TermUnit(u32),
    #[error("term-maximum")]
    TermMaximum,
    #[error("too-late")]
    TooLate,
    #[error("currency")]
    Currency,
    #[error("refund")]
    Refund,
    #[error("first-coin")]
    FirstCoin,
    #[error("log-coin")]
    LogCoin,
    #[error("stopped")]
    Stopped,
    #[error("no-offer")]
    NoOffer,
    #[error("late")]
    Late,
    #[error("paid")]
    Paid,
    #[error("line")]
    Line,
    #[error("amount")]
    Amount,
    #[error("transaction {0}")]
    Transaction(String),
    #[error("low-fee")]
    LowFee,
    #[error("coin")]
    Coin,
    #[error("consignment")]
    Consignment,
    #[error("young-history")]
    YoungHistory,
}

/// Why a question gets no good answer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("{0}")]
    No(#[from] No),
    /// The program cannot answer now, and the wallet asks again.
    #[error("later: {0}")]
    Later(String),
}

/// What somebody wants to buy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wish {
    pub root: Id,
    pub label: String,
    /// In blocks.
    pub term: u32,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A question for a price names no first coin.
    Sale(Option<FirstCoin>),
    /// A question for a price names no token.
    Renewal(Option<Id>),
}

/// The line that a wish gives now, and the last blocks of its offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub line: Line,
    pub end: u32,
    pub token: Id,
    pub pay_until: u32,
    pub append_until: u32,
}

/// What the accepted payments hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    pub names: BTreeSet<String>,
    /// The accepted payments whose append has not begun.
    pub waiting: u64,
}

/// The settings of a sale.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shop {
    pub root: Id,
    /// The blocks of the smallest term. Each term is a multiple of it.
    pub unit: u32,
    /// The amount of each currency for one unit of the term.
    pub prices: BTreeMap<String, (Currency, u64)>,
    pub refused_names: BTreeSet<String>,
    /// The confirmations that a payment and a first coin need.
    pub confirmations: u8,
    /// The blocks from an offer to its last payment block and to its last append block.
    pub pay_blocks: u32,
    pub append_blocks: u32,
}

/// The first coin of a question for a price: any output but the null output gives the same answer.
fn any_coin() -> FirstCoin {
    let first_coin = OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), 0);
    FirstCoin { first_coin, time: 0, random_number: 0 }
}

impl Shop {
    /// The amount for a term. None: the registrar does not take this currency.
    pub fn amount(&self, currency: &Currency, term: u32) -> Option<u64> {
        let (_, price) = self.prices.get(&currency.to_string())?;
        Some(price.saturating_mul((term / self.unit.max(1)).into()))
    }

    pub fn amounts(&self, term: u32) -> BTreeMap<String, String> {
        let amount = |currency| self.amount(currency, term).unwrap_or_default().to_string();
        self.prices.iter().map(|(name, (currency, _))| (name.clone(), amount(currency))).collect()
    }

    /// The last payment block and the last append block of an offer that is made at the newest block `tip`. `end` is the
    /// end of its line. `last` is the last grace block of a name that is renewed. None: no payment can be in time.
    pub fn last_blocks(&self, tip: u32, end: u32, last: Option<u64>) -> Option<(u32, u32)> {
        let last = last.map_or(u32::MAX, |last| u32::try_from(last).unwrap_or(u32::MAX));
        let append = tip.saturating_add(self.append_blocks).min(end.checked_sub(1)?).min(last);
        // a payment in its last block still gets its confirmations before the last append block
        let latest = append.checked_sub(u32::from(self.confirmations) + 1)?;
        let pay = tip.saturating_add(self.pay_blocks).min(latest);
        (pay > tip).then_some((pay, append))
    }

    /// The line and the last blocks of an offer for this wish, or why there is none.
    pub fn plan(&self, wish: &Wish, status: &Status, held: &Held) -> Result<Plan, Refusal> {
        if wish.root != self.root {
            return Err(No::OtherRoot.into());
        }
        let Some(names) = &status.names else { return Err(Refusal::Later("the log is not read yet".into())) };
        let label = wish.label.as_bytes();
        if !label_ok(label, names.rules.smallest_label, names.rules.largest_label) {
            return Err(No::Label.into());
        }
        if self.refused_names.contains(&wish.label) {
            return Err(No::RefusedName.into());
        }
        if wish.term == 0 || !wish.term.is_multiple_of(self.unit) {
            return Err(No::TermUnit(self.unit).into());
        }
        self.writes(status, held)?;
        if held.names.contains(&wish.label) {
            return Err(No::Taken.into());
        }
        // the height of the next append
        let height = names.tip.saturating_add(1);
        let held = names.later.names.get(label).filter(|held| !held.is_over(height.into()));
        let token = |held: &rgb_names_verify::logs::Held| {
            let token = names.token(label, held).map_err(|_| Refusal::from(No::Label))?;
            Ok::<_, Refusal>(token.to_byte_array())
        };
        let (line, end, token, last) = match (wish.kind, held) {
            (Kind::Sale(first), _) => {
                let (first, end) = (first.unwrap_or_else(any_coin), height.saturating_add(wish.term));
                let own = rgb_names_verify::logs::Held { first, end, last: 0, append: 0 };
                (Line::Sale { label: label.into(), first, end }, end, token(&own)?, None)
            }
            (Kind::Renewal(_), None) => return Err(No::NotHeld.into()),
            (Kind::Renewal(wanted), Some(held)) => {
                let (token, end) = (token(held)?, held.end.saturating_add(wish.term));
                if wanted.is_some_and(|wanted| wanted != token) {
                    return Err(No::OtherToken.into());
                }
                (Line::Renewal { label: label.into(), token, end }, end, token, Some(held.last))
            }
        };
        match status.check(&line) {
            Some(Ok(())) => {}
            Some(Err(why)) => return Err(no_effect(why).into()),
            None => return Err(Refusal::Later("the log is not read yet".into())),
        }
        let (pay_until, append_until) = self.last_blocks(names.tip, end, last).ok_or(No::TooLate)?;
        Ok(Plan { line, end, token, pay_until, append_until })
    }

    /// Ok if the program can write one more line than the ones that are paid.
    pub fn writes(&self, status: &Status, held: &Held) -> Result<(), Refusal> {
        match status.state {
            LogState::Open if status.can_pay > held.waiting => Ok(()),
            LogState::Open => Err(No::LogCoin.into()),
            LogState::Unknown => Err(Refusal::Later("the state of the log is unknown".into())),
            LogState::Link | LogState::Alarm(_) | LogState::Ended(_) => Err(No::Stopped.into()),
        }
    }
}

fn no_effect(why: NoEffect) -> No {
    match why {
        NoEffect::Label => No::Label,
        NoEffect::NullOutput => No::FirstCoin,
        NoEffect::Taken => No::Taken,
        NoEffect::Free => No::NotHeld,
        NoEffect::OtherToken => No::OtherToken,
        NoEffect::Cut(_) => No::TermMaximum,
        NoEffect::Over => No::TooLate,
        NoEffect::NotLater | NoEffect::Key | NoEffect::Settings | NoEffect::Zone | NoEffect::Entry(_) => No::Line,
    }
}

/// Why the line of an offer cannot be written any more. Somebody else can have the name by now.
pub fn no_line(why: NoEffect) -> No {
    if why == NoEffect::Taken { No::Taken } else { No::Line }
}

#[cfg(test)]
mod tests {
    use rgb_names_testkit::{Registrar, entry, first_coin, regtest_rules, sale};

    use super::*;

    const UNIT: u32 = 11;
    /// The newest block of the checks.
    const TIP: u32 = 100;

    fn shop() -> Shop {
        let asset = Currency::Asset([7; 32]);
        let prices = [(Currency::Bitcoin, 10_000), (asset, 20)];
        Shop {
            root: Registrar::new(regtest_rules(2), TIP).names().root.to_byte_array(),
            unit: UNIT,
            prices: prices.into_iter().map(|price| (price.0.to_string(), price)).collect(),
            refused_names: ["admin".to_owned()].into(),
            confirmations: 3,
            pay_blocks: 6,
            append_blocks: 12,
        }
    }

    /// The log at the newest block `tip`: alice belongs to the token 1 until the height 110, and her last grace block is
    /// 118.
    fn status(tip: u32) -> Status {
        let mut registrar = Registrar::new(regtest_rules(2), TIP - 1);
        registrar.append(&[entry(&[sale("alice", 1, 110)])]);
        registrar.chain.mine_to(tip);
        Status { names: Some(registrar.names()), state: LogState::Open, can_pay: 10, ..Status::default() }
    }

    fn wish(label: &str, term: u32, kind: Kind) -> Wish {
        Wish { root: shop().root, label: label.into(), term, kind }
    }

    fn no(wish: &Wish, status: &Status, held: &Held) -> No {
        match shop().plan(wish, status, held) {
            Err(Refusal::No(no)) => no,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_price_grows_with_the_term() {
        let shop = shop();
        let asset = Currency::Asset([7; 32]);
        let price = |currency: &Currency| [1, 2, 5].map(|units| shop.amount(currency, units * UNIT));
        assert_eq!(price(&Currency::Bitcoin), [Some(10_000), Some(20_000), Some(50_000)]);
        assert_eq!(price(&asset), [Some(20), Some(40), Some(100)]);
        assert_eq!(price(&Currency::Asset([8; 32])), [None; 3]);
        let amounts = [("bitcoin".into(), "20000".into()), (asset.to_string(), "40".into())];
        assert_eq!(shop.amounts(2 * UNIT), amounts.into());
    }

    #[test]
    fn the_last_blocks_of_a_sale() {
        let shop = shop();
        assert_eq!(shop.last_blocks(100, 156, None), Some((106, 112)));
        // the last append block is below the end, and four blocks remain behind the last payment block
        assert_eq!(shop.last_blocks(100, 112, None), Some((106, 111)));
        assert_eq!(shop.last_blocks(100, 109, None), Some((104, 108)));
        assert_eq!(shop.last_blocks(100, 106, None), Some((101, 105)));
        assert_eq!(shop.last_blocks(100, 105, None), None);
        assert_eq!(shop.last_blocks(0, 0, None), None);
    }

    #[test]
    fn the_last_blocks_of_a_renewal_in_the_grace_period() {
        // the end is 110, and the last grace block is 118
        let at = |tip| shop().last_blocks(tip, 121, Some(118));
        assert_eq!(at(105), Some((111, 117)));
        assert_eq!(at(107), Some((113, 118)));
        assert_eq!([111, 112, 113].map(at), [Some((114, 118)); 3]);
        assert_eq!([114, 118].map(at), [None; 2]);
    }

    #[test]
    fn a_plan_for_a_sale() {
        let (status, free) = (status(TIP), Held::default());
        let first = first_coin(2);
        let plan = shop().plan(&wish("bob", 55, Kind::Sale(Some(first))), &status, &free).unwrap();
        assert_eq!(plan.line, Line::Sale { label: b"bob".into(), first, end: 156 });
        assert_eq!((plan.end, plan.pay_until, plan.append_until), (156, 106, 112));
        // a question for a price has no coin, and gets the same blocks
        let price = shop().plan(&wish("bob", 55, Kind::Sale(None)), &status, &free).unwrap();
        assert_eq!((price.end, price.pay_until, price.append_until), (156, 106, 112));

        let sale = |label: &str, term| wish(label, term, Kind::Sale(None));
        assert_eq!(no(&Wish { root: [9; 32], ..sale("bob", 55) }, &status, &free), No::OtherRoot);
        assert_eq!(no(&sale("Bob", 55), &status, &free), No::Label);
        assert_eq!(no(&sale("admin", 55), &status, &free), No::RefusedName);
        assert_eq!(no(&sale("alice", 55), &status, &free), No::Taken);
        assert_eq!(
            [0, 12].map(|term| no(&sale("bob", term), &status, &free)),
            [No::TermUnit(UNIT), No::TermUnit(UNIT)]
        );
        assert_eq!(no(&sale("bob", 66), &status, &free), No::TermMaximum);
        let null = FirstCoin { first_coin: OutPoint::null(), ..first };
        assert_eq!(no(&wish("bob", 55, Kind::Sale(Some(null))), &status, &free), No::FirstCoin);
        let held = Held { names: ["bob".to_owned()].into(), waiting: 1 };
        assert_eq!(no(&sale("bob", 55), &status, &held), No::Taken);
        assert!(shop().plan(&sale("carol", 55), &status, &held).is_ok());
    }

    #[test]
    fn a_plan_for_a_renewal() {
        let free = Held::default();
        let renewal = |term, token| wish("alice", term, Kind::Renewal(token));
        let plan = shop().plan(&renewal(11, None), &status(TIP), &free).unwrap();
        assert_eq!((plan.end, plan.pay_until, plan.append_until), (121, 106, 112));
        assert_eq!(plan.line, Line::Renewal { label: b"alice".into(), token: plan.token, end: 121 });
        assert!(shop().plan(&renewal(11, Some(plan.token)), &status(TIP), &free).is_ok());
        assert_eq!(no(&renewal(11, Some([1; 32])), &status(TIP), &free), No::OtherToken);
        assert_eq!(no(&wish("bob", 11, Kind::Renewal(None)), &status(TIP), &free), No::NotHeld);
        // the end is at most the height of the append and the maximum term
        assert!(shop().plan(&renewal(44, None), &status(TIP), &free).is_ok());
        assert_eq!(no(&renewal(55, None), &status(TIP), &free), No::TermMaximum);
        assert!(shop().plan(&renewal(11, None), &status(113), &free).is_ok());
        assert_eq!(no(&renewal(11, None), &status(114), &free), No::TooLate);
        assert_eq!(no(&renewal(11, None), &status(118), &free), No::NotHeld);
    }

    #[test]
    fn no_offer_without_a_log_that_can_be_written() {
        let sale = wish("bob", 55, Kind::Sale(None));
        let ask = |state: LogState, can_pay, waiting| {
            let held = Held { waiting, ..Held::default() };
            shop().plan(&sale, &Status { state, can_pay, ..status(TIP) }, &held).map(|_| ())
        };
        assert_eq!(ask(LogState::Open, 3, 2), Ok(()));
        assert_eq!(ask(LogState::Open, 3, 3), Err(No::LogCoin.into()));
        assert_eq!(ask(LogState::Open, 0, 0), Err(No::LogCoin.into()));
        for state in [LogState::Link, LogState::Alarm("why".into()), LogState::Ended("why".into())] {
            assert_eq!(ask(state, 3, 0), Err(No::Stopped.into()));
        }
        assert!(matches!(ask(LogState::Unknown, 3, 0), Err(Refusal::Later(_))));
        assert!(matches!(shop().plan(&sale, &Status::default(), &Held::default()), Err(Refusal::Later(_))));
    }
}
