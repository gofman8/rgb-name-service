//! What the registrar sells, for how much and until when. It asks nobody, so every thread can answer a question for a
//! price.
use std::collections::{BTreeMap, BTreeSet};

use bitcoin::OutPoint;
use bitcoin::hashes::Hash;
use rgb_names::audit_log::{FirstCoin, Id, Line};
use rgb_names::label::label_ok;
use rgb_names::offer::{Currency, Promise};
use rgb_names_verify::logs::Names;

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
    #[error("log-moved")]
    LogMoved,
    #[error("append")]
    Append,
    #[error("void")]
    Void,
    #[error("consignment")]
    Consignment,
    #[error("young-history")]
    YoungHistory,
    #[error("exchange")]
    Exchange,
    #[error("in-stock {0}")]
    InStock(u32),
    #[error("open-orders")]
    OpenOrders,
    #[error("not-written")]
    NotWritten,
    #[error("token-coin")]
    TokenCoin,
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
    /// The registrar makes the token itself. A question for a price names no first coin.
    Exchange(Option<FirstCoin>),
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

/// An exchange that waits for its payment. Everybody can pay it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub term: u32,
    pub currency: String,
    pub amount: u64,
}

/// What the accepted payments and the exchanges hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    pub names: BTreeSet<String>,
    /// The appends that the accepted payments and the exchanges still need.
    pub waiting: u64,
    /// The exchanges that wait for their payment, by their names.
    pub open: BTreeMap<String, Open>,
    /// The names in the log whose tokens the registrar holds because nobody paid, with these tokens.
    pub stock: BTreeMap<String, Id>,
    /// The promises to renew by the tokens of the offers, with the ends that their lines gave.
    pub promises: BTreeMap<Id, Vec<(u32, Currency, Promise)>>,
}

/// The limits of the exchanges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exchanges {
    pub open_orders: u32,
    pub open_orders_per_client: u32,
    pub pay_blocks: u32,
    pub largest_term: u32,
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
    /// None: the registrar makes no exchange.
    pub exchange: Option<Exchanges>,
    /// Each offer promises a renewal.
    pub promises: bool,
}

/// The appends that an exchange needs: its line, and one more that makes it final.
pub const EXCHANGE_APPENDS: u64 = 2;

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

    /// True if the shop sells this name and this term at all.
    fn sells(&self, wish: &Wish) -> bool {
        !self.refused_names.contains(&wish.label) && wish.term.is_multiple_of(self.unit)
    }

    /// The amounts that earlier offers promise for this renewal. A renewal moves the end, which uses up the promise.
    fn promised<'a>(
        &self,
        wish: &Wish,
        names: &Names,
        held: &'a Held,
    ) -> impl Iterator<Item = (&'a Currency, u64)> + use<'a> {
        let label = wish.label.as_bytes();
        let holder = names.later.names.get(label).filter(|_| matches!(wish.kind, Kind::Renewal(_)));
        let token = holder.and_then(|holder| Some((holder.end, names.token(label, holder).ok()?)));
        let promises = token.and_then(|(end, token)| Some((end, held.promises.get(&token.to_byte_array())?)));
        let (term, tip) = (wish.term, names.tip);
        let open = promises.into_iter().flat_map(move |(end, promises)| {
            let is_open = move |(of, _, promise): &&(u32, Currency, Promise)| {
                *of == end && promise.term == term && tip <= promise.until
            };
            promises.iter().filter(is_open)
        });
        open.map(|(_, currency, promise)| (currency, promise.amount))
    }

    /// The amounts for a wish by the names of their currencies. A lower promise counts instead of the price.
    pub fn amounts(&self, wish: &Wish, names: &Names, held: &Held) -> BTreeMap<String, u64> {
        let prices = self.prices.iter().filter(|_| self.sells(wish));
        let now = prices.filter_map(|(name, (currency, _))| Some((name.clone(), self.amount(currency, wish.term)?)));
        let mut amounts: BTreeMap<_, _> = now.collect();
        for (currency, promised) in self.promised(wish, names, held) {
            let amount = amounts.entry(currency.to_string()).or_insert(promised);
            *amount = promised.min(*amount);
        }
        amounts
    }

    /// The promise in an offer whose line has this end: the same term once more for the price of now. It lasts as long as
    /// an order for the renewal can still be in time, so below its new end too.
    pub fn promise(&self, wish: &Wish, currency: &Currency, end: u32, names: &Names) -> Option<Promise> {
        let amount = self.amount(currency, wish.term).filter(|_| self.promises && self.sells(wish))?;
        let last = end.saturating_add(names.later.grace.min(wish.term.saturating_sub(1)));
        let until = last.checked_sub(u32::from(self.confirmations) + 2).filter(|until| *until > names.tip)?;
        Some(Promise { term: wish.term, amount, until })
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

    /// The amounts for a wish, or why there are none. An exchange that waits for its payment has one amount.
    pub fn price(&self, wish: &Wish, status: &Status, held: &Held) -> Result<BTreeMap<String, String>, Refusal> {
        if let (Kind::Exchange(_), Some(open)) = (wish.kind, held.open.get(&wish.label)) {
            let is_same = wish.root == self.root && wish.term == open.term;
            let amounts = BTreeMap::from([(open.currency.clone(), open.amount.to_string())]);
            return if is_same { Ok(amounts) } else { Err(No::Taken.into()) };
        }
        self.plan(wish, status, held)?;
        let amounts = status.names.as_ref().map(|names| self.amounts(wish, names, held)).unwrap_or_default();
        Ok(amounts.into_iter().map(|(currency, amount)| (currency, amount.to_string())).collect())
    }

    /// The last append block and the last payment block of an exchange that is made at the newest block `tip`.
    fn last_blocks_of_exchange(&self, limits: &Exchanges, tip: u32, end: u32, last: Option<u64>) -> Option<(u32, u32)> {
        let last = last.map_or(u32::MAX, |last| u32::try_from(last).unwrap_or(u32::MAX));
        let append = tip.saturating_add(self.append_blocks).min(end.checked_sub(1)?).min(last);
        let pay = append.saturating_add(limits.pay_blocks).min(end);
        (append > tip && pay > append).then_some((pay, append))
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
        let is_promised = self.promised(wish, names, held).next().is_some();
        if !is_promised && self.refused_names.contains(&wish.label) {
            return Err(No::RefusedName.into());
        }
        if wish.term == 0 || !is_promised && !wish.term.is_multiple_of(self.unit) {
            return Err(No::TermUnit(self.unit).into());
        }
        let limits = match (wish.kind, self.exchange) {
            (Kind::Exchange(_), None) => return Err(No::Exchange.into()),
            (Kind::Exchange(_), Some(limits)) if wish.term > limits.largest_term => {
                return Err(No::TermMaximum.into());
            }
            (Kind::Exchange(_), limits) => limits,
            _ => None,
        };
        self.writes(status, held, if limits.is_some() { EXCHANGE_APPENDS } else { 1 })?;
        if held.names.contains(&wish.label) {
            return Err(No::Taken.into());
        }
        let stock = held.stock.get(&wish.label).filter(|_| limits.is_some());
        // the height of the next append
        let height = names.tip.saturating_add(1);
        let held = names.later.names.get(label).filter(|held| !held.is_over(height.into()));
        let token = |held: &rgb_names_verify::logs::Held| {
            let token = names.token(label, held).map_err(|_| Refusal::from(No::Label))?;
            Ok::<_, Refusal>(token.to_byte_array())
        };
        let (line, end, token, last) = match (wish.kind, held) {
            (Kind::Exchange(_), Some(held))
                if stock.is_some_and(|own| token(held).is_ok_and(|token| token == *own)) =>
            {
                // the registrar renews its own name, so that the buyer gets the whole term
                let (token, end) = (token(held)?, height.saturating_add(wish.term));
                if end <= held.end {
                    let missing = held.end.saturating_add(1).saturating_sub(height);
                    let blocks = missing.div_ceil(self.unit.max(1)).saturating_mul(self.unit);
                    return Err(No::InStock(blocks).into());
                }
                (Line::Renewal { label: label.into(), token, end }, end, token, Some(held.last))
            }
            (Kind::Sale(first) | Kind::Exchange(first), _) => {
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
        let blocks = match &limits {
            Some(limits) => self.last_blocks_of_exchange(limits, names.tip, end, last),
            None => self.last_blocks(names.tip, end, last),
        };
        let (pay_until, append_until) = blocks.ok_or(No::TooLate)?;
        Ok(Plan { line, end, token, pay_until, append_until })
    }

    /// Ok if the program can write so many more appends than the ones that wait.
    pub fn writes(&self, status: &Status, held: &Held, more: u64) -> Result<(), Refusal> {
        match status.state {
            LogState::Open if status.can_pay >= held.waiting.saturating_add(more) => Ok(()),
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
    use rgb_names_check::{equal, holds};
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
            exchange: Some(Exchanges { open_orders: 3, open_orders_per_client: 2, pay_blocks: 20, largest_term: 44 }),
            promises: true,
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
        let sale = wish("bob", 2 * UNIT, Kind::Sale(None));
        let amounts = [("bitcoin".to_owned(), "20000".to_owned()), (asset.to_string(), "40".to_owned())];
        assert_eq!(shop.price(&sale, &status(TIP), &Held::default()), Ok(amounts.into()));
    }

    #[test]
    fn a_promise_to_renew() {
        let (now, names) = (shop(), status(TIP).names.unwrap());
        let (bitcoin, asset) = (Currency::Bitcoin, Currency::Asset([7; 32]));
        let sale = |label: &str| wish(label, 22, Kind::Sale(None));
        // the grace period has 8 blocks, and an order in time needs five blocks at its end
        let promise = Promise { term: 22, amount: 40, until: 123 + 3 };
        let found = now.promise(&sale("bob"), &asset, 123, &names);
        equal("REQ-134", "price-of-the-day-until-the-grace-period", &found, &Some(promise), format!("{found:?}"));
        assert_eq!(now.promise(&sale("admin"), &asset, 123, &names), None);
        assert_eq!(now.promise(&sale("bob"), &Currency::Asset([8; 32]), 123, &names), None);
        assert_eq!(Shop { promises: false, ..shop() }.promise(&sale("bob"), &asset, 123, &names), None);

        // the shop has higher prices later
        let wish = |term| wish("alice", term, Kind::Renewal(None));
        let token = now.plan(&wish(11), &status(TIP), &Held::default()).unwrap().token;
        let prices = [(bitcoin, 90_000), (asset, 50)].map(|price| (price.0.to_string(), price));
        let dear = Shop { prices: prices.into(), ..shop() };
        let promises = [(asset, 20, 113), (bitcoin, 10_000, 105)]
            .map(|(currency, amount, until)| (currency, Promise { term: 11, amount, until }));
        let promised = |token, end| {
            let promises = promises.map(|(currency, promise)| (end, currency, promise)).to_vec();
            Held { promises: [(token, promises)].into(), ..Held::default() }
        };
        let ask = |shop: &Shop, term, tip| shop.price(&wish(term), &status(tip), &promised(token, 110));
        let units = |units: u64| (asset.to_string(), units.to_string());
        let both = |satoshis: u64| Ok([("bitcoin".to_owned(), satoshis.to_string()), units(20)].into());
        let kept = [105, 106, 113].map(|tip| ask(&dear, 11, tip));
        let expected = [both(10_000), both(90_000), both(90_000)];
        equal("REQ-134", "old-price-behind-a-higher-one", &kept, &expected, format!("{kept:?}"));

        // the shop refuses the name later and has another unit
        let later = Shop { unit: 4, refused_names: ["alice".to_owned()].into(), ..dear };
        let kept = [105, 106, 113].map(|tip| ask(&later, 11, tip));
        let expected = [both(10_000), Ok([units(20)].into()), Ok([units(20)].into())];
        equal("REQ-134", "old-price-of-a-refused-name", &kept, &expected, format!("{kept:?}"));
        let refused = || Err(No::RefusedName.into());
        equal("REQ-134", "not-behind-its-last-block", ask(&later, 11, 114), refused(), "refused at the height 114");
        equal("REQ-134", "not-for-another-term", ask(&later, 8, TIP), refused(), "refused for 8 blocks");
        let ask_with = |held| later.price(&wish(11), &status(TIP), &held);
        equal("REQ-134", "not-for-another-token", ask_with(promised([1; 32], 110)), refused(), "refused");
        // a renewal moves the end and uses the promise up
        equal("REQ-134", "not-for-a-second-renewal", ask_with(promised(token, 99)), refused(), "refused");
        let cheap = Shop { prices: [(asset.to_string(), (asset, 5))].into(), ..shop() };
        let low = [11, 22].map(|term| ask(&cheap, term, 106));
        let expected = [Ok([units(5)].into()), Ok([units(10)].into())];
        equal("REQ-134", "lower-price-of-the-shop-counts", &low, &expected, format!("{low:?}"));
    }

    /// A term below the grace period ends the renewal before the grace period does.
    #[test]
    fn a_promise_counts_at_each_block_until_its_last_one() {
        let mut facts = vec![];
        for term in 1..=11 {
            let ask = |tip, held: &Held| {
                Shop { unit: 1, ..shop() }.price(&wish("alice", term, Kind::Renewal(None)), &status(tip), held)
            };
            let (now, names) = (Shop { unit: 1, ..shop() }, status(TIP).names.unwrap());
            let sale = wish("alice", term, Kind::Renewal(None));
            let token = now.plan(&sale, &status(TIP), &Held::default()).unwrap().token;
            let promise = now.promise(&sale, &Currency::Bitcoin, 110, &names).expect("a promise");
            let promises = [(token, vec![(110, Currency::Bitcoin, promise)])].into();
            let held = Held { promises, ..Held::default() };
            // the shop takes the last order in this block, and none in the next one
            let kept = (TIP..=promise.until).all(|tip| ask(tip, &held).is_ok());
            let last = ask(promise.until + 1, &held);
            facts.push((term, promise.until, kept, last == Err(No::TooLate.into())));
        }
        let is_right = facts.iter().all(|(.., kept, is_last)| *kept && *is_last);
        holds("REQ-134", "short-term-ends-the-promise", is_right, format!("{facts:?}"));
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
        let held = Held { names: ["bob".to_owned()].into(), waiting: 1, ..Held::default() };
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
    fn a_plan_for_an_exchange() {
        let (status, free, first) = (status(TIP), Held::default(), first_coin(2));
        let ask = |label: &str, term| wish(label, term, Kind::Exchange(Some(first)));
        let plan = shop().plan(&ask("bob", 44), &status, &free).unwrap();
        assert_eq!(plan.line, Line::Sale { label: b"bob".into(), first, end: 145 });
        // the payment comes behind the entry
        assert_eq!((plan.end, plan.append_until, plan.pay_until), (145, 112, 132));
        let short = shop().plan(&ask("bob", 11), &status, &free).unwrap();
        assert_eq!((short.end, short.append_until, short.pay_until), (112, 111, 112));
        assert_eq!(no(&ask("bob", 55), &status, &free), No::TermMaximum);
        assert_eq!(no(&ask("alice", 44), &status, &free), No::Taken);
        assert_eq!(no(&ask("admin", 44), &status, &free), No::RefusedName);
        let none = Shop { exchange: None, ..shop() };
        assert_eq!(none.plan(&ask("bob", 44), &status, &free), Err(No::Exchange.into()));
        // it needs two appends
        let can_pay = |can_pay| Status { can_pay, ..status.clone() };
        let held = Held { waiting: 3, ..Held::default() };
        assert_eq!(no(&ask("bob", 44), &can_pay(4), &held), No::LogCoin);
        assert!(shop().plan(&ask("bob", 44), &can_pay(5), &held).is_ok());
    }

    /// Nobody paid for alice, so the registrar still holds the token.
    #[test]
    fn a_plan_for_a_name_in_stock() {
        let status = status(TIP);
        let token = shop().plan(&wish("alice", 11, Kind::Renewal(None)), &status, &Held::default()).unwrap().token;
        let held = Held { stock: [("alice".to_owned(), token)].into(), ..Held::default() };
        let ask = |term| wish("alice", term, Kind::Exchange(None));
        let plan = shop().plan(&ask(22), &status, &held).unwrap();
        assert_eq!(plan.line, Line::Renewal { label: b"alice".into(), token, end: 123 });
        assert_eq!((plan.token, plan.append_until, plan.pay_until), (token, 112, 123));
        // the name runs until 110, and 11 blocks end at 112
        assert!(shop().plan(&ask(11), &status, &held).is_ok());
        let longer = Shop { unit: 3, ..shop() };
        assert_eq!(longer.plan(&ask(6), &status, &held), Err(No::InStock(12).into()));
        assert_eq!(longer.plan(&ask(9), &status, &held), Err(No::InStock(12).into()));
        assert!(longer.plan(&ask(12), &status, &held).is_ok());
        // only an exchange sells it, and only its own token
        assert_eq!(no(&wish("alice", 22, Kind::Sale(None)), &status, &held), No::Taken);
        let other = Held { stock: [("alice".to_owned(), [1; 32])].into(), ..Held::default() };
        assert_eq!(no(&ask(22), &status, &other), No::Taken);
    }

    #[test]
    fn an_exchange_that_waits_has_one_price() {
        let (status, asset) = (status(TIP), Currency::Asset([7; 32]).to_string());
        let open = Open { term: 22, currency: asset.clone(), amount: 40 };
        let held =
            Held { names: ["bob".to_owned()].into(), open: [("bob".to_owned(), open)].into(), ..Held::default() };
        let price = |label: &str, term, kind| shop().price(&wish(label, term, kind), &status, &held);
        assert_eq!(price("bob", 22, Kind::Exchange(None)), Ok([(asset.clone(), "40".to_owned())].into()));
        assert_eq!(price("bob", 11, Kind::Exchange(None)), Err(No::Taken.into()));
        assert_eq!(price("bob", 22, Kind::Sale(None)), Err(No::Taken.into()));
        let amounts = [("bitcoin".to_owned(), "20000".to_owned()), (asset, "40".to_owned())];
        assert_eq!(price("carol", 22, Kind::Exchange(None)), Ok(amounts.into()));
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
