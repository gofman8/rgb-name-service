//! An order for a name to the registrar program: what stands in its file, the next step, and what the log shows of it.
use std::fmt;

use bitcoin::consensus::serde::{Hex, With};
use bitcoin::{OutPoint, Transaction, Txid, XOnlyPublicKey};
use rgb_names::audit_log::{Held, Line, State, file, read_entry};
use rgb_names::offer::{Currency, Offer, OfferError, SignedOffer};
use rgb_names::token::{Sale, sold_token_id};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::Names;
use serde::{Deserialize, Serialize};

use crate::rgb::check::asset_id;
use crate::service::{Reason, Written};
use crate::store::hex_id;

/// One order as its file shows it. A field is on the disk before the step behind it begins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Order {
    pub name: String,
    /// The wanted blocks.
    pub term: u32,
    pub way: Way,
    #[serde(with = "currency_text")]
    pub currency: Currency,
    /// The fee rate that the user set, in sat/vB.
    pub fee_rate: Option<u64>,
    /// The user pays no more than this amount.
    pub at_most: u64,
    pub token: Option<Token>,
    pub question: Option<Asked>,
    pub offer: Option<Offered>,
    /// The signed payment. The transfer file of an asset stands in a file beside this one.
    pub payment: Option<Payment>,
    /// The earlier payments whose log coin another line took. Each of them spends the same bitcoin as `payment`, so at
    /// most one of all can count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moved: Vec<Payment>,
    /// The order comes from a backup file, and the lost wallet can have paid it with a later append.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub old: bool,
    pub answer: Option<Answer>,
    /// The append with the line of the offer.
    pub append: Option<Txid>,
    /// The height of the block with the payment, although the answer was no yes.
    pub sent_anyway: Option<u32>,
    /// The transaction that the registrar names as its refund.
    pub refund: Option<Txid>,
    /// How the order ended.
    pub end: Option<String>,
}

/// How a name and its price change hands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Way {
    /// The registrar writes the entry first. Then the token and the payment move in one transaction.
    Exchange,
    /// The wallet pays, and then the registrar writes the entry for a token of the wallet.
    PayFirst,
    /// The wallet pays first for more blocks of the name that a token has.
    Renewal,
    /// The payment for more blocks stands in the append with the line, so nobody pays without the line.
    Append,
}

impl Way {
    /// True for more blocks of the name that a token has.
    pub fn is_renewal(self) -> bool {
        matches!(self, Way::Renewal | Way::Append)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Token {
    /// The contract ID.
    #[serde(with = "hex_id")]
    pub id: [u8; 32],
    /// The values of a token that this wallet made.
    pub first: Option<First>,
}

impl Token {
    pub fn asset_id(&self) -> String {
        asset_id(&self.id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct First {
    pub coin: OutPoint,
    pub time: i64,
    pub random: u64,
}

impl From<Sale> for First {
    fn from(Sale { first_coin: coin, time, random_number: random }: Sale) -> Self {
        First { coin, time, random }
    }
}

impl From<First> for Sale {
    fn from(First { coin: first_coin, time, random: random_number }: First) -> Self {
        Sale { first_coin, time, random_number }
    }
}

/// What the wallet asked the registrar for beside the name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Asked {
    /// The price that the registrar told.
    pub price: u64,
    /// The least fee rate that the registrar told for a renewal in its append.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_rate: Option<u64>,
    /// The address or the invoice of the wallet for a refund, or its invoice for the token of an exchange.
    pub own: String,
    /// The receive of rgb-lib for this invoice.
    pub receive: Option<i32>,
    /// The newest block at the first try.
    pub at: u32,
}

/// The signed offer in its text form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Offered(pub SignedOffer);

impl TryFrom<String> for Offered {
    type Error = OfferError;

    fn try_from(text: String) -> Result<Self, OfferError> {
        SignedOffer::parse(&text).map(Offered)
    }
}

impl From<Offered> for String {
    fn from(offer: Offered) -> Self {
        offer.0.write()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Payment {
    pub txid: Txid,
    #[serde(with = "With::<Hex>")]
    pub transaction: Transaction,
    pub paid_from: PaidFrom,
}

/// Where rgb-lib keeps the payment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PaidFrom {
    /// The number of the transfer.
    Transfer(i32),
    /// The signed PSBT of a payment in bitcoin.
    Bitcoin(String),
    /// The number of the transfer of an exchange, in an asset or in bitcoin.
    Exchange(i32),
    /// The payment stands in an append of the log.
    Append {
        /// The part of the log with this append, in Base64.
        part: String,
        /// The internal key of each input behind the log coin.
        keys: Vec<XOnlyPublicKey>,
        /// The bitcoin of the wallet that it spends.
        coins: Vec<OutPoint>,
        /// The number of the transfer of a payment in an asset.
        batch: Option<i32>,
    },
}

/// What the registrar program said to the payment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Answer {
    Yes,
    No(Reason),
    /// No clear answer came up to the last payment block. It counts as a no.
    Silence,
    /// The payment got no entry in time, or the user gave it up.
    Over,
}

/// What an open order needs next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// A token, a price and an offer.
    Ask,
    /// A payment of the offer.
    Pay,
    /// A clear answer to the payment.
    HandIn,
    /// The entry in the log, or a refund.
    Follow,
    /// The same payment in an append on the next log coin.
    Again,
    /// The end of a refused payment, which somebody else can still send.
    Watch,
}

impl Order {
    pub fn new(name: &str, term: u32, way: Way, currency: Currency, at_most: u64) -> Self {
        Order {
            name: name.to_owned(),
            term,
            way,
            currency,
            fee_rate: None,
            at_most,
            token: None,
            question: None,
            offer: None,
            payment: None,
            moved: vec![],
            old: false,
            answer: None,
            append: None,
            sent_anyway: None,
            refund: None,
            end: None,
        }
    }

    /// The next step. None: the order has ended.
    pub fn next(&self) -> Option<Step> {
        if self.end.is_some() {
            return None;
        }
        Some(match (&self.payment, &self.answer) {
            (None, _) if self.offer.is_none() => Step::Ask,
            (None, _) => Step::Pay,
            (Some(_), None) => Step::HandIn,
            (Some(_), Some(Answer::Yes)) => Step::Follow,
            (Some(_), Some(Answer::No(why))) if self.way == Way::Append && why.is_moved() => Step::Again,
            (Some(_), Some(Answer::No(_) | Answer::Silence | Answer::Over)) => Step::Watch,
        })
    }

    /// The transaction whose bitcoin no other one may spend.
    pub(crate) fn held_transaction(&self) -> Option<&Transaction> {
        let payment = self.payment.as_ref()?;
        let is_held = matches!(self.next(), Some(Step::HandIn | Step::Follow | Step::Again));
        (is_held && !matches!(payment.paid_from, PaidFrom::Transfer(_))).then_some(&payment.transaction)
    }

    /// Every payment that the wallet signed for the offer, the first one first. At most one of them can count.
    pub(crate) fn payments(&self) -> impl DoubleEndedIterator<Item = &Payment> {
        self.moved.iter().chain(&self.payment)
    }

    /// What the log shows of the offer. None without an offer.
    pub(crate) fn entry(&self, names: &Names, files: &LogFiles) -> Option<Entry> {
        let offer = self.offer.as_ref()?.0.offer();
        let Some(payment) = self.payment.as_ref().filter(|_| self.way == Way::Append) else {
            return Some(entry(names, files, offer, self.term, self.append));
        };
        let found = entry(names, files, offer, self.term, Some(payment.txid));
        // another payer can have renewed the name to the same end, and then the append of this order never counts
        Some(match found {
            _ if !found.is_right() => found,
            _ if dropped(files, &payment.txid).is_some_and(|at| at < names.links) => Entry::Dropped(payment.txid),
            _ if !has_append(files, &payment.txid) => Entry::Missing,
            _ => found,
        })
    }

    /// The order as it was before the wallet asked for an offer. Its token stays.
    pub(crate) fn forget_offer(&mut self) {
        (self.question, self.offer) = (None, None);
    }
}

impl fmt::Display for Order {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} of {} blocks for {}: ",
            if self.way.is_renewal() { "renewal" } else { "purchase" },
            self.term,
            self.currency
        )?;
        if let Some(end) = &self.end {
            return f.write_str(end);
        }
        let Some(Payment { txid, .. }) = &self.payment else {
            return f.write_str(if self.offer.is_none() { "no offer yet" } else { "the offer is not paid yet" });
        };
        match &self.answer {
            None => write!(f, "the payment {txid} has no answer yet")?,
            Some(Answer::Yes) => write!(f, "the registrar accepted the payment {txid}")?,
            Some(Answer::No(_)) if self.next() == Some(Step::Again) => {
                write!(f, "another line went into the log before the payment {txid}, so the wallet builds it again")?;
            }
            Some(Answer::No(why)) => write!(f, "the registrar refused the payment {txid}: {why}")?,
            Some(Answer::Silence) => write!(f, "the payment {txid} got no answer in time")?,
            Some(Answer::Over) => write!(f, "the wallet does not wait for the payment {txid} any more")?,
        }
        self.sent_anyway.iter().try_for_each(|height| write!(f, ", and somebody sent it: it is in block {height}"))?;
        self.append.iter().try_for_each(|txid| write!(f, ", and the append {txid} has its entry"))?;
        self.refund.iter().try_for_each(|txid| write!(f, ", and the registrar names the refund {txid}"))
    }
}

/// What the log shows of an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// No append has a line for it.
    Missing,
    /// The append waits for the confirmation depth.
    Waiting,
    /// The line has the confirmation depth.
    Works,
    /// The next append has it too.
    Final,
    /// The log gives the name to this token.
    OtherToken([u8; 32]),
    EarlierEnd(u32),
    /// A link dropped this append with the line.
    Dropped(Txid),
}

impl Entry {
    /// The log has the line that the offer names.
    pub fn is_right(&self) -> bool {
        matches!(self, Entry::Waiting | Entry::Works | Entry::Final)
    }
}

/// Compares the log with an offer. `term`: the wanted blocks. `seen`: an append that had the line at an earlier look.
pub fn entry(names: &Names, files: &LogFiles, offer: &Offer, term: u32, seen: Option<Txid>) -> Entry {
    let label = offer.label.as_bytes();
    let token = |held: &Held| names.token(label, held).map(|id| id.to_byte_array()).ok();
    let is_right = |state: &State| {
        let held = state.names.get(label);
        held.is_some_and(|held| held.end >= offer.end && token(held) == Some(offer.token))
    };
    if is_right(&names.now) {
        return if names.is_final(label) { Entry::Final } else { Entry::Works };
    }
    if is_right(&names.later) {
        return Entry::Waiting;
    }
    if let Some(held) = names.later.names.get(label).filter(|held| !held.is_over(u64::from(names.tip) + 1)) {
        match token(held) {
            Some(id) if id != offer.token => return Entry::OtherToken(id),
            // the line before a renewal has this end or an earlier one
            Some(_) if held.end > offer.end.saturating_sub(term) => return Entry::EarlierEnd(held.end),
            _ => {}
        }
    }
    seen.filter(|append| dropped(files, append).is_some()).map_or(Entry::Missing, Entry::Dropped)
}

/// The place of the log whose link drops this append. The link counts if a reader has found more links than this.
fn dropped(files: &LogFiles, append: &Txid) -> Option<usize> {
    let drops = |id| {
        let log = files.log(id)?;
        let link = log.link().filter(|link| link.takes.is_none())?;
        Some(log.txs().get(link.at)?.spends(OutPoint::new(*append, 1)))
    };
    files.chain().into_iter().position(|id| drops(id) == Some(true))
}

/// True if an append of the logs is this transaction.
pub(crate) fn has_append(files: &LogFiles, txid: &Txid) -> bool {
    let mut logs = files.chain().into_iter().filter_map(|id| files.log(id));
    logs.any(|log| log.appends().iter().any(|append| append.tx == *txid))
}

/// What the append of the registrar says about the name of an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineOf {
    Right,
    OtherToken([u8; 32]),
    EarlierEnd(u32),
    /// The append has no line for the name.
    None,
}

/// Compares the append that the registrar shows with its offer. None: the part does not follow the logs of the wallet,
/// or it does not have this append.
pub fn line_of(files: &LogFiles, written: &Written, offer: &Offer) -> Option<LineOf> {
    let part = file::load(&written.file, file::MAX_FILE).ok()?;
    let mut files = files.clone();
    files.add_part(&part).ok()?;
    let mut appends = files.chain().into_iter().filter_map(|id| files.log(id)).flat_map(|log| log.appends());
    let append = appends.find(|append| append.tx == written.txid)?;
    let lines = append.entries.iter().filter_map(|entry| read_entry(entry)).flatten();
    let mut of_name = lines.filter_map(|line| match line {
        Line::Sale { label, first, end } if label == offer.label.as_bytes() => {
            Some((sold_token_id(&offer.root, files.network(), &offer.label, &first).ok()?, end))
        }
        Line::Renewal { label, token, end } if label == offer.label.as_bytes() => Some((token, end)),
        _ => None,
    });
    Some(match of_name.next_back() {
        None => LineOf::None,
        Some((token, _)) if token != offer.token => LineOf::OtherToken(token),
        Some((_, end)) if end < offer.end => LineOf::EarlierEnd(end),
        Some(_) => LineOf::Right,
    })
}

/// The append in the logs with the line of an offer. A later renewal has a later end, and of two appends with the same
/// line a link dropped the first one.
pub fn append_of(files: &LogFiles, offer: &Offer) -> Option<Txid> {
    let end_of = |line: Line| {
        let (label, token, end) = match line {
            Line::Sale { label, first, end } => {
                (label, sold_token_id(&offer.root, files.network(), &offer.label, &first).ok()?, end)
            }
            Line::Renewal { label, token, end } => (label, token, end),
            _ => return None,
        };
        (label == offer.label.as_bytes() && token == offer.token && end >= offer.end).then_some(end)
    };
    let appends = files.chain().into_iter().filter_map(|id| files.log(id)).flat_map(|log| log.appends());
    let found = appends.filter_map(|append| {
        let lines = append.entries.iter().filter_map(|entry| read_entry(entry)).flatten();
        Some((lines.filter_map(end_of).min()?, append.tx))
    });
    found.rev().min_by_key(|(end, _)| *end).map(|(_, txid)| txid)
}

mod currency_text {
    use rgb_names::offer::Currency;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(currency: &Currency, to: S) -> Result<S::Ok, S::Error> {
        to.collect_str(currency)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Currency, D::Error> {
        Currency::parse(&String::deserialize(from)?).map_err(D::Error::custom)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::{TxIn, transaction};
    use rgb_names_check::equal;
    use rgb_names_testkit::registrar::key_pair;
    use rgb_names_testkit::{
        Form, NETWORK, OFFER_KEY, Registrar, Takes, entry as write, first_coin, regtest_rules, renewal, sale,
    };

    use super::*;

    const START: u32 = 1_000;
    const ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    const TERM: u32 = 11;
    const END: u32 = START + 1 + TERM;

    pub fn files_of(registrar: &Registrar) -> LogFiles {
        let files = registrar.files();
        let mut found = LogFiles::new(NETWORK, registrar.rules.rule_set, files.root, 1);
        for log in &files.logs {
            found.add_part(log).unwrap();
        }
        found
    }

    fn offer(registrar: &Registrar, end: u32) -> Offer {
        let root = registrar.root().to_byte_array();
        Offer {
            root,
            label: "alice".into(),
            token: sold_token_id(&root, NETWORK, "alice", &first_coin(1)).unwrap(),
            end,
            currency: Currency::Bitcoin,
            amount: 1,
            pay_to: ADDRESS.into(),
            refund: Some(ADDRESS.into()),
            pay_until: START + 6,
            append_until: START + 12,
            promise: None,
        }
    }

    /// What the log shows of an offer with this end.
    fn seen(registrar: &Registrar, end: u32, seen: Option<Txid>) -> Entry {
        entry(&registrar.names(), &files_of(registrar), &offer(registrar, end), TERM, seen)
    }

    #[test]
    fn an_entry_waits_and_works_and_is_final() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        assert_eq!(seen(&registrar, END, None), Entry::Missing);
        let txid = registrar.append(&[write(&[sale("alice", 1, END)])]);
        assert_eq!(seen(&registrar, END, None), Entry::Waiting);
        assert_eq!(append_of(&files_of(&registrar), &offer(&registrar, END)), Some(txid));
        registrar.chain.mine();
        assert_eq!(seen(&registrar, END, None), Entry::Works);
        registrar.append(&[write(&[sale("bob", 2, END)])]);
        assert_eq!(seen(&registrar, END, None), Entry::Works);
        registrar.chain.mine();
        assert_eq!(seen(&registrar, END, None), Entry::Final);
    }

    #[test]
    fn a_wrong_entry_is_none_that_the_offer_promises() {
        let of = |line| {
            let mut registrar = Registrar::new(regtest_rules(2), START);
            registrar.append(&[write(&[line])]);
            seen(&registrar, END, None)
        };
        assert_eq!(of(sale("alice", 1, END + 1)), Entry::Waiting);
        assert_eq!(of(sale("alice", 1, END - 1)), Entry::EarlierEnd(END - 1));
        assert!(matches!(of(sale("alice", 2, END)), Entry::OtherToken(_)));
        assert_eq!(of(sale("bob", 1, END)), Entry::Missing);
    }

    #[test]
    fn the_end_before_a_renewal_is_no_wrong_entry() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        registrar.append(&[write(&[sale("alice", 1, END)])]);
        assert_eq!(seen(&registrar, END + TERM, None), Entry::Missing);
        let mut short = registrar.clone();
        let root = registrar.root();
        short.append(&[write(&[renewal(root, "alice", 1, END + TERM - 1)])]);
        assert_eq!(seen(&short, END + TERM, None), Entry::EarlierEnd(END + TERM - 1));
        registrar.append(&[write(&[renewal(root, "alice", 1, END + TERM)])]);
        assert_eq!(seen(&registrar, END + TERM, None), Entry::Waiting);
    }

    #[test]
    fn each_offer_has_its_own_append() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        let (root, first) = (registrar.root(), registrar.append(&[write(&[sale("alice", 1, END)])]));
        let mut dropped = registrar.clone();
        let second = registrar.append(&[write(&[renewal(root, "alice", 1, END + TERM)])]);
        let of = |registrar: &Registrar, end| append_of(&files_of(registrar), &offer(registrar, end));
        assert_eq!([END, END + TERM].map(|end| of(&registrar, end)), [Some(first), Some(second)]);
        assert_eq!(of(&registrar, END + 2 * TERM), None);
        dropped.link(Takes::Coin);
        let again = dropped.append(&[write(&[sale("alice", 1, END)])]);
        assert_eq!(of(&dropped, END), Some(again));
    }

    #[test]
    fn a_link_that_drops_the_append_is_seen() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        let txid = registrar.append(&[write(&[sale("alice", 1, END)])]);
        let mut keeps = registrar.clone();
        keeps.link(Takes::Right);
        assert_eq!(seen(&keeps, END, Some(txid)), Entry::Works);
        registrar.link(Takes::Coin);
        assert_eq!(seen(&registrar, END, Some(txid)), Entry::Dropped(txid));
        assert_eq!(seen(&registrar, END, None), Entry::Missing);
    }

    #[test]
    fn the_append_that_the_registrar_shows_is_compared() {
        let line = |line: Line| {
            let mut registrar = Registrar::new(regtest_rules(2), START);
            let own = files_of(&registrar);
            let tx = registrar.write(&[write(&[line])], &Form::default());
            let part = file::save(&registrar.files().logs[0]).unwrap();
            let written = Written { txid: tx.compute_txid(), file: part };
            let other = Written { txid: Txid::from_byte_array([1; 32]), ..written.clone() };
            assert_eq!(line_of(&own, &other, &offer(&registrar, END)), None);
            line_of(&own, &written, &offer(&registrar, END)).unwrap()
        };
        assert_eq!(line(sale("alice", 1, END)), LineOf::Right);
        assert_eq!(line(sale("alice", 1, END - 1)), LineOf::EarlierEnd(END - 1));
        assert!(matches!(line(sale("alice", 2, END)), LineOf::OtherToken(_)));
        assert_eq!(line(sale("bob", 1, END)), LineOf::None);
        let registrar = Registrar::new(regtest_rules(2), START);
        let damaged = Written { txid: Txid::from_byte_array([1; 32]), file: vec![0; 40] };
        assert_eq!(line_of(&files_of(&registrar), &damaged, &offer(&registrar, END)), None);
    }

    #[test]
    fn the_next_step_follows_from_the_file() {
        let registrar = Registrar::new(regtest_rules(2), START);
        let signed = offer(&registrar, END).sign(&key_pair(OFFER_KEY)).unwrap();
        let (version, lock_time) = (transaction::Version::TWO, LockTime::ZERO);
        let transaction = Transaction { version, lock_time, input: vec![TxIn::default()], output: vec![] };
        let paid_from = PaidFrom::Bitcoin("a PSBT".into());
        let payment = Payment { txid: transaction.compute_txid(), transaction, paid_from };
        let mut order = Order::new("alice", TERM, Way::PayFirst, Currency::Bitcoin, 1);
        let mut steps = vec![order.next()];
        order.offer = Some(Offered(signed));
        steps.push(order.next());
        order.payment = Some(payment);
        steps.push(order.next());
        assert!(order.held_transaction().is_some());
        for answer in [Answer::No("late".to_owned().into()), Answer::Silence, Answer::Yes] {
            order.answer = Some(answer);
            steps.push(order.next());
        }
        let expected = [Step::Ask, Step::Pay, Step::HandIn, Step::Watch, Step::Watch, Step::Follow];
        assert_eq!(steps, expected.map(Some));
        assert!(order.held_transaction().is_some());
        // the coins of a refused payment are free
        order.answer = Some(Answer::Silence);
        assert!(order.held_transaction().is_none());

        let text = serde_json::to_string(&order).unwrap();
        assert_eq!(serde_json::from_str::<Order>(&text).unwrap(), order);
        order.end = Some("done".into());
        assert_eq!(order.next(), None);
    }

    /// A signed payment that differs from another one only by its lock time.
    fn payment(lock: u32, paid_from: PaidFrom) -> Payment {
        let (version, lock_time) = (transaction::Version::TWO, LockTime::from_consensus(lock));
        let transaction = Transaction { version, lock_time, input: vec![TxIn::default()], output: vec![] };
        Payment { txid: transaction.compute_txid(), transaction, paid_from }
    }

    fn inside() -> PaidFrom {
        PaidFrom::Append { part: "a part".into(), keys: vec![], coins: vec![], batch: None }
    }

    #[test]
    fn only_a_payment_inside_an_append_is_built_again() {
        let registrar = Registrar::new(regtest_rules(2), START);
        let signed = offer(&registrar, END).sign(&key_pair(OFFER_KEY)).unwrap();
        let order = |way, paid_from, why: &str| Order {
            offer: Some(Offered(signed.clone())),
            payment: Some(payment(2, paid_from)),
            answer: Some(Answer::No(why.to_owned().into())),
            ..Order::new("alice", TERM, way, Currency::Bitcoin, 1)
        };
        let bitcoin = || PaidFrom::Bitcoin("a PSBT".into());
        let moved = order(Way::Append, inside(), "log-moved");
        let (void, other) = (order(Way::Append, inside(), "void"), order(Way::Renewal, bitcoin(), "log-moved"));
        let next = [&moved, &void, &other].map(|order| (order.next(), order.held_transaction().is_some()));
        assert_eq!(next, [(Some(Step::Again), true), (Some(Step::Watch), false), (Some(Step::Watch), false)]);
        assert!(moved.to_string().contains("builds it again") && !void.to_string().contains("again"));
    }

    #[test]
    fn the_file_names_every_payment_of_an_order() {
        let mut order = Order::new("alice", TERM, Way::Append, Currency::Bitcoin, 1);
        order.payment = Some(payment(1, inside()));
        let text = serde_json::to_string(&order).unwrap();
        assert!(!text.contains("moved"), "{text}");
        assert_eq!(serde_json::from_str::<Order>(&text).unwrap(), order);
        order.moved.extend(order.payment.replace(payment(2, inside())));
        order.moved.extend(order.payment.replace(payment(3, inside())));
        let read = serde_json::from_str::<Order>(&serde_json::to_string(&order).unwrap()).unwrap();
        let locks: Vec<_> = read.payments().map(|payment| payment.transaction.lock_time.to_consensus_u32()).collect();
        assert_eq!((&read, locks), (&order, vec![1, 2, 3]));
    }

    /// Another payer can renew the name to the same end, and then nobody has the money of this order.
    #[test]
    fn only_the_append_with_the_payment_is_its_entry() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        registrar.append(&[write(&[sale("alice", 1, END)])]);
        let txid = registrar.append(&[write(&[renewal(registrar.root(), "alice", 1, END + TERM)])]);
        registrar.chain.mine();
        let signed = offer(&registrar, END + TERM).sign(&key_pair(OFFER_KEY)).unwrap();
        let found = |registrar: &Registrar, way, paid: Payment| {
            let offer = Some(Offered(signed.clone()));
            let order = Order { offer, payment: Some(paid), ..Order::new("alice", TERM, way, Currency::Bitcoin, 1) };
            order.entry(&registrar.names(), &files_of(registrar)).unwrap()
        };
        let own = || Payment { txid, ..payment(1, inside()) };
        assert_eq!(found(&registrar, Way::Append, own()), Entry::Works);
        assert_eq!(found(&registrar, Way::Append, payment(1, inside())), Entry::Missing);
        // the append of the registrar has the line of a payment before it
        assert_eq!(found(&registrar, Way::Renewal, payment(1, PaidFrom::Bitcoin("a PSBT".into()))), Entry::Works);
        // the wallet has the transaction ID before it sees the line
        registrar.link(Takes::Coin);
        assert_eq!(found(&registrar, Way::Append, own()), Entry::Dropped(txid));
        assert_eq!(found(&registrar, Way::Append, payment(1, inside())), Entry::Missing);
        // the next log has the same line
        registrar.append(&[write(&[renewal(registrar.root(), "alice", 1, END + TERM)])]);
        registrar.chain.mine();
        let (dropped, fact) = (Entry::Dropped(txid), "another payer renews the name to the same end");
        equal("REQ-104", "entry-dropped-by-a-link-reported", found(&registrar, Way::Append, own()), dropped, fact);
        assert_eq!(found(&registrar, Way::Append, payment(1, inside())), Entry::Missing);
        // no block has the link yet
        let (mut names, files) = (registrar.names(), files_of(&registrar));
        names.links = 0;
        let offer = Some(Offered(signed.clone()));
        let waits =
            Order { offer, payment: Some(own()), ..Order::new("alice", TERM, Way::Append, Currency::Bitcoin, 1) };
        assert_eq!(waits.entry(&names, &files), Some(Entry::Works));
        // the registrar itself writes the line of a payment before the append again
        assert_eq!(found(&registrar, Way::Renewal, payment(1, PaidFrom::Bitcoin("a PSBT".into()))), Entry::Works);
    }

    #[test]
    fn a_link_that_keeps_an_append_drops_no_entry() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        let txid = registrar.append(&[write(&[sale("alice", 1, END)])]);
        registrar.link(Takes::Right);
        registrar.chain.mine();
        assert_eq!(seen(&registrar, END, Some(txid)), Entry::Final);
        // the line has no such end, and the reason is not the link
        assert_eq!(seen(&registrar, END + 2 * TERM, Some(txid)), Entry::Missing);
    }
}
