//! The orders of the wallet at the registrar: the purchase of a name and its renewal. Each step looks at the disk and
//! at rgb-lib first, so a wallet that was stopped at any place goes on and never pays an offer twice.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, FeeRate, Txid};
use rgb_lib::{Error, TransferStatus};
use rgb_names::offer::{Currency, Offer};
use rgb_names::token;
use rgb_names_verify::logs::{Names, Says};

use crate::error::WalletError;
use crate::names::{Fresh, check_label};
use crate::offer::{Promised, Wanted, check_offer};
use crate::order::{
    Answer, Asked, Entry, LineOf, Offered, Order, PaidFrom, Payment, Step, Token, Way, append_of, entry,
};
use crate::order::{First, line_of};
use crate::report::{Deed, End, News, Report, Wait};
use crate::rgb::SPARE_VALUE;
use crate::rgb::check::{SaleInvoice, asset_id};
use crate::rgb::sale::{PaymentOrder, transaction_of};
use crate::service::{NoAnswer, Ordered, Question, Reason, Refund, Said, Service};
use crate::store::{Settings, read_file, read_json, write_file, write_json};
use crate::trade::Chance;
use crate::transactions::{ASSET_VALUE, BuildError};
use crate::wallet::{ONLY_OWNER, Wallet, is_waiting, whole};

/// The folder with one file for each order.
const ORDERS: &str = "orders";
/// The kind of the file with the transfer file of a payment.
const TRANSFER: &str = "transfer";
/// The most steps of one order in one call of [`Wallet::advance`]. An offer that ends unpaid starts the steps again.
const STEPS: usize = 8;
/// A second question for the same offer comes at most so many blocks after the first one.
const SAME_QUESTION: u32 = 1;
/// The virtual bytes of a payment in an asset, which its coloured output pays.
const PAYMENT_SIZE: u64 = 300;
/// The new coloured outputs of a purchase: one for the token, and one for the rest of the asset.
const NEW_OUTPUTS: u8 = 2;

/// What the user orders.
#[derive(Clone, Copy, Debug)]
pub struct OrderRequest<'a> {
    pub name: &'a str,
    /// The wanted blocks.
    pub term: u32,
    pub currency: Currency,
    pub kind: Kind,
    /// In sat/vB.
    pub fee_rate: Option<u64>,
    /// The highest price that the wallet pays, in satoshis or in the smallest unit of the asset.
    pub at_most: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Exchange,
    /// The wallet pays before the entry.
    PayFirst,
    /// The token of a name of another wallet has to be named.
    Renewal {
        token: Option<[u8; 32]>,
    },
}

/// One order in the words of [`Wallet::orders`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderStatus {
    pub number: u32,
    pub name: String,
    pub state: String,
}

/// Why a step of an order does not go on.
enum Stop {
    Wait(Wait),
    End(End),
}

impl From<Wait> for Stop {
    fn from(wait: Wait) -> Self {
        Stop::Wait(wait)
    }
}

impl From<End> for Stop {
    fn from(end: End) -> Self {
        Stop::End(end)
    }
}

/// What came of the refund that the registrar names.
enum Back {
    /// The money is in the wallet, and the order has ended.
    Here,
    Waits(Wait),
    /// The transaction is no refund.
    Nothing,
}

impl From<Stop> for WalletError {
    fn from(stop: Stop) -> Self {
        WalletError::NotNow(match stop {
            Stop::Wait(wait) => wait.to_string(),
            Stop::End(end) => end.to_string(),
        })
    }
}

/// The program of the registrar in the settings.
pub(crate) fn service(settings: &Settings) -> Result<Option<Service>, WalletError> {
    let service = |text: &String| match text.parse() {
        Ok(address) => Ok(Service::new(address)),
        Err(_) => Err(WalletError::RegistrarAddress(text.clone())),
    };
    settings.registrar.as_ref().map(service).transpose()
}

fn path(folder: &Path, number: u32, name: &str, kind: &str) -> PathBuf {
    folder.join(ORDERS).join(format!("{number:04}-{name}.{kind}"))
}

/// The transfer file of the payment of an order.
pub(crate) fn transfer_file(folder: &Path, number: u32, name: &str) -> PathBuf {
    path(folder, number, name, TRANSFER)
}

/// Makes the folder of the orders if there is none, and gives its files of one kind.
fn files(folder: &Path, kind: &str) -> Result<Vec<PathBuf>, WalletError> {
    let folder = folder.join(ORDERS);
    let file = |error: std::io::Error| WalletError::File { path: folder.clone(), error: error.to_string() };
    DirBuilder::new().recursive(true).mode(ONLY_OWNER).create(&folder).map_err(file)?;
    let entries = fs::read_dir(&folder).map_err(file)?.map(|entry| entry.map(|entry| entry.path()));
    let mut paths = entries.collect::<Result<Vec<_>, _>>().map_err(file)?;
    paths.retain(|path| path.extension().is_some_and(|found| found == kind));
    Ok(paths)
}

pub(crate) fn read_orders(folder: &Path) -> Result<BTreeMap<u32, Order>, WalletError> {
    let mut orders = BTreeMap::new();
    for path in files(folder, "json")? {
        let name = path.file_stem().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        if let Some(number) = name.split('-').next().and_then(|number| number.parse().ok()) {
            orders.insert(number, read_json(&path)?);
        }
    }
    Ok(orders)
}

pub(crate) fn write_orders(folder: &Path, orders: &BTreeMap<u32, Order>) -> Result<(), WalletError> {
    files(folder, "json")?;
    orders.iter().try_for_each(|(number, order)| write_json(&path(folder, *number, &order.name, "json"), order))
}

/// Copies the transfer files of the payments from one folder with orders to another one.
pub(crate) fn copy_transfers(from: &Path, to: &Path) -> Result<(), WalletError> {
    files(to, TRANSFER)?;
    for path in files(from, TRANSFER)? {
        let Some(name) = path.file_name() else { continue };
        write_file(&to.join(ORDERS).join(name), &read_file(&path)?)?;
    }
    Ok(())
}

fn wait(news: &mut Vec<News>, wait: Wait) -> Result<bool, WalletError> {
    news.push(News::Waits(wait));
    Ok(false)
}

/// The wallet pays an offer only below this height. The registrar decides when the entry of an exchange is final and when
/// it signs the payment, so the wallet pays for one only while half of the term is left.
pub(crate) fn last_block(order: &Order, offer: &Offer) -> u32 {
    let half = offer.end.saturating_sub(order.term / 2);
    if order.way == Way::Exchange { offer.pay_until.min(half) } else { offer.pay_until }
}

/// The value of a coloured output that holds the fee of its own payment.
pub(crate) fn output_value(rate: FeeRate) -> u64 {
    PAYMENT_SIZE.saturating_mul(whole(rate)).saturating_add(ASSET_VALUE).max(SPARE_VALUE)
}

/// What the log means for an order that is not paid.
fn judge(order: &Order, fresh: &Fresh) -> Result<(), Stop> {
    if let Some(few) = &fresh.missing {
        return Err(Wait::NoLog(few.to_string()).into());
    }
    let (names, label) = (&fresh.names, order.name.as_bytes());
    let says = names.says(label);
    match says {
        Says::Unknown | Says::NotProven => return Err(Wait::Log(says).into()),
        // the entry of an exchange comes before its payment, and the registrar can hold an unsold name
        _ if order.way == Way::Exchange => return Ok(()),
        Says::Free if order.way == Way::PayFirst => return Ok(()),
        Says::Pending if order.way == Way::PayFirst => return Err(Wait::Log(says).into()),
        _ if order.way == Way::PayFirst => return Err(End::Taken(says).into()),
        // an old copy also says that a token has the name
        _ if names.coin.is_none() => return Err(Wait::Log(Says::NotProven).into()),
        _ => {}
    }
    let held = names.later.names.get(label).filter(|held| !held.is_over(u64::from(names.tip) + 1));
    let token = held.and_then(|held| names.token(label, held).ok()).map(|id| id.to_byte_array());
    let is_same = token.is_some() && token == order.token.map(|token| token.id);
    if is_same { Ok(()) } else { Err(End::NotRenewable(says).into()) }
}

impl Wallet {
    /// Writes an order for a name and gives its number. [`Wallet::advance`] does everything else. It makes no order if
    /// the log or the fee rate stops the payment already. A second order for a name replaces one that is not paid.
    pub fn order(&mut self, request: &OrderRequest, now: u64) -> Result<u32, WalletError> {
        let OrderRequest { name, term, currency, kind, fee_rate, at_most } = *request;
        Self::check_fee_rate(fee_rate)?;
        self.service()?;
        if term == 0 {
            return Err(WalletError::NoTerm);
        }
        self.check()?;
        let fresh = self.fresh_names(now)?;
        check_label(name, &fresh.names)?;
        let open = self.open_order(name, &fresh.names)?;
        let (way, token) = match kind {
            Kind::Exchange => (Way::Exchange, None),
            Kind::PayFirst => (Way::PayFirst, None),
            Kind::Renewal { token } => (Way::Renewal, self.renewed_token(name, token, &fresh.names)?),
        };
        let order = Order { token, fee_rate, ..Order::new(name, term, way, currency, at_most) };
        judge(&order, &fresh)?;
        self.fee_rate(fee_rate)?.ok_or(WalletError::NoFeeRate)?;
        let last = self.orders.last_key_value().map_or(0, |(number, _)| *number);
        let number = open.unwrap_or(last + 1);
        if open.is_some() {
            self.drop_offer(number)?;
        }
        self.write_order(number, order)?;
        Ok(number)
    }

    /// The order for a name that is not paid. Fails if one is paid and its entry does not work yet.
    fn open_order(&self, name: &str, names: &Names) -> Result<Option<u32>, WalletError> {
        let mut unpaid = None;
        for (number, order) in self.orders.iter().filter(|(_, order)| order.name == name) {
            match (order.next(), &order.offer) {
                (Some(Step::Ask | Step::Pay), _) => unpaid = Some(*number),
                (Some(Step::HandIn | Step::Follow), Some(Offered(signed))) => {
                    let found = entry(names, &self.logs, signed.offer(), order.term, order.append);
                    // the next append makes it final, and a renewal can be the next append
                    if !matches!(found, Entry::Works | Entry::Final) {
                        return Err(WalletError::OrderRuns(*number));
                    }
                }
                _ => {}
            }
        }
        Ok(unpaid)
    }

    /// The token whose name a renewal pays. A wallet renews the name of another token only if the user names it.
    fn renewed_token(
        &mut self,
        name: &str,
        token: Option<[u8; 32]>,
        names: &Names,
    ) -> Result<Option<Token>, WalletError> {
        if let Some(id) = token {
            return Ok(Some(Token { id, first: None }));
        }
        let Some(held) = names.later.names.get(name.as_bytes()) else { return Ok(None) };
        let id = names.token(name.as_bytes(), held)?;
        if self.token_output(&id.to_string())?.is_none() {
            return Err(WalletError::OtherToken(id.to_string()));
        }
        Ok(Some(Token { id: id.to_byte_array(), first: None }))
    }

    /// Ends the purchase of a name that is not paid yet. False: the wallet has signed a payment for one transaction with
    /// the token, and its next step takes this payment back.
    pub fn give_up(&mut self, name: &str) -> Result<bool, WalletError> {
        let open = |is_it: fn(&Order) -> bool| {
            let mut found = self.orders.iter().filter(|(_, order)| order.name == name && is_it(order));
            found.next().map(|(number, _)| *number)
        };
        if let Some(number) = open(|order| matches!(order.next(), Some(Step::Ask | Step::Pay))) {
            return self.end_order(number, End::GivenUp, &mut vec![]).map(|_| true);
        }
        if let Some(number) = open(|order| order.way == Way::Exchange && order.next() == Some(Step::HandIn)) {
            return self.change_order(number, |order| order.answer = Some(Answer::Silence)).map(|()| false);
        }
        if self.end_exchange(name)? { Ok(false) } else { Err(WalletError::NoOrder) }
    }

    /// The open orders, and the last order for each name if it has ended.
    pub fn orders(&self) -> Vec<OrderStatus> {
        let last: BTreeMap<&str, u32> = self.orders.iter().map(|(number, order)| (&*order.name, *number)).collect();
        let shown = self.orders.iter().filter(|(number, order)| {
            order.end.is_none() || last.get(&*order.name).is_some_and(|last| last == *number)
        });
        let status = |(number, order): (&u32, &Order)| OrderStatus {
            number: *number,
            name: order.name.clone(),
            state: order.to_string(),
        };
        shown.map(status).collect()
    }

    pub(crate) fn write_order(&mut self, number: u32, order: Order) -> Result<(), WalletError> {
        write_json(&path(&self.folder, number, &order.name, "json"), &order)?;
        self.orders.insert(number, order);
        Ok(())
    }

    pub(crate) fn change_order(&mut self, number: u32, change: impl FnOnce(&mut Order)) -> Result<(), WalletError> {
        let Some(before) = self.orders.get(&number) else { return Ok(()) };
        let mut order = before.clone();
        change(&mut order);
        if order == *before { Ok(()) } else { self.write_order(number, order) }
    }

    /// Ends an order. An offer that it has not paid gets no payment any more.
    pub(crate) fn end_order(&mut self, number: u32, end: End, news: &mut Vec<News>) -> Result<bool, WalletError> {
        if self.orders.get(&number).is_some_and(|order| order.payment.is_none()) {
            self.drop_offer(number)?;
        }
        self.change_order(number, |order| order.end = Some(end.to_string()))?;
        news.push(News::Ended(end));
        Ok(false)
    }

    fn stop(&mut self, number: u32, stop: Stop, news: &mut Vec<News>) -> Result<bool, WalletError> {
        match stop {
            Stop::Wait(why) => wait(news, why),
            Stop::End(end) => self.end_order(number, end, news),
        }
    }

    fn service(&self) -> Result<&Service, WalletError> {
        self.service.as_ref().ok_or(WalletError::NoRegistrar)
    }

    /// Takes each order as far as it can go now.
    pub(crate) fn advance_orders(&mut self, now: u64) -> Result<Vec<Report>, WalletError> {
        let mut open: Vec<(Step, u32)> =
            self.orders.iter().filter_map(|(number, order)| Some((order.next()?, *number))).collect();
        // a refused payment that somebody sent changes what the wallet can pay
        open.sort_by_key(|(step, number)| (Reverse(*step), *number));
        let mut reports = vec![];
        for (_, number) in open {
            let (mut news, mut steps) = (vec![], 0..STEPS);
            let result = loop {
                match steps.next().map(|_| self.step(number, now, &mut news)) {
                    Some(Ok(true)) => {}
                    Some(Err(e)) => break Err(e),
                    Some(Ok(false)) | None => break Ok(()),
                }
            };
            match result {
                Err(e) if !e.stops_all() => news.push(News::Failed(e)),
                result => result?,
            }
            let label = self.orders.get(&number).map(|order| order.name.clone());
            reports.extend(news.into_iter().map(|news| Report { label: label.clone(), news }));
        }
        Ok(reports)
    }

    /// Does the next step of an order. True if another one can follow at once.
    fn step(&mut self, number: u32, now: u64, news: &mut Vec<News>) -> Result<bool, WalletError> {
        let Some(order) = self.orders.get(&number).cloned() else { return Ok(false) };
        match order.next() {
            None => Ok(false),
            Some(Step::Ask) => self.ask(number, &order, now, news),
            Some(Step::Pay) => self.pay_offer(number, &order, now, news),
            Some(Step::HandIn) => self.hand_in(number, &order, now, news),
            Some(Step::Follow) => self.follow(number, &order, now, news),
            Some(Step::Watch) => self.watch(number, &order, now, news),
        }
    }

    /// The names by the newest log, if it lets the wallet pay.
    fn look(&mut self, order: &Order, now: u64) -> Result<Result<Arc<Names>, Stop>, WalletError> {
        let fresh = match self.fresh_names(now) {
            Err(WalletError::Logs(why)) => return Ok(Err(Wait::NoLog(why).into())),
            fresh => fresh?,
        };
        Ok(judge(order, &fresh).map(|()| fresh.names))
    }

    /// Makes the token of a sale if there is none, and asks for a price and an offer.
    fn ask(&mut self, number: u32, order: &Order, now: u64, news: &mut Vec<News>) -> Result<bool, WalletError> {
        let Some(rate) = self.fee_rate(order.fee_rate)? else {
            return wait(news, Wait::FeeRate);
        };
        let names = match self.look(order, now)? {
            Ok(names) => names,
            Err(stop) => return self.stop(number, stop, news),
        };
        let asked = self.ask_price(&order.name, order.term, &order.currency, order.way)?;
        news.extend(self.broken_promise(order, &names, &asked));
        let price = match asked {
            Ok(price) if price > order.at_most => {
                return self.end_order(number, End::Price { price, most: order.at_most }, news);
            }
            Ok(price) => price,
            Err(stop) => return self.stop(number, stop, news),
        };
        match order.way {
            Way::Exchange => self.check_exchange(&order.currency, price, rate)?,
            Way::PayFirst | Way::Renewal => self.check_money(&order.currency, price)?,
        }
        let token = match order.way {
            Way::Exchange => None,
            Way::PayFirst => Some(self.token_for(&order.name, rate, now, news)?),
            Way::Renewal => order.token,
        };
        let is_new = |asked: &Asked| asked.price == price && names.tip <= asked.at + SAME_QUESTION;
        let question = match order.question.clone().filter(is_new) {
            Some(question) => question,
            None => self.question(order, price, names.tip, now)?,
        };
        self.change_order(number, |order| (order.token, order.question) = (token, Some(question.clone())))?;

        let asked = Question { root: &self.settings.root_id, name: &order.name, term: order.term };
        let first = token.and_then(|token| token.first).map(Into::into);
        let refund = question.own.as_str();
        let what = match (&first, &token) {
            (Some(first), _) => Ordered::Sale { first, refund },
            (None, Some(token)) => Ordered::Renewal { token: &token.id, refund },
            (None, None) => Ordered::Exchange,
        };
        let signed = match self.service()?.order(asked, order.currency, what) {
            Err(why) => return wait(news, Wait::Registrar(why)),
            Ok(Err(why)) => return self.stop(number, refused(why), news),
            Ok(Ok(signed)) => signed,
        };
        let wanted = self.wanted(order, token.as_ref(), &question);
        if let Err(fault) = check_offer(&signed, &wanted, &names, names.tip, self.network.into()) {
            return self.end_order(number, End::Offer(fault), news);
        }
        let offer = signed.offer().clone();
        // rgb-lib finds a payment by its invoice, so a second one for the same invoice would look paid
        let mut others = self.orders.values().filter_map(|other| other.offer.as_ref());
        if order.currency != Currency::Bitcoin && others.any(|Offered(other)| other.offer().pay_to == offer.pay_to) {
            return self.end_order(number, End::UsedInvoice, news);
        }
        self.change_order(number, |order| order.offer = Some(Offered(signed)))?;
        let (pay_until, Offer { amount, currency, end, .. }) = (last_block(order, &offer), offer);
        news.push(News::Did(Deed::Offer { amount, currency: currency.to_string(), end, pay_until }));
        Ok(true)
    }

    /// The promises of the registrar to renew this name, which still count, with the first newest block at which the rules
    /// of the log allow each renewal.
    pub(crate) fn promises(&self, label: &str, names: &Names) -> Vec<(Promised, u32)> {
        let is_paid = |order: &&Order| order.name == label && order.answer == Some(Answer::Yes);
        let offers = self.orders.values().filter(is_paid).filter_map(|order| Some(order.offer.as_ref()?.0.offer()));
        let promised = offers.filter_map(|offer| Some((offer, Promised::of(offer)?)));
        promised.filter_map(|(offer, promised)| Some((promised, promised.from(offer, names)?))).collect()
    }

    /// The news that this answer to a question for the price breaks a promise.
    fn broken_promise(&self, order: &Order, names: &Names, asked: &Result<u64, Stop>) -> Option<News> {
        let said = match asked {
            Ok(price) => Ok(*price),
            Err(Stop::End(End::Registrar(why))) => Err(why.clone()),
            Err(Stop::End(End::NoCurrency(_))) => Err(Reason::from("currency".to_owned())),
            Err(_) => return None,
        };
        let is_it = |(promised, from): &(Promised, u32)| {
            let is_same = promised.currency == order.currency && promised.promise.term == order.term;
            is_same && order.way == Way::Renewal && *from <= names.tip
        };
        let (promised, _) = self.promises(&order.name, names).into_iter().find(is_it)?;
        promised.broken_by(&said).map(|why| News::Broken(promised, why))
    }

    fn wanted<'a>(&self, order: &'a Order, token: Option<&Token>, question: &'a Asked) -> Wanted<'a> {
        Wanted {
            root: self.settings.root_id,
            label: &order.name,
            token: token.map(|token| token.id),
            term: order.term,
            way: order.way,
            currency: order.currency,
            price: question.price,
            refund: (order.way != Way::Exchange).then_some(&*question.own),
            asked_at: question.at,
        }
    }

    /// The price of a name at the registrar, or of more blocks for it. The wallet makes no order and pays nothing.
    pub fn price(&self, name: &str, term: u32, currency: &Currency, way: Way) -> Result<u64, WalletError> {
        Ok(self.ask_price(name, term, currency, way)??)
    }

    fn ask_price(
        &self,
        name: &str,
        term: u32,
        currency: &Currency,
        way: Way,
    ) -> Result<Result<u64, Stop>, WalletError> {
        let question = Question { root: &self.settings.root_id, name, term };
        let amounts = match self.service()?.price(question, way) {
            Err(why) => return Ok(Err(Wait::Registrar(why).into())),
            Ok(Err(why)) => return Ok(Err(refused(why))),
            Ok(Ok(amounts)) => amounts,
        };
        let currency = currency.to_string();
        let Some(price) = amounts.get(&currency) else {
            return Ok(Err(End::NoCurrency(currency).into()));
        };
        let price = price.parse().ok().filter(|price| *price > 0);
        Ok(price.ok_or(Wait::Registrar(NoAnswer::Form).into()))
    }

    /// Fails if the wallet has less than the price. The fee of a payment comes on top of it.
    pub(crate) fn check_money(&mut self, currency: &Currency, price: u64) -> Result<(), WalletError> {
        match currency {
            Currency::Bitcoin => {
                let coins = self.free_coins()?;
                let available = coins.iter().map(|coin| coin.output.value.to_sat()).fold(0, u64::saturating_add);
                let missing = BuildError::Funds { needed: price, available };
                if available < price { Err(missing.into()) } else { Ok(()) }
            }
            Currency::Asset(contract) => {
                let asset_id = asset_id(contract);
                if self.rgb.units(&asset_id)?.0 < price { Err(self.missing_units(&asset_id)?) } else { Ok(()) }
            }
        }
    }

    /// A new address or invoice for a refund, or a new invoice for the token of an exchange.
    fn question(&mut self, order: &Order, price: u64, at: u32, now: u64) -> Result<Asked, WalletError> {
        let (own, receive) = match (order.way, &order.currency) {
            (Way::Exchange, _) => {
                let invoice = self.rgb.any_invoice(self.depth_for_rgb(), now)?;
                (invoice.0, Some(invoice.1))
            }
            (_, Currency::Bitcoin) => (self.rgb.address()?, None),
            (_, Currency::Asset(contract)) => {
                let invoice = self.rgb.sale_invoice(&asset_id(contract), price, self.depth_for_rgb(), now)?;
                (invoice.0, Some(invoice.1))
            }
        };
        Ok(Asked { price, own, receive, at })
    }

    /// The confirmation depth of the root for rgb-lib.
    pub(crate) fn depth_for_rgb(&self) -> u8 {
        u8::try_from(self.confirmations()).unwrap_or(u8::MAX)
    }

    /// The token for a new sale. The wallet makes one only if it has none that waits for a sale of this name.
    fn token_for(&mut self, name: &str, rate: FeeRate, now: u64, news: &mut Vec<News>) -> Result<Token, WalletError> {
        self.before_moving(now)?;
        if let Some(token) = self.unused_token(name)? {
            return Ok(token);
        }
        let details = token::details(&self.settings.root_id, name);
        let made = match self.rgb.make_token(&details) {
            Err(Error::InsufficientAllocationSlots) => {
                let (_, fee) = self.make_outputs(NEW_OUTPUTS, output_value(rate), false, rate)?;
                news.push(News::Did(Deed::Spare { fee }));
                self.rgb.make_token(&details)
            }
            made => made,
        };
        let asset_id = made?;
        news.push(News::Did(Deed::Token { asset_id: asset_id.clone() }));
        self.unused_token(name)?.ok_or(WalletError::TokenFile(asset_id))
    }

    /// A token for this name that this wallet made and that is still on its first coin.
    fn unused_token(&mut self, name: &str) -> Result<Option<Token>, WalletError> {
        self.check()?;
        let found = self.rgb.unused_token(&self.settings.root_id, self.settings.network, name)?;
        Ok(found.map(|(id, sale)| Token { id, first: Some(First::from(sale)) }))
    }

    /// Looks at the log and the offer once more and signs the payment. Nobody has it before the next step.
    fn pay_offer(&mut self, number: u32, order: &Order, now: u64, news: &mut Vec<News>) -> Result<bool, WalletError> {
        let Some(rate) = self.fee_rate(order.fee_rate)? else {
            return wait(news, Wait::FeeRate);
        };
        let (Some(Offered(signed)), Some(question)) = (&order.offer, &order.question) else {
            return self.change_order(number, Order::forget_offer).map(|()| true);
        };
        let offer = signed.offer();
        let names = match self.look(order, now)? {
            Ok(names) => names,
            Err(stop) => return self.stop(number, stop, news),
        };
        if names.tip >= last_block(order, offer) {
            // the offer has ended without a payment
            return self.drop_offer(number).map(|()| true);
        }
        let wanted = self.wanted(order, order.token.as_ref(), question);
        if let Err(fault) = check_offer(signed, &wanted, &names, names.tip, self.network.into()) {
            return self.end_order(number, End::Offer(fault), news);
        }
        if order.way == Way::Exchange {
            return self.pay_exchange(number, order, &names, rate, now, news);
        }
        self.before_moving(now)?;
        let payment = match &offer.currency {
            Currency::Bitcoin => {
                self.free_unknown_payments()?;
                let psbt = self.rgb.begin_bitcoin(&offer.pay_to, offer.amount, whole(rate))?;
                let transaction = transaction_of(&psbt)?;
                Payment { txid: transaction.compute_txid(), transaction, paid_from: PaidFrom::Bitcoin(psbt) }
            }
            Currency::Asset(contract) => {
                let file = transfer_file(&self.folder, number, &order.name);
                self.pay_units(&asset_id(contract), offer, rate, &file, now)?
            }
        };
        self.change_order(number, |order| order.payment = Some(payment))?;
        Ok(true)
    }

    /// Signs a payment in an asset, or takes up the one that a stopped wallet began, and writes its transfer file.
    fn pay_units(
        &mut self,
        asset_id: &str,
        offer: &Offer,
        rate: FeeRate,
        file: &Path,
        now: u64,
    ) -> Result<Payment, WalletError> {
        let recipient = SaleInvoice::parse(&offer.pay_to)?.recipient_id;
        let mut begun = self.rgb.payment_to(&recipient)?;
        if let Some(sent) = begun.take_if(|sent| sent.status == TransferStatus::Initiated) {
            self.rgb.end_unsent(sent.batch)?;
        }
        let sent = match begun {
            Some(sent) => sent,
            None => {
                let order = PaymentOrder {
                    asset_id,
                    units: offer.amount,
                    invoice: &offer.pay_to,
                    confirmations: self.depth_for_rgb(),
                    fee_rate: whole(rate),
                    at_once: false,
                };
                let psbt = match self.rgb.begin_payment(&order, now) {
                    Err(Error::InsufficientAllocationSlots) => {
                        self.make_outputs(1, output_value(rate), false, rate)?;
                        self.rgb.begin_payment(&order, now)
                    }
                    begun => begun,
                };
                let psbt = match psbt {
                    Err(Error::InsufficientAssignments { .. }) => return Err(self.missing_units(asset_id)?),
                    psbt => psbt?,
                };
                self.rgb.end_payment(&psbt)?;
                self.rgb.payment_to(&recipient)?.ok_or(WalletError::Psbt)?
            }
        };
        let files = self.rgb.payment_files(asset_id, &sent)?;
        write_file(file, &files.consignment)?;
        let (transaction, paid_from) = (files.transaction, PaidFrom::Transfer(sent.batch));
        Ok(Payment { txid: transaction.compute_txid(), transaction, paid_from })
    }

    /// Frees the coins of each payment in bitcoin that stands in no order file.
    pub(crate) fn free_unknown_payments(&mut self) -> Result<(), WalletError> {
        let known: BTreeSet<Txid> =
            self.orders.values().filter_map(|order| Some(order.payment.as_ref()?.txid)).collect();
        for txid in self.rgb.open_bitcoin()? {
            if !known.contains(&txid) {
                self.rgb.free_bitcoin(txid)?;
            }
        }
        Ok(())
    }

    /// Forgets an offer that is not paid, and a payment that began for it and that nobody has.
    fn drop_offer(&mut self, number: u32) -> Result<(), WalletError> {
        let order = self.orders.get(&number);
        let exchange = order.filter(|order| order.way == Way::Exchange).and_then(|order| order.question.clone());
        if let Some(question) = exchange {
            self.drop_exchange(&question)?;
            return self.change_order(number, Order::forget_offer);
        }
        let offer = order.and_then(|order| order.offer.clone());
        if let Some(Offered(signed)) = offer.filter(|Offered(signed)| signed.offer().currency != Currency::Bitcoin)
            && let Some(sent) = self.rgb.payment_to(&SaleInvoice::parse(&signed.offer().pay_to)?.recipient_id)?
        {
            self.rgb.end_unsent(sent.batch)?;
        }
        self.free_unknown_payments()?;
        self.change_order(number, Order::forget_offer)
    }

    /// Asks the registrar about the payment of an order. The first question hands it in.
    fn ask_about(&self, number: u32, order: &Order) -> Result<Result<Said, NoAnswer>, WalletError> {
        let (Some(Offered(signed)), Some(payment)) = (&order.offer, &order.payment) else {
            return Err(WalletError::Psbt);
        };
        let file = match payment.paid_from {
            PaidFrom::Exchange(_) if order.currency == Currency::Bitcoin => None,
            PaidFrom::Transfer(_) | PaidFrom::Exchange(_) => {
                Some(read_file(&transfer_file(&self.folder, number, &order.name))?)
            }
            PaidFrom::Bitcoin(_) => None,
        };
        Ok(self.service()?.pay(&signed.offer().digest(), &payment.transaction, file.as_deref()))
    }

    /// Gives the payment to the registrar and writes the answer to the disk.
    fn hand_in(&mut self, number: u32, order: &Order, now: u64, news: &mut Vec<News>) -> Result<bool, WalletError> {
        let (Some(Offered(signed)), Some(payment)) = (&order.offer, &order.payment) else {
            return Err(WalletError::Psbt);
        };
        let (txid, until) = (payment.txid, last_block(order, signed.offer()));
        // the height comes first, so that the last question is not older than the last payment block
        let height = self.tip(now)?.height;
        let mut said = self.ask_about(number, order)?;
        if let Ok(Said { no: Some(why), .. }) = &said
            && height < u64::from(until)
        {
            if why.is_young() {
                return wait(news, Wait::Young { until });
            }
            if order.way == Way::Exchange && why.is_early() {
                return wait(news, Wait::Written { until });
            }
        }
        let mut whole = None;
        if order.way == Way::Exchange
            && let Ok(yes @ Said { no: None, .. }) = &said
        {
            match self.send_whole(yes, payment, now)? {
                Ok(transaction) => whole = Some(transaction),
                Err(why) => said = Err(why),
            }
        }
        let (answer, deed) = match said {
            Ok(Said { no: None, .. }) => (Answer::Yes, Deed::Accepted(txid)),
            Ok(Said { no: Some(why), .. }) => (Answer::No(why.clone()), Deed::Refused { txid, why }),
            Err(why) if height < u64::from(until) => return wait(news, Wait::Answer { until, why }),
            Err(_) => (Answer::Silence, Deed::Silence { txid, until }),
        };
        self.change_order(number, |order| {
            order.answer = Some(answer);
            if let (Some(payment), Some(whole)) = (&mut order.payment, whole) {
                payment.transaction = whole;
            }
        })?;
        news.push(News::Did(deed));
        Ok(true)
    }

    /// Sends the accepted payment too, and compares the log with the offer until the sale is final.
    fn follow(&mut self, number: u32, order: &Order, now: u64, news: &mut Vec<News>) -> Result<bool, WalletError> {
        let (Some(Offered(signed)), Some(payment)) = (&order.offer, &order.payment) else {
            return Err(WalletError::Psbt);
        };
        let offer = signed.offer();
        match &payment.paid_from {
            PaidFrom::Exchange(_) => return self.follow_exchange(number, order, now, news),
            PaidFrom::Transfer(batch) => {
                if self.rgb.status(*batch)? == Some(TransferStatus::WaitingCounterparty) {
                    self.rgb.accepted(&SaleInvoice::parse(&offer.pay_to)?.recipient_id)?;
                }
                self.rgb.follow()?;
            }
            PaidFrom::Bitcoin(psbt) => {
                // a block can have the payment of the registrar while the wallet still holds its coins
                if self.rgb.open_bitcoin()?.contains(&payment.txid) || self.rgb.height_of(payment.txid)?.is_none() {
                    self.rgb.end_bitcoin(psbt)?;
                }
            }
        }
        let names = self.names(now)?;
        let found = entry(&names, &self.logs, offer, order.term, order.append);
        if found.is_right() {
            let append = append_of(&self.logs, offer);
            self.change_order(number, |order| order.append = append.or(order.append))?;
        }
        let said = self.ask_about(number, order)?;
        // the right entry of a sale counts more than a refund, but another payer can have renewed the name to this end
        if let Ok(Said { refund: Some(refund), .. }) = &said
            && (order.way == Way::Renewal || !found.is_right())
        {
            match self.take_refund(number, order, refund, now, news)? {
                Back::Here => return Ok(false),
                Back::Waits(why) if !found.is_right() => return wait(news, why),
                Back::Waits(_) | Back::Nothing => {}
            }
        }
        let end = names.now.names.get(offer.label.as_bytes()).map_or(offer.end, |held| held.end);
        match found {
            Entry::Final => {
                self.keep_name(order, end, news)?;
                let deed = Deed::Final { end };
                self.change_order(number, |order| order.end = Some(deed.to_string()))?;
                news.push(News::Did(deed));
                Ok(false)
            }
            Entry::Works => {
                self.keep_name(order, end, news)?;
                wait(news, Wait::NextAppend { end })
            }
            Entry::Waiting => match append_of(&self.logs, offer) {
                Some(txid) => wait(news, Wait::Append(txid)),
                None => wait(news, Wait::Entry { until: offer.append_until }),
            },
            Entry::Missing => self.miss_entry(number, order, &names, said, news),
            wrong => wait(news, Wait::WrongEntry(wrong)),
        }
    }

    /// What the wallet says about an accepted payment whose entry is not in the log.
    fn miss_entry(
        &mut self,
        number: u32,
        order: &Order,
        names: &Names,
        said: Result<Said, NoAnswer>,
        news: &mut Vec<News>,
    ) -> Result<bool, WalletError> {
        let Some(Offered(signed)) = &order.offer else { return Err(WalletError::Psbt) };
        let (offer, until) = (signed.offer(), signed.offer().append_until);
        let is_late = names.tip > until;
        match said {
            Err(why) => news.push(News::Waits(Wait::Registrar(why))),
            Ok(Said { append: Some(written), .. }) => match line_of(&self.logs, &written, offer) {
                Some(LineOf::Right) if !is_late => {
                    self.change_order(number, |order| order.append = Some(written.txid))?;
                    return wait(news, Wait::Append(written.txid));
                }
                // the log shows such an append later
                Some(LineOf::Right) | None => {}
                Some(line) => return wait(news, Wait::WrongAppend { txid: written.txid, line }),
            },
            Ok(_) => {}
        }
        wait(news, if is_late { Wait::Broken { until } } else { Wait::Entry { until } })
    }

    /// Writes the bought name to the state when its entry works for the first time.
    pub(crate) fn keep_name(&mut self, order: &Order, end: u32, news: &mut Vec<News>) -> Result<(), WalletError> {
        let token = match (order.way, &order.offer) {
            (Way::Exchange, Some(Offered(signed))) => Some(signed.offer().token),
            (Way::PayFirst, _) => order.token.map(|token| token.id),
            _ => None,
        };
        let Some(asset_id) = token.map(|token| asset_id(&token)) else { return Ok(()) };
        if self.state.names.get(&order.name).is_some_and(|name| name.token.as_ref() == Some(&asset_id)) {
            return Ok(());
        }
        self.change_name(&order.name, |name| (name.token, name.end) = (Some(asset_id.clone()), None))?;
        news.push(News::Did(Deed::Works { asset_id, end }));
        Ok(())
    }

    /// Takes the money that the registrar paid back.
    fn take_refund(
        &mut self,
        number: u32,
        order: &Order,
        refund: &Refund,
        now: u64,
        news: &mut Vec<News>,
    ) -> Result<Back, WalletError> {
        let (Some(question), Some(Offered(signed))) = (&order.question, &order.offer) else {
            return Err(WalletError::Psbt);
        };
        let (txid, wanted) = (refund.txid, signed.offer().amount);
        let amount = match (question.receive, &refund.consignment) {
            (Some(receive), Some(file)) => {
                if self.rgb.status(receive)? == Some(TransferStatus::WaitingCounterparty) {
                    self.rgb.take_transfer(file, receive)?;
                }
                self.rgb.follow()?;
                self.rgb.received(receive)?
            }
            (Some(_), None) => return Ok(Back::Waits(Wait::Registrar(NoAnswer::Form))),
            (None, _) => {
                let address: Address<NetworkUnchecked> = question.own.parse().map_err(|_| WalletError::Address)?;
                let last = (self.tip(now)?.height + 1).saturating_sub(self.confirmations());
                match self.rgb.brought(&address.assume_checked().script_pubkey(), txid)? {
                    // the change of the payment can stand on the address for the refund
                    Some((0, _)) => return Ok(Back::Nothing),
                    Some((amount, Some(height))) if u64::from(height) <= last => Some(amount),
                    _ => None,
                }
            }
        };
        self.change_order(number, |order| order.refund = Some(txid))?;
        Ok(match amount {
            None => Back::Waits(Wait::Refund(txid)),
            // the fee of a refund in bitcoin comes from its amount
            Some(amount) if amount < wanted && question.receive.is_some() => {
                Back::Waits(Wait::SmallRefund { txid, amount, wanted })
            }
            Some(amount) => {
                let deed = Deed::Refunded { txid, amount, missing: wanted.saturating_sub(amount) };
                self.change_order(number, |order| order.end = Some(deed.to_string()))?;
                news.push(News::Did(deed));
                Back::Here
            }
        })
    }

    /// Frees the money of a payment that got no yes, and looks for this payment until it can never confirm.
    fn watch(&mut self, number: u32, order: &Order, now: u64, news: &mut Vec<News>) -> Result<bool, WalletError> {
        let Some(payment) = &order.payment else { return Err(WalletError::Psbt) };
        let txid = payment.txid;
        match payment.paid_from {
            PaidFrom::Exchange(batch) => return self.watch_exchange(number, payment, batch, now, news),
            PaidFrom::Transfer(batch) => _ = self.rgb.end_unsent(batch)?,
            PaidFrom::Bitcoin(_) => self.rgb.free_bitcoin(txid)?,
        }
        // a server without the newest blocks would hide the payment
        self.check_server()?;
        let height = self.rgb.height_of(txid)?;
        self.change_order(number, |order| order.sent_anyway = height)?;
        let Some(height) = height else {
            match self.chance_of(&payment.transaction, now)? {
                Chance::Open => {}
                Chance::Outspent => return wait(news, Wait::Outspent(txid)),
                Chance::Dead => {
                    self.end_dead(&txid)?;
                    return self.end_order(number, End::Free(txid), news);
                }
            }
            // not every source shows what waits
            let is_waiting = is_waiting(&*self.source()?, &payment.transaction).unwrap_or(false);
            return wait(news, if is_waiting { Wait::SentAnyway { txid, height: None } } else { Wait::Refused(txid) });
        };
        match payment.paid_from {
            PaidFrom::Transfer(_) | PaidFrom::Exchange(_) => {
                self.rgb.sync_assets()?;
                self.rgb.follow()?;
            }
            PaidFrom::Bitcoin(_) => self.rgb.sync_bitcoin()?,
        }
        match self.ask_about(number, order)? {
            // the registrar accepted the payment, and its answer did not arrive
            Ok(Said { no: None, .. }) => {
                self.change_order(number, |order| (order.answer, order.sent_anyway) = (Some(Answer::Yes), None))?;
                news.push(News::Did(Deed::Accepted(txid)));
                Ok(true)
            }
            Ok(Said { refund: Some(refund), .. }) => {
                news.push(News::Waits(Wait::SentAnyway { txid, height: Some(height) }));
                match self.take_refund(number, order, &refund, now, news)? {
                    Back::Waits(why) => wait(news, why),
                    Back::Here | Back::Nothing => Ok(false),
                }
            }
            _ => wait(news, Wait::SentAnyway { txid, height: Some(height) }),
        }
    }
}

/// What a refusal of the registrar means for an order without a payment.
fn refused(why: Reason) -> Stop {
    if why.is_for_now() { Wait::Later(why).into() } else { End::Registrar(why).into() }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::TcpListener;

    use rgb_names::audit_log::Rules;
    use rgb_names::root::ChainNet;
    use rgb_names::spec::RULE_SET;
    use rgb_names::token::sold_token_id;
    use rgb_names_chain::{Limits, SourceError};
    use rgb_names_check::{equal, holds, refused};
    use rgb_names_testkit::registrar::key_pair;
    use rgb_names_testkit::{
        Form, NETWORK, OFFER_KEY, Registrar, TestNameserver, TestSource, entry as write, first_coin, regtest_rules,
        sale,
    };

    use super::*;
    use crate::order::tests::files_of;

    pub(crate) const START: u32 = 1_000;
    const TERM: u32 = 11;
    const END: u32 = START + 1 + TERM;
    pub(crate) const NOW: u64 = 1_800_000_000;
    pub(crate) const ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

    /// A wallet on a made-up chain whose two nameservers have the log.
    pub(crate) struct Case {
        pub wallet: Wallet,
        pub source: Arc<TestSource>,
        /// The program of the registrar. It gives no answer.
        service: TcpListener,
        _folder: tempfile::TempDir,
    }

    impl Case {
        pub fn new(registrar: &Registrar) -> Self {
            Self::with_logs(registrar, registrar)
        }

        /// The chain is the one of the first registrar, and the nameservers have the log of the second one.
        fn with_logs(registrar: &Registrar, published: &Registrar) -> Self {
            let folder = tempfile::tempdir().expect("a folder");
            let service = TcpListener::bind("127.0.0.1:0").expect("a port");
            service.set_nonblocking(true).expect("a socket");
            let nameservers = [(); 2].map(|_| TestNameserver::new(files_of(published), 100).address);
            let settings = Settings {
                confirmation_depth: None,
                domains: vec![],
                root_id: registrar.root().to_byte_array(),
                network: ChainNet::BitcoinRegtest,
                electrum: "127.0.0.1:1".into(),
                trust_electrum: true,
                core: None,
                registrar: Some(format!("http://{}", service.local_addr().expect("an address"))),
                chains: [].into(),
                rgb_proxy: None,
                nameservers: nameservers.into(),
            };
            let path = folder.path().join("wallet");
            Wallet::create(&path, &settings, None).expect("a wallet");
            let mut wallet = Wallet::open(&path, Limits::default()).expect("a wallet");
            let source = Arc::new(TestSource::new(&registrar.chain));
            wallet.source = Some(source.clone());
            Case { wallet, source, service, _folder: folder }
        }

        fn order(&mut self, name: &str, kind: Kind) -> Result<u32, WalletError> {
            let currency = Currency::Bitcoin;
            self.wallet
                .order(&OrderRequest { name, term: TERM, currency, kind, fee_rate: Some(5), at_most: 1_000 }, NOW)
        }

        /// The news of the last step before the payment, for an offer that was good.
        fn pay(&mut self, way: Way) -> Result<Vec<News>, WalletError> {
            let (goes_on, news) = self.last_step(way)?;
            assert!(!goes_on && self.wallet.orders[&1].payment.is_none());
            Ok(news)
        }

        /// The same, and if the wallet goes on with the order at once.
        fn last_step(&mut self, way: Way) -> Result<(bool, Vec<News>), WalletError> {
            let root = self.wallet.settings.root_id;
            let first = first_coin(1);
            let id = sold_token_id(&root, NETWORK, "alice", &first).expect("a token");
            let is_exchange = way == Way::Exchange;
            let offer = Offer {
                root,
                label: "alice".into(),
                token: id,
                end: END,
                currency: Currency::Bitcoin,
                amount: 1_000,
                pay_to: ADDRESS.into(),
                refund: (!is_exchange).then(|| ADDRESS.into()),
                pay_until: if is_exchange { START + 101 } else { START + 99 },
                append_until: START + 100,
                promise: None,
            };
            let own = if is_exchange { self.wallet.rgb.any_invoice(1, NOW)?.0 } else { ADDRESS.into() };
            let order = Order {
                fee_rate: Some(5),
                token: Some(Token { id, first: (way == Way::PayFirst).then_some(First::from(first)) }),
                question: Some(Asked { price: 1_000, own, receive: None, at: START }),
                offer: Some(Offered(offer.sign(&key_pair(OFFER_KEY)).expect("a signature"))),
                ..Order::new("alice", TERM, way, Currency::Bitcoin, 1_000)
            };
            self.wallet.write_order(1, order).expect("a write");
            let mut news = vec![];
            Ok((self.wallet.step(1, NOW, &mut news)?, news))
        }

        fn is_silent(&self) -> bool {
            self.service.accept().is_err()
        }
    }

    pub(crate) fn registrar() -> Registrar {
        Registrar::new(Rules { rule_set: RULE_SET, ..regtest_rules(2) }, START)
    }

    /// A registrar that has sold `alice` with the first coin 1 up to this height. The entry is final.
    pub(crate) fn sold(end: u32) -> Registrar {
        let mut registrar = registrar();
        registrar.append(&[write(&[sale("alice", 1, end)])]);
        registrar.append(&[write(&[sale("bob", 3, end)])]);
        registrar.chain.mine();
        registrar
    }

    #[test]
    fn a_source_with_an_old_block_stops_an_order_and_a_payment() {
        let mut case = Case::new(&registrar());
        case.source.chain.lock().unwrap().is_old = true;
        let refusal = WalletError::NotNow("the log says unknown for this name".into());
        let ordered = case.order("alice", Kind::PayFirst);
        let is_empty = case.wallet.orders.is_empty() && case.is_silent();
        let paid = case.pay(Way::PayFirst);
        let is_good = is_empty && ordered == Err(refusal) && paid == Ok(vec![News::Waits(Wait::Log(Says::Unknown))]);
        holds("REQ-101", "no-payment-when-unknown", is_good, format!("{ordered:?}, and before a payment {paid:?}"));

        case.source.chain.lock().unwrap().is_old = false;
        assert_eq!(case.order("bob", Kind::PayFirst), Ok(2));
    }

    #[test]
    fn the_log_is_read_again_right_before_a_payment() {
        let sold = |end| {
            let mut registrar = registrar();
            registrar.append(&[write(&[sale("alice", 2, end)])]);
            registrar
        };
        let stops = |registrar: &Registrar| Case::new(registrar).pay(Way::PayFirst).unwrap();
        let mut waits = registrar();
        let tx = waits.write(&[write(&[sale("alice", 2, END)])], &Form::default());
        waits.send(&tx);
        assert_eq!(stops(&waits), [News::Waits(Wait::Log(Says::Pending))]);
        let mut held = sold(END);
        assert_eq!(
            Case::with_logs(&held, &registrar()).pay(Way::PayFirst),
            Ok(vec![News::Waits(Wait::Log(Says::NotProven))])
        );
        held.chain.mine();
        assert!(matches!(stops(&held)[..], [News::Ended(End::Taken(Says::Held(_)))]));
        let mut ended = sold(START + 3);
        ended.chain.mine_to(START + 4);
        assert_eq!(stops(&ended), [News::Ended(End::Taken(Says::Ended))]);
    }

    /// The registrar can still change a line that is not final, and a wrong line gives the buyer nothing.
    #[test]
    fn an_exchange_waits_for_its_final_entry() {
        let sold = |n, end, is_final| {
            let mut registrar = registrar();
            registrar.append(&[write(&[sale("alice", n, end)])]);
            if is_final {
                registrar.append(&[write(&[sale("bob", 3, END)])]);
            }
            registrar.chain.mine();
            registrar
        };
        let stops = |registrar: &Registrar| Case::new(registrar).pay(Way::Exchange);
        let waits = |wait| Ok(vec![News::Waits(wait)]);
        let mut young = registrar();
        young.append(&[write(&[sale("alice", 1, END)])]);
        let found = [registrar(), young, sold(1, END, false)].map(|registrar| stops(&registrar));
        let written = || waits(Wait::Written { until: END - TERM / 2 });
        let expected = [waits(Wait::Entry { until: START + 100 }), written(), written()];
        equal("REQ-135", "entry-that-is-not-final-waits", &found, &expected, format!("{found:?}"));
        let found = stops(&sold(1, END - 1, true));
        let expected = waits(Wait::WrongEntry(Entry::EarlierEnd(END - 1)));
        equal("REQ-135", "entry-with-an-earlier-end-not-paid", &found, &expected, format!("{found:?}"));
        let found = stops(&sold(2, END, true));
        let is_other = matches!(found.as_deref(), Ok([News::Waits(Wait::WrongEntry(Entry::OtherToken(_)))]));
        holds("REQ-135", "entry-with-another-token-not-paid", is_other, format!("{found:?}"));
        // only the right final entry lets the wallet go on, which has no money here
        assert!(stops(&sold(1, END, true)).is_err());
    }

    /// The registrar decides when the entry is final. An old one would leave the buyer little of the term.
    #[test]
    fn an_exchange_leaves_half_of_the_term() {
        let mut registrar = sold(END);
        let mut step = |height| {
            registrar.chain.mine_to(height);
            let mut case = Case::new(&registrar);
            let step = case.last_step(Way::Exchange).map(|(goes_on, _)| goes_on);
            (step, case.wallet.orders[&1].offer.is_some())
        };
        let last = END - TERM / 2;
        let found = [last - 1, last, END, END + 30].map(&mut step);
        // the wallet looks for the first coin of the token, which this chain does not have
        let is_paid = matches!(&found[0], (Err(WalletError::Source(SourceError::NoTransaction(_))), true));
        let is_dropped = found[1..].iter().all(|found| *found == (Ok(true), false));
        holds("REQ-135", "late-entry-not-paid", is_paid && is_dropped, format!("{found:?}"));
    }

    #[test]
    fn only_a_name_with_this_token_is_renewed() {
        let mut registrar = registrar();
        registrar.append(&[write(&[sale("alice", 1, END)])]);
        registrar.chain.mine();
        let root = registrar.root().to_byte_array();
        let id = sold_token_id(&root, NETWORK, "alice", &first_coin(1)).unwrap();
        let mut case = Case::new(&registrar);
        for (name, token) in [("alice", [1; 32]), ("bob", id)] {
            let ordered = case.order(name, Kind::Renewal { token: Some(token) });
            assert!(matches!(ordered, Err(WalletError::NotNow(_))), "{ordered:?}");
        }
        assert_eq!(case.order("alice", Kind::Renewal { token: Some(id) }), Ok(1));
        assert_eq!(case.wallet.orders[&1].next(), Some(Step::Ask));
        // the grace period counts too, and the last block of it does not
        let last = case.wallet.names(NOW).unwrap().later.names[&b"alice"[..]].last;
        for (height, is_good) in [(last - 1, true), (last, false)] {
            registrar.chain.mine_to(height as u32);
            let ordered = Case::new(&registrar).order("alice", Kind::Renewal { token: Some(id) });
            assert_eq!(ordered.is_ok(), is_good, "{ordered:?}");
        }
    }

    #[test]
    fn a_source_with_an_old_block_stops_a_renewal() {
        let mut registrar = registrar();
        registrar.append(&[write(&[sale("alice", 1, END)])]);
        registrar.chain.mine();
        let id = sold_token_id(&registrar.root().to_byte_array(), NETWORK, "alice", &first_coin(1)).unwrap();
        let renewal = Kind::Renewal { token: Some(id) };
        let mut case = Case::new(&registrar);
        assert_eq!(case.order("alice", renewal), Ok(1));

        let mut case = Case::new(&registrar);
        case.source.chain.lock().unwrap().is_old = true;
        let refusal = WalletError::NotNow("the log says unknown for this name".into());
        let ordered = case.order("alice", renewal);
        let is_empty = case.wallet.orders.is_empty() && case.is_silent();
        let paid = case.pay(Way::Renewal);
        let is_good = is_empty && ordered == Err(refusal) && paid == Ok(vec![News::Waits(Wait::Log(Says::Unknown))]);
        holds("REQ-108", "no-payment-when-unknown", is_good, format!("{ordered:?}, and before a payment {paid:?}"));
    }

    #[test]
    fn nobody_orders_a_free_name() {
        let mut case = Case::new(&registrar());
        let alias = case.wallet.alias(0).unwrap();
        let reason = "the label has the form of an alias";
        let renewed = case.order(&alias, Kind::Renewal { token: Some([1; 32]) }).unwrap_err();
        assert!(renewed.to_string().contains(reason), "{renewed}");
        let ordered = case.order(&alias, Kind::PayFirst);
        assert!(case.wallet.orders.is_empty() && case.is_silent());
        refused("REQ-128", "alias-offer-refused", ordered, reason);
        // the next step for a name of the same length is the question to the registrar
        assert_eq!(case.order(&alias.replacen("k1", "k2", 1), Kind::PayFirst), Ok(1));
        assert_eq!(case.wallet.orders[&1].next(), Some(Step::Ask));
    }

    #[test]
    fn the_value_of_a_new_output_holds_the_fee_of_a_payment() {
        let value = |rate| output_value(FeeRate::from_sat_per_vb(rate).unwrap());
        assert_eq!([1, 6, 7, 100].map(value), [3_000, 3_000, 3_100, 31_000]);
    }
}
