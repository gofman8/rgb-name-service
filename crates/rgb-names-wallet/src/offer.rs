//! The check of an offer before the wallet pays it, and the promise in an offer to renew the name later. It asks no
//! server.
use std::fmt;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network};
use rgb_names::offer::{Currency, Offer, OfferError, Promise, SignedOffer};
use rgb_names_verify::logs::Names;

use crate::order::Way;
use crate::report::unit;
use crate::rgb::check::{SaleInvoice, asset_id};
use crate::service::Reason;

/// The last append block of an offer is at most so many blocks away.
pub const MAX_WAIT: u32 = 144;

/// What the wallet asked the registrar for.
#[derive(Clone, Copy, Debug)]
pub struct Wanted<'a> {
    pub root: [u8; 32],
    pub label: &'a str,
    /// The contract ID of the token. None: the registrar makes the token of an exchange.
    pub token: Option<[u8; 32]>,
    /// The wanted blocks.
    pub term: u32,
    pub way: Way,
    pub currency: Currency,
    /// The price that the registrar told.
    pub price: u64,
    /// The address or the invoice of the wallet for a refund. An exchange has none.
    pub refund: Option<&'a str>,
    /// The height of the newest block when the wallet sent the order.
    pub asked_at: u32,
}

/// Why the wallet does not pay an offer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OfferFault {
    #[error("the newest offer key of the log did not sign it: {0}")]
    Signature(OfferError),
    #[error("it is for another root")]
    Root,
    #[error("it is for another name")]
    Name,
    #[error("it is for another token")]
    Token,
    #[error("its end {end} is below {least}, so it does not have the whole term")]
    Term { end: u32, least: u64 },
    #[error("its end {end} is above {most}, so the rules cut it")]
    Cut { end: u32, most: u64 },
    #[error("it is for another currency")]
    Currency,
    #[error("its amount {amount} is above the price {price}")]
    Amount { amount: u64, price: u64 },
    #[error("a refund would go to another address or invoice")]
    Refund,
    #[error("the last payment block {0} is not to come any more")]
    PaymentBlock(u32),
    #[error("the last append block {until} is above {most}")]
    AppendBlock { until: u32, most: u64 },
    #[error("the last payment block {pay_until} is not below the last append block {append_until}")]
    BlockOrder { pay_until: u32, append_until: u32 },
    #[error(
        "the last payment block {pay_until} is not in the {MAX_WAIT} blocks above the last append block {append_until}"
    )]
    EntryFirst { pay_until: u32, append_until: u32 },
    #[error("it names no Bitcoin address of this network")]
    Address,
    #[error("it names no RGB invoice")]
    Invoice,
    #[error("the invoice is for another asset")]
    InvoiceAsset,
    #[error("the invoice is for another amount")]
    InvoiceAmount,
    #[error("the invoice is for another network")]
    InvoiceNetwork,
    #[error("the invoice hides its output")]
    InvoiceOutput,
    #[error("the invoice names an RGB proxy")]
    InvoiceProxy,
    #[error("the last log coin is spent or unknown, so a newer log can exist")]
    OldLog,
    #[error("the log does not give the name to this token")]
    NotHeld,
    #[error("the last grace block {0} of the name has passed")]
    GraceOver(u64),
    #[error("the last append block {until} is above the last grace block {last}")]
    GraceShort { until: u32, last: u64 },
}

/// The promise of an offer to renew its name, with the currency of the price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Promised {
    pub promise: Promise,
    pub currency: Currency,
}

impl Promised {
    pub fn of(offer: &Offer) -> Option<Self> {
        offer.promise.map(|promise| Promised { promise, currency: offer.currency })
    }

    /// The first newest block at which the rules of the log allow the renewal. None: the promise does not count any
    /// more. The name has another token or a later end, or the last block of an order has passed.
    pub fn from(&self, offer: &Offer, names: &Names) -> Option<u32> {
        let (label, next) = (offer.label.as_bytes(), u64::from(names.tip) + 1);
        let held = names.later.names.get(label).filter(|held| held.end == offer.end && !held.is_over(next))?;
        names.token(label, held).ok().filter(|id| id.to_byte_array() == offer.token)?;
        let from = held.end.saturating_add(self.promise.term).saturating_sub(names.later.term.saturating_add(1));
        (names.tip <= self.promise.until).then_some(from)
    }

    /// What in this answer to a question for the price breaks the promise. A registrar that sells nothing for a while,
    /// or that has another payment for the name, does not break it.
    pub fn broken_by(&self, said: &Result<u64, Reason>) -> Option<String> {
        match said {
            Ok(price) if *price > self.promise.amount => Some(format!("it asks {price}")),
            Err(why) if !why.is_for_now() && !why.is_taken() => Some(format!("it says {why}")),
            _ => None,
        }
    }
}

impl fmt::Display for Promised {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let Promise { term, amount, until } = self.promise;
        let unit = unit(&self.currency.to_string()).to_owned();
        write!(f, "{term} more blocks for at most {amount} {unit}, ordered up to height {until}")
    }
}

/// Checks a signed offer against the order, the log and the height of the newest block.
pub fn check_offer(
    signed: &SignedOffer,
    wanted: &Wanted,
    names: &Names,
    newest: u32,
    network: Network,
) -> Result<(), OfferFault> {
    let offer = signed.offer();
    signed.verify(&names.key).map_err(OfferFault::Signature)?;
    let same = [
        (offer.root == wanted.root, OfferFault::Root),
        (offer.label == wanted.label, OfferFault::Name),
        (wanted.token.is_none_or(|token| offer.token == token), OfferFault::Token),
        (offer.currency == wanted.currency, OfferFault::Currency),
        (offer.refund.as_deref() == wanted.refund, OfferFault::Refund),
    ];
    if let Some((_, fault)) = same.into_iter().find(|(same, _)| !same) {
        return Err(fault);
    }
    if offer.amount > wanted.price {
        return Err(OfferFault::Amount { amount: offer.amount, price: wanted.price });
    }

    let is_renewal = wanted.way == Way::Renewal;
    let start = if is_renewal { can_renew(wanted, names, newest, offer.append_until)? } else { wanted.asked_at };
    let least = u64::from(start) + u64::from(wanted.term);
    if u64::from(offer.end) < least {
        return Err(OfferFault::Term { end: offer.end, least });
    }
    let most = u64::from(newest) + 1 + u64::from(names.later.term);
    if u64::from(offer.end) > most {
        return Err(OfferFault::Cut { end: offer.end, most });
    }
    if newest >= offer.pay_until {
        return Err(OfferFault::PaymentBlock(offer.pay_until));
    }
    let most = u64::from(newest) + u64::from(MAX_WAIT);
    if u64::from(offer.append_until) > most {
        return Err(OfferFault::AppendBlock { until: offer.append_until, most });
    }
    if wanted.way == Way::Exchange {
        // the entry comes first
        let most = u64::from(offer.append_until) + u64::from(MAX_WAIT);
        if offer.pay_until <= offer.append_until || u64::from(offer.pay_until) > most {
            return Err(OfferFault::EntryFirst { pay_until: offer.pay_until, append_until: offer.append_until });
        }
    } else if offer.pay_until >= offer.append_until {
        return Err(OfferFault::BlockOrder { pay_until: offer.pay_until, append_until: offer.append_until });
    }
    match &offer.currency {
        Currency::Bitcoin => {
            let address: Address<NetworkUnchecked> = offer.pay_to.parse().map_err(|_| OfferFault::Address)?;
            address.require_network(network).map(drop).map_err(|_| OfferFault::Address)
        }
        Currency::Asset(contract) => check_invoice(&offer.pay_to, contract, offer.amount, network),
    }
}

/// The present end of a name that this offer can still renew.
fn can_renew(wanted: &Wanted, names: &Names, newest: u32, append_until: u32) -> Result<u32, OfferFault> {
    // an old copy also says that the token has the name
    names.coin.ok_or(OfferFault::OldLog)?;
    let label = wanted.label.as_bytes();
    let held = names.later.names.get(label).ok_or(OfferFault::NotHeld)?;
    let token = names.token(label, held).map_err(|_| OfferFault::NotHeld)?;
    if Some(token.to_byte_array()) != wanted.token {
        return Err(OfferFault::NotHeld);
    }
    if held.is_over(u64::from(newest) + 1) {
        return Err(OfferFault::GraceOver(held.last));
    }
    if u64::from(append_until) > held.last {
        return Err(OfferFault::GraceShort { until: append_until, last: held.last });
    }
    Ok(held.end)
}

fn check_invoice(text: &str, contract: &[u8; 32], units: u64, network: Network) -> Result<(), OfferFault> {
    let invoice = SaleInvoice::parse(text).map_err(|_| OfferFault::Invoice)?;
    if invoice.asset_id != Some(asset_id(contract)) {
        return Err(OfferFault::InvoiceAsset);
    }
    if invoice.units != Some(units) {
        return Err(OfferFault::InvoiceAmount);
    }
    if Network::from(invoice.network) != network {
        return Err(OfferFault::InvoiceNetwork);
    }
    if invoice.has_endpoint {
        return Err(OfferFault::InvoiceProxy);
    }
    // the fields are good, so only a hidden output can be left
    if invoice.is_for(contract, network) { Ok(()) } else { Err(OfferFault::InvoiceOutput) }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use rgb_names::audit_log::Line;
    use rgb_names::offer::Offer;
    use rgb_names::token::sold_token_id;
    use rgb_names_check::{equal, refused};
    use rgb_names_testkit::registrar::key_pair;
    use rgb_names_testkit::{NETWORK, OFFER_KEY, Registrar, entry, first_coin, regtest_rules, sale};
    use rgbinvoice::{Beneficiary, InvoiceState, RgbInvoice, RgbTransport, XChainNet};
    use rgbstd::GraphSeal;
    use serde_json::Value;

    use super::*;

    const ID: &str = "REQ-67";
    const START: u32 = 1_000;
    const TERM: u32 = 55;
    const NEW_KEY: u8 = 8;
    const PRICE: u64 = 20;

    /// The examples of the messages have an invoice for 20 units and a refund invoice.
    fn example(at: usize, field: &str) -> String {
        let file: Value = serde_json::from_str(include_str!("../../../spec/messages.json")).unwrap();
        let text = file["offers"][at]["text"].as_str().unwrap();
        text.lines().find_map(|line| line.strip_prefix(field)).unwrap().to_owned()
    }

    fn asset() -> [u8; 32] {
        let Currency::Asset(id) = Currency::parse(&example(1, "currency:")).unwrap() else { panic!("an asset") };
        id
    }

    /// A log whose second append names a new offer key, and an offer for a free name.
    struct Trade {
        names: Names,
        newest: u32,
        offer: Offer,
        refund: String,
        way: Way,
        key: u8,
    }

    impl Trade {
        fn new() -> Self {
            let mut registrar = Registrar::new(regtest_rules(2), START);
            registrar.append(&[entry(&[sale("alice", 1, START + 30)])]);
            registrar.append(&[entry(&[Line::Key(rgb_names_testkit::public_key(NEW_KEY).serialize())])]);
            let (names, newest) = (registrar.names(), registrar.chain.height());
            let root = names.root.to_byte_array();
            let offer = Offer {
                root,
                label: "bob".into(),
                token: sold_token_id(&root, NETWORK, "bob", &first_coin(2)).unwrap(),
                end: newest + 1 + TERM,
                currency: Currency::Asset(asset()),
                amount: PRICE,
                pay_to: example(1, "pay-to:"),
                refund: Some(example(1, "refund:")),
                pay_until: newest + 6,
                append_until: newest + 12,
                promise: None,
            };
            Trade { names, newest, refund: offer.refund.clone().unwrap(), offer, way: Way::PayFirst, key: NEW_KEY }
        }

        /// The renewal of alice, whose end is the present one and the term.
        fn renewal() -> Self {
            let mut trade = Trade::new();
            let root = trade.offer.root;
            trade.offer.label = "alice".into();
            trade.offer.token = sold_token_id(&root, NETWORK, "alice", &first_coin(1)).unwrap();
            trade.offer.end = START + 30 + 11;
            Trade { way: Way::Renewal, ..trade }
        }

        fn wanted(&self) -> Wanted<'_> {
            let is_renewal = self.way == Way::Renewal;
            let good = if is_renewal { Trade::renewal() } else { Trade::new() };
            Wanted {
                root: good.offer.root,
                label: if is_renewal { "alice" } else { "bob" },
                token: (self.way != Way::Exchange).then_some(good.offer.token),
                term: if is_renewal { 11 } else { TERM },
                way: self.way,
                currency: self.offer.currency,
                price: PRICE,
                refund: (self.way != Way::Exchange).then_some(&*self.refund),
                asked_at: good.newest,
            }
        }

        fn check(&self) -> Result<(), OfferFault> {
            let signed = self.offer.clone().sign(&key_pair(self.key)).unwrap();
            check_offer(&signed, &self.wanted(), &self.names, self.newest, Network::Regtest)
        }

        /// The answer behind a change of the offer or of its circumstances.
        fn with(change: impl FnOnce(&mut Trade)) -> Result<(), OfferFault> {
            let mut trade = Trade::new();
            assert_eq!(trade.check(), Ok(()));
            change(&mut trade);
            trade.check()
        }

        fn invoice(change: impl FnOnce(&mut RgbInvoice)) -> Result<(), OfferFault> {
            Trade::with(|trade| {
                let mut invoice = RgbInvoice::from_str(&trade.offer.pay_to).unwrap();
                change(&mut invoice);
                trade.offer.pay_to = invoice.to_string();
            })
        }
    }

    #[test]
    fn an_offer_has_to_equal_the_order() {
        let good = Trade::new();
        let end = good.offer.end;
        equal(
            ID,
            "good-offer-ok",
            good.check(),
            Ok(()),
            format!("a sale until {end} at the newest block {}", good.newest),
        );
        refused(ID, "other-key-refused", Trade::with(|trade| trade.key = 9), "the newest offer key of the log");
        refused(
            ID,
            "replaced-key-refused",
            Trade::with(|trade| trade.key = OFFER_KEY),
            "the newest offer key of the log",
        );
        let signed = good.offer.clone().sign(&key_pair(NEW_KEY)).unwrap().write();
        let check = |text: &str| {
            let signed = SignedOffer::parse(text).unwrap();
            check_offer(&signed, &good.wanted(), &good.names, good.newest, Network::Regtest)
        };
        assert_eq!(check(&signed), Ok(()));
        let changed = signed.replace(&format!("end:{end}"), &format!("end:{}", end + 1));
        refused(ID, "changed-byte-refused", check(&changed), "the newest offer key of the log");

        refused(ID, "other-root-refused", Trade::with(|trade| trade.offer.root[0] ^= 1), "another root");
        refused(ID, "other-name-refused", Trade::with(|trade| trade.offer.label = "bobby".into()), "another name");
        refused(ID, "other-token-refused", Trade::with(|trade| trade.offer.token[0] ^= 1), "another token");
        let bitcoin = |trade: &mut Trade| trade.offer.pay_to = example(0, "pay-to:");
        let mut other = Trade::new();
        other.offer.currency = Currency::Bitcoin;
        bitcoin(&mut other);
        let wanted = Wanted { currency: Currency::Asset(asset()), ..other.wanted() };
        let signed = other.offer.clone().sign(&key_pair(NEW_KEY)).unwrap();
        // the same offer passes for an order in bitcoin
        assert_eq!(other.check(), Ok(()));
        let result = check_offer(&signed, &wanted, &other.names, other.newest, Network::Regtest);
        refused(ID, "other-currency-refused", result, "another currency");
        let refund = |trade: &mut Trade| trade.offer.refund = Some(trade.offer.pay_to.clone());
        refused(ID, "other-refund-refused", Trade::with(refund), "a refund would go to another");
        assert_eq!(Trade::with(|trade| trade.offer.amount -= 1), Err(OfferFault::InvoiceAmount));
        let more = Trade::with(|trade| trade.offer.amount += 1);
        refused(ID, "amount-above-the-price-refused", more, "its amount 21 is above the price 20");
    }

    #[test]
    fn the_blocks_of_an_offer() {
        let older = |blocks: u32| Trade::with(move |trade| trade.offer.end -= blocks);
        equal(ID, "offer-one-block-older-ok", older(1), Ok(()), "the end is the newest block and the term");
        refused(ID, "other-end-refused", older(2), "so it does not have the whole term");
        // the first maximum term equals the term of the order, so the end of a good offer is the highest one
        let longer = Trade::with(|trade| trade.offer.end += 1);
        refused(ID, "end-beyond-the-maximum-refused", longer, "so the rules cut it");

        let at = |blocks: u32| {
            Trade::with(move |trade| {
                trade.newest += blocks;
                trade.offer.append_until += blocks;
            })
        };
        assert_eq!(at(5), Ok(()));
        refused(ID, "offer-at-its-last-payment-block-refused", at(6), "the last payment block 1008");
        let append = |blocks: u32| Trade::with(move |trade| trade.offer.append_until = trade.newest + blocks);
        assert_eq!(append(MAX_WAIT), Ok(()));
        refused(
            ID,
            "last-append-block-too-far-refused",
            append(MAX_WAIT + 1),
            "the last append block 1147 is above 1146",
        );
        let pay = |until: u32| Trade::with(move |trade| trade.offer.pay_until = until);
        assert_eq!(pay(1_013), Ok(()));
        for pay_until in [1_014, u32::MAX] {
            assert_eq!(pay(pay_until), Err(OfferFault::BlockOrder { pay_until, append_until: 1_014 }));
        }
    }

    #[test]
    fn the_receiver_of_an_offer() {
        let contract = |invoice: &mut RgbInvoice| invoice.contract = Some(rgb_lib::ContractId::from([1; 32]));
        refused(ID, "invoice-of-another-asset-refused", Trade::invoice(contract), "the invoice is for another asset");
        let units = |units: u64| {
            move |invoice: &mut RgbInvoice| {
                invoice.assignment_state = Some(InvoiceState::Amount(units.into()));
            }
        };
        assert_eq!(Trade::invoice(units(PRICE)), Ok(()));
        refused(
            ID,
            "invoice-of-another-amount-refused",
            Trade::invoice(units(21)),
            "the invoice is for another amount",
        );
        let proxy = |invoice: &mut RgbInvoice| {
            invoice.transports = vec![RgbTransport::from_str("rpc://127.0.0.1:3000/json-rpc").unwrap()];
        };
        refused(ID, "invoice-with-a-proxy-refused", Trade::invoice(proxy), "the invoice names an RGB proxy");

        let any = |invoice: &mut RgbInvoice| invoice.contract = None;
        assert_eq!(Trade::invoice(any), Err(OfferFault::InvoiceAsset));
        let network = |invoice: &mut RgbInvoice| {
            let XChainNet::BitcoinRegtest(receiver) = invoice.beneficiary else { panic!("a regtest invoice") };
            invoice.beneficiary = XChainNet::BitcoinSignet(receiver);
        };
        assert_eq!(Trade::invoice(network), Err(OfferFault::InvoiceNetwork));
        let hidden = |invoice: &mut RgbInvoice| {
            let seal = GraphSeal::with_blinded_vout(1, 0).to_secret_seal();
            invoice.beneficiary = XChainNet::BitcoinRegtest(Beneficiary::BlindedSeal(seal));
        };
        assert_eq!(Trade::invoice(hidden), Err(OfferFault::InvoiceOutput));
        assert_eq!(Trade::with(|trade| trade.offer.pay_to = example(0, "pay-to:")), Err(OfferFault::Invoice));

        let bitcoin = |address: String| {
            Trade::with(|trade| (trade.offer.currency, trade.offer.pay_to) = (Currency::Bitcoin, address))
        };
        assert_eq!(bitcoin(example(0, "pay-to:")), Ok(()));
        for wrong in ["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "nowhere"] {
            assert_eq!(bitcoin(wrong.into()), Err(OfferFault::Address));
        }
    }

    #[test]
    fn a_renewal_starts_at_the_present_end() {
        let with = |change: &dyn Fn(&mut Trade)| {
            let mut trade = Trade::renewal();
            change(&mut trade);
            trade.check()
        };
        let end = START + 30;
        let last = u64::from(end) + 8;
        assert_eq!(with(&|_| ()), Ok(()));
        let short = OfferFault::Term { end: end + 10, least: u64::from(end) + 11 };
        assert_eq!(with(&|trade| trade.offer.end -= 1), Err(short));
        assert_eq!(with(&|trade| trade.names.coin = None), Err(OfferFault::OldLog));
        assert_eq!(with(&|trade| _ = trade.names.later.names.remove(&b"alice"[..])), Err(OfferFault::NotHeld));
        let other = |trade: &mut Trade| {
            trade.names.later.names.get_mut(&b"alice"[..]).unwrap().first = first_coin(3);
        };
        assert_eq!(with(&other), Err(OfferFault::NotHeld));
        let until = |until: u32| {
            move |trade: &mut Trade| {
                trade.newest = until - 6;
                (trade.offer.pay_until, trade.offer.append_until) = (until - 1, until);
            }
        };
        assert_eq!(with(&until(end + 8)), Ok(()));
        assert_eq!(with(&until(end + 9)), Err(OfferFault::GraceShort { until: end + 9, last }));
        assert_eq!(with(&until(end + 8 + 6)), Err(OfferFault::GraceOver(last)));
    }
}
