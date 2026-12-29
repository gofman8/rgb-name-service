//! The offer of a registrar: its text, its only parser and its signature, as `spec/messages.md` describes them.
use crate::hash::{self, TAG_OFFER};
use crate::label;
use crate::text::{self, SignatureError, TextError, field, hex32, number};
use bitcoin::XOnlyPublicKey;
use bitcoin::hex::DisplayHex;
use bitcoin::key::Keypair;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OfferError {
    #[error("the first line is not the type tag of an offer")]
    Tag,
    #[error("the text does not have twelve lines")]
    Lines,
    #[error("the currency is neither bitcoin nor a contract ID")]
    Currency,
    #[error("the field {0} is empty or has a space")]
    Receiver(&'static str),
    #[error("the offer key is not a valid BIP 340 key")]
    Key,
    #[error(transparent)]
    Text(#[from] TextError),
    #[error(transparent)]
    Signature(#[from] SignatureError),
}

/// What the buyer pays with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Currency {
    Bitcoin,
    /// The contract ID of an RGB asset.
    Asset([u8; 32]),
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Currency::Bitcoin => f.write_str(BITCOIN),
            Currency::Asset(id) => write!(f, "{}", id.as_hex()),
        }
    }
}

const BITCOIN: &str = "bitcoin";
/// The word for a line without a value.
const NONE: &str = "none";

impl Currency {
    pub fn parse(text: &str) -> Result<Self, OfferError> {
        match text {
            BITCOIN => Ok(Currency::Bitcoin),
            id => hex32(id).map(Currency::Asset).map_err(|_| OfferError::Currency),
        }
    }
}

/// The promise to renew the name later. The price has the currency of the offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Promise {
    /// The blocks of the renewal.
    pub term: u32,
    /// The highest price for this term.
    pub amount: u64,
    /// The last block of an order for it.
    pub until: u32,
}

impl fmt::Display for Promise {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}:{}:{}", self.term, self.amount, self.until)
    }
}

/// The promise of an entry in the log for a payment, or of an exchange behind the entry. All heights are block heights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The contract ID of the root.
    pub root: [u8; 32],
    pub label: String,
    /// The contract ID of the name token.
    pub token: [u8; 32],
    /// The end of the line that the registrar writes into the log.
    pub end: u32,
    pub currency: Currency,
    /// Satoshis, or units of the asset.
    pub amount: u64,
    /// A Bitcoin address or an RGB invoice. The parser checks only that it is ASCII without a space.
    pub pay_to: String,
    /// The same for a refund. None: an exchange, in which the token and the payment move in one transaction.
    pub refund: Option<String>,
    /// The last block of a payment that is in time.
    pub pay_until: u32,
    /// The largest height of an append that is in time.
    pub append_until: u32,
    pub promise: Option<Promise>,
}

fn or_none(value: Option<&impl fmt::Display>) -> String {
    value.map_or_else(|| NONE.to_owned(), ToString::to_string)
}

impl Offer {
    /// The payment comes behind the entry, in the transaction that also moves the token.
    pub fn is_exchange(&self) -> bool {
        self.refund.is_none()
    }

    pub fn write(&self) -> String {
        let (root, label, token) = (self.root.as_hex(), &self.label, self.token.as_hex());
        let (end, currency, amount) = (self.end, self.currency, self.amount);
        let (pay_to, refund, promise) = (&self.pay_to, or_none(self.refund.as_ref()), or_none(self.promise.as_ref()));
        let (pay_until, append_until) = (self.pay_until, self.append_until);
        format!(
            "{TAG_OFFER}\nroot:{root}\nname:{label}\ntoken:{token}\nend:{end}\ncurrency:{currency}\namount:{amount}\n\
             pay-to:{pay_to}\nrefund:{refund}\npay-until:{pay_until}\nappend-until:{append_until}\nrenewal:{promise}"
        )
    }

    pub fn parse(text: &str) -> Result<Self, OfferError> {
        let lines = text::lines(text)?;
        if lines[0] != TAG_OFFER {
            return Err(OfferError::Tag);
        }
        let [_, root, name, token, end, currency, amount, pay_to, refund, pay_until, append_until, promise] = lines[..]
        else {
            return Err(OfferError::Lines);
        };
        let label = field(name, "name")?;
        label::check_form(label).map_err(TextError::Label)?;
        let offer = Offer {
            root: hex32(field(root, "root")?)?,
            label: label.to_owned(),
            token: hex32(field(token, "token")?)?,
            end: height(end, "end")?,
            currency: Currency::parse(field(currency, "currency")?)?,
            amount: number(field(amount, "amount")?, u64::MAX)?,
            pay_to: receiver(pay_to, "pay-to")?,
            refund: Some(receiver(refund, "refund")?).filter(|refund| refund != NONE),
            pay_until: height(pay_until, "pay-until")?,
            append_until: height(append_until, "append-until")?,
            promise: promise_of(field(promise, "renewal")?)?,
        };
        if offer.write() != text {
            return Err(TextError::Canonical.into());
        }
        Ok(offer)
    }

    /// The bytes that the offer key signs, and the name of the offer in a message.
    pub fn digest(&self) -> [u8; 32] {
        hash::tagged(TAG_OFFER, &[self.write().as_bytes()])
    }

    /// Refuses an offer whose text the parser would refuse.
    pub fn sign(self, offer_key: &Keypair) -> Result<SignedOffer, OfferError> {
        let signature = text::sign_bip340(offer_key, &self.digest());
        SignedOffer::parse(&SignedOffer { offer: self, signature }.write())
    }
}

fn height(line: &str, name: &'static str) -> Result<u32, TextError> {
    let height = number(field(line, name)?, u32::MAX.into())?;
    u32::try_from(height).map_err(|_| TextError::Number)
}

fn promise_of(text: &str) -> Result<Option<Promise>, TextError> {
    if text == NONE {
        return Ok(None);
    }
    let parts: Vec<_> = text.split(':').collect();
    let [term, amount, until] = parts[..] else { return Err(TextError::Number) };
    let small = |text| u32::try_from(number(text, u32::MAX.into())?).map_err(|_| TextError::Number);
    Ok(Some(Promise { term: small(term)?, amount: number(amount, u64::MAX)?, until: small(until)? }))
}

fn receiver(line: &str, name: &'static str) -> Result<String, OfferError> {
    match field(line, name)? {
        text if text.is_empty() || text.contains(' ') => Err(OfferError::Receiver(name)),
        text => Ok(text.to_owned()),
    }
}

/// An offer with the form of a signature. Only `verify` checks the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedOffer {
    offer: Offer,
    signature: String,
}

impl SignedOffer {
    pub fn offer(&self) -> &Offer {
        &self.offer
    }

    /// 128 hex digits.
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// The form that a registrar sends.
    pub fn write(&self) -> String {
        format!("{}\nsig:{}", self.offer.write(), self.signature)
    }

    pub fn parse(text: &str) -> Result<Self, OfferError> {
        let (offer, signature) = text::split(text)?;
        let offer = Offer::parse(offer)?;
        text::hex64(signature)?;
        Ok(Self { offer, signature: signature.to_owned() })
    }

    /// Checks the signature with the 32 bytes that the log names as the offer key. They can be no valid key.
    pub fn verify(&self, offer_key: &[u8; 32]) -> Result<(), OfferError> {
        let key = XOnlyPublicKey::from_slice(offer_key).map_err(|_| OfferError::Key)?;
        Ok(text::verify_bip340(&key, &self.offer.digest(), &self.signature)?)
    }
}
