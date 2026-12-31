//! The text `name@domain` that a user types, pastes or scans.
use crate::alias::{self, AliasError};
use crate::label::{self, LabelError, MAX_LABEL};
use bitcoin::XOnlyPublicKey;

/// The longest name of the DNS, without the dot at its end.
const MAX_DNS_NAME: usize = 253;
/// A shorter name cannot be an alias that lost a few characters.
const NEAR_ALIAS: usize = 57;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    #[error("the text does not have the form name@domain")]
    Form,
    #[error(transparent)]
    Alias(#[from] AliasError),
    #[error(transparent)]
    Label(#[from] LabelError),
    #[error("the domain is not valid")]
    Domain,
    #[error("the DNS name of the record has more than {} bytes", MAX_DNS_NAME)]
    TooLong,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Name {
    /// A readable name in lower case.
    Label(String),
    /// The key of a free name.
    Alias(XOnlyPublicKey),
}

impl Name {
    /// The first label of the DNS name and the name line of a record.
    pub fn text(&self) -> String {
        match self {
            Name::Label(label) => label.clone(),
            Name::Alias(key) => alias::encode(key),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub name: Name,
    /// In lower case.
    pub domain: String,
    /// The name can be an alias that lost or gained a character, and then belongs to another party.
    /// A program that pays asks the user before it sends a query.
    pub ask_first: bool,
}

impl Input {
    /// The name of the TXT record of BIP 353, without the dot at the end.
    pub fn dns_name(&self) -> String {
        format!("{}.user._bitcoin-payment.{}", self.name.text(), self.domain)
    }
}

/// The name of the TXT record with the address of the log of a domain, without the dot at the end.
pub fn address_name(domain: &str) -> String {
    format!("_rgb-names.{domain}")
}

fn read_name(name: &str) -> Result<Name, InputError> {
    let lower = name.to_ascii_lowercase();
    if !label::has_alias_form(&lower) {
        label::check_form(&lower)?;
        return Ok(Name::Label(lower));
    }
    if name != lower && name.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err(AliasError::MixedCase.into());
    }
    Ok(Name::Alias(alias::decode(&lower)?))
}

fn is_domain(domain: &str) -> bool {
    domain.split('.').all(|part| {
        (1..=MAX_LABEL).contains(&part.len())
            && part.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            && !part.starts_with('-')
            && !part.ends_with('-')
    })
}

/// Reads a domain alone and gives it in lower case.
pub fn read_domain(text: &str) -> Result<String, InputError> {
    read(&format!("a@{text}")).map(|input| input.domain)
}

pub fn read(text: &str) -> Result<Input, InputError> {
    let (name, domain) = text.strip_prefix('₿').unwrap_or(text).split_once('@').ok_or(InputError::Form)?;
    let name = read_name(name)?;
    let ask_first = matches!(&name, Name::Label(label) if label.len() >= NEAR_ALIAS);
    let input = Input { name, domain: domain.to_ascii_lowercase(), ask_first };
    if !is_domain(&input.domain) {
        return Err(InputError::Domain);
    }
    if input.dns_name().len() > MAX_DNS_NAME {
        return Err(InputError::TooLong);
    }
    Ok(input)
}
