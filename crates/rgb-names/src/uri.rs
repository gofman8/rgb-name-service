//! The URI of a record and the RGB invoice inside it.
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use rgbcore::{ChainNet, ContractId};
pub use rgbinvoice::InvoiceState;
use rgbinvoice::RgbInvoice;
use std::str::FromStr;

pub const SCHEME: &str = "bitcoin:?";
/// The longest URI of a record.
pub const MAX_URI: usize = 2048;
/// The longest URI that a nameserver takes.
pub const MAX_PUBLISHED_URI: usize = 900;

/// Every byte that is not unreserved in RFC 3986.
const ESCAPED: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UriError {
    #[error("the URI has more than {} bytes", MAX_URI)]
    TooLong,
    #[error("the URI does not start with bitcoin:? in lower case and without an address")]
    Scheme,
    #[error("a parameter of the URI does not have the form key=value")]
    Parameter,
    #[error("a key of the URI has a character other than a-z, 0-9 and hyphen")]
    Key,
    #[error("the URI has the address parameter bc, tb or bcrt")]
    Address,
    #[error("the URI has a required parameter: its key starts with req-")]
    Required,
    #[error("a value of the URI has a character that a value cannot have")]
    Character,
    #[error("an escape of the URI is not a percent sign with two upper-case hex digits")]
    Escape,
    #[error("the value of rgb has a reserved byte that is not escaped, or escapes an unreserved byte")]
    RgbValue,
    #[error("the URI has no rgb parameter")]
    NoRgb,
    #[error("the URI has two rgb parameters")]
    SecondRgb,
    #[error("the value of rgb is not an RGB invoice")]
    Invoice,
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn check_value(value: &str, rgb: bool) -> Result<(), UriError> {
    if value.is_empty() {
        return Err(UriError::Parameter);
    }
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let (high, low) = (bytes.next().and_then(digit), bytes.next().and_then(digit));
            let escaped = high.zip(low).map(|(h, l)| h << 4 | l).ok_or(UriError::Escape)?;
            if rgb && unreserved(escaped) {
                return Err(UriError::RgbValue);
            }
        } else if !unreserved(byte) {
            // the characters of a query in RFC 3986 without the separators & and =
            if !b"!$'()*+,;:@/?".contains(&byte) {
                return Err(UriError::Character);
            }
            if rgb {
                return Err(UriError::RgbValue);
            }
        }
    }
    Ok(())
}

/// Checks the whole URI and returns the escaped value of its `rgb` parameter.
fn rgb_value(uri: &str) -> Result<&str, UriError> {
    if uri.len() > MAX_URI {
        return Err(UriError::TooLong);
    }
    let mut rgb = None;
    for parameter in uri.strip_prefix(SCHEME).ok_or(UriError::Scheme)?.split('&') {
        let (key, value) = parameter.split_once('=').ok_or(UriError::Parameter)?;
        if key.is_empty() {
            return Err(UriError::Parameter);
        }
        if !key.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')) {
            return Err(UriError::Key);
        }
        if matches!(key, "bc" | "tb" | "bcrt") {
            return Err(UriError::Address);
        }
        if key.starts_with("req-") {
            return Err(UriError::Required);
        }
        check_value(value, key == "rgb")?;
        if key == "rgb" && rgb.replace(value).is_some() {
            return Err(UriError::SecondRgb);
        }
    }
    rgb.ok_or(UriError::NoRgb)
}

/// The rule for the URI of a record. It does not read the invoice.
pub fn check(uri: &str) -> Result<(), UriError> {
    rgb_value(uri).map(|_| ())
}

/// The URI with this invoice as its only parameter.
pub fn from_invoice(invoice: &str) -> Result<String, UriError> {
    let uri = format!("{SCHEME}rgb={}", utf8_percent_encode(invoice, ESCAPED));
    self::invoice(&uri).map(|_| uri)
}

/// What a payer needs to know of an RGB invoice before a wallet reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invoice {
    /// The text that a wallet takes.
    pub text: String,
    pub network: ChainNet,
    /// Unix seconds.
    pub expiry: Option<i64>,
    /// `None` leaves the asset open.
    pub asset: Option<ContractId>,
    /// `None` leaves the amount open.
    pub amount: Option<InvoiceState>,
}

impl Invoice {
    /// An invoice is valid while `now` is below its expiry.
    pub fn is_expired(&self, now: u64) -> bool {
        self.expiry.is_some_and(|expiry| u64::try_from(expiry).map_or(true, |expiry| now >= expiry))
    }
}

/// Checks the URI and reads the invoice in its `rgb` parameter.
pub fn invoice(uri: &str) -> Result<Invoice, UriError> {
    let text = percent_decode_str(rgb_value(uri)?).decode_utf8().map_err(|_| UriError::Invoice)?.into_owned();
    let invoice = RgbInvoice::from_str(&text).map_err(|_| UriError::Invoice)?;
    let (network, expiry) = (invoice.chain_network(), invoice.expiry);
    Ok(Invoice { text, network, expiry, asset: invoice.contract, amount: invoice.assignment_state })
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVOICE: &str =
        "rgb:~/~/~/bcrt:wvout:BfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg?expiry=1798050590";

    #[test]
    fn the_invoice_of_a_uri() {
        let uri = from_invoice(INVOICE).unwrap();
        assert!(uri.starts_with("bitcoin:?rgb=rgb%3A~%2F~%2F~%2Fbcrt%3Awvout%3ABfutFPs~-_Xg"));
        let read = invoice(&uri.replace("?rgb=", "?lno=lno1example&rgb=")).unwrap();
        assert_eq!(
            (read.text.as_str(), read.network, read.expiry),
            (INVOICE, ChainNet::BitcoinRegtest, Some(1798050590))
        );
        assert_eq!((read.asset, &read.amount), (None, &None));
        assert_eq!((read.is_expired(1798050589), read.is_expired(1798050590)), (false, true));
        assert!(Invoice { expiry: Some(-1), ..read.clone() }.is_expired(0));
        assert!(!Invoice { expiry: None, ..read }.is_expired(u64::MAX));
    }

    #[test]
    fn an_invoice_with_an_asset_and_an_amount() {
        let asset = ContractId::from([7; 32]);
        let text = INVOICE.replace("rgb:~/~/~/", &format!("{asset}/~/BF/"));
        let read = invoice(&from_invoice(&text).unwrap()).unwrap();
        let Some(InvoiceState::Amount(amount)) = read.amount else { panic!("no amount") };
        assert_eq!((read.asset, amount.value()), (Some(asset), 100));
    }

    #[test]
    fn uris_that_the_rule_refuses() {
        let long = "a".repeat(MAX_URI - "bitcoin:?x=&rgb=r".len());
        assert_eq!(check(&format!("bitcoin:?x={long}&rgb=r")), Ok(()));
        assert_eq!(check(&format!("bitcoin:?x={long}a&rgb=r")), Err(UriError::TooLong));
        for good in ["bitcoin:?rgb=r", "bitcoin:?sp=sp1q&rgb=%25&lno=a:b@c/d?e%2f".replace("%2f", "%2F").as_str()] {
            assert_eq!(check(good), Ok(()), "{good}");
        }
        for (bad, why) in [
            ("BITCOIN:?rgb=r", UriError::Scheme),
            ("bitcoin:bc1qexample?rgb=r", UriError::Scheme),
            ("bitcoin:?", UriError::Parameter),
            ("bitcoin:?rgb=r&", UriError::Parameter),
            ("bitcoin:?rgb=", UriError::Parameter),
            ("bitcoin:?=x&rgb=r", UriError::Parameter),
            ("bitcoin:?RGB=r", UriError::Key),
            ("bitcoin:?bc=x&rgb=r", UriError::Address),
            ("bitcoin:?tb=x&rgb=r", UriError::Address),
            ("bitcoin:?bcrt=x&rgb=r", UriError::Address),
            ("bitcoin:?req-pop=x&rgb=r", UriError::Required),
            ("bitcoin:?x=a=b&rgb=r", UriError::Character),
            ("bitcoin:?x=a#b&rgb=r", UriError::Character),
            ("bitcoin:?x=é&rgb=r", UriError::Character),
            ("bitcoin:?x=%&rgb=r", UriError::Escape),
            ("bitcoin:?x=%2&rgb=r", UriError::Escape),
            ("bitcoin:?x=%2f&rgb=r", UriError::Escape),
            ("bitcoin:?rgb=a:b", UriError::RgbValue),
            ("bitcoin:?rgb=%41", UriError::RgbValue),
            ("bitcoin:?rgb=%2D", UriError::RgbValue),
            ("bitcoin:?rgb=%2E", UriError::RgbValue),
            ("bitcoin:?rgb=%5F", UriError::RgbValue),
            ("bitcoin:?rgb=%7E", UriError::RgbValue),
            ("bitcoin:?lno=x", UriError::NoRgb),
            ("bitcoin:?rgb=a&rgb=b", UriError::SecondRgb),
        ] {
            assert_eq!(check(bad), Err(why), "{bad}");
        }
        assert_eq!(invoice("bitcoin:?rgb=r"), Err(UriError::Invoice));
        assert_eq!(invoice("bitcoin:?rgb=%FF"), Err(UriError::Invoice));
    }
}
