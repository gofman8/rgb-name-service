//! The check of a DNSSEC proof: the signed records from a root key down to the payment URI of one name, or to the address
//! of the log of a domain.
use std::fmt;
use std::str::FromStr;

use bitcoin::hex::FromHex;
use dnssec_prover::rr::{DS, DnsKey, Name, RR};
use dnssec_prover::ser::parse_rr_stream;
use dnssec_prover::validation::{ValidationError, root_hints, verify_rr_stream_with_anchors};
use rgb_names::input::{Input, address_name};
use rgb_names::root::ChainNet;
use rgb_names::uri::{self, Invoice, UriError};

use crate::http::Address;

/// A text record that starts with these letters in any case is a payment instruction.
const SCHEME: &[u8] = b"bitcoin:";
/// The longest proof in bytes. It bounds the work for a proof, and a proof for one name is far shorter.
const MAX_PROOF: usize = 64 * 1024;
/// The shortest RSA key that BIP 353 allows, in bits.
const MIN_RSA: usize = 1024;
/// The algorithms RSA/SHA-256 and RSA/SHA-512.
const RSA: [u8; 2] = [8, 10];
/// The digest types SHA-256 and SHA-384 with their length in bytes.
const DIGESTS: [(u8, usize); 2] = [(2, 32), (4, 48)];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    #[error("the DNSSEC proof has more than {} bytes", MAX_PROOF)]
    TooLong,
    #[error("the DNSSEC proof is not readable")]
    Form,
    #[error("the DNSSEC proof has an RSA key with less than {} bits", MIN_RSA)]
    WeakKey,
    #[error("no valid DNSSEC signatures lead from a trusted root key to the record")]
    Signature,
    #[error("the DNSSEC proof has only signatures of an algorithm that is not supported")]
    Algorithm,
    #[error("the DNSSEC proof has too many signatures")]
    TooManySignatures,
    #[error("the DNSSEC signatures are not valid yet")]
    NotYetValid,
    #[error("the DNSSEC signatures have expired")]
    Expired,
    #[error("the DNSSEC proof has no text record for the name of the query")]
    OtherName,
    #[error("the name has no text record that starts with bitcoin:")]
    NoUri,
    #[error("the name has more than one text record that starts with bitcoin:")]
    SeveralUris,
    #[error(transparent)]
    Uri(#[from] UriError),
    #[error("the invoice is for another network")]
    OtherNetwork,
    #[error("the invoice has expired")]
    InvoiceExpired,
    #[error("the domain has more than one text record for the address of its log")]
    SeveralAddresses,
    #[error("the address of the log does not start with https://")]
    Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AnchorError {
    #[error("a root key has the form: key tag, algorithm, digest type, digest in hex, with spaces between them")]
    Form,
    #[error("the digest of a root key is not SHA-256 (type 2) or SHA-384 (type 4)")]
    Digest,
}

/// The digest of a key of the DNS root that the user trusts: the text of a DS record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor(DS);

impl Anchor {
    /// The keys of the public DNS root.
    pub fn built_in() -> Vec<Self> {
        root_hints().into_iter().map(Anchor).collect()
    }
}

impl FromStr for Anchor {
    type Err = AnchorError;

    fn from_str(text: &str) -> Result<Self, AnchorError> {
        let parts: Vec<&str> = text.split_ascii_whitespace().collect();
        let [key_tag, alg, digest_type, digest] = parts[..] else { return Err(AnchorError::Form) };
        let form = |_| AnchorError::Form;
        let (key_tag, alg) = (key_tag.parse().map_err(form)?, alg.parse().map_err(form)?);
        let digest_type = digest_type.parse().map_err(form)?;
        let digest = Vec::<u8>::from_hex(digest).map_err(|_| AnchorError::Form)?;
        if !DIGESTS.contains(&(digest_type, digest.len())) {
            return Err(AnchorError::Digest);
        }
        let name = Name::try_from(".").map_err(|()| AnchorError::Form)?;
        Ok(Anchor(DS { name, key_tag, alg, digest_type, digest }))
    }
}

impl fmt::Display for Anchor {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} {} {} ", self.0.key_tag, self.0.alg, self.0.digest_type)?;
        self.0.digest.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// What a valid proof shows for one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proved {
    pub uri: String,
    pub invoice: Invoice,
    /// The first and the last Unix second in which every signature of the proof is valid.
    pub valid_from: u64,
    pub valid_until: u64,
    /// The lowest signed TTL of the proof, in seconds.
    pub max_ttl: u32,
}

/// The name of the query for a payment URI in the form of the prover.
pub(crate) fn uri_query(input: &Input) -> Result<Name, ProofError> {
    absolute(&input.dns_name())
}

/// The name of the query for the address of the log of a domain.
pub(crate) fn address_query(domain: &str) -> Result<Name, ProofError> {
    absolute(&address_name(domain))
}

fn absolute(name: &str) -> Result<Name, ProofError> {
    Name::try_from(format!("{name}.")).map_err(|()| ProofError::OtherName)
}

fn is_weak(key: &DnsKey) -> bool {
    if !RSA.contains(&key.alg) {
        return false;
    }
    // the length of the exponent has one byte, or a zero and two bytes
    let modulus = match key.pubkey[..] {
        [0, high, low, ..] => 3 + usize::from(u16::from_be_bytes([high, low])),
        [length, ..] => 1 + usize::from(length),
        [] => 0,
    };
    let mut bytes = key.pubkey.get(modulus..).unwrap_or_default().iter().skip_while(|byte| **byte == 0);
    let Some(first) = bytes.next() else { return true };
    // the first byte of the modulus can have fewer than 8 bits
    (bytes.count() + 1) * 8 - (first.leading_zeros() as usize) < MIN_RSA
}

/// The text records of one name in a valid proof, and how long the proof is valid.
struct Texts {
    texts: Vec<Vec<u8>>,
    valid_from: u64,
    valid_until: u64,
    max_ttl: u32,
}

/// Checks the proof at the time `now` and gives the text records of the name, of which there is at least one.
///
/// The proof can have valid records for other names, which count for nothing.
fn texts(proof: &[u8], name: &Name, anchors: &[Anchor], now: u64) -> Result<Texts, ProofError> {
    if proof.len() > MAX_PROOF {
        return Err(ProofError::TooLong);
    }
    let records = parse_rr_stream(proof).map_err(|()| ProofError::Form)?;
    if records.iter().any(|record| matches!(record, RR::DnsKey(key) if is_weak(key))) {
        return Err(ProofError::WeakKey);
    }
    let anchors: Vec<DS> = anchors.iter().map(|anchor| anchor.0.clone()).collect();
    let verified = verify_rr_stream_with_anchors(&records, &anchors).map_err(|e| match e {
        ValidationError::Invalid => ProofError::Signature,
        ValidationError::UnsupportedAlgorithm => ProofError::Algorithm,
        ValidationError::ValidationCountLimited => ProofError::TooManySignatures,
    })?;
    if now < verified.valid_from {
        return Err(ProofError::NotYetValid);
    }
    if now > verified.expires {
        return Err(ProofError::Expired);
    }

    let found = verified.resolve_name(name);
    let text = |record: &&RR| if let RR::Txt(text) = record { Some(text.data.as_vec()) } else { None };
    let texts: Vec<_> = found.iter().filter_map(text).collect();
    if texts.is_empty() {
        return Err(ProofError::OtherName);
    }
    let (valid_from, valid_until) = (verified.valid_from, verified.expires);
    Ok(Texts { texts, valid_from, valid_until, max_ttl: verified.max_cache_ttl })
}

/// Checks the proof at the time `now` and gives the only address of the log of a domain. Whoever controls the domain can
/// put any address there, so what comes from it needs the checks of the full mode.
pub fn address(proof: &[u8], domain: &str, anchors: &[Anchor], now: u64) -> Result<Address, ProofError> {
    let found = texts(proof, &address_query(domain)?, anchors, now)?;
    let [text] = &found.texts[..] else { return Err(ProofError::SeveralAddresses) };
    let address = std::str::from_utf8(text).ok().and_then(|text| text.parse().ok());
    address.ok_or(ProofError::Address)
}

/// Checks the proof at the time `now` and gives the only payment URI of the name.
pub fn check(
    proof: &[u8],
    input: &Input,
    anchors: &[Anchor],
    network: ChainNet,
    now: u64,
) -> Result<Proved, ProofError> {
    let Texts { texts, valid_from, valid_until, max_ttl } = texts(proof, &uri_query(input)?, anchors, now)?;
    let is_uri = |text: &Vec<u8>| text.get(..SCHEME.len()).is_some_and(|start| start.eq_ignore_ascii_case(SCHEME));
    let mut uris = texts.into_iter().filter(is_uri);
    let (uri, second) = (uris.next().ok_or(ProofError::NoUri)?, uris.next());
    if second.is_some() {
        return Err(ProofError::SeveralUris);
    }
    let uri = String::from_utf8(uri).map_err(|_| UriError::Character)?;
    let invoice = uri::invoice(&uri)?;
    if invoice.network != network {
        return Err(ProofError::OtherNetwork);
    }
    if invoice.is_expired(now) {
        return Err(ProofError::InvoiceExpired);
    }
    Ok(Proved { uri, invoice, valid_from, valid_until, max_ttl })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_of_an_anchor() {
        let digest = "ab".repeat(32);
        let text = format!("2237 13 2 {digest}");
        assert_eq!(text.parse::<Anchor>().unwrap().to_string(), text);
        assert_eq!(format!(" 2237  13 2 {}", digest.to_uppercase()).parse::<Anchor>().unwrap().to_string(), text);
        assert!(format!("2237 14 4 {}", "ab".repeat(48)).parse::<Anchor>().is_ok());
        for (bad, why) in [
            (String::new(), AnchorError::Form),
            (format!("2237 13 {digest}"), AnchorError::Form),
            (format!("{text} 1"), AnchorError::Form),
            (format!("65536 13 2 {digest}"), AnchorError::Form),
            (format!("2237 256 2 {digest}"), AnchorError::Form),
            (format!("2237 13 2 {digest}a"), AnchorError::Form),
            (format!("2237 13 2 x{}", &digest[1..]), AnchorError::Form),
            (format!("2237 13 1 {}", "ab".repeat(20)), AnchorError::Digest),
            (format!("2237 13 4 {digest}"), AnchorError::Digest),
        ] {
            assert_eq!(bad.parse::<Anchor>(), Err(why), "{bad}");
        }
        let built_in: Vec<String> = Anchor::built_in().iter().map(|a| a.0.key_tag.to_string()).collect();
        assert_eq!(built_in, ["20326", "38696"]);
    }

    #[test]
    fn short_rsa_keys_are_weak() {
        let key = |alg: u8, pubkey: Vec<u8>| DnsKey {
            name: Name::try_from("example.").unwrap(),
            flags: 257,
            protocol: 3,
            alg,
            pubkey,
        };
        let rsa = |head: &[u8], first: u8, length: usize| {
            key(8, [head, &[first], vec![0xff; length - 1].as_slice()].concat())
        };
        let short = [3, 1, 0, 1];
        assert!(!is_weak(&rsa(&short, 0x80, 128)));
        assert!(is_weak(&rsa(&short, 0x7f, 128)));
        assert!(is_weak(&rsa(&short, 0xff, 127)));
        assert!(is_weak(&rsa(&[3, 1, 0, 1, 0], 0x7f, 128)));
        assert!(!is_weak(&rsa(&[0, 0, 3, 1, 0, 1], 0x80, 128)));
        assert!(is_weak(&key(10, vec![])) && is_weak(&key(10, vec![3])) && is_weak(&key(10, vec![0, 0xff, 0xff])));
        assert!(!is_weak(&key(13, vec![1; 64])));
    }

    #[test]
    fn bytes_that_are_no_proof() {
        let input = rgb_names::input::read("alice@names.example").unwrap();
        let check = |proof: &[u8]| check(proof, &input, &Anchor::built_in(), ChainNet::BitcoinRegtest, 0);
        assert_eq!(check(&[]), Err(ProofError::Signature));
        assert_eq!(check(&[1]), Err(ProofError::Form));
        assert_eq!(check(&[0xff; 400]), Err(ProofError::Form));
        assert_eq!(check(&[0; MAX_PROOF + 1]), Err(ProofError::TooLong));
    }
}
