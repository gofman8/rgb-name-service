//! The text of a record and of a delegation, its only parser and the signatures of keys.
use crate::alias::{self, AliasError};
use crate::bip322::{self, Bip322Error};
use crate::hash::{self, TAG_DELEGATION, TAG_RECORD};
use crate::label::{self, LabelError};
use crate::uri::{self, UriError};
use bitcoin::hashes::hex::FromHex;
use bitcoin::hex::DisplayHex;
use bitcoin::key::Keypair;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey, schnorr};
use bitcoin::{OutPoint, Script, Txid, XOnlyPublicKey};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use std::fmt;
use std::str::FromStr;

/// The longest signed text.
pub const MAX_SIGNED: usize = 4096;
/// The highest sequence number and expiry: 2^53 - 1, which a JSON number holds exactly.
pub const MAX_NUMBER: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TextError {
    #[error("the text has more than {} bytes", MAX_SIGNED)]
    TooLong,
    #[error("the text has a byte that is neither printable ASCII nor a line feed")]
    Byte,
    #[error("the text does not end with a signature line")]
    NoSignature,
    #[error("the signature is empty, too long or has a wrong character")]
    SignatureForm,
    #[error("the text does not have seven lines")]
    Lines,
    #[error("the first line is not the type tag of a record or of a delegation")]
    Tag,
    #[error("the field {0} is not in its line")]
    Field(&'static str),
    #[error("a value is not 64 lower-case hex digits")]
    Hex,
    #[error("a number is not decimal without a sign and a leading zero, or is too large")]
    Number,
    #[error("the sequence number is 0")]
    SequenceZero,
    #[error("the name is no label: {0}")]
    Label(#[from] LabelError),
    #[error("the name is no alias: {0}")]
    Alias(#[from] AliasError),
    #[error("the signer is not utxo, key or delegation")]
    SignerKind,
    #[error("the signer of a readable name is a name key")]
    KeyOfLabel,
    #[error("the signer of a free name is an output")]
    OutputOfAlias,
    #[error("the name key of the signer is not the key of the alias")]
    KeyOfOtherAlias,
    #[error("the signer of a delegation is a delegation")]
    DelegationOfDelegation,
    #[error("the record key is not a valid key of the type ed25519 or bip340")]
    RecordKey,
    #[error(transparent)]
    Uri(#[from] UriError),
    #[error("the text is not the canonical text of its content")]
    Canonical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("the signature is not 128 lower-case hex digits")]
    Hex,
    #[error("the signature does not fit the key and the text")]
    Key,
    #[error(transparent)]
    Bip322(#[from] Bip322Error),
}

/// Who signs a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// The script of the output that holds the name token.
    Output(OutPoint),
    /// The key of a free name.
    NameKey(XOnlyPublicKey),
    /// The record key of the delegation with this digest.
    Delegation([u8; 32]),
}

impl fmt::Display for Signer {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Signer::Output(output) => write!(f, "utxo:{}:{}", output.txid, output.vout),
            Signer::NameKey(key) => write!(f, "key:{}", key.serialize().as_hex()),
            Signer::Delegation(digest) => write!(f, "delegation:{}", digest.as_hex()),
        }
    }
}

/// A key that signs records under a delegation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKey {
    /// The 32 bytes of RFC 8032.
    Ed25519([u8; 32]),
    Bip340(XOnlyPublicKey),
}

impl fmt::Display for RecordKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            RecordKey::Ed25519(key) => write!(f, "ed25519:{}", key.as_hex()),
            RecordKey::Bip340(key) => write!(f, "bip340:{}", key.serialize().as_hex()),
        }
    }
}

impl RecordKey {
    fn parse(text: &str) -> Result<Self, TextError> {
        if let Some(hex) = text.strip_prefix("ed25519:") {
            let bytes = hex32(hex)?;
            let key = VerifyingKey::from_bytes(&bytes).map_err(|_| TextError::RecordKey)?;
            // refuses a key of small order and a second encoding of a key
            if key.is_weak() || key.to_edwards().compress().to_bytes() != bytes {
                return Err(TextError::RecordKey);
            }
            Ok(RecordKey::Ed25519(bytes))
        } else if let Some(hex) = text.strip_prefix("bip340:") {
            Ok(RecordKey::Bip340(XOnlyPublicKey::from_slice(&hex32(hex)?).map_err(|_| TextError::RecordKey)?))
        } else {
            Err(TextError::RecordKey)
        }
    }

    pub fn verify(&self, digest: &[u8; 32], signature: &str) -> Result<(), SignatureError> {
        match self {
            RecordKey::Ed25519(key) => {
                let signature = ed25519_dalek::Signature::from_bytes(&hex64(signature)?);
                let key = VerifyingKey::from_bytes(key).map_err(|_| SignatureError::Key)?;
                key.verify_strict(digest, &signature).map_err(|_| SignatureError::Key)
            }
            RecordKey::Bip340(key) => verify_bip340(key, digest, signature),
        }
    }
}

/// The signature of a BIP 340 key without a random number, in hex digits.
pub(crate) fn sign_bip340(key: &Keypair, digest: &[u8; 32]) -> String {
    let signature = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(*digest), key);
    signature.serialize().to_lower_hex_string()
}

pub fn verify_bip340(key: &XOnlyPublicKey, digest: &[u8; 32], signature: &str) -> Result<(), SignatureError> {
    let signature = schnorr::Signature::from_slice(&hex64(signature)?).map_err(|_| SignatureError::Key)?;
    let message = Message::from_digest(*digest);
    Secp256k1::verification_only().verify_schnorr(&signature, &message, key).map_err(|_| SignatureError::Key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Record { uri: String },
    Delegation { record_key: RecordKey },
}

/// The content of a record or of a delegation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// The contract ID of the root.
    pub root: [u8; 32],
    /// A label, or the alias of a free name in lower case; never with the domain.
    pub name: String,
    pub signer: Signer,
    pub seq: u64,
    /// Unix seconds: the statement is valid while the time is below.
    pub expires: u64,
    pub body: Body,
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn hex32(text: &str) -> Result<[u8; 32], TextError> {
    if !is_lower_hex(text) {
        return Err(TextError::Hex);
    }
    <[u8; 32]>::from_hex(text).map_err(|_| TextError::Hex)
}

pub(crate) fn hex64(text: &str) -> Result<[u8; 64], SignatureError> {
    if !is_lower_hex(text) {
        return Err(SignatureError::Hex);
    }
    <[u8; 64]>::from_hex(text).map_err(|_| SignatureError::Hex)
}

pub(crate) fn number(text: &str, max: u64) -> Result<u64, TextError> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return Err(TextError::Number);
    }
    u64::from_str(text).ok().filter(|n| *n <= max).ok_or(TextError::Number)
}

/// The lines of a text, which has at most `MAX_SIGNED` bytes of printable ASCII.
pub(crate) fn lines(text: &str) -> Result<Vec<&str>, TextError> {
    if text.len() > MAX_SIGNED {
        return Err(TextError::TooLong);
    }
    if !text.bytes().all(|b| matches!(b, b'\n' | b' '..=b'~')) {
        return Err(TextError::Byte);
    }
    Ok(text.split('\n').collect())
}

/// The text and the signature of a signed text.
pub(crate) fn split(signed: &str) -> Result<(&str, &str), TextError> {
    if signed.len() > MAX_SIGNED {
        return Err(TextError::TooLong);
    }
    signed.rsplit_once("\nsig:").ok_or(TextError::NoSignature)
}

pub(crate) fn field<'a>(line: &'a str, name: &'static str) -> Result<&'a str, TextError> {
    line.strip_prefix(name).and_then(|rest| rest.strip_prefix(':')).ok_or(TextError::Field(name))
}

fn signer(text: &str) -> Result<Signer, TextError> {
    if let Some(output) = text.strip_prefix("utxo:") {
        let (txid, vout) = output.split_once(':').ok_or(TextError::Number)?;
        hex32(txid)?;
        let txid = Txid::from_str(txid).map_err(|_| TextError::Hex)?;
        let vout = u32::try_from(number(vout, u32::MAX.into())?).map_err(|_| TextError::Number)?;
        Ok(Signer::Output(OutPoint { txid, vout }))
    } else if let Some(key) = text.strip_prefix("key:") {
        let key = XOnlyPublicKey::from_slice(&hex32(key)?).map_err(|_| TextError::KeyOfOtherAlias)?;
        Ok(Signer::NameKey(key))
    } else if let Some(digest) = text.strip_prefix("delegation:") {
        Ok(Signer::Delegation(hex32(digest)?))
    } else {
        Err(TextError::SignerKind)
    }
}

impl Statement {
    /// The first line of the text, which is also the tag of the digest.
    pub fn tag(&self) -> &'static str {
        match self.body {
            Body::Record { .. } => TAG_RECORD,
            Body::Delegation { .. } => TAG_DELEGATION,
        }
    }

    /// The bytes that BIP 322 signs.
    pub fn text(&self) -> String {
        let (root, seq, expires) = (self.root.as_hex(), self.seq, self.expires);
        let head = format!("{}\nroot:{root}\nname:{}\nsigner:{}", self.tag(), self.name, self.signer);
        match &self.body {
            Body::Record { uri } => format!("{head}\nseq:{seq}\nexpires:{expires}\nuri:{uri}"),
            Body::Delegation { record_key } => {
                format!("{head}\nrecord-key:{record_key}\nseq:{seq}\nexpires:{expires}")
            }
        }
    }

    /// The bytes that a BIP 340 or Ed25519 key signs, and the name of a delegation in its records.
    pub fn digest(&self) -> [u8; 32] {
        hash::tagged(self.tag(), &[self.text().as_bytes()])
    }

    pub fn is_record(&self) -> bool {
        matches!(self.body, Body::Record { .. })
    }

    pub fn parse(text: &str) -> Result<Self, TextError> {
        let [tag, root, name, by, fifth, sixth, seventh] = lines(text)?[..] else { return Err(TextError::Lines) };
        let (body, seq, expires) = match tag {
            TAG_RECORD => {
                let uri = field(seventh, "uri")?;
                uri::check(uri)?;
                (Body::Record { uri: uri.to_owned() }, fifth, sixth)
            }
            TAG_DELEGATION => {
                (Body::Delegation { record_key: RecordKey::parse(field(fifth, "record-key")?)? }, sixth, seventh)
            }
            _ => return Err(TextError::Tag),
        };
        let statement = Statement {
            root: hex32(field(root, "root")?)?,
            name: field(name, "name")?.to_owned(),
            signer: signer(field(by, "signer")?)?,
            seq: number(field(seq, "seq")?, MAX_NUMBER)?,
            expires: number(field(expires, "expires")?, MAX_NUMBER)?,
            body,
        };
        statement.check_signer()?;
        if statement.seq == 0 {
            return Err(TextError::SequenceZero);
        }
        if statement.text() != text {
            return Err(TextError::Canonical);
        }
        Ok(statement)
    }

    /// A label has an output as its holder, and an alias has its own key.
    fn check_signer(&self) -> Result<(), TextError> {
        let key = if label::has_alias_form(&self.name) {
            Some(alias::decode(&self.name)?)
        } else {
            label::check_form(&self.name)?;
            None
        };
        match (self.signer, key) {
            (Signer::Output(_), Some(_)) => Err(TextError::OutputOfAlias),
            (Signer::NameKey(_), None) => Err(TextError::KeyOfLabel),
            (Signer::NameKey(signer), Some(key)) if signer != key => Err(TextError::KeyOfOtherAlias),
            (Signer::Delegation(_), _) if !self.is_record() => Err(TextError::DelegationOfDelegation),
            _ => Ok(()),
        }
    }

    /// Signs with a name key or with a BIP 340 record key.
    pub fn sign_bip340(self, key: &Keypair) -> Result<Signed, TextError> {
        let signature = sign_bip340(key, &self.digest());
        Signed::new(self, signature)
    }

    /// Signs with an Ed25519 record key.
    pub fn sign_ed25519(self, key: &SigningKey) -> Result<Signed, TextError> {
        let signature = key.sign(&self.digest());
        Signed::new(self, signature.to_bytes().to_lower_hex_string())
    }

    /// Signs with the key of the output script; see [`bip322::sign_simple`].
    pub fn sign_bip322(self, script: &Script, key: &SecretKey) -> Result<Signed, SignError> {
        let signature = bip322::sign_simple(script, self.text().as_bytes(), key)?;
        Ok(Signed::new(self, signature)?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    #[error(transparent)]
    Text(#[from] TextError),
    #[error(transparent)]
    Bip322(#[from] Bip322Error),
}

/// A statement with its signature. The signature is not verified here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    statement: Statement,
    signature: String,
}

impl Signed {
    /// Refuses a statement whose text the parser would refuse.
    pub fn new(statement: Statement, signature: String) -> Result<Self, TextError> {
        Self::parse(&format!("{}\nsig:{signature}", statement.text()))
    }

    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// The form that a wallet sends and a nameserver stores.
    pub fn encode(&self) -> String {
        format!("{}\nsig:{}", self.statement.text(), self.signature)
    }

    pub fn parse(text: &str) -> Result<Self, TextError> {
        let (statement, signature) = split(text)?;
        let characters = signature.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
        if !characters || signature.is_empty() || signature.len() > bip322::MAX_SIGNATURE {
            return Err(TextError::SignatureForm);
        }
        Ok(Self { statement: Statement::parse(statement)?, signature: signature.to_owned() })
    }
}
