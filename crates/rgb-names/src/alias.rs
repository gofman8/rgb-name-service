//! The alias of a free name: the Bech32m text of a BIP 340 name key with the prefix `k`.
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use bitcoin::XOnlyPublicKey;

pub const ALIAS_LEN: usize = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AliasError {
    #[error("the alias does not have 60 characters")]
    Length,
    #[error("the alias does not start with k1")]
    Prefix,
    #[error("the alias is not in lower case")]
    Case,
    #[error("the alias mixes upper and lower case")]
    MixedCase,
    #[error("the checksum of the alias is wrong")]
    Checksum,
    #[error("the alias holds no valid BIP 340 key")]
    Key,
    #[error("the alias is not the canonical text of its key")]
    Canonical,
}

pub fn encode(key: &XOnlyPublicKey) -> String {
    bech32::encode::<Bech32m>(Hrp::parse_unchecked("k"), &key.serialize()).expect("32 bytes fit")
}

/// Reads the canonical text, which is in lower case.
pub fn decode(alias: &str) -> Result<XOnlyPublicKey, AliasError> {
    if alias.len() != ALIAS_LEN {
        return Err(AliasError::Length);
    }
    if alias.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(AliasError::Case);
    }
    if !alias.starts_with("k1") {
        return Err(AliasError::Prefix);
    }
    let text = CheckedHrpstring::new::<Bech32m>(alias).map_err(|_| AliasError::Checksum)?;
    let key = XOnlyPublicKey::from_slice(&text.byte_iter().collect::<Vec<_>>()).map_err(|_| AliasError::Key)?;
    // refuses padding bits that are not zero
    if encode(&key) != alias {
        return Err(AliasError::Canonical);
    }
    Ok(key)
}
