//! The keys of the name service that a wallet derives from its mnemonic.
use bip39::{Language, Mnemonic};
use bitcoin::NetworkKind;
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::key::Keypair;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::secp256k1::rand::{RngCore, rngs::OsRng};

const PURPOSE: u32 = 827883;
const NAME: u32 = 0;
const RECORD: u32 = 1;
const COMMIT: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("the mnemonic is not valid: {0}")]
    Mnemonic(bip39::Error),
    #[error("the key cannot be derived: {0}")]
    Derivation(#[from] bitcoin::bip32::Error),
}

/// The branch `m/827883'/n'` of the seed: n is 0 for mainnet and 1 for every test network.
pub struct NameKeys(Xpriv);

impl NameKeys {
    /// The mnemonic of the rgb-lib wallet, in English and with an empty passphrase.
    pub fn from_mnemonic(mnemonic: &str, network: impl Into<NetworkKind>) -> Result<Self, KeyError> {
        let network = network.into();
        let seed = Mnemonic::parse_in(Language::English, mnemonic).map_err(KeyError::Mnemonic)?.to_seed("");
        derive(&Xpriv::new_master(network, &seed)?, &[PURPOSE, u32::from(!network.is_mainnet())]).map(Self)
    }

    /// The key of a free name; the index counts from 0.
    pub fn name(&self, index: u32) -> Result<Keypair, KeyError> {
        self.key(NAME, index)
    }

    /// A BIP 340 record key; the index comes with [`crate::select::Text::Delegation`].
    pub fn record(&self, index: u32) -> Result<Keypair, KeyError> {
        self.key(RECORD, index)
    }

    /// The key of a commit output; the index counts from 0.
    pub fn commit(&self, index: u32) -> Result<Keypair, KeyError> {
        self.key(COMMIT, index)
    }

    fn key(&self, kind: u32, index: u32) -> Result<Keypair, KeyError> {
        Ok(derive(&self.0, &[kind, index])?.to_keypair(&Secp256k1::new()))
    }
}

fn derive(from: &Xpriv, steps: &[u32]) -> Result<Xpriv, KeyError> {
    let path = steps.iter().map(|step| ChildNumber::from_hardened_idx(*step)).collect::<Result<Vec<_>, _>>()?;
    Ok(from.derive_priv(&Secp256k1::new(), &path)?)
}

/// The index of a new record key. A counter would start again after a restore and return to a stolen key.
pub(crate) fn random_index() -> u32 {
    OsRng.next_u32() >> 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_index_has_31_bits_and_a_wrong_mnemonic_is_refused() {
        let indices: Vec<u32> = (0..64).map(|_| random_index()).collect();
        assert!(indices.iter().all(|i| *i < 1 << 31) && indices.iter().any(|i| *i > 1 << 20));
        assert_ne!(indices[0], indices[1]);
        assert!(matches!(NameKeys::from_mnemonic("one two", NetworkKind::Main), Err(KeyError::Mnemonic(_))));
    }
}
