//! The answer of the log about a name, and the six checks. Only the given source reaches the network.
mod history;
mod holder;
pub mod log_files;
pub mod logs;
mod proof;
pub mod readable;
mod reason;
mod record;

use rgb_names::alias;
use rgb_names::root::{ChainNet, RootError};
use rgb_names::select::{Context, Selected};
use rgb_names::spec::free_root_id;

pub use history::{MAX_CONSIGNMENT, TokenFault};
pub use proof::{MAX_PROOF, MAX_TEXTS, Proof, ProofFormError};
pub use reason::{Reason, Refusal};
pub use record::{NoRecord, TextFault};

/// The numbers of the six checks, in the order in which they run.
pub mod check {
    pub const ROOT: u8 = 1;
    pub const LABEL: u8 = 2;
    pub const LOG: u8 = 3;
    pub const HELD: u8 = 4;
    pub const TOKEN: u8 = 5;
    pub const RECORD: u8 = 6;
}

/// Checks a free name: the root of the network, the alias and the record. The answer rests on no other party.
pub fn verify_free<T: AsRef<str>>(network: ChainNet, name: &str, texts: &[T], now: u64) -> Result<Selected, Refusal> {
    let root = free_root_id(network).ok_or_else(|| Refusal::new(check::ROOT, RootError::UnknownNetwork(network)))?;
    let key = alias::decode(name).map_err(|e| Refusal::new(check::LABEL, e))?;
    record::select(&Context::free(root, network, key), texts, now)
}

#[cfg(test)]
mod tests {
    use bitcoin::key::Keypair;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use rgb_names::alias::AliasError;
    use rgb_names::select::{NoAnswer, Refused};
    use rgb_names::text::{Body, SignatureError, Signer, Statement};
    use rgb_names_testkit::NETWORK;
    use rgb_names_testkit::free_name::marked_uri;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn key_pair(byte: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
    }

    #[track_caller]
    fn fails(result: Result<Selected, Refusal>, check: u8, reason: impl Into<Reason>) {
        assert_eq!(result.unwrap_err(), Refusal::new(check, reason));
    }

    #[test]
    fn a_free_name_needs_no_source() {
        let (key, other) = (key_pair(5), key_pair(6));
        let public = key.x_only_public_key().0;
        let name = alias::encode(&public);
        let root = free_root_id(NETWORK).unwrap();
        let statement = || Statement {
            root,
            name: name.clone(),
            signer: Signer::NameKey(public),
            seq: 1,
            expires: NOW + 1,
            body: Body::Record { uri: marked_uri("a", None) },
        };
        let signed = statement().sign_bip340(&key).unwrap();
        let texts = [signed.encode()];
        assert_eq!(verify_free(NETWORK, &name, &texts, NOW).unwrap().record, signed);

        let custom = ChainNet::BitcoinSignetCustom;
        fails(verify_free(custom, &name, &texts, NOW), check::ROOT, RootError::UnknownNetwork(custom));
        fails(verify_free(NETWORK, "alice", &texts, NOW), check::LABEL, AliasError::Length);
        let refused = |fault: Refused| NoRecord { why: NoAnswer::NoRecord, texts: vec![(0, fault.into())] };
        let other_name = alias::encode(&other.x_only_public_key().0);
        fails(verify_free(NETWORK, &other_name, &texts, NOW), check::RECORD, refused(Refused::OtherName));
        let by_other = [statement().sign_bip340(&other).unwrap().encode()];
        fails(verify_free(NETWORK, &name, &by_other, NOW), check::RECORD, refused(SignatureError::Key.into()));
        fails(verify_free(ChainNet::BitcoinSignet, &name, &texts, NOW), check::RECORD, refused(Refused::OtherRoot));
        fails(
            verify_free(NETWORK, &name, &texts, NOW + 1),
            check::RECORD,
            NoRecord { why: NoAnswer::Expired, texts: vec![] },
        );
    }
}
