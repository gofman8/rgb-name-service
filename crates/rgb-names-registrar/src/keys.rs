//! A secret key of the log, its signatures, and the size of a signed transaction.
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::policy::get_virtual_tx_size;
use bitcoin::secp256k1::rand::thread_rng;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{ScriptBuf, Transaction, TxOut, Witness, XOnlyPublicKey};
use rgb_names::audit_log::{DAILY_WITNESS, Leaf, LogKeys, NODE, SpendError};
use rgb_names::offer::{Offer, OfferError, SignedOffer};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("the key file does not hold a secret key with 64 hexadecimal digits")]
    Form,
    #[error("the key of this program is not one of the three {0} keys")]
    OtherKey(&'static str),
    #[error("the input {0} spends no output at the log address or the link address")]
    OtherAddress(usize),
    #[error("the request does not have the output that each input spends")]
    Outputs,
    #[error(transparent)]
    Spend(#[from] SpendError),
}

/// The same three offline keys in any order. Other ones take over the log, so a person has to ask for them.
pub fn has_same_offline_keys(one: &LogKeys, other: &LogKeys) -> bool {
    one.offline.iter().all(|key| other.offline.contains(key))
        && other.offline.iter().all(|key| one.offline.contains(key))
}

/// The secret key of one program. It signs without a random number, so the same request gives the same signature.
pub struct OwnKey(Keypair);

/// Shows no part of the secret.
impl std::fmt::Debug for OwnKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "OwnKey({})", self.public())
    }
}

impl OwnKey {
    pub fn random() -> Self {
        OwnKey(Keypair::new(&Secp256k1::new(), &mut thread_rng()))
    }

    /// Writes the key into a new file that only its owner may read.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut file = File::options().write(true).create_new(true).mode(0o600).open(path)?;
        writeln!(file, "{}", self.0.secret_bytes().as_hex())?;
        file.sync_all()
    }

    /// Reads the text of a key file.
    pub fn read(text: &str) -> Result<Self, KeyError> {
        let bytes = <[u8; 32]>::from_hex(text.trim_end()).map_err(|_| KeyError::Form)?;
        Keypair::from_seckey_slice(&Secp256k1::new(), &bytes).map(OwnKey).map_err(|_| KeyError::Form)
    }

    pub fn public(&self) -> XOnlyPublicKey {
        self.0.x_only_public_key().0
    }

    /// Signs an offer with the offer key.
    pub fn sign_offer(&self, offer: Offer) -> Result<SignedOffer, OfferError> {
        offer.sign(&self.0)
    }

    /// One signature for each input that the keys spend, in their order. `spent` are the outputs of all inputs.
    pub fn sign(
        &self,
        keys: &LogKeys,
        tx: &Transaction,
        spent: &[TxOut],
        way: Way,
    ) -> Result<Vec<Signature>, KeyError> {
        let secp = Secp256k1::signing_only();
        if spent.len() != tx.input.len() {
            return Err(KeyError::Outputs);
        }
        let sign = |(input, leaf)| {
            let hash = keys.signature_hash(tx, spent, input, leaf)?;
            Ok(secp.sign_schnorr_no_aux_rand(&hash, &self.0))
        };
        leaves(keys, spent, way)?.into_iter().enumerate().map(sign).collect()
    }
}

/// Which keys sign a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// The daily keys sign an append.
    Daily,
    /// The daily keys sign input 0 of an append that holds its payment. The payer signs the other ones.
    Paid,
    /// The offline keys sign a link or a move.
    Offline,
}

/// The script that spends each output that the keys spend.
fn leaves(keys: &LogKeys, spent: &[TxOut], way: Way) -> Result<Vec<Leaf>, KeyError> {
    let (log, link) = (keys.log_address(), keys.link_address());
    let own = if way == Way::Paid { spent.len().min(1) } else { spent.len() };
    let leaf = |(n, output): (usize, &TxOut)| match way {
        Way::Daily | Way::Paid if output.script_pubkey == log => Ok(Leaf::Daily),
        Way::Offline if output.script_pubkey == log => Ok(Leaf::Offline),
        Way::Offline if output.script_pubkey == link => Ok(Leaf::Link),
        _ => Err(KeyError::OtherAddress(n)),
    };
    spent[..own].iter().enumerate().map(leaf).collect()
}

/// Puts the signatures of two programs into the transaction. Each program gives one for each input that the keys spend.
pub fn complete(
    keys: &LogKeys,
    tx: &Transaction,
    spent: &[TxOut],
    way: Way,
    signatures: [&[Signature]; 2],
) -> Result<Transaction, KeyError> {
    if spent.len() != tx.input.len() {
        return Err(KeyError::Outputs);
    }
    let mut signed = tx.clone();
    for (n, leaf) in leaves(keys, spent, way)?.into_iter().enumerate() {
        let hash = keys.signature_hash(tx, spent, n, leaf)?;
        let own: Vec<_> = signatures.iter().filter_map(|all| all.get(n)).copied().collect();
        signed.input[n].witness = keys.witness(leaf, &hash, &own)?;
    }
    Ok(signed)
}

/// The virtual size of an append that holds its payment as a node counts it, with the signatures of the log. The payer has
/// signed the others. A node counts some outputs for more than their bytes.
pub fn paid_size(tx: &Transaction) -> u64 {
    let mut signed = tx.clone();
    let own = DAILY_WITNESS.map(|length| vec![0; length]);
    signed.input.iter_mut().take(1).for_each(|input| input.witness = Witness::from_slice(&own));
    // no input spends a script with a signature operation that counts
    let operations = signed.total_sigop_cost(|_| None);
    get_virtual_tx_size(signed.weight().to_wu() as i64, operations as i64) as u64
}

/// The virtual size of a transaction with its signatures. `link` is the link address.
pub fn signed_size(tx: &Transaction, spent: &[TxOut], link: &ScriptBuf) -> u64 {
    let mut signed = tx.clone();
    for (input, output) in signed.input.iter_mut().zip(spent) {
        let mut parts = DAILY_WITNESS;
        if output.script_pubkey == *link {
            // the tree of the link address has one leaf
            parts[4] -= NODE;
        }
        input.witness = Witness::from_slice(&parts.map(|length| vec![0; length]));
    }
    signed.vsize() as u64
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, TxIn, Txid};
    use rgb_names_testkit::{TestKeys, TestPayer};

    use super::*;

    /// A transaction with the form of an operation that spends these outputs.
    fn transaction(spent: &[TxOut], to: ScriptBuf) -> Transaction {
        let coin = OutPoint::new(Txid::all_zeros(), 1);
        let commitment = TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([1; 32]) };
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: spent.iter().map(|_| TxIn { previous_output: coin, ..Default::default() }).collect(),
            output: vec![commitment, TxOut { value: Amount::from_sat(1_000), script_pubkey: to }],
        }
    }

    #[test]
    fn two_keys_sign_and_the_size_is_known_before() {
        let keys = TestKeys::default().public();
        let own = |byte: u8| OwnKey::read(&format!("{byte:02x}").repeat(32)).unwrap();
        let output =
            |script_pubkey: &ScriptBuf| TxOut { value: Amount::from_sat(5_000), script_pubkey: script_pubkey.clone() };
        let (log, link) = (keys.log_address(), keys.link_address());
        for (scripts, way, size) in [
            (vec![&log], Way::Daily, 214),
            (vec![&log, &log], Way::Daily, 330),
            (vec![&link, &log], Way::Offline, 322),
            (vec![&link], Way::Offline, 206),
        ] {
            let spent: Vec<_> = scripts.into_iter().map(output).collect();
            let tx = transaction(&spent, log.clone());
            let first = if way == Way::Daily { 1 } else { 4 };
            let [one, two, stranger] =
                [first, first + 1, 9].map(|byte| own(byte).sign(&keys, &tx, &spent, way).unwrap());
            let signed = complete(&keys, &tx, &spent, way, [&one, &two]).unwrap();
            assert_eq!((signed.vsize() as u64, signed_size(&tx, &spent, &link)), (size, size));
            assert_eq!(signed.compute_txid(), tx.compute_txid());
            for (pair, count) in [([&one, &one], 1), ([&one, &stranger], 1)] {
                let refused = complete(&keys, &tx, &spent, way, pair.map(Vec::as_slice));
                assert_eq!(refused, Err(SpendError::Signatures(count).into()));
            }
        }
    }

    /// The payer has signed before, and the keys of the log sign input 0 alone.
    #[test]
    fn an_append_with_its_payment_needs_one_signature_of_each_key() {
        let keys = TestKeys::default().public();
        let own = |byte: u8| OwnKey::read(&format!("{byte:02x}").repeat(32)).unwrap();
        let payer = TestPayer::new(7);
        let scripts = [keys.log_address(), payer.script(), payer.script()];
        let spent = scripts.map(|script_pubkey| TxOut { value: Amount::from_sat(5_000), script_pubkey });
        let mut tx = transaction(&spent, keys.log_address());
        tx.output.push(spent[1].clone());
        payer.sign(&mut tx, &spent);
        let [one, two] = [1, 2].map(|byte| own(byte).sign(&keys, &tx, &spent, Way::Paid).unwrap());
        assert_eq!([one.len(), two.len()], [1, 1]);
        let signed = complete(&keys, &tx, &spent, Way::Paid, [&one, &two]).unwrap();
        assert_eq!((signed.input[1..].to_vec(), signed.input[0].witness.len()), (tx.input[1..].to_vec(), 5));
        assert_eq!([paid_size(&tx), paid_size(&signed)], [signed.vsize() as u64; 2]);
        assert_eq!(own(1).sign(&keys, &tx, &spent, Way::Daily), Err(KeyError::OtherAddress(1)));
        let turned: Vec<_> = spent.into_iter().rev().collect();
        assert_eq!(own(1).sign(&keys, &tx, &turned, Way::Paid), Err(KeyError::OtherAddress(0)));
    }

    #[test]
    fn a_key_signs_only_for_its_addresses() {
        let keys = TestKeys::default().public();
        let own = OwnKey::read(&"01".repeat(32)).unwrap();
        assert!(keys.daily.contains(&own.public()));
        let link = TxOut { value: Amount::from_sat(5_000), script_pubkey: keys.link_address() };
        let tx = transaction(std::slice::from_ref(&link), keys.log_address());
        assert_eq!(own.sign(&keys, &tx, &[link], Way::Daily), Err(KeyError::OtherAddress(0)));
        for text in ["", "01", &"00".repeat(32), &"g1".repeat(32)] {
            assert_eq!(OwnKey::read(text).err(), Some(KeyError::Form));
        }
        assert!(!format!("{own:?}").contains(&"01".repeat(32)));
    }
}
