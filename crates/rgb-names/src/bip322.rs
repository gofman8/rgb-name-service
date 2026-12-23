//! BIP 322 signatures of an output script, for a Taproot key path and for P2WPKH only.
use crate::hash;
use bitcoin::absolute::LockTime;
use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, TapTweak};
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey, ecdsa, schnorr};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::transaction::Version;
use bitcoin::{Amount, CompressedPublicKey, OutPoint, Psbt, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use bitcoin::{Witness, XOnlyPublicKey};

const TAG: &str = "BIP0322-signed-message";
const SIMPLE: &str = "smp";
const FULL: &str = "ful";
const PROOF_OF_FUNDS: &str = "pof";
/// The longest signature text: a full signature of P2WPKH has 231 characters.
pub const MAX_SIGNATURE: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Bip322Error {
    #[error("the signature does not start with smp or ful")]
    Prefix,
    #[error("the signature is a proof of funds")]
    ProofOfFunds,
    #[error("the signature has more than {} characters", MAX_SIGNATURE)]
    TooLong,
    #[error("the signature is not canonical base64 with padding")]
    Base64,
    #[error("the signature is not exactly one witness (smp) or one transaction (ful)")]
    Encoding,
    #[error("the version of the signed transaction is not 0 or 2")]
    Version,
    #[error("the lock time of the signed transaction is not 0")]
    LockTime,
    #[error("the sequence of the signed transaction is not 0")]
    Sequence,
    #[error("the signed transaction names another message or script, or has other inputs or outputs")]
    OtherTransaction,
    #[error("the script is neither a Taproot output nor P2WPKH")]
    Script,
    #[error("the witness does not have the form of a Taproot key path or of P2WPKH")]
    Witness,
    #[error("the hash type of the signature is not allowed")]
    HashType,
    #[error("the public key does not belong to the script")]
    PublicKey,
    #[error("the signature does not fit the message and the script")]
    Signature,
}

/// The virtual transaction whose output holds the script.
pub fn to_spend(script: &Script, message: &[u8]) -> Transaction {
    let digest = hash::tagged(TAG, &[message]);
    Transaction {
        version: Version(0),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(0).push_slice(digest).into_script(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::ZERO, script_pubkey: script.into() }],
    }
}

/// The virtual transaction that spends this output. Its witness is the signature.
pub fn to_sign(script: &Script, message: &[u8]) -> Transaction {
    Transaction {
        version: Version(0),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: to_spend(script, message).compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::ZERO, script_pubkey: Builder::new().push_opcode(OP_RETURN).into_script() }],
    }
}

/// The PSBT for a wallet that signs PSBTs.
pub fn psbt(script: &Script, message: &[u8]) -> Psbt {
    let spend = to_spend(script, message);
    let mut psbt = Psbt::from_unsigned_tx(to_sign(script, message)).expect("the transaction has no signature");
    for input in &mut psbt.inputs {
        input.witness_utxo = spend.output.first().cloned();
        input.non_witness_utxo = Some(spend.clone());
    }
    psbt
}

/// The simple signature in the PSBT that the wallet signed and finalized.
pub fn from_psbt(script: &Script, message: &[u8], psbt: &Psbt) -> Result<String, Bip322Error> {
    let witness = psbt.inputs.first().and_then(|i| i.final_script_witness.as_ref()).ok_or(Bip322Error::Witness)?;
    checked(script, message, format!("{SIMPLE}{}", STANDARD.encode(serialize(witness))))
}

fn checked(script: &Script, message: &[u8], signature: String) -> Result<String, Bip322Error> {
    verify(script, message, &signature).map(|()| signature)
}

/// `key` is the key before the Taproot tweak, or the key of the P2WPKH output.
fn signed(script: &Script, message: &[u8], key: &SecretKey) -> Result<Transaction, Bip322Error> {
    let secp = Secp256k1::new();
    let pair = Keypair::from_secret_key(&secp, key);
    let mut tx = to_sign(script, message);
    let witness = if script.is_p2tr() {
        let digest = taproot_digest(script, &tx, TapSighashType::Default)?;
        let signature = secp.sign_schnorr_no_aux_rand(&digest, &pair.tap_tweak(&secp, None).to_keypair());
        Witness::from_slice(&[signature.serialize()])
    } else {
        let signature = secp.sign_ecdsa(&p2wpkh_digest(script, &tx)?, key);
        Witness::p2wpkh(&bitcoin::ecdsa::Signature::sighash_all(signature), &pair.public_key())
    };
    for input in &mut tx.input {
        input.witness = witness.clone();
    }
    Ok(tx)
}

pub fn sign_simple(script: &Script, message: &[u8], key: &SecretKey) -> Result<String, Bip322Error> {
    let tx = signed(script, message, key)?;
    let witnesses: Vec<u8> = tx.input.iter().flat_map(|input| serialize(&input.witness)).collect();
    checked(script, message, format!("{SIMPLE}{}", STANDARD.encode(witnesses)))
}

pub fn sign_full(script: &Script, message: &[u8], key: &SecretKey) -> Result<String, Bip322Error> {
    checked(script, message, format!("{FULL}{}", STANDARD.encode(serialize(&signed(script, message, key)?))))
}

/// Two answers only: every form that this module does not know is refused.
pub fn verify(script: &Script, message: &[u8], signature: &str) -> Result<(), Bip322Error> {
    if signature.starts_with(PROOF_OF_FUNDS) {
        return Err(Bip322Error::ProofOfFunds);
    }
    let (full, text) = match (signature.strip_prefix(SIMPLE), signature.strip_prefix(FULL)) {
        (Some(text), _) => (false, text),
        (_, Some(text)) => (true, text),
        _ => return Err(Bip322Error::Prefix),
    };
    if signature.len() > MAX_SIGNATURE {
        return Err(Bip322Error::TooLong);
    }
    let raw = STANDARD.decode(text).map_err(|_| Bip322Error::Base64)?;
    let mut expected = to_sign(script, message);
    if !full {
        let witness: Witness = deserialize(&raw).map_err(|_| Bip322Error::Encoding)?;
        return check_witness(script, &expected, &witness);
    }
    let tx: Transaction = deserialize(&raw).map_err(|_| Bip322Error::Encoding)?;
    if serialize(&tx) != raw {
        return Err(Bip322Error::Encoding);
    }
    if !matches!(tx.version, Version(0) | Version(2)) {
        return Err(Bip322Error::Version);
    }
    if tx.lock_time != LockTime::ZERO {
        return Err(Bip322Error::LockTime);
    }
    if tx.input.iter().any(|input| input.sequence != Sequence::ZERO) {
        return Err(Bip322Error::Sequence);
    }
    let [input] = &tx.input[..] else { return Err(Bip322Error::OtherTransaction) };
    expected.version = tx.version;
    // the ID covers every field except the witness
    if tx.compute_txid() != expected.compute_txid() {
        return Err(Bip322Error::OtherTransaction);
    }
    check_witness(script, &expected, &input.witness)
}

fn taproot_digest(script: &Script, tx: &Transaction, hash_type: TapSighashType) -> Result<Message, Bip322Error> {
    let spent = [TxOut { value: Amount::ZERO, script_pubkey: script.into() }];
    let digest = SighashCache::new(tx).taproot_key_spend_signature_hash(0, &Prevouts::All(&spent), hash_type);
    digest.map(|d| Message::from_digest(d.to_byte_array())).map_err(|_| Bip322Error::OtherTransaction)
}

fn p2wpkh_digest(script: &Script, tx: &Transaction) -> Result<Message, Bip322Error> {
    let digest = SighashCache::new(tx).p2wpkh_signature_hash(0, script, Amount::ZERO, EcdsaSighashType::All);
    digest.map(|d| Message::from_digest(d.to_byte_array())).map_err(|_| Bip322Error::Script)
}

fn check_witness(script: &Script, tx: &Transaction, witness: &Witness) -> Result<(), Bip322Error> {
    let secp = Secp256k1::verification_only();
    let items: Vec<&[u8]> = witness.iter().collect();
    if script.is_p2tr() {
        let [item] = items[..] else { return Err(Bip322Error::Witness) };
        // BIP 341 allows 64 bytes, or 65 bytes with a hash type other than 0x00
        let (signature, hash_type) = match (item.len(), item.split_last()) {
            (64, _) => (item, TapSighashType::Default),
            (65, Some((1, signature))) => (signature, TapSighashType::All),
            (65, _) => return Err(Bip322Error::HashType),
            _ => return Err(Bip322Error::Witness),
        };
        let signature = schnorr::Signature::from_slice(signature).map_err(|_| Bip322Error::Signature)?;
        let key = script.as_bytes().get(2..).ok_or(Bip322Error::Script)?;
        let key = XOnlyPublicKey::from_slice(key).map_err(|_| Bip322Error::PublicKey)?;
        secp.verify_schnorr(&signature, &taproot_digest(script, tx, hash_type)?, &key)
    } else if script.is_p2wpkh() {
        let [signature, public] = items[..] else { return Err(Bip322Error::Witness) };
        let key = CompressedPublicKey::from_slice(public).map_err(|_| Bip322Error::PublicKey)?;
        // the library also reads the longer forms of a key, which Bitcoin Core refuses here
        if key.to_bytes() != public || ScriptBuf::new_p2wpkh(&key.wpubkey_hash()).as_script() != script {
            return Err(Bip322Error::PublicKey);
        }
        let Some((1, der)) = signature.split_last() else { return Err(Bip322Error::HashType) };
        let signature = ecdsa::Signature::from_der(der).map_err(|_| Bip322Error::Signature)?;
        if signature.serialize_der().as_ref() != der {
            return Err(Bip322Error::Signature);
        }
        // the library refuses a high S value
        secp.verify_ecdsa(&p2wpkh_digest(script, tx)?, &signature, &key.0)
    } else {
        return Err(Bip322Error::Script);
    }
    .map_err(|_| Bip322Error::Signature)
}
