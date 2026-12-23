//! BIP 322 signatures against the vectors of the BIP and the script interpreter of Bitcoin Core.
use bitcoin::absolute::LockTime;
use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey, ecdsa};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::Signature;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, PrivateKey, Psbt, ScriptBuf, Sequence, Transaction, TxOut, Witness,
};
use rgb_names::bip322::{Bip322Error, from_psbt, psbt, sign_full, sign_simple, to_sign, to_spend, verify};
use rgb_names::hash::tagged;
use rgb_names_check::{equal, refused};
use serde_json::Value;

const BASIC: &str = include_str!("vectors/bip-0322-basic-test-vectors.json");
const GENERATED: &str = include_str!("vectors/bip-0322-generated-test-vectors.json");
const MESSAGE: &[u8] = b"rgb-names/1/record\nline two";

fn vectors() -> [Value; 2] {
    [BASIC, GENERATED].map(|text| serde_json::from_str(text).unwrap())
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn script_of(address: &str) -> ScriptBuf {
    address.parse::<Address<_>>().unwrap().assume_checked().script_pubkey()
}

/// The answer of the interpreter of Bitcoin Core: each input spends the script. It does not know the rules of BIP 322.
fn core_accepts(script: &ScriptBuf, tx: &Transaction) -> bool {
    let spent = || bitcoinconsensus::Utxo {
        script_pubkey: script.as_bytes().as_ptr(),
        script_pubkey_len: script.len().try_into().unwrap(),
        value: 0,
    };
    let (raw, all) = (serialize(tx), tx.input.iter().map(|_| spent()).collect::<Vec<_>>());
    (0..all.len()).all(|index| bitcoinconsensus::verify(script.as_bytes(), 0, &raw, Some(&all), index).is_ok())
}

/// The signed transaction that a signature text stands for.
fn transaction(script: &ScriptBuf, message: &[u8], signature: &str) -> Transaction {
    let raw = STANDARD.decode(&signature[3..]).unwrap();
    if signature.starts_with("ful") {
        return deserialize(&raw).unwrap();
    }
    with_witness(to_sign(script, message), deserialize(&raw).unwrap())
}

fn with_witness(mut tx: Transaction, witness: Witness) -> Transaction {
    tx.input[0].witness = witness;
    tx
}

fn encoded<T: bitcoin::consensus::Encodable>(prefix: &str, value: &T) -> String {
    format!("{prefix}{}", STANDARD.encode(serialize(value)))
}

fn key() -> SecretKey {
    SecretKey::from_slice(&[3; 32]).unwrap()
}

fn taproot() -> ScriptBuf {
    let secp = Secp256k1::new();
    ScriptBuf::new_p2tr(&secp, key().x_only_public_key(&secp).0, None)
}

fn p2wpkh() -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&CompressedPublicKey(key().public_key(&Secp256k1::new())).wpubkey_hash())
}

/// The changed transaction with a correct Taproot signature of each input, made without the code under test.
fn signed_after(sighash_type: TapSighashType, change: impl Fn(&mut Transaction)) -> Transaction {
    let secp = Secp256k1::new();
    let mut tx = to_sign(&taproot(), MESSAGE);
    change(&mut tx);
    let unsigned = tx.clone();
    let spent = vec![TxOut { value: Amount::ZERO, script_pubkey: taproot() }; tx.input.len()];
    let mut cache = SighashCache::new(&unsigned);
    let pair = key().keypair(&secp).tap_tweak(&secp, None).to_keypair();
    for (index, input) in tx.input.iter_mut().enumerate() {
        let digest = cache.taproot_key_spend_signature_hash(index, &Prevouts::All(&spent), sighash_type).unwrap();
        let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest.to_byte_array()), &pair);
        input.witness = Witness::p2tr_key_spend(&Signature { signature, sighash_type });
    }
    tx
}

#[test]
fn hashes_of_the_bip() {
    let [basic, _] = vectors();
    let hashes = basic["tx_hashes"].as_array().unwrap();
    for vector in hashes {
        let (message, script) = (text(vector, "message").as_bytes(), script_of(text(vector, "address")));
        let digest = tagged("BIP0322-signed-message", &[message]).to_lower_hex_string();
        assert_eq!(digest, text(vector, "message_hash"));
        assert_eq!(to_spend(&script, message).compute_txid().to_string(), text(vector, "to_spend_tx_hash"));
        assert_eq!(to_sign(&script, message).compute_txid().to_string(), text(vector, "to_sign_tx_hash"));
    }
    assert_eq!(hashes.len(), 3);
}

#[test]
fn signatures_of_the_bip() {
    let mut accepted = std::collections::BTreeMap::new();
    let mut refusals = 0;
    for file in vectors() {
        for format in ["simple", "full", "proof_of_funds"] {
            for vector in file[format].as_array().into_iter().flatten() {
                let (kind, message) = (text(vector, "type"), text(vector, "message").as_bytes());
                let script = script_of(text(vector, "address"));
                for signature in vector["bip322_signatures"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()) {
                    let answer = verify(&script, message, signature);
                    if format == "proof_of_funds" {
                        assert_eq!(answer, Err(Bip322Error::ProofOfFunds));
                    }
                    // the BIP has no full signature with the lock time 0 and the sequence 0
                    let form = format == "simple" && signature.starts_with("smp") && matches!(kind, "p2tr" | "p2wpkh");
                    assert_eq!(answer.is_ok(), form, "{format} {kind}: {answer:?}");
                    if form {
                        assert!(core_accepts(&script, &transaction(&script, message, signature)));
                        *accepted.entry(kind.to_owned()).or_insert(0) += 1;
                    } else {
                        refusals += 1;
                    }
                }
            }
        }
        for vector in file["error"].as_array().unwrap() {
            let (message, script) = (text(vector, "message").as_bytes(), script_of(text(vector, "address")));
            assert!(verify(&script, message, text(vector, "signature")).is_err(), "{vector}");
            refusals += 1;
        }
    }
    assert_eq!((accepted["p2tr"], accepted["p2wpkh"], refusals), (1, 5, 53));
}

#[test]
fn a_proof_of_funds_is_refused() {
    let script = taproot();
    let one = signed_after(TapSighashType::Default, |_| ());
    // one more output of the same script
    let add = |tx: &mut Transaction| {
        let mut input = tx.input[0].clone();
        input.previous_output.vout = 1;
        tx.input.push(input);
    };
    let two = signed_after(TapSighashType::Default, add);
    assert!(core_accepts(&script, &two));
    // the BIP writes it as a PSBT
    let mut unsigned = to_sign(&script, MESSAGE);
    add(&mut unsigned);
    let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
    for (input, signed) in psbt.inputs.iter_mut().zip(&two.input) {
        input.final_script_witness = Some(signed.witness.clone());
    }
    let funds = format!("pof{}", STANDARD.encode(psbt.serialize()));
    let answers = [encoded("ful", &one), encoded("ful", &two), funds].map(|text| verify(&script, MESSAGE, &text));
    let (other, funds) = (Bip322Error::OtherTransaction, Bip322Error::ProofOfFunds);
    let fact = format!("a signature with {} inputs, as ful: {other}; as pof: {funds}", two.input.len());
    equal("REQ-45", "proof-of-funds-refused", answers, [Ok(()), Err(other), Err(funds)], fact);
}

#[test]
fn signatures_in_both_formats_for_both_scripts() {
    let mut full = 0;
    for (case, script) in [("simple-taproot-ok", taproot()), ("simple-p2wpkh-ok", p2wpkh())] {
        let simple = sign_simple(&script, MESSAGE, &key()).unwrap();
        let core = core_accepts(&script, &transaction(&script, MESSAGE, &simple));
        let fact =
            format!("{} characters for the script {script:x}, also valid in Bitcoin Core's interpreter", simple.len());
        equal("REQ-45", case, (verify(&script, MESSAGE, &simple), core), (Ok(()), true), fact);
        assert_eq!(verify(&script, b"other", &simple), Err(Bip322Error::Signature));

        let text = sign_full(&script, MESSAGE, &key()).unwrap();
        assert_eq!(verify(&script, MESSAGE, &text), Ok(()));
        assert_eq!(verify(&script, b"other", &text), Err(Bip322Error::OtherTransaction));
        full += usize::from(core_accepts(&script, &transaction(&script, MESSAGE, &text)));
    }
    // version 2 and the hash type 0x01 are allowed
    let second = signed_after(TapSighashType::Default, |tx| tx.version = Version(2));
    assert_eq!(verify(&taproot(), MESSAGE, &encoded("ful", &second)), Ok(()));
    full += usize::from(core_accepts(&taproot(), &second));
    equal("REQ-45", "full-ok", full, 3, format!("{full} full signatures: Taproot, P2WPKH and Taproot with version 2"));

    let all = signed_after(TapSighashType::All, |_| ());
    assert_eq!(verify(&taproot(), MESSAGE, &encoded("smp", &all.input[0].witness)), Ok(()));
    assert!(core_accepts(&taproot(), &all));
}

#[test]
fn every_other_form_is_refused() {
    let script = taproot();
    let check = |signature: &str| verify(&script, MESSAGE, signature);
    let good = sign_simple(&script, MESSAGE, &key()).unwrap();
    let unchanged = signed_after(TapSighashType::Default, |_| ());
    assert_eq!((check(&good), check(&encoded("ful", &unchanged))), (Ok(()), Ok(())));

    // each changed transaction carries a correct signature
    let changed = |change: fn(&mut Transaction)| {
        let tx = signed_after(TapSighashType::Default, change);
        assert!(core_accepts(&script, &tx));
        check(&encoded("ful", &tx))
    };
    let late = changed(|tx| tx.lock_time = LockTime::from_consensus(1));
    refused("REQ-45", "lock-time-refused", late, "lock time of the signed transaction is not 0");
    let relative = changed(|tx| tx.input[0].sequence = Sequence(1));
    refused("REQ-45", "sequence-refused", relative, "sequence of the signed transaction is not 0");
    assert_eq!(changed(|tx| tx.version = Version(1)), Err(Bip322Error::Version));
    assert_eq!(changed(|tx| tx.output.push(tx.output[0].clone())), Err(Bip322Error::OtherTransaction));
    assert_eq!(changed(|tx| tx.output[0].value = Amount::from_sat(1)), Err(Bip322Error::OtherTransaction));
    assert_eq!(changed(|tx| tx.input[0].previous_output.vout = 1), Err(Bip322Error::OtherTransaction));

    refused("REQ-45", "missing-prefix-refused", check(&good[3..]), "does not start with smp or ful");
    assert_eq!(check(&good.replacen("smp", "SMP", 1)), Err(Bip322Error::Prefix));
    assert_eq!(check(&good.replacen("smp", "ful", 1)), Err(Bip322Error::Encoding));
    assert_eq!(check(""), Err(Bip322Error::Prefix));

    let signature = unchanged.input[0].witness[0].to_vec();
    let with = |byte: u8| [&signature[..], &[byte]].concat();
    let zero = Witness::from_slice(&[with(0)]);
    assert!(!core_accepts(&script, &with_witness(unchanged.clone(), zero.clone())));
    refused("REQ-45", "hash-type-00-refused", check(&encoded("smp", &zero)), "the hash type of the signature");
    for byte in [0x02, 0x03, 0x81, 0x82, 0x83] {
        let tx = signed_after(TapSighashType::from_consensus_u8(byte).unwrap(), |_| ());
        assert!(core_accepts(&script, &tx));
        assert_eq!(check(&encoded("ful", &tx)), Err(Bip322Error::HashType), "{byte:#x}");
    }
    let annex = Witness::from_slice(&[&signature[..], &[0x50]]);
    assert_eq!(check(&encoded("smp", &annex)), Err(Bip322Error::Witness));

    for (prefix, raw) in [("smp", serialize(&unchanged.input[0].witness)), ("ful", serialize(&unchanged))] {
        let longer = format!("{prefix}{}", STANDARD.encode([&raw[..], &[0]].concat()));
        refused("REQ-45", "trailing-bytes-refused", check(&longer), "not exactly one witness (smp) or one transaction");
    }
    for text in [format!("{good}="), format!("{good}\n"), format!("{good} "), good[..good.len() - 1].into()] {
        assert_eq!(check(&text), Err(Bip322Error::Base64));
    }
    assert_eq!(check(&format!("smp{}", "A".repeat(512))), Err(Bip322Error::TooLong));
    // a count of 4,000,000 witness items, and a count of 2^32 - 1
    for raw in [[0xfe, 0x00, 0x09, 0x3d, 0x00], [0xfe, 0xff, 0xff, 0xff, 0xff]] {
        assert_eq!(check(&format!("smp{}", STANDARD.encode(raw))), Err(Bip322Error::Encoding));
    }
}

#[test]
fn other_scripts_and_other_forms_of_p2wpkh_are_refused() {
    let secp = Secp256k1::new();
    let public = key().public_key(&secp);
    let good = sign_simple(&p2wpkh(), MESSAGE, &key()).unwrap();
    let others = [
        ("P2PKH", ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(public).pubkey_hash())),
        ("P2SH", ScriptBuf::new_p2sh(&p2wpkh().script_hash())),
        ("P2WSH", ScriptBuf::new_p2wsh(&p2wpkh().wscript_hash())),
        ("OP_TRUE", ScriptBuf::from_bytes(vec![0x51])),
        ("no script", ScriptBuf::new()),
    ];
    let answers: Vec<_> = others.iter().map(|(_, script)| verify(script, MESSAGE, &good)).collect();
    let fact = others.map(|(name, _)| name).join(", ") + &format!(": {}", Bip322Error::Script);
    equal("REQ-45", "other-script-refused", answers, vec![Err(Bip322Error::Script); 5], fact);
    // a signature by the key of another output
    let other_key = SecretKey::from_slice(&[4; 32]).unwrap();
    assert_eq!(sign_simple(&p2wpkh(), MESSAGE, &other_key), Err(Bip322Error::PublicKey));
    assert_eq!(sign_simple(&taproot(), MESSAGE, &other_key), Err(Bip322Error::Signature));

    let tx = transaction(&p2wpkh(), MESSAGE, &good);
    let item = tx.input[0].witness[0].to_vec();
    let check = |items: &[&[u8]]| verify(&p2wpkh(), MESSAGE, &encoded("smp", &Witness::from_slice(items)));
    let core = |key: &[u8]| core_accepts(&p2wpkh(), &with_witness(tx.clone(), Witness::from_slice(&[&item[..], key])));
    let uncompressed = public.serialize_uncompressed();
    let mut hybrid = uncompressed;
    hybrid[0] = 6 + uncompressed[64] % 2;
    let public = public.serialize();
    assert_eq!((check(&[&item, &public]), core(&public)), (Ok(()), true));
    for key in [uncompressed, hybrid] {
        assert_eq!((check(&[&item, &key]), core(&key)), (Err(Bip322Error::PublicKey), false));
    }
    assert_eq!(check(&[&item]), Err(Bip322Error::Witness));
    assert_eq!(check(&[&[], &public]), Err(Bip322Error::HashType));
    let der = &item[..item.len() - 1];
    assert_eq!(check(&[&[der, &[2]].concat(), &public]), Err(Bip322Error::HashType));
    let mut negated = ecdsa::Signature::from_der(der).unwrap().serialize_compact();
    let s = SecretKey::from_slice(&negated[32..]).unwrap().negate();
    negated[32..].copy_from_slice(&s.secret_bytes());
    let high = ecdsa::Signature::from_compact(&negated).unwrap().serialize_der();
    assert_eq!(check(&[&[&high[..], &[1]].concat(), &public]), Err(Bip322Error::Signature));
}

#[test]
fn a_wallet_signs_the_psbt() {
    let secp = Secp256k1::new();
    let script = taproot();
    let mut signed = psbt(&script, MESSAGE);
    let input = &signed.inputs[0];
    let spent = input.witness_utxo.clone().unwrap();
    let whole = input.non_witness_utxo.as_ref().unwrap();
    assert_eq!(whole.output, vec![spent.clone()]);
    assert_eq!(signed.unsigned_tx.input[0].previous_output.txid, whole.compute_txid());
    assert_eq!(from_psbt(&script, MESSAGE, &signed), Err(Bip322Error::Witness));

    let mut cache = SighashCache::new(&signed.unsigned_tx);
    let digest = cache.taproot_key_spend_signature_hash(0, &Prevouts::All(&[spent]), TapSighashType::Default).unwrap();
    let pair = key().keypair(&secp).tap_tweak(&secp, None).to_keypair();
    let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest.to_byte_array()), &pair);
    signed.inputs[0].final_script_witness = Some(Witness::from_slice(&[signature.serialize()]));
    assert_eq!(from_psbt(&script, MESSAGE, &signed), sign_simple(&script, MESSAGE, &key()));
    assert_eq!(from_psbt(&script, b"other", &signed), Err(Bip322Error::Signature));
    assert!(from_psbt(&p2wpkh(), MESSAGE, &signed).is_err());
}

#[test]
fn the_key_of_the_bip_gives_its_signature() {
    let [basic, _] = vectors();
    let vector = &basic["simple"][1];
    let key = PrivateKey::from_wif(vector["private_keys"][0].as_str().unwrap()).unwrap();
    let script = script_of(text(vector, "address"));
    let signature = sign_simple(&script, text(vector, "message").as_bytes(), &key.inner).unwrap();
    assert!(vector["bip322_signatures"].as_array().unwrap().contains(&signature.into()));
}
