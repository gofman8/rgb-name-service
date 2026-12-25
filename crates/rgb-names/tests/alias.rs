//! The alias of a free name and its keys, with the values of `spec/v1/aliases.json`.
use bitcoin::hex::DisplayHex;
use bitcoin::key::Keypair;
use bitcoin::{Network, XOnlyPublicKey};
use rgb_names::alias::{self, AliasError};
use rgb_names::keys::{KeyError, NameKeys};
use rgb_names_check::{equal, holds, refused};
use serde_json::Value;

fn golden() -> Value {
    serde_json::from_str(include_str!("../../../spec/v1/aliases.json")).unwrap()
}

/// The keys for the entries of a golden list, from the mnemonic alone.
fn keys_of_the_seed(
    golden: &Value,
    list: &str,
    derive: impl Fn(&NameKeys, u32) -> Result<Keypair, KeyError>,
) -> Vec<XOnlyPublicKey> {
    let restore = |entry: &Value| {
        let network = if entry["network"] == "mainnet" { Network::Bitcoin } else { Network::Regtest };
        let keys = NameKeys::from_mnemonic(golden["mnemonic"].as_str().unwrap(), network).unwrap();
        let index = u32::try_from(entry["index"].as_u64().unwrap()).unwrap();
        derive(&keys, index).unwrap().x_only_public_key().0
    };
    golden[list].as_array().unwrap().iter().map(restore).collect()
}

#[test]
fn the_alias_is_the_text_of_the_name_key() {
    let golden = golden();
    let entries = golden["aliases"].as_array().unwrap();
    let expected: Vec<&str> = entries.iter().map(|e| e["alias"].as_str().unwrap()).collect();
    for (entry, alias) in entries.iter().zip(&expected) {
        let key: XOnlyPublicKey = entry["key"].as_str().unwrap().parse().unwrap();
        equal("REQ-62", "golden-alias", alias::encode(&key).as_str(), alias, format!("{alias} of the key {key}"));
        assert_eq!(alias::decode(alias), Ok(key));
        assert!(alias.len() == 60 && alias.starts_with("k1") && *alias == alias.to_lowercase());
    }
    let restored = || keys_of_the_seed(&golden, "aliases", NameKeys::name).iter().map(alias::encode).collect();
    let (first, second): (Vec<String>, Vec<String>) = (restored(), restored());
    assert_eq!(first, second);
    let fact = format!("{} from the mnemonic alone, {} of {} aliases", first[0], first.len(), expected.len());
    equal("REQ-62", "restored-from-seed", first.iter().map(String::as_str).collect(), expected, fact);
}

#[test]
fn the_keys_of_commit_outputs() {
    let golden = golden();
    let entries = golden["commit_keys"].as_array().unwrap();
    let expected: Vec<XOnlyPublicKey> = entries.iter().map(|e| e["key"].as_str().unwrap().parse().unwrap()).collect();
    assert_eq!((keys_of_the_seed(&golden, "commit_keys", NameKeys::commit), expected.len()), (expected, 4));
}

#[test]
fn the_keys_of_one_seed_are_all_different() {
    let golden = golden();
    let mut keys = std::collections::BTreeSet::new();
    for network in [Network::Bitcoin, Network::Regtest] {
        let seed = NameKeys::from_mnemonic(golden["mnemonic"].as_str().unwrap(), network).unwrap();
        for index in [0, 1, (1 << 31) - 1] {
            keys.extend([seed.name(index), seed.record(index), seed.commit(index)].map(|k| k.unwrap().secret_bytes()));
        }
        assert!(seed.record(1 << 31).is_err());
    }
    assert_eq!(keys.len(), 18);
    let seed = |network| NameKeys::from_mnemonic(golden["mnemonic"].as_str().unwrap(), network).unwrap();
    assert_eq!(seed(Network::Signet).name(0).unwrap(), seed(Network::Regtest).name(0).unwrap());
}

#[test]
fn the_decoder_refuses_every_wrong_text() {
    let golden = golden();
    let good = golden["aliases"][0]["alias"].as_str().unwrap();
    assert!(alias::decode(good).is_ok());
    let wrong = |why: &str| golden["refused"][why].as_str().unwrap_or_else(|| panic!("{why}"));
    let decode = |text: &str| alias::decode(text).map_err(|e| format!("by the decoder of an alias: {e}: {text}"));
    // the older checksum is valid, and the key inside is the same
    assert!(bech32::decode(wrong("checksum of Bech32")).unwrap().1.as_hex().to_string() == golden["aliases"][0]["key"]);
    for (case, why, reason) in [
        ("bad-checksum-refused", "bad checksum", AliasError::Checksum),
        ("bech32-checksum-refused", "checksum of Bech32", AliasError::Checksum),
        ("other-prefix-refused", "other prefix", AliasError::Prefix),
        ("other-length-refused", "one byte less", AliasError::Length),
        ("other-length-refused", "one byte more", AliasError::Length),
        ("not-a-key-refused", "no BIP 340 key: 5 is no x coordinate", AliasError::Key),
        ("mixed-case-refused", "mixed case", AliasError::Case),
    ] {
        refused("REQ-127", case, decode(wrong(why)), &reason.to_string());
    }
    assert_eq!(alias::decode(wrong("padding bits that are not zero")), Err(AliasError::Canonical));
    assert_eq!(alias::decode(wrong("upper case")), Err(AliasError::Case));
    assert_eq!(golden["refused"].as_object().unwrap().len(), 9);

    // each other character of a DNS label at each place, and each swap of neighbours
    let (mut changes, mut swaps) = (0, 0);
    for place in 0..good.len() {
        for byte in b"abcdefghijklmnopqrstuvwxyz0123456789-" {
            let mut text = good.as_bytes().to_vec();
            text[place] = *byte;
            let text = String::from_utf8(text).unwrap();
            if text != good {
                changes += usize::from(alias::decode(&text).is_err());
            }
        }
        let mut text = good.as_bytes().to_vec();
        text.swap(place, (place + 1) % good.len());
        let text = String::from_utf8(text).unwrap();
        swaps += usize::from(text == good || alias::decode(&text).is_err());
    }
    let fact = format!("by the decoder of an alias: {changes} changes of one character, {swaps} swaps");
    holds("REQ-127", "bad-checksum-refused", (changes, swaps) == (60 * 36, 60), fact);
}
