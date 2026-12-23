//! The name addresses, their keys and the commit values against the files of `spec/v1`.
use std::collections::HashSet;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::key::Keypair;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::{Address, Network, ScriptBuf, XOnlyPublicKey};
use rgb_names::address::{AddressError, NameAddresses, RootKey, TreeLeaf, Use};
use rgb_names::commit;
use rgb_names_check::{equal, holds};
use serde_json::Value;

const ADDRESSES: &str = include_str!("../../../spec/v1/addresses.json");
const COMMITS: &str = include_str!("../../../spec/v1/commits.json");

fn list(value: &Value) -> &[Value] {
    value.as_array().expect("a list")
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or_else(|| panic!("no text {field}"))
}

fn script(value: &Value, field: &str) -> ScriptBuf {
    ScriptBuf::from_hex(text(value, field)).expect("a script in hex")
}

fn contract_id(value: &Value) -> [u8; 32] {
    text(value, "contract_id").parse::<sha256::Hash>().expect("32 bytes in hex").to_byte_array()
}

fn root_key(root: &Value) -> RootKey {
    let small = |leaf: &Value, field: &str| u8::try_from(leaf[field].as_u64().expect("a number")).expect("a byte");
    let leaf = |l| TreeLeaf { depth: small(l, "depth"), version: small(l, "version"), script: script(l, "script") };
    let key = text(root, "root_key").parse().expect("a key");
    RootKey::new(key, list(&root["tree"]).iter().map(leaf).collect()).expect("a complete tree")
}

/// Calls `test` for each address of the file with the root, its key, the label, the address and the expected values.
fn for_each_address(mut test: impl FnMut(&Value, &RootKey, &str, Use, &Value)) {
    let roots: Value = serde_json::from_str(ADDRESSES).expect("JSON");
    for root in list(&roots) {
        let key = root_key(root);
        for name in list(&root["names"]) {
            test(root, &key, text(name, "label"), Use::Claim, &name["claim"]);
            test(root, &key, text(name, "label"), Use::Renewal, &name["renewal"]);
        }
    }
}

#[test]
fn addresses_equal_the_vectors() {
    let (mut count, mut wrong, mut lengths) = (0, vec![], HashSet::new());
    for_each_address(|root, key, label, address, expected| {
        let both = NameAddresses::new(key, &contract_id(root), label).expect("two addresses");
        let found = if address == Use::Claim { both.claim } else { both.renewal };
        let networks = [(Network::Bitcoin, "mainnet"), (Network::Signet, "signet"), (Network::Regtest, "regtest")];
        for (network, name) in networks {
            let text_of_script = Address::from_script(&found, network).expect("a Taproot address").to_string();
            if found != script(expected, "script") || text_of_script != text(expected, name) {
                wrong.push(format!("{label} {address:?} {name}: {text_of_script}"));
            }
            count += 1;
        }
        lengths.insert(label.len());
    });
    assert!(lengths.contains(&1) && lengths.contains(&63));
    let fact = format!("{count} addresses for labels of {} lengths, differences {wrong:?}", lengths.len());
    holds("REQ-09", "rust-vectors", count > 0 && wrong.is_empty(), fact);
}

#[test]
fn a_claim_and_a_renewal_have_different_addresses() {
    let (mut scripts, mut count) = (HashSet::new(), 0);
    for_each_address(|root, key, label, address, _| {
        let both = NameAddresses::new(key, &contract_id(root), label).expect("two addresses");
        scripts.insert(if address == Use::Claim { both.claim } else { both.renewal });
        count += 1;
    });
    let fact = format!("{} different scripts for the claims and renewals of {} names", scripts.len(), count / 2);
    equal("REQ-09", "addresses-differ", scripts.len(), count, fact);
}

/// The secret keys of the root keys in the order of the file: a hash, 7, 11.
fn test_keypair(key: XOnlyPublicKey) -> Keypair {
    let small = |n| SecretKey::from_slice(&[&[0; 31][..], &[n]].concat()).expect("a secret key");
    let hashed = SecretKey::from_slice(sha256::Hash::hash(b"rns test root key").as_byte_array()).expect("a secret key");
    let secp = Secp256k1::new();
    let pairs = [hashed, small(7), small(11)].map(|secret| Keypair::from_secret_key(&secp, &secret));
    *pairs.iter().find(|pair| pair.x_only_public_key().0 == key).expect("the secret key of a root key")
}

#[test]
fn the_root_authority_spends_each_address() {
    let secp = Secp256k1::new();
    let message = Message::from_digest([3; 32]);
    let (mut parities, mut leaves) = (HashSet::new(), 0);
    for_each_address(|root, key, label, address, expected| {
        let (id, root_pair) = (contract_id(root), test_keypair(key.key()));
        parities.insert(root_pair.x_only_public_key().1);
        let output = XOnlyPublicKey::from_slice(&script(expected, "script").as_bytes()[2..]).expect("an output key");

        let pair = key.keypair(&root_pair, &id, label, address).expect("a key pair");
        let signature = secp.sign_schnorr_no_aux_rand(&message, &pair);
        secp.verify_schnorr(&signature, &message, &output).expect("a signature of the output key");

        for leaf in key.tree() {
            let control = key.control_block(leaf, &id, label, address).expect("a control block");
            assert_eq!(control.internal_key.to_string(), text(expected, "internal_key"));
            assert_eq!(control.leaf_version.to_consensus(), leaf.version);
            assert!(control.verify_taproot_commitment(&secp, output, &leaf.script));
            leaves += 1;
        }
    });
    assert!(parities.len() == 2 && leaves > 0);
}

#[test]
fn a_foreign_key_or_leaf_spends_nothing() {
    let roots: Value = serde_json::from_str(ADDRESSES).expect("JSON");
    let (first, last) = (root_key(&roots[0]), root_key(&roots[list(&roots).len() - 1]));
    let pair = test_keypair(last.key());
    assert!(last.keypair(&pair, &[1; 32], "alice", Use::Claim).is_ok());
    assert_eq!(first.keypair(&pair, &[1; 32], "alice", Use::Claim).err(), Some(AddressError::OtherKey));

    let leaf = &last.tree()[0];
    let other_version = TreeLeaf { version: 0xfc, ..leaf.clone() };
    let no_version = TreeLeaf { version: 0x50, ..leaf.clone() };
    assert!(last.control_block(leaf, &[1; 32], "alice", Use::Claim).is_ok());
    for (root, leaf) in [(&first, leaf), (&last, &other_version), (&last, &no_version)] {
        assert_eq!(root.control_block(leaf, &[1; 32], "alice", Use::Claim), Err(AddressError::NoLeaf));
    }
}

#[test]
fn commit_values_equal_the_vectors() {
    let vectors: Value = serde_json::from_str(COMMITS).expect("JSON");
    let mut kinds = HashSet::new();
    for vector in list(&vectors) {
        let owner = script(vector, "owner_script");
        let value = commit::value(&contract_id(vector), text(vector, "label"), &owner);
        let found = (sha256::Hash::from_byte_array(value).to_string(), commit::script(&value));
        assert_eq!(found, (text(vector, "value").into(), script(vector, "script")));
        kinds.insert((owner.is_p2tr(), owner.is_p2wpkh()));
    }
    assert_eq!(kinds, HashSet::from([(true, false), (false, true)]));
}
