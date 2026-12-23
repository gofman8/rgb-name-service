//! The files of the rule set, the manifest and the constants of the software belong together.
use std::fs;
use std::path::PathBuf;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use rgb_names::root::{Header, Kind, NETWORKS, free_root_file, layout};
use rgb_names::spec::{FREE_ROOT_IDS, RULE_SET, free_root_id};

fn spec(file: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/v1").join(file);
    fs::read(path).unwrap_or_else(|e| panic!("{file}: {e}"))
}

#[test]
fn the_manifest_has_the_hash_of_each_file_and_the_rule_set_is_its_hash() {
    let files = ["RULES.md", "addresses.json", "commits.json", "aliases.json", "tokens.json", "records.json"];
    let lines = files.map(|f| format!("{}  {f}\n", sha256::Hash::hash(&spec(f)).to_byte_array().as_hex()));
    let manifest = spec("MANIFEST");
    assert_eq!(String::from_utf8_lossy(&manifest), lines.concat(), "run: cargo run -p rgb-names --example rule_set");
    assert_eq!(sha256::Hash::hash(&manifest).to_byte_array(), RULE_SET);
}

#[test]
fn each_network_has_the_free_root_of_the_rule_set() {
    assert_eq!(FREE_ROOT_IDS.map(|(network, _)| network), NETWORKS.map(|(network, _)| network));
    for (network, id) in FREE_ROOT_IDS {
        let header = Header::read(&free_root_file(&RULE_SET, network).unwrap()).unwrap();
        assert_eq!(header, Header { kind: Kind::Free, contract_id: id, network });
        assert_eq!(free_root_id(network), Some(id));
    }
    assert_eq!(free_root_id(rgb_names::root::ChainNet::LiquidMainnet), None);
}

#[test]
fn the_rules_name_the_schemas() {
    let rules = String::from_utf8(spec("RULES.md")).unwrap();
    for id in [layout::PAID.schema_id(), layout::FREE.schema_id(), schemata::UDA_SCHEMA_ID] {
        let id = id.to_byte_array().to_lower_hex_string();
        assert!(rules.contains(&id), "RULES.md does not have the schema ID {id}");
    }
}
