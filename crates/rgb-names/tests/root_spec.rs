//! The files of both rule sets, their manifests and the constants of the software belong together.
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use rgb_names::root::{ChainNet, Header, NETWORKS, free_root_file, layout};
use rgb_names::spec::{FREE_ROOT_IDS, FREE_RULE_SET, RULE_SET, free_root_id};
use rgb_names_check::equal;

/// The files that the last section of each `RULES.md` names, in its order.
const FREE: [&str; 3] = ["RULES.md", "aliases.json", "records.json"];
const REGISTRAR: [&str; 6] =
    ["RULES.md", "AuditLog.rgba", "entries.json", "tokens.json", "worked-cases.json", "../free-v1/MANIFEST"];
const WRITE: &str = "run: cargo run -p rgb-names --example rule_set";

/// The files of `spec/` in memory, by their path.
type Files = BTreeMap<String, Vec<u8>>;

fn folder(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec").join(name)
}

fn files() -> Files {
    let mut files = Files::new();
    for name in ["free-v1", "registrar-v1"] {
        for entry in fs::read_dir(folder(name)).unwrap() {
            let entry = entry.unwrap();
            files.insert(format!("{name}/{}", entry.file_name().to_str().unwrap()), fs::read(entry.path()).unwrap());
        }
    }
    files
}

/// The manifest that a folder has with these files.
fn manifest(files: &Files, folder: &str, names: &[&str]) -> Vec<u8> {
    let line = |name: &&str| {
        let path = name.strip_prefix("../").map_or(format!("{folder}/{name}"), str::to_owned);
        format!("{}  {name}\n", sha256::Hash::hash(&files[&path]).to_byte_array().as_hex())
    };
    names.iter().map(line).collect::<String>().into_bytes()
}

/// What the constants of the software would be.
#[derive(Clone, Debug, PartialEq)]
struct Constants {
    rule_set: [u8; 32],
    free_rule_set: [u8; 32],
    free_roots: [(ChainNet, [u8; 32]); 5],
}

/// Writes both manifests again in memory and computes the constants from them.
fn constants(mut files: Files) -> Constants {
    let mut hash = |folder: &str, names: &[&str]| {
        let manifest = manifest(&files, folder, names);
        let hash = sha256::Hash::hash(&manifest).to_byte_array();
        files.insert(format!("{folder}/MANIFEST"), manifest);
        hash
    };
    let free_rule_set = hash("free-v1", &FREE);
    let rule_set = hash("registrar-v1", &REGISTRAR);
    let id = |network| Header::read(&free_root_file(&free_rule_set, network).unwrap()).unwrap().contract_id;
    Constants { rule_set, free_rule_set, free_roots: NETWORKS.map(|(network, _)| (network, id(network))) }
}

#[test]
fn each_manifest_has_the_hash_of_each_file_and_the_constants_follow() {
    let files = files();
    for (folder, names) in [("free-v1", &FREE[..]), ("registrar-v1", &REGISTRAR[..])] {
        let stored = String::from_utf8_lossy(&files[&format!("{folder}/MANIFEST")]).into_owned();
        assert_eq!(stored.as_bytes(), manifest(&files, folder, names), "{WRITE}\n{stored}");
        // no file stands in the folder without a line in the manifest
        let mut expected: Vec<_> = names.iter().filter(|name| !name.starts_with("../")).copied().collect();
        expected.push("MANIFEST");
        expected.sort_unstable();
        let found: Vec<_> = files.keys().filter_map(|path| path.strip_prefix(&format!("{folder}/"))).collect();
        assert_eq!(found, expected);
    }
    let software = Constants { rule_set: RULE_SET, free_rule_set: FREE_RULE_SET, free_roots: FREE_ROOT_IDS };
    assert_eq!(software, constants(files), "{WRITE}");
}

#[test]
fn a_change_of_the_registrar_rules_leaves_the_free_roots() {
    let files = files();
    let good = constants(files.clone());
    assert_eq!((good.rule_set, good.free_rule_set, good.free_roots), (RULE_SET, FREE_RULE_SET, FREE_ROOT_IDS));
    // one more byte in the file: is there a new hash of the registrar, a new free hash, and how many new IDs
    let changed = |path: &str| {
        let mut files = files.clone();
        files.get_mut(path).unwrap().push(b'\n');
        let new = constants(files);
        let ids = new.free_roots.iter().zip(&good.free_roots).filter(|(new, old)| new != old).count();
        (new.rule_set != good.rule_set, new.free_rule_set != good.free_rule_set, ids)
    };
    let in_folder = |folder: &str| {
        let paths = files.keys().filter(|path| path.starts_with(folder) && !path.ends_with("MANIFEST"));
        paths.map(|path| changed(path)).collect::<Vec<_>>()
    };
    let (registrar, free) = (in_folder("registrar-v1/"), in_folder("free-v1/"));
    let ids = |changes: &[(bool, bool, usize)]| changes.iter().map(|(.., ids)| ids.to_string()).collect::<Vec<_>>();
    let fact = format!(
        "new IDs of 5 after a change of one file: registrar-v1 {}, free-v1 {}",
        ids(&registrar).join(" "),
        ids(&free).join(" ")
    );
    let expected = (vec![(true, false, 0); 5], vec![(true, true, 5); 3]);
    equal("REQ-55", "free-root-has-its-own-rules", (registrar, free), expected, fact);
}

#[test]
fn each_network_has_the_free_root_of_the_rule_set() {
    assert_eq!(FREE_ROOT_IDS.map(|(network, _)| network), NETWORKS.map(|(network, _)| network));
    for (network, id) in FREE_ROOT_IDS {
        let header = Header::read(&free_root_file(&FREE_RULE_SET, network).unwrap()).unwrap();
        assert_eq!(header, Header { contract_id: id, network });
        assert_eq!(free_root_id(network), Some(id));
    }
    assert_eq!(free_root_id(ChainNet::LiquidMainnet), None);
}

#[test]
fn the_rules_name_the_schemas() {
    let files = files();
    for (path, id) in
        [("free-v1/RULES.md", layout::FREE.schema_id()), ("registrar-v1/RULES.md", schemata::UDA_SCHEMA_ID)]
    {
        let rules = String::from_utf8(files[path].clone()).unwrap();
        let id = id.to_byte_array().to_lower_hex_string();
        assert!(rules.contains(&id), "{path} does not have the schema ID {id}");
    }
}

#[test]
fn the_library_of_the_free_root_has_one_type() {
    let libraries: Vec<_> = layout::FREE.libs.values().collect();
    let [library] = libraries[..] else { panic!("{} libraries", libraries.len()) };
    let types: Vec<_> = library.types.keys().map(|name| name.to_string()).collect();
    assert_eq!((library.name.to_string().as_str(), types), ("RGBNames", vec!["RuleSet".to_owned()]));
    assert!(library.dependencies.is_empty());
}
