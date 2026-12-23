//! Writes `spec/v1/MANIFEST` and the hashes of `src/spec.rs` from the files of the rule set.
use std::error::Error;
use std::fs;
use std::path::Path;

use bitcoin::hashes::{Hash, sha256};
use rgb_names::root::{Header, NETWORKS, free_root_file, layout};

const FILES: [&str; 6] = ["RULES.md", "addresses.json", "commits.json", "aliases.json", "tokens.json", "records.json"];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Puts the hash between the quotation marks that follow `place`.
fn put(text: &mut String, place: &str, hash: &str) -> Result<(), String> {
    let start = text.find(place).ok_or(format!("src/spec.rs has no text {place}"))? + place.len();
    text.replace_range(start..start + hash.len(), hash);
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let package = Path::new(env!("CARGO_MANIFEST_DIR"));
    let spec = package.join("../../spec/v1");
    let mut manifest = String::new();
    for file in FILES {
        manifest += &format!("{:x}  {file}\n", sha256::Hash::hash(&fs::read(spec.join(file))?));
    }
    fs::write(spec.join("MANIFEST"), &manifest)?;
    let rule_set = sha256::Hash::hash(manifest.as_bytes()).to_byte_array();

    let source = package.join("src/spec.rs");
    let mut text = fs::read_to_string(&source)?;
    let mut report = format!("rule set {}\n", hex(&rule_set));
    put(&mut text, "RULE_SET: [u8; 32] = hex32(\"", &hex(&rule_set))?;
    for (network, name) in NETWORKS {
        let id = Header::read(&free_root_file(&rule_set, network)?)?.contract_id;
        put(&mut text, &format!("(ChainNet::{network:?}, hex32(\""), &hex(&id))?;
        report += &format!("free root on {name} {}\n", hex(&id));
    }
    fs::write(source, text)?;
    report += &format!("schema of a paid root {}\n", hex(&layout::PAID.schema_id().to_byte_array()));
    report += &format!("schema of a free root {}", hex(&layout::FREE.schema_id().to_byte_array()));
    println!("{report}");
    Ok(())
}
