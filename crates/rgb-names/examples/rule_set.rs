//! Writes the file of the log schema, the manifests of both rule sets and the hashes of `src/spec.rs` from the files of `spec/`.
use std::error::Error;
use std::fs;
use std::path::Path;

use bitcoin::hashes::{Hash, sha256};
use rgb_names::audit_log::schema;
use rgb_names::root::{Header, NETWORKS, free_root_file, layout};

const FREE: [&str; 3] = ["RULES.md", "aliases.json", "records.json"];
const REGISTRAR: [&str; 6] =
    ["RULES.md", "AuditLog.rgba", "entries.json", "tokens.json", "worked-cases.json", "../free-v1/MANIFEST"];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Writes the manifest of a folder and gives its hash.
fn manifest(folder: &Path, files: &[&str]) -> Result<[u8; 32], Box<dyn Error>> {
    let mut text = String::new();
    for file in files {
        text += &format!("{:x}  {file}\n", sha256::Hash::hash(&fs::read(folder.join(file))?));
    }
    fs::write(folder.join("MANIFEST"), &text)?;
    Ok(sha256::Hash::hash(text.as_bytes()).to_byte_array())
}

/// Puts the hash between the quotation marks that follow `place`.
fn put(text: &mut String, place: &str, hash: &str) -> Result<(), String> {
    let start = text.find(place).ok_or(format!("src/spec.rs has no text {place}"))? + place.len();
    text.replace_range(start..start + hash.len(), hash);
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let package = Path::new(env!("CARGO_MANIFEST_DIR"));
    let spec = package.join("../../spec");
    fs::write(spec.join("registrar-v1/AuditLog.rgba"), schema::definition().to_string())?;
    // the manifest of the registrar names the free one
    let free_rule_set = manifest(&spec.join("free-v1"), &FREE)?;
    let rule_set = manifest(&spec.join("registrar-v1"), &REGISTRAR)?;

    let source = package.join("src/spec.rs");
    let mut text = fs::read_to_string(&source)?;
    let mut report = String::new();
    for (name, hash) in [("RULE_SET", rule_set), ("FREE_RULE_SET", free_rule_set)] {
        put(&mut text, &format!("const {name}: [u8; 32] = hex32(\""), &hex(&hash))?;
        report += &format!("{name} {}\n", hex(&hash));
    }
    for (network, name) in NETWORKS {
        let id = Header::read(&free_root_file(&free_rule_set, network)?)?.contract_id;
        put(&mut text, &format!("(ChainNet::{network:?}, hex32(\""), &hex(&id))?;
        report += &format!("free root on {name} {}\n", hex(&id));
    }
    fs::write(source, text)?;
    println!("{report}schema of a free root {}", hex(&layout::FREE.schema_id().to_byte_array()));
    Ok(())
}
