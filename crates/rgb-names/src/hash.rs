//! The hashes of the rule set.
use bitcoin::hashes::{Hash, HashEngine, sha256};

pub const TAG_CLAIM: &str = "rgb-names/1/claim";
pub const TAG_RENEWAL: &str = "rgb-names/1/renewal";
pub const TAG_COMMIT: &str = "rgb-names/1/commit";
pub const TAG_RECORD: &str = "rgb-names/1/record";
pub const TAG_DELEGATION: &str = "rgb-names/1/delegation";
pub const TAG_OFFER: &str = "rgb-names/1/offer";

/// `SHA256(SHA256(tag) || SHA256(tag) || message)` of BIP 340; the message is the parts one after another.
pub fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag = sha256::Hash::hash(tag.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// SHA-256 of the bytes of the label.
pub fn label_hash(label: &str) -> [u8; 32] {
    sha256::Hash::hash(label.as_bytes()).to_byte_array()
}
