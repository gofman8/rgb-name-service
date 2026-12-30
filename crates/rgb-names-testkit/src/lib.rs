//! What the checks of several crates share: a made-up chain, a registrar on it with test keys, false forms of an
//! append, the export of a copy for a reader in another language, and servers that answer as a check wants. It ends the
//! check at the first surprise.
pub mod bitcoin_core;
pub mod chain;
pub mod dice;
pub mod dns;
pub mod export;
pub mod files;
pub mod forge;
pub mod free_name;
pub mod nameserver;
pub mod node;
pub mod payer;
pub mod random;
pub mod registrar;
pub mod server;
pub mod source;
pub mod stranger;
pub mod token;
pub mod uploads;
pub mod worked;

pub use chain::{Question, TestChain};
pub use dice::Dice;
pub use dns::TestZone;
pub use export::export;
pub use files::Files;
pub use forge::Forger;
pub use free_name::FreeName;
pub use nameserver::TestNameserver;
pub use payer::TestPayer;
pub use registrar::{Form, Next, OwnLog, Registrar, Takes, TestKeys};
pub use source::{Asked, TestSource};
pub use token::{Owner, SoldName, Token};

use std::fs;
use std::path::Path;

use amplify::ByteArray;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::{OutPoint, Txid, XOnlyPublicKey};
use rgb_names::audit_log::{FirstCoin, Id, Limits, Line, Rules, write_entry};
use rgb_names::token::token_genesis;
use rgb_names_verify::logs::Says;
use rgbstd::{ChainNet, ContractId, Operation};

pub const NETWORK: ChainNet = ChainNet::BitcoinRegtest;
/// The made-up rule-set hash of the vectors.
pub const RULE_SET: Id = [0x11; 32];
/// The secret key of the first offer key: this byte 32 times.
pub const OFFER_KEY: u8 = 7;

/// The public key of the secret key that repeats this byte.
pub fn public_key(byte: u8) -> XOnlyPublicKey {
    registrar::key_pair(byte).x_only_public_key().0
}

/// The rules field with the numbers of a regtest root and this confirmation depth.
pub fn regtest_rules(depth: u8) -> Rules {
    Rules {
        rule_set: RULE_SET,
        smallest_depth: depth,
        smallest_label: 1,
        largest_label: 63,
        term: Limits { first: 55, smallest: 11, largest: 110 },
        grace: Limits { first: 8, smallest: 4, largest: 26 },
        offer_key: public_key(OFFER_KEY),
    }
}

/// The rules field with the recommended numbers and this confirmation depth.
pub fn recommended_rules(depth: u8) -> Rules {
    Rules {
        term: Limits { first: 262_800, smallest: 52_560, largest: 525_600 },
        grace: Limits { first: 4_032, smallest: 2_016, largest: 12_960 },
        ..regtest_rules(depth)
    }
}

/// Copies the files of a folder and of the folders in it. The place of the copy can exist already.
pub fn copy_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("a folder");
    for entry in fs::read_dir(from).expect("a folder").map(|entry| entry.expect("a file")) {
        let (from, to) = (entry.path(), to.join(entry.file_name()));
        if from.is_dir() { copy_folder(&from, &to) } else { fs::copy(from, to).map(|_| ()).expect("a copy") }
    }
}

/// 32 bytes that follow from a number.
pub fn hash(n: u64) -> [u8; 32] {
    sha256::Hash::hash(&n.to_le_bytes()).to_byte_array()
}

/// The three values of the made-up token with this number. No log asks if the coin exists.
pub fn first_coin(n: u64) -> FirstCoin {
    let first_coin = OutPoint::new(Txid::from_byte_array(hash(n)), 1);
    FirstCoin { first_coin, time: 1_800_000_000, random_number: n }
}

/// The sale of a label to the token with this number.
pub fn sale(label: &str, token: u64, end: u32) -> Line {
    Line::Sale { label: label.into(), first: first_coin(token), end }
}

/// The renewal of a label with the token of this number.
pub fn renewal(root: ContractId, label: &str, token: u64, end: u32) -> Line {
    let genesis = token_genesis(&root.to_byte_array(), NETWORK, label, &first_coin(token)).expect("a good label");
    Line::Renewal { label: label.into(), token: genesis.contract_id().to_byte_array(), end }
}

/// The answer in one word, or the number of the token that has the name.
pub fn word(says: Says) -> String {
    if let Says::Held(held) = says { held.first.random_number.to_string() } else { says.to_string() }
}

/// The entry with these lines.
pub fn entry(lines: &[Line]) -> Vec<u8> {
    write_entry(lines).expect("lines of one kind")
}
