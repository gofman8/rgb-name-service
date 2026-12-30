//! The rule sets that this software implements and the free roots.
//! `cargo run -p rgb-names --example rule_set` writes the hashes of this file.
use rgbstd::ChainNet;

/// The rule set of a root for readable names: SHA-256 of `spec/registrar-v1/MANIFEST`.
pub const RULE_SET: [u8; 32] = hex32("24e43f276ac900e61f4fb5039573d8124f93f4f4364bcdf4c362a1fddf72b3ad");

/// The rule set of the free root and of all records: SHA-256 of `spec/free-v1/MANIFEST`.
pub const FREE_RULE_SET: [u8; 32] = hex32("a58d4afd3c8c3af70229205a757f75586a014734a838e9371013287566e5d492");

/// The timestamp of the genesis of every free root.
pub const FREE_ROOT_TIMESTAMP: i64 = 1_798_000_000;

/// The contract ID of the free root of each network.
pub const FREE_ROOT_IDS: [(ChainNet, [u8; 32]); 5] = [
    (ChainNet::BitcoinMainnet, hex32("8115e7a688919e3a4fc84e085ff9c0515f8511a1db96d0a8023314da425a8800")),
    (ChainNet::BitcoinTestnet3, hex32("9a8a94f069b710320ba4d6f6f30fc049595eb83682208c2e2b28cf7638c41f0b")),
    (ChainNet::BitcoinTestnet4, hex32("636f04133a61cacac13ad889807ea5c693ba450ea2250e738bbccaee0cd689ce")),
    (ChainNet::BitcoinSignet, hex32("2d562e34b764b466d870306936dcc729305af84f116bcb78b89bc8f1bf100ca8")),
    (ChainNet::BitcoinRegtest, hex32("70cbbc9e9cd80fc0ebd706c7718081972b94f8a1086b176a627a3752dad2be5d")),
];

/// The contract ID of the free root of a network, if the rule set has one for it.
pub fn free_root_id(network: ChainNet) -> Option<[u8; 32]> {
    FREE_ROOT_IDS.iter().find(|(n, _)| *n == network).map(|(_, id)| *id)
}

/// Reads 64 hex digits at compile time.
const fn hex32(text: &str) -> [u8; 32] {
    const fn digit(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not a hex digit in lower case"),
        }
    }
    let text = text.as_bytes();
    assert!(text.len() == 64);
    let mut out = [0; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = digit(text[2 * i]) << 4 | digit(text[2 * i + 1]);
        i += 1;
    }
    out
}
