//! The rule set that this software implements and its free roots.
//! `cargo run -p rgb-names --example rule_set` writes the hashes of this file.
use rgbstd::ChainNet;

/// SHA-256 of `spec/v1/MANIFEST`.
pub const RULE_SET: [u8; 32] = hex32("0949bf37cefff68430ff700496b24882bae6d06b28733d369c928509cf99faac");

/// The timestamp of the genesis of every free root.
pub const FREE_ROOT_TIMESTAMP: i64 = 1_798_000_000;

/// The contract ID of the free root of each network.
pub const FREE_ROOT_IDS: [(ChainNet, [u8; 32]); 5] = [
    (ChainNet::BitcoinMainnet, hex32("a2d001d620f549750cefd2b1a87ffc97045074419519adf120cdd9a06d4ff5df")),
    (ChainNet::BitcoinTestnet3, hex32("45fa2ab327d83dab5b0acbcd7b1dd6ced45dcdcc35509ba0a8b7e726df53af9f")),
    (ChainNet::BitcoinTestnet4, hex32("0613a1f0e701c27a731fd036a1ae02e29312f559ddea46d03b97385126e43f15")),
    (ChainNet::BitcoinSignet, hex32("ae92a00fc273b1d91a23ef249b1bae336a6ba77b3298025b9cc0269178fbc5a3")),
    (ChainNet::BitcoinRegtest, hex32("5f949bac75579964d7fd3375e053ca0ae88ec4a0dc9cc0fd49d4cd75af172512")),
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
