//! The rule set that this software implements and its free roots.
//! `cargo run -p rgb-names --example rule_set` writes the hashes of this file.
use rgbstd::ChainNet;

/// SHA-256 of `spec/v1/MANIFEST`.
pub const RULE_SET: [u8; 32] = hex32("8620b77be980244793417b7819cad3e0769d26de5041f733e04573b922841ac0");

/// The timestamp of the genesis of every free root.
pub const FREE_ROOT_TIMESTAMP: i64 = 1_798_000_000;

/// The contract ID of the free root of each network.
pub const FREE_ROOT_IDS: [(ChainNet, [u8; 32]); 5] = [
    (ChainNet::BitcoinMainnet, hex32("49e7527fac94975c0d379b2dc0fa86173e15809d78ccca3194a9e1cedb36cf74")),
    (ChainNet::BitcoinTestnet3, hex32("0b7eb82b972d4204f05ec0dd4d3b7b19ef81b406e66de37226137beae8cdf10a")),
    (ChainNet::BitcoinTestnet4, hex32("f03861dc3ab7aef9da1476dbff1dbd68d80a801a7abc6d308429cbf90439a00b")),
    (ChainNet::BitcoinSignet, hex32("a8bd0ff590a0253f60c039e5e924e41bb105bf0faa6b445eaf21ae881cc2dcf7")),
    (ChainNet::BitcoinRegtest, hex32("c263fde0723368fa2ca33288080c443f5c797b22525cca61657cf9c2baf635eb")),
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
