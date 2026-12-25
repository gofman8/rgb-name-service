//! The block header of a network that a header chain can start at.
use bitcoin::Network;
use bitcoin::block::Header;

/// A header that the program knows. It is the first one of a difficulty period and older than every root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub header: Header,
}

/// The program holds no header of mainnet: its chain starts at the first block.
const MAINNET: Option<Checkpoint> = None;

impl Checkpoint {
    /// None for a network whose header chain starts at the first block.
    pub fn of(network: Network) -> Option<Self> {
        match network {
            Network::Bitcoin => MAINNET,
            _ => None,
        }
    }
}
