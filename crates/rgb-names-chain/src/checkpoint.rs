//! The block header of a network that a header chain can start at.
use bitcoin::Network;
use bitcoin::block::Header;

use crate::headers::MEDIAN_SPAN;

/// The number of blocks before a checkpoint whose times count behind it.
pub const TIMES: usize = MEDIAN_SPAN as usize - 1;

/// A header that the program knows. It is the first one of a difficulty period and older than every root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub header: Header,
    /// The times of the blocks before it, the next one first. The median time of the first headers behind it needs them.
    pub times: [u32; TIMES],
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
