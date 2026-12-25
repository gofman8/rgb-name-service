//! What a reader of a log asks the chain, all at one newest block.
use bitcoin::OutPoint;
use bitcoin::block::Header;

use crate::source::SourceError;

pub trait Chain {
    /// The height of the newest block.
    fn tip(&self) -> u32;
    /// The newest block does not count: it is too old or too new for the clock, or the source still loads blocks.
    fn old(&self) -> bool;
    /// The header of the active chain at this height.
    fn header(&self, height: u32) -> Result<Option<Header>, SourceError>;
    /// The output exists and nothing spends it. `waiting`: also transactions without a block make and spend outputs.
    fn unspent(&self, coin: OutPoint, waiting: bool) -> Result<bool, SourceError>;
}
