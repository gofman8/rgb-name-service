//! Reads outputs, headers and Merkle proofs from Bitcoin Core or an Electrum server.
mod answer;
pub mod chain;
pub mod checkpoint;
pub mod electrum;
pub mod headers;
pub mod node;
pub mod proof;
pub mod source;

pub use chain::{Chain, ChainAt, at_newest_block, at_one_block};
pub use checkpoint::Checkpoint;
pub use electrum::Electrum;
pub use node::Core;
pub use proof::{BlockProof, block_proof};
pub use source::{Limits, OutputState, Source, SourceError, Tip, Unspent, at_one_tip};
