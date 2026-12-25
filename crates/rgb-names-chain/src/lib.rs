//! Reads payments, headers and Merkle proofs from Bitcoin Core or an Electrum server.
mod answer;
pub mod chain;
pub mod checkpoint;
pub mod electrum;
pub mod headers;
pub mod name;
pub mod node;
pub mod proof;
pub mod source;

pub use electrum::Electrum;
pub use name::{Reading, Unknown, read_name};
pub use node::Core;
pub use source::{Limits, OutputState, Place, Source, SourceError, Tip, Unspent, at_one_tip};
