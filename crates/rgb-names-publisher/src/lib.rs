//! Checks the proofs of names, keeps them and serves their records in a DNS zone and over HTTP. Keeps, checks and gives
//! the public log of an operator.
//!
//! The database is the truth. The watch on the chain and every upload change it, and the zone follows from it.
mod chain;
pub mod clock;
pub mod config;
mod copy;
pub mod dns;
pub mod http;
mod log;
mod logs;
pub mod net;
mod plan;
mod publisher;
pub mod rate;
mod store;
#[cfg(test)]
mod test_parts;
mod texts;
mod watch;
mod zone;

pub use chain::open_source;
pub use publisher::{Accepted, Progress, Published, Publisher, Refused, StartError, Tasks};
pub use store::{Entry, StoreError};
pub use texts::{Fault, Outcome, Report};
