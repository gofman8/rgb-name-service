//! Checks the proofs of names, keeps them and serves their records in a DNS zone and over HTTP. Keeps, checks and gives
//! the public log of a registrar.
//!
//! The database is the truth. The blocks, the log and every upload change it, and the zone follows from it.
mod chain;
pub mod clock;
pub mod config;
mod copy;
pub mod dns;
pub mod http;
mod log;
mod logs;
mod names;
mod nameserver;
pub mod net;
mod plan;
pub mod rate;
mod store;
#[cfg(test)]
mod test_parts;
mod texts;
mod zone;

pub use chain::open_source;
pub use logs::NotTaken;
pub use nameserver::{Accepted, Nameserver, Progress, Published, Refused, StartError, Tasks};
pub use store::{Entry, StoreError};
pub use texts::{Fault, Outcome, Report};
