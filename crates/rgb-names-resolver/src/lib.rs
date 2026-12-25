//! Finds the payment URI of a name in the DNS and checks the DNSSEC proof from a root key down to the record. The full
//! mode also checks the logs and the proof of the name against the root ID of the user.
pub mod full;
pub mod http;
pub mod light;
pub mod logs;
pub mod proof;
pub mod tcp;
#[cfg(test)]
mod test_server;

pub use full::{Checked, Domains, Entry, Faults, Full, FullAnswer, FullError};
pub use light::{Answer, ResolveError, Resolver};
pub use proof::{Anchor, ProofError};
