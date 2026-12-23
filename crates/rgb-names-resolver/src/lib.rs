//! Finds the payment URI of a name in the DNS and checks the DNSSEC proof from a root key down to the record.
pub mod light;
pub mod proof;
pub mod tcp;

pub use light::{Answer, ResolveError, Resolver};
pub use proof::{Anchor, ProofError};
