//! The parts of the program of an operator.
//!
//! `writer` puts one append after the other into the log, and `signer` is the program that signs them. `offline` makes
//! and signs the link and the move. `sales` is the border to the part that sells names.
pub mod effect;
pub mod fees;
pub mod journal;
pub mod keys;
pub mod lines;
pub mod network;
pub mod new_log;
pub mod node;
pub mod numbers;
pub mod offline;
pub mod publishers;
pub mod record;
pub mod sales;
pub mod settings;
pub mod signer;
pub mod signer_http;
pub mod writer;
