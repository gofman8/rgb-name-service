//! The parts of the program of a registrar.
//!
//! `writer` puts one append after the other into the log, and `signer` is the program that signs them. `offline` makes
//! and signs the link and the move. `sales` is the border to the part that sells names: `shop` knows the prices, `offers`
//! keeps the offers on the disk, `next` decides the next step of an offer, `seller` takes it, and `service` runs the
//! writer and the seller behind the HTTP interface of `service_http`.
pub mod desk;
pub mod effect;
pub mod exchange;
pub mod fees;
pub mod journal;
pub mod keys;
pub mod lines;
pub mod nameservers;
pub mod network;
pub mod new_log;
pub mod next;
pub mod node;
pub mod numbers;
pub mod offers;
pub mod offline;
pub mod paid_append;
pub mod record;
pub mod sales;
pub mod seller;
pub mod service;
pub mod service_http;
pub mod settings;
pub mod shop;
pub mod signer;
pub mod signer_http;
pub mod writer;
