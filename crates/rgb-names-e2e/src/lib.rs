//! What the regtest scenarios share. A scenario ends with a panic at the first wrong value.
pub mod dns_proxy;
pub mod program;
pub mod proxy;
pub mod stack;
pub mod test_chain;
pub mod test_dns;
pub mod test_rgb;
pub mod test_root;
pub mod test_wallet;

pub use dns_proxy::{DnsProxy, DnsReply};
pub use proxy::{Proxy, Reply};
pub use stack::Stack;
pub use test_chain::TestChain;
pub use test_dns::TestDns;
pub use test_root::TestRoot;
pub use test_wallet::{Coin, TestWallet};
