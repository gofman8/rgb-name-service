//! What the regtest scenarios share. A scenario ends with a panic at the first wrong value.
pub mod dns_proxy;
pub mod http_server;
pub mod program;
pub mod proxy;
pub mod stack;
pub mod tap;
pub mod test_chain;
pub mod test_dns;
pub mod test_names;
pub mod test_publisher;
pub mod test_rgb;
pub mod test_root;
pub mod test_user;
pub mod test_wallet;

pub use dns_proxy::{DnsProxy, DnsReply};
pub use http_server::HttpServer;
pub use proxy::{Proxy, Reply};
pub use stack::Stack;
pub use tap::Tap;
pub use test_chain::TestChain;
pub use test_dns::TestDns;
pub use test_names::{FreeName, TestNames};
pub use test_publisher::TestPublisher;
pub use test_root::TestRoot;
pub use test_user::TestUser;
pub use test_wallet::{Coin, TestWallet};
