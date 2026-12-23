//! What the regtest scenarios share. A scenario ends with a panic at the first wrong value.
pub mod proxy;
pub mod stack;
pub mod test_chain;
pub mod test_root;
pub mod test_wallet;

pub use proxy::{Proxy, Reply};
pub use stack::Stack;
pub use test_chain::TestChain;
pub use test_root::TestRoot;
pub use test_wallet::{Coin, TestWallet};
