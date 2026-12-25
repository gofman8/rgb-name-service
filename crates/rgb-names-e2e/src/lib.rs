//! What the regtest scenarios share. A scenario ends with a panic at the first wrong value.
pub mod asset_wallet;
pub mod dns_proxy;
pub mod program;
pub mod proxy;
pub mod servers;
pub mod stack;
pub mod test_dns;

pub use asset_wallet::AssetWallet;
pub use dns_proxy::{DnsProxy, DnsReply};
pub use proxy::{Proxy, Reply};
pub use servers::Servers;
pub use stack::Stack;
pub use test_dns::TestDns;

use rgb_lib_released as _;
use rgb_names_wallet as _;
