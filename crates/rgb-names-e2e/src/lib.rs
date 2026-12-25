//! What the regtest scenarios share. A scenario ends with a panic at the first wrong value.
pub mod asset_wallet;
pub mod dns_proxy;
pub mod name_zone;
pub mod program;
pub mod proxy;
pub mod publisher_program;
pub mod readers;
pub mod servers;
pub mod stack;
pub mod test_buyer;
pub mod test_dns;
pub mod test_names;
pub mod test_office;
pub mod test_operator;
pub mod test_payer;
pub mod test_service;
pub mod test_shop;

pub use asset_wallet::AssetWallet;
pub use dns_proxy::{DnsProxy, DnsReply};
pub use name_zone::NameZone;
pub use proxy::{Proxy, Reply};
pub use publisher_program::PublisherProgram;
pub use readers::Readers;
pub use servers::Servers;
pub use stack::Stack;
pub use test_buyer::TestBuyer;
pub use test_dns::TestDns;
pub use test_names::TestName;
pub use test_office::TestOffice;
pub use test_operator::TestOperator;
pub use test_payer::TestPayer;
pub use test_service::TestService;
pub use test_shop::TestShop;

use rgb_lib_released as _;
use rgb_names_wallet as _;
