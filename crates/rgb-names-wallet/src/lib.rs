//! Buys and renews names at their registrar, passes them on, holds their tokens with rgb-lib, and signs their records.
//!
//! [`Wallet::advance`] takes every open work one step further by the present state of the chain. Everything that a
//! later call needs is on the disk before a transaction is sent, so a start after a stop is the same call.
//! [`Wallet::restore`] makes a new wallet from the seed or a backup file, and the same call then finds its names.
pub mod assets;
mod backup;
mod buy;
pub mod error;
mod exchange;
mod holding;
mod market;
mod names;
pub mod nameserver;
pub mod offer;
pub mod order;
mod paid_append;
pub mod payment_proof;
mod payments;
mod record;
pub mod report;
mod restore;
pub mod rgb;
pub mod service;
pub mod store;
mod trade;
pub mod transactions;
pub mod wallet;

pub use assets::{Asset, ReceiveRequest, SendRequest, SentAsset};
pub use buy::{Kind, OrderRequest, OrderStatus, Priced};
pub use error::WalletError;
pub use market::{AskRequest, BuyRequest, NamePayment, PaymentFile, SaleFault, SaleFile};
pub use names::NAMESERVERS;
pub use nameserver::{FolderNameserver, HttpNameserver, Nameserver, NameserverError, NameserverStatus, Roots};
pub use order::Way;
pub use record::{MAX_INVOICE_LIFE, MIN_INVOICE_LIFE, PublishRequest, RecordStatus};
pub use report::{Deed, End, Move, News, Pause, Report, Wait};
pub use restore::RestoreOrder;
pub use rgb_names_verify::Proof;
pub use store::{CoreLogin, Settings, State};
pub use trade::{PurchaseRequest, TokenInvoice};
pub use wallet::{Money, NameStatus, Own, Wallet};
