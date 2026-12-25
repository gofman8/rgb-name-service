//! Registers, renews, buys and sells names on Bitcoin, holds their tokens with rgb-lib, and signs their records.
//!
//! [`Wallet::advance`] takes every open work one step further by the present state of the chain. Everything that a
//! later call needs is on the disk before a transaction is sent, so a start after a stop is the same call.
//! [`Wallet::restore`] makes a new wallet from the seed or a backup file, and the same call then finds its names.
pub mod assets;
mod backup;
pub mod decide;
pub mod error;
mod holding;
mod payments;
pub mod publisher;
mod purchase;
mod record;
mod registration;
mod renewal;
pub mod report;
mod restore;
pub mod rgb;
pub mod rules;
pub mod store;
pub mod transactions;
pub mod wallet;

pub use assets::{Asset, ReceiveRequest, SendRequest, SentAsset};
pub use error::WalletError;
pub use publisher::{FolderPublisher, HttpPublisher, Publisher, PublisherError, PublisherStatus, Roots};
pub use purchase::PurchaseRequest;
pub use record::{MAX_INVOICE_LIFE, MIN_INVOICE_LIFE, PublishRequest, RecordStatus};
pub use renewal::RenewalRequest;
pub use report::{Deed, End, Move, News, Pause, Report, Wait};
pub use restore::{Loss, RestoreOrder};
pub use rgb_names_verify::Proof;
pub use store::{CoreLogin, Settings, State, Store};
pub use wallet::{Money, NameStatus, Wallet};
