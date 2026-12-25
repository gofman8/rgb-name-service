//! The one place for what a sale changes outside of the memory: the files of the offers, the wallet, and the network. A
//! test can stop the program behind each of these calls.
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use bitcoin::{OutPoint, ScriptBuf, Transaction};
use rgb_lib::Error as RgbError;
use rgb_names::audit_log::Id;
use rgb_names::clock::now;
use rgb_names_chain::{Core, SourceError};
use rgb_names_wallet::WalletError;
use rgb_names_wallet::rgb::Rgb;
use rgb_names_wallet::rgb::sale::PaymentOrder;
use rgb_names_wallet::transactions::Coin;

use crate::node;
use crate::offers::{Deal, Entry, OffersError, Shelf};

/// The newest backup of the wallet in the folder with the copy, and the file that becomes it.
pub(crate) const BACKUP: &str = "wallet.backup";
const NEW_BACKUP: &str = "wallet.backup.new";

/// Why the seller cannot go on now.
#[derive(Debug, thiserror::Error)]
pub enum SellerError {
    #[error(transparent)]
    Offers(#[from] OffersError),
    #[error("the node: {0}")]
    Node(#[from] SourceError),
    #[error("the Electrum server: {0}")]
    Electrum(SourceError),
    #[error("the wallet: {0}")]
    Wallet(#[from] WalletError),
    #[error("the copy of the wallet: {0}")]
    Copy(std::io::Error),
    #[error("{0}")]
    Other(String),
    /// Only a new block or a new question can change it.
    #[error("{0}")]
    NextBlock(String),
    #[error("a test stopped the program behind: {0}")]
    Stopped(&'static str),
}

impl From<RgbError> for SellerError {
    fn from(e: RgbError) -> Self {
        WalletError::from(e).into()
    }
}

/// Says behind each call if the program stops there. The real program never does.
pub type Stop = Box<dyn FnMut(&'static str) -> bool + Send>;

/// Where the backups of the wallet go, and their password.
pub struct Copy {
    pub folder: PathBuf,
    pub password: String,
}

pub struct Desk {
    pub(crate) rgb: Rgb,
    pub(crate) node: Core,
    pub(crate) shelf: Shelf,
    copy: Option<Copy>,
    stop: Stop,
    is_stopped: bool,
}

impl Desk {
    pub fn new(rgb: Rgb, node: Core, shelf: Shelf, copy: Option<Copy>, stop: Stop) -> Self {
        Desk { rgb, node, shelf, copy, stop, is_stopped: false }
    }

    /// A test stopped the program.
    pub fn is_stopped(&self) -> bool {
        self.is_stopped
    }

    /// Runs a call. Nothing runs any more behind a stop.
    fn call<T, E: Into<SellerError>>(
        &mut self,
        name: &'static str,
        call: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, SellerError> {
        if self.is_stopped {
            return Err(SellerError::Stopped(name));
        }
        let done = call(self).map_err(Into::into)?;
        self.is_stopped = (self.stop)(name);
        if self.is_stopped { Err(SellerError::Stopped(name)) } else { Ok(done) }
    }

    pub fn write(&mut self, name: &'static str, entry: Entry) -> Result<Arc<Deal>, SellerError> {
        self.call(name, |desk| desk.shelf.write(entry))
    }

    pub fn write_transfer(&mut self, id: &Id, bytes: &[u8]) -> Result<(), SellerError> {
        self.call("the transfer file of a payment", |desk| desk.shelf.write_transfer(id, bytes))
    }

    pub fn write_refund(&mut self, id: &Id, bytes: &[u8]) -> Result<(), SellerError> {
        self.call("the transfer file of a refund", |desk| desk.shelf.write_refund(id, bytes))
    }

    pub fn address(&mut self) -> Result<String, SellerError> {
        self.call("a new address", |desk| desk.rgb.address())
    }

    /// An invoice for these units, and the number of its receive.
    pub fn invoice(&mut self, asset: &str, units: u64, confirmations: u8) -> Result<(String, i32), SellerError> {
        self.call("a new invoice", |desk| desk.rgb.sale_invoice(asset, units, confirmations, now()))
    }

    /// The wallet gets the transfer file of a payment. Only the receive says if it took it.
    pub fn take(&mut self, file: &[u8], receive: i32) -> Result<(), SellerError> {
        self.call("the wallet takes a payment", |desk| desk.rgb.take_transfer(file, receive).map(|_| ()))
    }

    /// Writes a backup of the wallet in the place of the last one.
    pub fn backup(&mut self) -> Result<(), SellerError> {
        self.call("a backup of the wallet", |desk| {
            let Some(copy) = &desk.copy else { return Ok(()) };
            let (new, path) = (copy.folder.join(NEW_BACKUP), copy.folder.join(BACKUP));
            if new.exists() {
                fs::remove_file(&new).map_err(SellerError::Copy)?;
            }
            desk.rgb.backup(&new, &copy.password)?;
            let file = fs::File::open(&new).and_then(|file| file.sync_all());
            file.and_then(|()| fs::rename(&new, &path)).map_err(SellerError::Copy)
        })
    }

    pub fn send(&mut self, tx: &Transaction) -> Result<(), SellerError> {
        self.call("a payment goes to the network", |desk| node::send(&desk.node, tx))
    }

    /// Takes each open transfer of the wallet one step further.
    pub fn follow(&mut self) -> Result<(), SellerError> {
        self.call("the wallet follows its transfers", |desk| desk.rgb.follow().map(|_| ()))
    }

    /// Makes free outputs for the refunds in an asset from these coins, until there are `count`. Gives the number of new
    /// ones.
    pub fn outputs(&mut self, from: &[OutPoint], count: u8, value: u32, fee_rate: u64) -> Result<u8, SellerError> {
        self.call("new outputs for refunds", |desk| desk.rgb.create_outputs(from, count, value, true, fee_rate))
    }

    pub fn begin_asset(&mut self, order: &PaymentOrder<'_>) -> Result<String, SellerError> {
        self.call("a refund in an asset begins", |desk| desk.rgb.begin_payment(order, now()))
    }

    pub fn end_asset(&mut self, signed: &str) -> Result<(), SellerError> {
        self.call("a refund in an asset goes to the network", |desk| desk.rgb.end_payment(signed))
    }

    /// Ends a send that nobody else has.
    pub fn drop_asset(&mut self, batch: i32) -> Result<bool, SellerError> {
        self.call("a refund in an asset is dropped", |desk| desk.rgb.end_unsent(batch))
    }

    /// Signs the transaction that sends these coins on. None: too little is left.
    pub fn begin_bitcoin(
        &mut self,
        coins: &[Coin],
        to: &ScriptBuf,
        fee_rate: u64,
    ) -> Result<Option<String>, SellerError> {
        self.call("a refund in bitcoin begins", |desk| desk.rgb.send_on(coins, to, fee_rate))
    }

    pub fn end_bitcoin(&mut self, tx: &Transaction) -> Result<(), SellerError> {
        self.call("a refund in bitcoin goes to the network", |desk| node::send(&desk.node, tx))
    }
}
