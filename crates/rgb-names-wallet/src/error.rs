//! Why the wallet refuses a call or cannot finish it.
use std::path::PathBuf;

use bitcoin::{OutPoint, Txid};
use rgb_names::audit_log::EntryError;
use rgb_names::audit_log::file::FileError;
use rgb_names::audit_log::writer::WriteError;
use rgb_names::bip322::Bip322Error;
use rgb_names::keys::KeyError;
use rgb_names::label::LabelError;
use rgb_names::select::Refused;
use rgb_names::text::TextError;
use rgb_names::token::TokenError;
use rgb_names::uri::{MAX_PUBLISHED_URI, UriError};
use rgb_names_chain::SourceError;
use rgb_names_resolver::http::plain;
use rgb_names_verify::Refusal;
use rgb_names_verify::logs::Says;

use crate::market::SaleFault;
use crate::names::NAMESERVERS;
use crate::nameserver::NameserverError;
use crate::transactions::BuildError;
use crate::wallet::MAX_ESTIMATE;

#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum WalletError {
    #[error("{}: {error}", path.display())]
    File { path: PathBuf, error: String },
    #[error("the state of the wallet cannot be written to {}: {error}", path.display())]
    Save { path: PathBuf, error: String },
    #[error("others can read the secret in {}: set the mode of the file to 0600", .0.display())]
    SecretMode(PathBuf),
    #[error("the first line of {} has no password", .0.display())]
    NoPassword(PathBuf),
    #[error("{} already holds a wallet or other files", .0.display())]
    NotEmpty(PathBuf),
    #[error("another program has the wallet open")]
    InUse,
    #[error("{} has no user:password", .0.display())]
    Login(PathBuf),
    #[error("the network is not supported")]
    Network,
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Label(#[from] LabelError),
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("{0}")]
    Source(#[from] SourceError),
    // the RGB proxy of a stranger can write a part of the text
    #[error("rgb-lib: {}", plain(&.0.to_string()))]
    Rgb(#[from] rgb_lib::Error),
    #[error("{0}")]
    Build(#[from] BuildError),
    #[error("the PSBT is damaged")]
    Psbt,
    #[error("the log has no log coin for a next line")]
    LogEnded,
    #[error("the line does not fit into the log: {0}")]
    Line(#[from] WriteError),
    #[error(transparent)]
    Entry(#[from] EntryError),
    #[error("the part of the log with the payment: {0}")]
    LogPart(#[from] FileError),
    #[error(
        "the payment spends too many coins for one line of the log, where it takes {size} bytes and may take {most}: \
         send the bitcoin of the wallet to its own address first, which joins the coins, or order the renewal with \
         --pay-first"
    )]
    ManyCoins { size: usize, most: usize },
    #[error("the contract file of the token {0} is damaged")]
    TokenFile(String),
    #[error("the transfer file of the payment is missing or cannot be written")]
    TransferFile,
    #[error("the fee rate must be from 1 to {0} sat/vB")]
    FeeRate(u64),
    #[error("the source has no fee estimate up to {MAX_ESTIMATE} sat/vB: set a fee rate")]
    NoFeeRate,
    #[error("no log of the root is there that the wallet can read: {0}")]
    Logs(String),
    #[error("the settings of the wallet have no nameserver with the address of an interface, so no log is there")]
    NoLogs,
    #[error("a payment for a name needs the log from {NAMESERVERS} nameservers, and {answers} gave it{silent}")]
    FewLogs { answers: usize, silent: String },
    #[error("the settings of the wallet have no registrar, whose program sells names")]
    NoRegistrar,
    #[error(
        "the address of a registrar starts with https://, or with http:// on this computer, and it has no slash at the \
         end: {0}"
    )]
    RegistrarAddress(String),
    /// Why the wallet makes no order now.
    #[error("{0}")]
    NotNow(String),
    #[error("this wallet does not hold the name: name its token, which is {0}")]
    OtherToken(String),
    #[error("an order needs at least one block")]
    NoTerm,
    #[error("the wallet has paid the order {0} for this name and goes on with it")]
    OrderRuns(u32),
    #[error("the wallet has no order for this name that is not paid yet")]
    NoOrder,
    #[error("the wallet has no payment for this name that the registrar accepted")]
    NotPaid,
    #[error("the Electrum server shows no block with the payment {0} yet")]
    NoBlock(Txid),
    #[error("the address is damaged or belongs to another network")]
    Address,
    #[error("the nodes refuse an output of this address below {0} sat")]
    Dust(u64),
    #[error(
        "the payment {0} of this amount to this address has no confirmation: repeat the call with a higher fee rate, \
         or take the payment back first"
    )]
    PaymentRuns(Txid),
    #[error(
        "the payment {txid} is perhaps on its way, so do not pay with another program: {why}. The wallet sends it \
         again when it advances its work"
    )]
    PaymentUnsure { txid: Txid, why: Box<WalletError> },
    #[error("the payment {txid} is in the chain, so nothing takes it back. Number of confirmations: {confirmations}")]
    PaymentConfirmed { txid: Txid, confirmations: u64 },
    #[error("the wallet has no open payment {0}")]
    NoPayment(Txid),
    #[error("the Electrum server is at height {server} and the source of the names at height {tip}: try again later")]
    ServerLate { server: u64, tip: u64 },
    #[error("{} exists already", .0.display())]
    Exists(PathBuf),
    #[error("the backup file belongs to another seed")]
    OtherSeed,
    #[error("the backup file belongs to another root")]
    OtherRoot,
    #[error("the backup file is older than a send of an asset: restore a newer file into a new folder")]
    OldBackup,
    #[error("the wallet was not restored, or its restore is complete")]
    NotRestored,
    #[error("each of these outputs can hold an asset that the wallet does not know: {}. Accept their loss first, or restore a newer backup file", list(.0))]
    Locked(Vec<OutPoint>),
    #[error("the token of the name {0} never leaves the wallet as an ordinary asset: only `name sell` sends it")]
    NameToken(String),
    #[error("the invoice does not name the asset: name it")]
    NoAsset,
    #[error("the invoice is for the asset {0}")]
    OtherAsset(String),
    #[error("the invoice has no amount: name it")]
    NoAmount,
    #[error("the invoice is for the amount {0}")]
    OtherAmount(u64),
    #[error("an asset that exists once has no amount")]
    Single,
    #[error("the invoice ends too early for a transfer")]
    InvoiceTime,
    #[error("the invoice names no RGB proxy")]
    NoEndpoint,
    /// The wallet has too few free units of an asset. `sent` means that every open transfer of it is in the mempool.
    #[error("only {free} units of this asset can be sent now{}", waiting_units(*waiting, *sent))]
    Units { free: u64, waiting: u64, sent: bool },
    /// The coin can pay for the transaction that takes a payment in units back.
    #[error(
        "a purchase in units also needs one bitcoin coin of at least {needed} sat that nothing else uses, and the \
         largest one has {largest} sat"
    )]
    BackCoin { needed: u64, largest: u64 },
    #[error("the settings of the wallet have no RGB proxy")]
    NoProxy,
    #[error("the wallet has no free coloured output: advance its work, which creates one, and repeat the call")]
    NoFreeOutput,
    #[error(
        "the free coloured outputs hold too little bitcoin for a transfer at this fee rate: advance the work of the \
         wallet, which creates one with {0} sat, and repeat the call"
    )]
    SmallOutputs(u64),
    #[error("the log says {0} for this name, so nobody can sell, buy or publish it now")]
    NotHeld(Says),
    #[error("this wallet does not hold the token of the name, which is {0}")]
    OtherHolder(String),
    #[error("this wallet already holds the name")]
    Known,
    #[error("the seed of this wallet has the token of the name: `name accept` imports it")]
    OwnToken,
    #[error("nobody accepts the proof of the token of the name: {0}")]
    BadToken(#[from] Refusal),
    #[error("the token of the name is on its way to another wallet")]
    SaleRuns,
    #[error(transparent)]
    Sale(#[from] SaleFault),
    #[error("the purchase of the name is not finished: advance the work of the wallet first")]
    PurchaseRuns,
    #[error(
        "the log gives the name to another token now, which is {0}. The invoice of this wallet is for the earlier one, so \
         do not pay it: ask for a new invoice"
    )]
    NewToken(String),
    #[error("the output with the token reaches the confirmation depth at height {at}")]
    Shallow { at: u64 },
    #[error("the alias belongs to none of the first {0} name keys of the seed")]
    OtherAlias(u32),
    #[error("the index of a name key must be below {0}")]
    AliasIndex(u32),
    #[error("the settings of the wallet have no nameserver")]
    NoNameserver,
    #[error("{address} is no nameserver: {why}")]
    NameserverAddress { address: String, why: String },
    #[error("the nameserver {address}: {why}")]
    Nameserver { address: String, why: NameserverError },
    #[error("the nameserver {0} serves another root, so it never keeps a record of this wallet")]
    NameserverRoot(String),
    #[error("the settings of the wallet have the nameserver {0} already")]
    KnownNameserver(String),
    #[error("the settings of the wallet do not have the nameserver {0}")]
    NotNameserver(String),
    #[error("a published invoice is valid for {least} to {most} seconds")]
    InvoiceLife { least: u64, most: u64 },
    #[error("the URI with the invoice has more than the {MAX_PUBLISHED_URI} bytes that a nameserver takes")]
    LongUri,
    #[error("the invoice does not fit into a record: {0}")]
    Uri(#[from] UriError),
    #[error("the wallet cannot write the signed text: {0}")]
    Text(#[from] TextError),
    #[error("rgb-lib gives no signature for the output with the token: {0}")]
    Signature(#[from] Bip322Error),
    #[error("the wallet does not have the record key of its delegation")]
    NoRecordKey,
    #[error("the wallet signed a delegation that does not verify: {0}")]
    BadDelegation(#[from] Refused),
}

fn waiting_units(waiting: u64, sent: bool) -> String {
    match (waiting, sent) {
        (0, _) => String::new(),
        (_, true) => {
            format!(
                ", and {waiting} more wait for the confirmation of a transfer: repeat the call after the next block"
            )
        }
        (_, false) => format!(
            ", and {waiting} more wait for a transfer that is not in the mempool yet: advance the work of the wallet, \
             and repeat the call one block after it"
        ),
    }
}

/// The outputs in one line.
pub(crate) fn list(outputs: &[OutPoint]) -> String {
    outputs.iter().map(OutPoint::to_string).collect::<Vec<_>>().join(", ")
}

impl WalletError {
    /// The state on the disk can differ from the state in the memory, so nothing may go on.
    pub(crate) fn stops_all(&self) -> bool {
        matches!(self, WalletError::Save { .. })
    }
}
