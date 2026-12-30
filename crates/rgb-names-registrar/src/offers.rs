//! The offers on the disk: one file for each offer, which a person can read, and beside it the transfer files. Every
//! write goes to a new file that takes the place of the old one.
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, PoisonError, RwLock};

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{Address, Network, OutPoint, ScriptBuf, Transaction, Txid};
use rgb_names::audit_log::{FirstCoin, Id, Line};
use rgb_names::offer::{Currency, Offer, SignedOffer};
use rgb_names_verify::log_files::replace;
use rgb_names_wallet::rgb::check::SaleInvoice;
use rgb_names_wallet::transactions::Coin;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::shop::{Kind, Wish};

/// The folder with the files of the offers.
const OFFERS: &str = "offers";
const ENTRY: &str = "json";
/// The transfer file of a payment and of a refund.
const TRANSFER: &str = "transfer";
const REFUND: &str = "refund";

/// The question for an offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderForm {
    pub root: String,
    pub name: String,
    pub term: u32,
    pub currency: String,
    /// Where a refund goes, only for a payment that comes first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund: Option<String>,
    /// The values of the token, only for a sale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<FirstForm>,
    /// The token of the name, only for a renewal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The token and the payment move in one transaction.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exchange: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirstForm {
    pub txid: Txid,
    pub vout: u32,
    pub time: i64,
    pub random: String,
}

/// A contract ID with 64 hexadecimal digits in lower case.
pub fn read_id(text: &str) -> Option<Id> {
    match Currency::parse(text) {
        Ok(Currency::Asset(id)) => Some(id),
        _ => None,
    }
}

impl OrderForm {
    /// What the buyer wants, and the currency. None: a field has a wrong form.
    pub fn read(&self) -> Option<(Wish, Currency)> {
        let kind = match (self.exchange, &self.refund, &self.first, &self.token) {
            (false, Some(_), Some(first), None) => Kind::Sale(Some(first.read()?)),
            (false, Some(_), None, Some(token)) => Kind::Renewal(Some(read_id(token)?)),
            (true, None, None, None) => Kind::Exchange(None),
            _ => return None,
        };
        let wish = Wish { root: read_id(&self.root)?, label: self.name.clone(), term: self.term, kind };
        Some((wish, Currency::parse(&self.currency).ok()?))
    }
}

impl From<FirstCoin> for FirstForm {
    fn from(first: FirstCoin) -> Self {
        let OutPoint { txid, vout } = first.first_coin;
        FirstForm { txid, vout, time: first.time, random: first.random_number.to_string() }
    }
}

/// The token of an exchange, which stays on its first coin until somebody pays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenForm {
    pub first: FirstForm,
    /// The log had the name for this token before the offer, so the line renews it.
    pub in_stock: bool,
}

impl FirstForm {
    fn read(&self) -> Option<FirstCoin> {
        let random_number = u64::from_str(&self.random).ok().filter(|number| number.to_string() == self.random)?;
        Some(FirstCoin { first_coin: OutPoint::new(self.txid, self.vout), time: self.time, random_number })
    }
}

/// Everything that happened to one offer, as its file has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    /// The place among all offers.
    pub number: u64,
    pub order: OrderForm,
    /// The lines of the signed offer.
    pub offer: Vec<String>,
    /// Only for an exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<TokenForm>,
    /// The number of the receive in the wallet, only for an asset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment: Option<Payment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub append: Option<AppendForm>,
    /// Why the payment goes back, or why the exchange has ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goes_back: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund: Option<Refund>,
}

/// The only payment of an offer that the program looks at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Payment {
    pub txid: Txid,
    /// The transaction in hexadecimal digits.
    pub transaction: String,
    pub answer: Answer,
    /// The part of the log with this transaction as the append of the offer, in Base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub append: Option<String>,
    /// The wallet has the units of such an append.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_taken: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Answer {
    /// The payment is good, and the network does not have it yet.
    YesNotSent,
    Yes,
    No(String),
}

/// The newest version of the append.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendForm {
    pub txid: Txid,
    /// The part of the log with this append, in Base64.
    pub file: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Refund {
    pub txid: Txid,
    /// The signed PSBT.
    pub signed: String,
    pub is_sent: bool,
}

/// Why a file of an offer cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum OffersError {
    #[error("the file {0}: {1}")]
    File(PathBuf, io::Error),
    #[error("the file {0} has a wrong form")]
    Form(PathBuf),
}

/// An offer with the values that its file gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deal {
    /// The digest of the offer.
    pub id: Id,
    pub entry: Entry,
    pub signed: SignedOffer,
    pub line: Line,
    /// Where the payment goes.
    pub script: ScriptBuf,
}

/// The script of an address or of a witness invoice.
pub fn script_of(currency: &Currency, receiver: &str, network: Network) -> Option<ScriptBuf> {
    match currency {
        Currency::Bitcoin => {
            let address = receiver.parse::<Address<_>>().ok()?;
            Some(address.require_network(network).ok()?.script_pubkey())
        }
        Currency::Asset(_) => SaleInvoice::parse(receiver).ok()?.script,
    }
}

impl Deal {
    /// None: the entry does not fit together.
    fn new(entry: Entry, network: Network) -> Option<Self> {
        let signed = SignedOffer::parse(&entry.offer.join("\n")).ok()?;
        let offer = signed.offer();
        let label = offer.label.clone().into_bytes();
        let line = match entry.order.read()?.0.kind {
            Kind::Sale(first) => Line::Sale { label, first: first?, end: offer.end },
            Kind::Renewal(_) => Line::Renewal { label, token: offer.token, end: offer.end },
            Kind::Exchange(_) => match entry.token.as_ref()? {
                TokenForm { in_stock: true, .. } => Line::Renewal { label, token: offer.token, end: offer.end },
                token => Line::Sale { label, first: token.first.read()?, end: offer.end },
            },
        };
        if entry.token.is_some() != offer.is_exchange() {
            return None;
        }
        let script = script_of(&offer.currency, &offer.pay_to, network)?;
        Some(Deal { id: offer.digest(), line, script, signed, entry })
    }

    pub fn offer(&self) -> &Offer {
        self.signed.offer()
    }

    /// Where a refund goes. An exchange has none, because nobody pays before it.
    pub fn refund_to(&self) -> &str {
        self.offer().refund.as_deref().unwrap_or_default()
    }

    /// The coin that holds the token of an exchange.
    pub fn token_coin(&self) -> Option<OutPoint> {
        self.entry.token.as_ref().map(|token| OutPoint::new(token.first.txid, token.first.vout))
    }

    /// The transaction of the payment.
    pub fn payment(&self) -> Option<Transaction> {
        deserialize_hex(&self.entry.payment.as_ref()?.transaction).ok()
    }

    /// The append of the offer holds the payment.
    pub fn is_inside(&self) -> bool {
        self.entry.payment.as_ref().is_some_and(|payment| payment.append.is_some())
    }

    /// The outputs of the payment that go to the registrar.
    pub fn paid_coins(&self) -> Vec<Coin> {
        let Some(tx) = self.payment() else { return vec![] };
        let coins = (0..tx.output.len()).filter_map(|vout| Coin::of(&tx, vout.try_into().ok()?));
        coins.filter(|coin| coin.output.script_pubkey == self.script).collect()
    }

    /// The satoshis that a transaction pays to the script of the offer.
    pub fn satoshis(&self, tx: &Transaction) -> u64 {
        let own = tx.output.iter().filter(|output| output.script_pubkey == self.script);
        own.map(|output| output.value.to_sat()).fold(0, u64::saturating_add)
    }

    /// The contract ID of the asset that pays. None: bitcoin pays.
    pub fn asset(&self) -> Option<Id> {
        if let Currency::Asset(id) = self.offer().currency { Some(id) } else { None }
    }

    /// The answer to the question about the payment. `refund_file` is the transfer file of a refund in an asset. None:
    /// the payment has no answer yet.
    pub fn answer(&self, refund_file: Option<Vec<u8>>) -> Option<Value> {
        let mut answer = match &self.entry.payment.as_ref()?.answer {
            Answer::YesNotSent => return None,
            // the buyer needs the signature of the registrar
            Answer::Yes if self.offer().is_exchange() => {
                json!({ "yes": true, "transaction": self.entry.payment.as_ref()?.transaction })
            }
            Answer::Yes => json!({ "yes": true }),
            Answer::No(reason) => json!({ "no": reason }),
        };
        if let (Some(append), Some(_)) = (&self.entry.append, answer.get("yes")) {
            answer["append"] = json!({ "txid": append.txid, "file": append.file });
        }
        if let Some(refund) = self.entry.refund.as_ref().filter(|refund| refund.is_sent) {
            answer["refund"] = json!({ "txid": refund.txid });
            if let Some(file) = refund_file {
                answer["refund"]["consignment"] = BASE64_STANDARD.encode(file).into();
            }
        }
        Some(answer)
    }
}

/// The offers for every thread of the program.
#[derive(Clone, Debug)]
pub struct Shelf {
    folder: PathBuf,
    /// The same folder on another disk.
    copy: Option<PathBuf>,
    network: Network,
    deals: Arc<RwLock<HashMap<Id, Arc<Deal>>>>,
}

fn path(folder: &Path, id: &Id, end: &str) -> PathBuf {
    folder.join(format!("{}.{end}", id.as_hex()))
}

/// Writes each file into this folder that is not there with the same bytes.
fn copy_files(paths: &[PathBuf], to: &Path) -> Result<(), OffersError> {
    for path in paths {
        let Some(name) = path.file_name() else { continue };
        let (bytes, copy) = (fs::read(path).map_err(|e| OffersError::File(path.clone(), e))?, to.join(name));
        if fs::read(&copy).ok().as_ref() != Some(&bytes) {
            replace(&copy, &bytes).map_err(|e| OffersError::File(copy, e))?;
        }
    }
    Ok(())
}

fn files_in(folder: &Path) -> Result<Vec<PathBuf>, OffersError> {
    let paths = fs::read_dir(folder).and_then(|files| files.map(|file| Ok(file?.path())).collect());
    paths.map_err(|e| OffersError::File(folder.to_owned(), e))
}

/// Brings the offers of a lost folder back from its copy.
pub fn take_copy(copy: &Path, folder: &Path) -> Result<(), OffersError> {
    let (copy, folder) = (copy.join(OFFERS), folder.join(OFFERS));
    fs::create_dir_all(&folder).map_err(|e| OffersError::File(folder.clone(), e))?;
    copy_files(&files_in(&copy)?, &folder)
}

impl Shelf {
    /// Reads the offers in the folder of the registrar.
    pub fn open(folder: &Path, copy: Option<&Path>, network: Network) -> Result<Self, OffersError> {
        let (folder, copy) = (folder.join(OFFERS), copy.map(|copy| copy.join(OFFERS)));
        for folder in [Some(&folder), copy.as_ref()].into_iter().flatten() {
            fs::create_dir_all(folder).map_err(|e| OffersError::File(folder.clone(), e))?;
        }
        let paths = files_in(&folder)?;
        if let Some(copy) = &copy {
            copy_files(&paths, copy)?;
        }
        let mut deals = HashMap::new();
        for path in paths.into_iter().filter(|path| path.extension().is_some_and(|end| end == ENTRY)) {
            let bytes = fs::read(&path).map_err(|e| OffersError::File(path.clone(), e))?;
            let entry = serde_json::from_slice(&bytes).ok();
            let deal = entry
                .and_then(|entry| Deal::new(entry, network))
                .filter(|deal| path.file_stem().and_then(|name| name.to_str()) == Some(&deal.id.to_lower_hex_string()));
            let deal = deal.ok_or(OffersError::Form(path))?;
            deals.insert(deal.id, Arc::new(deal));
        }
        Ok(Shelf { folder, copy, network, deals: Arc::new(RwLock::new(deals)) })
    }

    pub fn get(&self, id: &Id) -> Option<Arc<Deal>> {
        self.deals.read().unwrap_or_else(PoisonError::into_inner).get(id).cloned()
    }

    /// The offers in the order in which the program made them.
    pub fn all(&self) -> Vec<Arc<Deal>> {
        let mut all: Vec<_> =
            self.deals.read().unwrap_or_else(PoisonError::into_inner).values().map(Arc::clone).collect();
        all.sort_by_key(|deal| deal.entry.number);
        all
    }

    /// Writes an entry. It is on both disks before another thread sees it.
    pub(crate) fn write(&self, entry: Entry) -> Result<Arc<Deal>, OffersError> {
        let bytes = serde_json::to_vec_pretty(&entry);
        let deal = Deal::new(entry, self.network).zip(bytes.ok());
        let (deal, bytes) = deal.ok_or_else(|| OffersError::Form(self.folder.clone()))?;
        self.write_file(&deal.id, ENTRY, &bytes)?;
        let deal = Arc::new(deal);
        self.deals.write().unwrap_or_else(PoisonError::into_inner).insert(deal.id, deal.clone());
        Ok(deal)
    }

    pub(crate) fn write_transfer(&self, id: &Id, bytes: &[u8]) -> Result<(), OffersError> {
        self.write_file(id, TRANSFER, bytes)
    }

    pub(crate) fn write_refund(&self, id: &Id, bytes: &[u8]) -> Result<(), OffersError> {
        self.write_file(id, REFUND, bytes)
    }

    /// The transfer file of a payment.
    pub fn transfer_path(&self, id: &Id) -> PathBuf {
        path(&self.folder, id, TRANSFER)
    }

    pub fn transfer(&self, id: &Id) -> Result<Vec<u8>, OffersError> {
        let path = self.transfer_path(id);
        fs::read(&path).map_err(|e| OffersError::File(path, e))
    }

    /// The answer about a payment, with the transfer file of its refund. None: there is no answer yet.
    pub fn answer(&self, deal: &Deal) -> Result<Option<Value>, OffersError> {
        let is_sent = deal.entry.refund.as_ref().is_some_and(|refund| refund.is_sent);
        let path = path(&self.folder, &deal.id, REFUND);
        let file = (is_sent && deal.asset().is_some()).then(|| fs::read(&path));
        Ok(deal.answer(file.transpose().map_err(|e| OffersError::File(path, e))?))
    }

    fn write_file(&self, id: &Id, end: &str, bytes: &[u8]) -> Result<(), OffersError> {
        for folder in [Some(&self.folder), self.copy.as_ref()].into_iter().flatten() {
            let path = path(folder, id, end);
            replace(&path, bytes).map_err(|e| OffersError::File(path, e))?;
        }
        Ok(())
    }
}
