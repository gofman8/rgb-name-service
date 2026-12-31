//! Runs the writer and the seller in one thread. The threads of the HTTP interface hand it their questions, and answer
//! alone what stands in the memory.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use bitcoin::{BlockHash, Network, Transaction};
use rgb_lib::BitcoinNetwork;
use rgb_lib::wallet::restore_backup;
use rgb_names::audit_log::Id;
use rgb_names::offer::Currency;
use rgb_names::root::ChainNet;
use rgb_names_nameserver::Nameserver;
use rgb_names_verify::log_files::replace;
use rgb_names_wallet::WalletError;
use rgb_names_wallet::rgb::Rgb;
use rgb_names_wallet::rgb::check::{TransferCheck, asset_id};
use serde_json::Value;
use tokio::sync::oneshot;

use crate::desk::{BACKUP, Copy, Desk, SellerError};
use crate::journal::JOURNAL;
use crate::keys::{KeyError, OwnKey};
use crate::node;
use crate::offers::{self, Answer, Deal, OffersError, OrderForm, Shelf, read_id};
use crate::paid_append::PaidAppend;
use crate::sales::Board;
use crate::seller::{BEHIND, Outcome, Seller, Ways};
use crate::settings::{RegistrarForm, SalesForm, SettingsError, network_of, read_secret, root_of};
use crate::shop::{Exchanges, Held, Refusal, Shop, Wish};
use crate::writer::{Step, Writer, WriterError};

/// The questions that wait for the thread of the seller.
const QUEUE: usize = 64;
/// The pause between two looks at the node.
const PAUSE: Duration = Duration::from_millis(500);
/// The pause before a step that had to wait or failed.
const RETRY: Duration = Duration::from_secs(5);

/// Why the program cannot sell names.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    Settings(#[from] SettingsError),
    #[error(transparent)]
    Writer(#[from] WriterError),
    #[error("the wallet: {0}")]
    Wallet(#[from] WalletError),
    #[error(transparent)]
    Offers(#[from] OffersError),
    #[error("the offer key: {0}")]
    Key(#[from] KeyError),
    #[error("the terms: {0}")]
    Terms(io::Error),
    #[error("rgb-lib does not know the network")]
    Network,
    #[error("the settings name no copy with a password file")]
    NoCopy,
    #[error("the folder has a journal already")]
    HasJournal,
    #[error("the copy: {0}")]
    Copy(io::Error),
}

/// Fills a new folder from the copy of a lost one. The settings, the keys and the seed stand there already. The journal
/// comes last, so the same call goes on after a stop.
pub fn take_copy(folder: &Path) -> Result<(), ServiceError> {
    let form = RegistrarForm::load(folder)?;
    let sales = form.sales.ok_or(SettingsError::NoSales)?;
    let (copy, password) = form.log.copy.zip(sales.copy_password_file.as_ref()).ok_or(ServiceError::NoCopy)?;
    let (copy, password) = (folder.join(copy), read_secret(&folder.join(password))?);
    let journal = folder.join(JOURNAL);
    if journal.exists() {
        return Err(ServiceError::HasJournal);
    }
    let records = fs::read(copy.join(JOURNAL)).map_err(ServiceError::Copy)?;
    offers::take_copy(&copy, folder)?;
    let (backup, wallet) = (copy.join(BACKUP), folder.join(&sales.wallet.folder));
    // a program that sent nothing yet has no backup, and its wallet holds nothing but the addresses of the seed
    if backup.exists() {
        match restore_backup(&backup.to_string_lossy(), password.trim(), &wallet.to_string_lossy()) {
            Ok(()) | Err(rgb_lib::Error::WalletDirAlreadyExists { .. }) => {}
            Err(e) => return Err(WalletError::from(e).into()),
        }
    }
    replace(&journal, &records).map_err(ServiceError::Copy)
}

/// Opens the wallet of the settings.
pub fn open_wallet(folder: &Path, form: &SalesForm, network: ChainNet) -> Result<Rgb, ServiceError> {
    let network = BitcoinNetwork::try_from(network).map_err(|_| ServiceError::Network)?;
    let seed = read_secret(&folder.join(&form.wallet.seed_file))?;
    let mut rgb = Rgb::open(&folder.join(&form.wallet.folder), network, seed.trim(), &form.wallet.electrum)?;
    rgb.set_chains(&chains(form));
    Ok(rgb)
}

fn chains(form: &SalesForm) -> HashMap<u64, String> {
    form.assets.iter().filter_map(|asset| asset.chain.clone()).map(|chain| (chain.id, chain.server)).collect()
}

/// The currencies with their amounts for one unit of the term.
fn prices(form: &SalesForm) -> BTreeMap<String, (Currency, u64)> {
    let assets = form.assets.iter().filter_map(|asset| Some((Currency::Asset(read_id(&asset.id)?), asset.units)));
    let bitcoin = form.bitcoin.map(|satoshis| (Currency::Bitcoin, satoshis));
    bitcoin.into_iter().chain(assets).map(|(currency, amount)| (currency.to_string(), (currency, amount))).collect()
}

enum Question {
    Order(Box<OrderForm>, IpAddr, oneshot::Sender<Outcome<String>>),
    Pay(Box<Paying>, oneshot::Sender<Outcome<Arc<Deal>>>),
}

/// The payment of an offer that a buyer hands in.
pub struct Paying {
    pub offer: Id,
    pub transaction: Transaction,
    pub file: Option<Vec<u8>>,
    /// Only if the transaction is the append of the offer.
    pub append: Option<PaidAppend>,
}

/// What the threads of the HTTP interface use.
#[derive(Clone)]
pub struct Front {
    shop: Arc<Shop>,
    board: Board,
    held: Arc<RwLock<Arc<Held>>>,
    shelf: Shelf,
    questions: SyncSender<Question>,
    /// The least fee rate of an append with its payment.
    pub append_fee_rate: u64,
}

impl Front {
    /// The amounts for a term in each currency.
    pub fn price(&self, wish: &Wish) -> Outcome<BTreeMap<String, String>> {
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner).clone();
        self.shop.price(wish, &self.board.status(), &held)
    }

    /// The offer for an order of this client.
    pub async fn order(&self, order: OrderForm, client: IpAddr) -> Outcome<String> {
        self.ask(|reply| Question::Order(Box::new(order), client, reply)).await
    }

    /// The answer about a payment, as `spec/messages.md` has it.
    pub async fn pay(&self, paying: Paying) -> Outcome<Value> {
        let deal = match self.known(&paying) {
            Some(deal) => deal,
            None => self.ask(|reply| Question::Pay(Box::new(paying), reply)).await?,
        };
        let answer = self.shelf.answer(&deal).map_err(|e| Refusal::Later(e.to_string()))?;
        answer.ok_or_else(|| Refusal::Later("the payment is not in the network yet".into()))
    }

    /// The offer, if the answer about this payment stands and the seller has nothing more to do for it.
    fn known(&self, paying: &Paying) -> Option<Arc<Deal>> {
        let deal = self.shelf.get(&paying.offer)?;
        let payment =
            deal.entry.payment.as_ref().filter(|payment| payment.txid == paying.transaction.compute_txid())?;
        let is_known = match payment.answer {
            Answer::YesNotSent => false,
            Answer::Yes => true,
            // the buyer of an asset can bring a better transfer file for the refund
            Answer::No(_) => deal.entry.refund.is_some() || paying.file.is_none() || deal.asset().is_none(),
        };
        is_known.then_some(deal)
    }

    async fn ask<T>(&self, question: impl FnOnce(oneshot::Sender<Outcome<T>>) -> Question) -> Outcome<T> {
        let (reply, answer) = oneshot::channel();
        self.questions.try_send(question(reply)).map_err(|e| {
            let why = if let TrySendError::Full(_) = e { "too many questions wait" } else { "the program ends" };
            Refusal::Later(why.into())
        })?;
        answer.await.unwrap_or_else(|_| Err(Refusal::Later("the program ends".into())))
    }
}

/// The thread that owns the log, the wallet and the files.
pub struct Worker {
    writer: Writer,
    seller: Seller,
    questions: Receiver<Question>,
    /// The wallet needs free outputs for refunds in an asset or for tokens.
    needs_outputs: bool,
    /// The newest block of the last step.
    stepped: Option<BlockHash>,
    /// The seller has looked at a block, and its steps have not come since.
    is_new: bool,
    /// Since when the Electrum server has no answer for the newest block.
    is_behind: Option<Instant>,
    /// The next step can do something at once.
    is_due: bool,
    /// The time of the last step, if it has to come again without a new block.
    waits: Option<Instant>,
    /// What the program has told the person since the last block.
    told: HashSet<String>,
}

/// Opens the program in its folder. The worker runs in one thread, and the front answers in all others.
pub fn open(folder: &Path) -> Result<(Front, Worker), ServiceError> {
    let form = RegistrarForm::load(folder)?;
    let (log, form) = (form.log, form.sales.ok_or(SettingsError::NoSales)?);
    form.check(&log)?;
    let (chain, network): (ChainNet, Network) = network_of(&log.network)?;
    let key = OwnKey::read(&read_secret(&folder.join(&form.offer_key_file))?)?;
    let copy = log.copy.as_ref().map(|copy| folder.join(copy));
    let copy = match copy.zip(form.copy_password_file.as_ref()) {
        Some((copy, password)) => {
            Some(Copy { folder: copy, password: read_secret(&folder.join(password))?.trim().to_owned() })
        }
        None => None,
    };
    let mut writer = Writer::open(folder)?;
    let shelf = Shelf::open(folder, copy.as_ref().map(|copy| copy.folder.as_path()), network)?;
    let rgb = open_wallet(folder, &form, chain)?;
    for asset in &form.assets {
        let id = root_of(&asset.id)?;
        if !rgb.knows(id).map_err(WalletError::from)? {
            rgb.import_contract(&folder.join(&asset.contract_file)).map_err(WalletError::from)?;
        }
        rgb.check_asset(&asset_id(&id.to_byte_array())).map_err(WalletError::from)?;
    }
    let terms = fs::read(folder.join(&form.terms_file)).map_err(ServiceError::Terms)?;
    let terms = sha256::Hash::hash(&terms).to_byte_array();
    let shop = Arc::new(Shop {
        root: root_of(&log.root)?.to_byte_array(),
        unit: form.term_unit,
        prices: prices(&form),
        refused_names: form.refused_names.clone(),
        confirmations: form.confirmations,
        pay_blocks: form.pay_blocks,
        append_blocks: form.append_blocks,
        exchange: form.exchange.as_ref().map(|limits| Exchanges {
            open_orders: limits.open_orders,
            open_orders_per_client: limits.open_orders_per_client,
            pay_blocks: limits.pay_blocks,
            largest_term: limits.largest_term,
        }),
        promises: form.promise_renewals,
    });
    let check = TransferCheck {
        network: BitcoinNetwork::try_from(chain).map_err(|_| ServiceError::Network)?,
        electrum: form.wallet.electrum.clone(),
        chains: chains(&form),
        confirmations: form.confirmations,
    };
    let ways = Ways {
        network,
        chain,
        electrum: form.wallet.electrum.clone(),
        fee_rate: log.fee_rate,
        lowest_fee_rate: form.lowest_fee_rate,
    };
    let append_fee_rate = ways.append_fee_rate();
    let node = log.node.connect(folder, network)?;
    let desk = Desk::new(rgb, node, shelf.clone(), copy);
    let seller = Seller::new(shop.clone(), ways, key, check, desk, writer.board());
    let (questions, waiting) = sync_channel(QUEUE);
    let front = Front { shop, board: writer.board(), held: seller.held(), shelf, questions, append_fee_rate };
    match writer.terms() {
        Ok(Some(there)) if there == terms => {}
        Ok(there) => {
            let there = there.map_or("no text".into(), |hash| format!("a text with the hash {}", hash.as_hex()));
            say(&format!("WARNING: the log names {there}, and the file with the terms has {}", terms.as_hex()));
        }
        Err(e) => say(&format!("the log is not read yet: {e}")),
    }
    let worker = Worker {
        writer,
        seller,
        questions: waiting,
        needs_outputs: !form.assets.is_empty() || form.exchange.is_some(),
        stepped: None,
        is_new: false,
        is_behind: None,
        is_due: true,
        waits: None,
        told: HashSet::new(),
    };
    Ok((front, worker))
}

/// Tells the person one line. A closed stream does not stop the program.
pub(crate) fn say(line: &str) {
    let _ = writeln!(io::stdout(), "{line}");
}

impl Worker {
    /// The first nameserver of the settings runs in this program.
    pub fn set_own(&mut self, own: Arc<Nameserver>) {
        self.writer.set_own(own);
    }

    /// Works until nobody can ask any more.
    pub fn run(mut self) {
        loop {
            let goes_on = self.work();
            // the next step comes at its time, also if questions wait
            let end = Instant::now() + if goes_on { Duration::ZERO } else { PAUSE };
            loop {
                match self.questions.recv_timeout(end.saturating_duration_since(Instant::now())) {
                    Ok(question) => self.answer(question),
                    Err(RecvTimeoutError::Disconnected) if !goes_on => return self.writer.close(),
                    Err(_) => break,
                }
                if Instant::now() >= end {
                    break;
                }
            }
        }
    }

    /// Tells the person a line once for each block.
    fn tell(&mut self, line: String) {
        if !self.told.contains(&line) {
            say(&line);
            self.told.insert(line);
        }
    }

    fn answer(&mut self, question: Question) {
        // nobody waits for the answer any more, and the wallet asks again
        let is_over = match &question {
            Question::Order(_, _, reply) => reply.is_closed(),
            Question::Pay(_, reply) => reply.is_closed(),
        };
        if is_over {
            return;
        }
        if let Err(e) = self.refresh() {
            self.tell(e.to_string());
        }
        match question {
            Question::Order(order, client, reply) => {
                let offer = self.seller.order(&order, client);
                self.seller.publish();
                // the entry of an exchange waits for no payment
                self.is_due |= offer.is_ok() && order.exchange;
                self.tell_later("an order", &offer);
                let _ = reply.send(offer);
            }
            Question::Pay(paying, reply) => {
                let Paying { offer, transaction, file, append } = &*paying;
                if self.is_behind.is_none() {
                    self.look();
                }
                let (file, append) = (file.as_deref(), append.as_ref());
                let deal = self.seller.pay(offer, transaction, file, append, &mut self.writer);
                self.seller.publish();
                self.is_due |= deal.is_ok();
                self.tell_later("a payment", &deal);
                let _ = reply.send(deal);
            }
        }
    }

    fn tell_later<T>(&mut self, what: &str, outcome: &Outcome<T>) {
        if let Err(Refusal::Later(why)) = outcome {
            self.tell(format!("{what} has no answer: {why}"));
        }
    }

    /// Reads the log again if the node has another newest block.
    fn refresh(&mut self) -> Result<(), WriterError> {
        let (_, newest) = node::newest(&self.seller.desk.node)?;
        if self.stepped != Some(newest) {
            self.writer.refresh()?;
        }
        Ok(())
    }

    /// Takes one step of the log, if there can be one, and behind the last one the steps of the offers. True: the next
    /// step can do something at once.
    fn work(&mut self) -> bool {
        let newest = match node::newest(&self.seller.desk.node) {
            Ok(newest) => newest,
            Err(e) => {
                self.tell(format!("the node: {e}"));
                return false;
            }
        };
        if self.stepped != Some(newest.1) {
            self.told.clear();
            (self.stepped, self.is_due) = (Some(newest.1), true);
        }
        self.look();
        self.is_due |= self.is_new || self.waits.is_some_and(|last| last.elapsed() >= RETRY);
        if !self.is_due {
            return false;
        }
        (self.is_due, self.waits) = (false, None);
        match self.writer.step(&mut self.seller) {
            Ok(step) => {
                self.is_due = step.goes_on();
                if matches!(step, Step::Waits(_)) {
                    self.waits = Some(Instant::now());
                }
                if step != Step::Nothing {
                    self.tell(step.to_string());
                }
            }
            Err(e) => {
                self.waits = Some(Instant::now());
                self.tell(e.to_string());
            }
        }
        if !self.is_due && self.seller.seen == Some(newest.1) {
            self.turn();
        }
        self.seller.publish();
        self.is_due
    }

    /// The seller looks at its payments at the newest block, once.
    fn look(&mut self) {
        let found = node::newest(&self.seller.desk.node).map_err(SellerError::from);
        let found = found.and_then(|newest| match self.seller.seen {
            Some(seen) if seen == newest.1 => Ok(None),
            _ => self.seller.see(newest).map(Some),
        });
        match found {
            Ok(None) => self.is_behind = None,
            Ok(Some(true)) => (self.is_new, self.is_behind) = (true, None),
            // each server needs a moment for a new block
            Ok(Some(false)) if self.is_behind.is_none_or(|start| start.elapsed() < RETRY) => {
                self.is_behind.get_or_insert_with(Instant::now);
            }
            Ok(Some(false)) => self.tell(format!("{BEHIND}: no payment gets a yes, an entry or a refund")),
            Err(e) => {
                self.is_behind.get_or_insert_with(Instant::now);
                self.tell(e.to_string());
            }
        }
    }

    fn turn(&mut self) {
        let is_new = std::mem::take(&mut self.is_new);
        let steps = self.seller.turn();
        // who reads a line finds its state at once
        self.seller.publish();
        for done in steps {
            let line = done.unwrap_or_else(|line| {
                self.waits = Some(Instant::now());
                line
            });
            self.tell(line);
        }
        if is_new && self.needs_outputs {
            match self.seller.keep_outputs() {
                Ok(0) => {}
                Ok(count) => self.tell(format!("the wallet makes {count} outputs for refunds and tokens")),
                Err(e) => self.tell(format!("the wallet has no outputs for refunds and tokens: {e}")),
            }
        }
    }
}
