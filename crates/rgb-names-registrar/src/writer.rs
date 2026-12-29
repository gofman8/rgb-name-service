//! Writes one line after the other into the log, each one into an append of its own. The journal holds an append before
//! anybody else gets it, so a stop at any place gives the same transaction at the next step.
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::{Amount, OutPoint, Txid};
use rgb_names::audit_log::file::FileError;
use rgb_names::audit_log::schema::{APPEND, LINK};
use rgb_names::audit_log::writer::{WriteError, append};
use rgb_names::audit_log::{Id, Line, NO_LINE, read_entry, reader_depth, write_entry};
use rgb_names_chain::SourceError;
use rgb_names_resolver::logs::id_text;
use rgb_names_verify::log_files::{LogFilesError, replace};
use rgb_names_verify::logs::Names;
use rgbstd::ContractId;

use crate::effect;
use crate::fees::{self, DUST, MAX_WAITING, REFILL, Waiting};
use crate::journal::{Built, Entry, Journal, JournalError, Origin, OwnLog};
use crate::keys::{KeyError, Way, complete, has_same_offline_keys, signed_size};
use crate::lines::{LineError, orders};
use crate::nameservers::{Missing, Nameservers};
use crate::network::{End, Fate, Network, NetworkError, View, is_deep};
use crate::node;
use crate::sales::{Append, Begun, Board, LogState, Paid, Sales, SalesError, Status};
use crate::settings::{Addresses, LogForm, NAMESERVERS, RegistrarForm, SettingsError, network_of, root_of};
use crate::signer::{NOT_ALLOWED, Request};
use crate::signer_http::{AnswerForm, ask};

/// The file that one program holds while it writes.
const LOCK: &str = "lock";
/// The folder with the payments to the log address that a person named.
const REFILLS: &str = "refills";
/// `Writer::reserve` of each program.
const RESERVE: usize = 1 << 20;
/// More bytes than the append of one line takes in the file of a log.
const APPEND_IN_FILE: usize = 2_048;
/// What the program says about such a log.
pub(crate) const FULL: &str = "the log is full: a person has to link it to a next log";

#[derive(Debug, thiserror::Error)]
pub enum WriterError {
    #[error("the file {0}: {1}")]
    File(PathBuf, io::Error),
    #[error(transparent)]
    Settings(#[from] SettingsError),
    #[error(transparent)]
    Network(#[from] NetworkError),
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error(transparent)]
    Files(#[from] LogFilesError),
    #[error(transparent)]
    Form(#[from] FileError),
    #[error(transparent)]
    Write(#[from] WriteError),
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Lines(#[from] LineError),
    #[error("the part that sells names: {0}")]
    Sales(#[from] SalesError),
    #[error("the signatures: {0}")]
    Keys(#[from] KeyError),
    #[error("the journal does not hold the operation {0}")]
    NoOperation(Txid),
    #[error("the payment {0} is no unspent output at the log address")]
    NoRefill(OutPoint),
    #[error("the next log has other offline keys than the one before, and nobody asked for new ones")]
    OtherOfflineKeys,
    #[error("{0} is the last log coin itself")]
    LogCoin(OutPoint),
    #[error("{0} is the money of the log before this one, which the next append spends without a refill")]
    OldMoney(OutPoint),
    #[error("the log coin would hold {} sat, and the link coin holds only {} sat", log.to_sat(), link.to_sat())]
    AboveLinkCoin { log: Amount, link: Amount },
}

/// What a step did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// This operation is in the network now.
    Sent { tx: Txid, fee: u64 },
    /// The line gets no append, and the payment goes back.
    GaveBack { offer: Id, reason: String },
    /// The line of a person gets no append.
    Dropped { reason: String },
    /// There is nothing to do.
    Nothing,
    /// The program can go on later without a person, or as soon as the named program answers.
    Waits(String),
    /// Somebody else spent a coin of the log. The program writes nothing more into it.
    Alarm(String),
    /// The log has ended for good.
    Ended(String),
}

impl Step {
    /// The next step can have something to do at once.
    pub fn goes_on(&self) -> bool {
        matches!(self, Step::Sent { .. } | Step::GaveBack { .. } | Step::Dropped { .. })
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Step::Sent { tx, fee } => write!(f, "the transaction {tx} is in the network with a fee of {fee} sat"),
            Step::GaveBack { reason, .. } => write!(f, "a payment goes back: {reason}"),
            Step::Dropped { reason } => write!(f, "a line of a person is not in the log: {reason}"),
            Step::Nothing => f.write_str("nothing to do"),
            Step::Waits(why) => write!(f, "waits: {why}"),
            Step::Alarm(why) => write!(f, "ALARM: {why}"),
            Step::Ended(why) => write!(f, "the log has ended: {why}"),
        }
    }
}

/// Holds the folder against the other programs until its end.
pub(crate) fn hold(folder: &Path) -> Result<File, WriterError> {
    let path = folder.join(LOCK);
    let held = File::create(&path).and_then(|file| file.lock().map(|()| file));
    held.map_err(|e| WriterError::File(path, e))
}

/// The writer of the log of one registrar.
pub struct Writer {
    pub(crate) folder: PathBuf,
    pub(crate) form: LogForm,
    addresses: Addresses,
    pub(crate) network: Network,
    nameservers: Nameservers,
    board: Board,
    /// The bytes of a full log that stay free for links and moves of the link right.
    pub reserve: usize,
}

impl Writer {
    /// Opens the folder of a registrar. It reads the chain only in a step.
    pub fn open(folder: &Path) -> Result<Self, WriterError> {
        let form = RegistrarForm::load(folder)?.log;
        let (network, bitcoin) = network_of(&form.network)?;
        let (addresses, root) = (form.addresses()?, root_of(&form.root)?);
        let copy = form.copy.as_ref().map(|copy| folder.join(copy));
        let _held = hold(folder)?;
        let journal = Journal::open(folder, copy.as_deref())?;
        let node = form.node.connect(folder, bitcoin)?;
        Ok(Writer {
            folder: folder.into(),
            nameservers: Nameservers::new(addresses.nameservers.clone()),
            network: Network::new(journal, node, network, root, reader_depth(network, form.confirmation_depth)),
            form,
            addresses,
            board: Board::default(),
            reserve: RESERVE,
        })
    }

    /// Waits for the nameservers that were slower than the last step. One that does not answer in time ends it.
    pub fn close(self) {
        self.nameservers.close();
    }

    /// What the other threads of the program read.
    pub fn board(&self) -> Board {
        self.board.clone()
    }

    /// One step: at most one operation goes to the network, or one payment goes back.
    pub fn step(&mut self, sales: &mut dyn Sales) -> Result<Step, WriterError> {
        let _held = hold(&self.folder)?;
        let done = self.act(sales);
        // the names behind the new append, before anybody asks for the next offer
        if done.as_ref().is_ok_and(|step| *step != Step::Nothing) || done.is_err() {
            let looked = self.look();
            if done.is_ok() {
                looked?;
            }
        }
        done
    }

    /// Reads the log again for the board, without a step.
    pub fn refresh(&mut self) -> Result<(), WriterError> {
        let _held = hold(&self.folder)?;
        self.look().map(|_| ())
    }

    /// Reads the log and shows it on the board.
    pub(crate) fn look(&mut self) -> Result<(View, Names), WriterError> {
        let status = |network: &mut Self| {
            let (view, names) = network.network.look()?;
            let (state, can_pay) = (network.state(&view, &names), network.can_pay(&view)?);
            let offers = network.offers(view.last);
            Ok::<_, WriterError>((Status { names: Some(names.clone()), state, can_pay, offers }, (view, names)))
        };
        match status(self) {
            Ok((status, found)) => {
                self.board.set(status);
                Ok(found)
            }
            Err(e) => {
                let old = self.board.status();
                self.board.set(Status { state: LogState::Unknown, ..(*old).clone() });
                Err(e)
            }
        }
    }

    fn state(&self, view: &View, names: &Names) -> LogState {
        let is_over = |height: u32| is_deep(names, height);
        match (&view.end, view.lost) {
            (End::Trouble(trouble), _) if trouble.end().is_some_and(is_over) => LogState::Ended(trouble.to_string()),
            (End::Trouble(trouble), _) => LogState::Alarm(trouble.to_string()),
            (End::Link(_), _) => LogState::Link,
            (End::Open { .. }, Some(tx)) if self.is_link(&tx) => LogState::Link,
            (End::Open { .. }, _) => LogState::Open,
        }
    }

    fn is_link(&self, tx: &Txid) -> bool {
        self.network.journal.operation(tx).and_then(Built::kind) == Some(LINK)
    }

    /// The operations of all logs that stand in the network.
    fn in_network(&self) -> HashSet<Txid> {
        self.network.files.chain().into_iter().flat_map(|log| self.network.path(log)).collect()
    }

    /// How far the append of each offer is: the version in the network, else the newest one.
    fn offers(&self, last: Option<Txid>) -> HashMap<Id, Begun> {
        let (journal, there) = (&self.network.journal, self.in_network());
        let mut offers: HashMap<Id, Begun> = HashMap::new();
        for built in &journal.operations {
            let Some(Origin::Offer(offer)) = built.origin else { continue };
            let id = built.id();
            let found = offers.get(&offer).is_some_and(|begun| there.contains(&begun.tx));
            if !found || there.contains(&id) {
                let block = journal.places.get(&id).map(|place| place.height());
                offers.insert(offer, Begun { tx: id, block, is_last: last == Some(id) });
            }
        }
        offers
    }

    /// The appends that the log coin and the refills can still pay behind the one that has begun, and for which the file
    /// of the log has room.
    fn can_pay(&self, view: &View) -> Result<u64, WriterError> {
        let End::Open { coin, value } = view.end else { return Ok(0) };
        let refills = self.refills(view, coin, value)?;
        let sum: u64 = refills.iter().map(|(_, value)| value.to_sat()).sum();
        let inputs = REFILL.saturating_mul(self.form.fee_rate).saturating_mul(refills.len() as u64);
        let all = self.waiting(coin)?.appends((value.to_sat() + sum).saturating_sub(inputs), self.form.fee_rate);
        let all = all.min(self.room(view.log));
        Ok(all.saturating_sub(self.network.journal.versions(coin).next().map_or(0, |_| 1)))
    }

    /// The appends for which the file of a log has room. Behind them there is still room for a link.
    pub(crate) fn room(&self, log: ContractId) -> u64 {
        (self.network.files.room(log).saturating_sub(self.reserve) / APPEND_IN_FILE) as u64
    }

    /// The waiting transactions in front of a log coin.
    fn waiting(&self, coin: OutPoint) -> Result<Waiting, WriterError> {
        Ok(node::entry(&self.network.node, coin.txid)?.map(|entry| entry.line).unwrap_or_default())
    }

    fn act(&mut self, sales: &mut dyn Sales) -> Result<Step, WriterError> {
        let (view, names) = self.look()?;
        self.answer_all(&view, sales)?;
        let paid = self.paid(&names, sales)?;
        // a payment whose append has not begun in time goes back, also in ALARM
        if let Some(late) = paid.iter().find(|paid| view.tip >= paid.append_until) {
            let reason = format!("the last append block {} has come", late.append_until);
            return self.give_back(late.offer, reason, sales);
        }
        let state = self.board.status().state.clone();
        if let LogState::Ended(why) = state {
            return self.end(&names, &paid, why, sales);
        }
        if let Some(lost) = view.lost
            && let Some(step) = self.send_again(&view, lost, sales)?
        {
            return Ok(step);
        }
        let End::Open { coin, value } = view.end else {
            return Ok(match state {
                LogState::Alarm(why) => Step::Alarm(why),
                _ => Step::Waits("the link needs its first block".into()),
            });
        };
        if self.network.journal.versions(coin).next().is_some() {
            return self.carry_on(&view, coin, sales);
        }
        match self.next_line(&view, &names, &paid, sales)? {
            Next::Line(line, origin) => self.begin(&view, coin, value, Some(&line), origin, sales),
            Next::Done(step) => Ok(step),
            Next::Nothing if self.needs_next(&view, sales)? => {
                self.begin(&view, coin, value, None, Origin::Next, sales)
            }
            Next::Nothing => self.raise(&view, sales),
        }
    }

    /// Sends a link or a move again that the network lost. None: the appends go on.
    fn send_again(&mut self, view: &View, lost: Txid, sales: &mut dyn Sales) -> Result<Option<Step>, WriterError> {
        let is_link = self.is_link(&lost);
        if !is_link && !matches!(view.end, End::Open { .. }) {
            return Ok(None);
        }
        // the network can have lost appends in front of the link too
        let line = self.network.journal.line(self.operation(lost)?.behind);
        let at = view.last.map_or(Some(0), |last| line.iter().position(|tx| *tx == last).map(|at| at + 1));
        let missing = at.and_then(|at| line.get(at)).copied().unwrap_or(lost);
        Ok(match self.send(missing, sales)? {
            Carried::Refused(why) if is_link => Some(Step::Alarm(format!(
                "the link {lost} is not in the network, and a person has to make it again: {why}"
            ))),
            // without the move the link right stands where it stood before
            Carried::Refused(_) | Carried::Done(Step::Waits(_)) if !is_link => None,
            carried => Some(carried.into()),
        })
    }

    /// The paid lines whose append has not begun.
    fn paid(&self, names: &Names, sales: &mut dyn Sales) -> Result<Vec<Paid>, WriterError> {
        let status = self.board.status();
        let mut paid = sales.paid(names)?;
        let closed = &self.network.journal.closed;
        paid.retain(|paid| status.append(&paid.offer).is_none() && !closed.contains(&Origin::Offer(paid.offer)));
        Ok(paid)
    }

    /// A buyer without an answer gets the append in the network, which somebody else can have sent. A buyer whose append
    /// has a block gets this version, if another one was the last answer.
    fn answer_all(&mut self, view: &View, sales: &mut dyn Sales) -> Result<(), WriterError> {
        let (status, there) = (self.board.status(), self.in_network());
        let answered = &self.network.journal.answered;
        let is_new = |offer: &Id, begun: &Begun| match answered.get(offer) {
            Some(last) => *last != begun.tx && begun.block.is_some(),
            None => there.contains(&begun.tx),
        };
        let new = status.offers.iter().filter(|(offer, begun)| is_new(offer, begun));
        let new: Vec<_> = new.map(|(_, begun)| begun.tx).collect();
        if let Some(last) = self.network.path(view.log).last().filter(|_| !new.is_empty()) {
            // the nameservers can lack it too
            self.nameservers.bring(&self.network.files, view.log, *last);
        }
        new.into_iter().try_for_each(|tx| self.answer(tx, sales))
    }

    /// Gives this version of an append to its buyer, once.
    fn answer(&mut self, tx: Txid, sales: &mut dyn Sales) -> Result<(), WriterError> {
        let built = self.operation(tx)?;
        let Some(Origin::Offer(offer)) = built.origin else { return Ok(()) };
        if self.network.journal.answered.get(&offer) == Some(&tx) {
            return Ok(());
        }
        sales.answer(&offer, &Append { txid: tx, file: built.part()? })?;
        Ok(self.network.journal.add(Entry::Answered { offer, tx })?)
    }

    fn operation(&self, tx: Txid) -> Result<&Built, WriterError> {
        self.network.journal.operation(&tx).ok_or(WriterError::NoOperation(tx))
    }

    /// The seller gives the payment back, and then the journal closes the offer.
    fn give_back(&mut self, offer: Id, reason: String, sales: &mut dyn Sales) -> Result<Step, WriterError> {
        sales.give_back(&offer, &reason)?;
        self.network.journal.add(Entry::Closed(Origin::Offer(offer)))?;
        Ok(Step::GaveBack { offer, reason })
    }

    /// The log has ended: each payment goes back whose line does not count and never will.
    fn end(&mut self, names: &Names, paid: &[Paid], why: String, sales: &mut dyn Sales) -> Result<Step, WriterError> {
        let mut missing = None;
        for offer in paid.iter().map(|paid| paid.offer).chain(self.uncounted(names)) {
            match self.fate(offer, names)? {
                Fate::Gone => return self.give_back(offer, format!("the log has ended: {why}"), sales),
                Fate::Missing(tx) => missing = missing.or(Some(tx)),
                Fate::Open => {}
            }
        }
        // a nameserver shows it, so anybody can send it
        missing.map_or(Ok(Step::Ended(why)), |tx| Ok(self.send(tx, sales)?.into()))
    }

    /// The offers with an append of which no version counts in the list, and whose payment did not go back.
    fn uncounted(&self, names: &Names) -> Vec<Id> {
        let journal = &self.network.journal;
        let counted: HashSet<_> = self.network.appends().iter().take(names.all).map(|append| append.tx).collect();
        let offers = |built: &Built| match built.origin {
            Some(Origin::Offer(offer)) => Some(offer),
            _ => None,
        };
        let good = journal.operations.iter().filter(|built| counted.contains(&built.id())).filter_map(offers);
        let mut seen: HashSet<_> = good.collect();
        let open = journal.operations.iter().filter_map(offers);
        open.filter(|offer| !journal.closed.contains(&Origin::Offer(*offer)) && seen.insert(*offer)).collect()
    }

    /// What can still become of the append of an offer that does not count, in any version. Without an append: nothing.
    fn fate(&mut self, offer: Id, names: &Names) -> Result<Fate, WriterError> {
        let versions = self.network.journal.operations.iter().rev();
        let versions = versions.filter(|built| built.origin == Some(Origin::Offer(offer)));
        let versions: Vec<_> = versions.map(Built::id).collect();
        for tx in versions {
            let fate = self.network.fate(tx, names)?;
            if fate != Fate::Gone {
                return Ok(fate);
            }
        }
        Ok(Fate::Gone)
    }

    /// The next line that has no append: a lost one, one of a person, or a paid one.
    fn next_line(
        &mut self,
        view: &View,
        names: &Names,
        paid: &[Paid],
        sales: &mut dyn Sales,
    ) -> Result<Next, WriterError> {
        for (origin, line) in self.lost_lines() {
            let Origin::Offer(offer) = origin else {
                self.network.journal.add(Entry::Closed(origin))?;
                let reason = "its append is lost, and a person has to order it again with both permissions".into();
                return Ok(Next::Done(Step::Dropped { reason }));
            };
            let line = effect::again(names, line, view.tip);
            match effect::check(names, &line, view.tip) {
                Ok(()) => return Ok(Next::Line(line, origin)),
                Err(e) if self.fate(offer, names)? == Fate::Gone => {
                    return Ok(Next::Done(self.give_back(offer, e.to_string(), sales)?));
                }
                // a reorganization can bring its append back
                Err(_) => {}
            }
        }
        for order in orders(&self.folder)? {
            let origin = Origin::Person(order.id);
            if self.network.journal.operations.iter().any(|built| built.origin == Some(origin)) {
                order.done()?;
                continue;
            }
            return Ok(match effect::check(names, &order.line, view.tip) {
                Ok(()) => Next::Line(order.line, origin),
                Err(e) => {
                    order.done()?;
                    Next::Done(Step::Dropped { reason: e.to_string() })
                }
            });
        }
        let Some(first) = paid.first() else { return Ok(Next::Nothing) };
        Ok(match effect::check(names, &first.line, view.tip) {
            Ok(()) => Next::Line(first.line.clone(), Origin::Offer(first.offer)),
            Err(e) => Next::Done(self.give_back(first.offer, e.to_string(), sales)?),
        })
    }

    /// Somebody waits until the last append is final, and no other line comes behind it.
    fn needs_next(&self, view: &View, sales: &mut dyn Sales) -> Result<bool, WriterError> {
        let built = view.last.and_then(|last| self.network.journal.operation(&last));
        let Some(Origin::Offer(offer)) = built.and_then(|built| built.origin) else { return Ok(false) };
        Ok(sales.needs_next(&offer)?)
    }

    /// The lines whose appends are in the journal and not in the network, in their order. No version of them stands on
    /// the last log coin.
    fn lost_lines(&self) -> Vec<(Origin, Line)> {
        let (journal, there) = (&self.network.journal, self.in_network());
        let appends = || journal.operations.iter().filter(|built| built.kind() == Some(APPEND));
        let stands = appends().filter(|built| there.contains(&built.id())).filter_map(|built| built.origin);
        let mut seen: HashSet<_> = stands.collect();
        let is_lost = |origin: &Origin| !journal.closed.contains(origin) && seen.insert(*origin);
        let lost: Vec<_> = appends().filter_map(|built| built.origin).filter(is_lost).collect();
        // the last append of the line has the form that it got when it was lost before
        let newest = |origin| appends().rfind(|built| built.origin == Some(origin)).and_then(Built::line);
        lost.into_iter().filter_map(|origin| Some((origin, newest(origin)?))).collect()
    }

    /// Makes the append of a line, or one without a line, and carries it.
    fn begin(
        &mut self,
        view: &View,
        coin: OutPoint,
        value: Amount,
        line: Option<&Line>,
        origin: Origin,
        sales: &mut dyn Sales,
    ) -> Result<Step, WriterError> {
        if self.room(view.log) == 0 {
            return Ok(Step::Waits(FULL.into()));
        }
        let waiting = self.waiting(coin)?;
        if waiting.count >= MAX_WAITING {
            // with a low fee they could wait for ever
            return Ok(match self.raise(view, sales)? {
                Step::Nothing => Step::Waits(format!("{MAX_WAITING} appends wait for a block")),
                step => step,
            });
        }
        let entry = match line {
            Some(line) => write_entry(std::slice::from_ref(line)).map_err(LineError::from)?,
            None => NO_LINE.to_vec(),
        };
        let (refills, rate) = (self.refills(view, coin, value)?, self.form.fee_rate);
        let own = self.network.log(view.log)?;
        let address = own.keys.log_address();
        let coins: Vec<_> = refills.iter().map(|(coin, _)| *coin).collect();
        let values = [value].into_iter().chain(refills.iter().map(|(_, value)| *value));
        let spent: Vec<_> = values.map(|value| bitcoin::TxOut { value, script_pubkey: address.clone() }).collect();
        let sum: Amount = spent.iter().map(|output| output.value).sum();
        let log = self.network.files.log(view.log).ok_or_else(|| NetworkError::NoLog(id_text(view.log)))?;
        let make = |value| append(log, std::slice::from_ref(&entry), &coins, value, view.tip);
        let size = signed_size(&make(sum)?.tx, &spent, &own.keys.link_address());
        let rest = sum.checked_sub(Amount::from_sat(waiting.fee(size, rate)));
        let Some(rest) = rest.filter(|rest| rest.to_sat() >= DUST) else {
            return Ok(Step::Waits("the log coin has no money for the next append: a person can name a refill".into()));
        };
        let witness = make(rest)?;
        let genesis = own.genesis.clone();
        let built = Built { genesis, witness, spent, origin: Some(origin), height: view.tip, behind: None };
        self.network.journal.add_built(&built)?;
        Ok(self.carry(view, built.id(), sales)?.into())
    }

    /// The payments to the log address that the next append spends: those that a person named, and the money of the log
    /// before this one. Each one has a block, and with it the log coin holds no more than the link coin.
    fn refills(&self, view: &View, log_coin: OutPoint, value: Amount) -> Result<Vec<(OutPoint, Amount)>, WriterError> {
        let own = self.network.log(view.log)?;
        let address = own.keys.log_address();
        let mut left = match node::coin(&self.network.node, view.link_coin, true)? {
            Some(link) => link.output.value.checked_sub(value).unwrap_or(Amount::ZERO),
            None => Amount::ZERO,
        };
        let (mut found, mut seen) = (vec![], HashSet::from([log_coin]));
        for coin in view.money.into_iter().chain(self.named()?).filter(|coin| seen.insert(*coin)) {
            let Some(unspent) = node::coin(&self.network.node, coin, true)? else {
                self.forget_refill(coin);
                continue;
            };
            let is_good = unspent.confirmations > 0 && unspent.output.script_pubkey == address;
            if let Some(rest) = left.checked_sub(unspent.output.value).filter(|_| is_good) {
                left = rest;
                found.push((coin, unspent.output.value));
            }
        }
        Ok(found)
    }

    /// The payments that a person named.
    fn named(&self) -> Result<Vec<OutPoint>, WriterError> {
        let folder = self.folder.join(REFILLS);
        if !folder.exists() {
            return Ok(vec![]);
        }
        let names = fs::read_dir(&folder).and_then(|files| files.map(|file| Ok(file?.file_name())).collect());
        let names: Vec<_> = names.map_err(|e| WriterError::File(folder, e))?;
        let mut coins: Vec<OutPoint> =
            names.iter().filter_map(|name| name.to_str()?.replace('-', ":").parse().ok()).collect();
        coins.sort();
        Ok(coins)
    }

    /// An append with a block has spent the refill, so nobody has to ask for it again.
    fn forget_refill(&self, coin: OutPoint) {
        let journal = &self.network.journal;
        let spends = |built: &Built| built.tx().input.iter().any(|input| input.previous_output == coin);
        if journal.operations.iter().any(|built| spends(built) && journal.places.contains_key(&built.id())) {
            let _ = fs::remove_file(self.refill_file(coin));
        }
    }

    fn refill_file(&self, coin: OutPoint) -> PathBuf {
        self.folder.join(REFILLS).join(format!("{}-{}", coin.txid, coin.vout))
    }

    /// The SHA-256 of the text with the terms from the newest settings line that counts. None: there is no such line.
    pub fn terms(&mut self) -> Result<Option<Id>, WriterError> {
        let _held = hold(&self.folder)?;
        let (_, names) = self.look()?;
        let mut terms = None;
        let entries = self.network.appends().into_iter().flat_map(|append| &append.entries);
        for line in entries.filter_map(|entry| read_entry(entry)).flatten() {
            if let Line::Settings { terms: new, .. } = line
                && effect::check(&names, &line, names.tip).is_ok()
            {
                terms = Some(new);
            }
        }
        Ok(terms)
    }

    /// Names a payment to the log address. The next append after its first block spends it.
    pub fn refill(&mut self, coin: OutPoint) -> Result<(), WriterError> {
        let _held = hold(&self.folder)?;
        let (view, _) = self.look()?;
        let value = match view.end {
            End::Open { coin: last, .. } if last == coin => return Err(WriterError::LogCoin(coin)),
            _ if view.money == Some(coin) => return Err(WriterError::OldMoney(coin)),
            End::Open { value, .. } => value,
            _ => Amount::ZERO,
        };
        let node = &self.network.node;
        let address = self.network.log(view.log)?.keys.log_address();
        let payment = node::coin(node, coin, true)?.filter(|found| found.output.script_pubkey == address);
        let payment = payment.ok_or(WriterError::NoRefill(coin))?.output.value;
        let link = node::coin(node, view.link_coin, true)?.map_or(Amount::ZERO, |link| link.output.value);
        let mut log = value + payment;
        for named in self.named()?.into_iter().chain(view.money).filter(|named| *named != coin) {
            log += node::coin(node, named, true)?.map_or(Amount::ZERO, |found| found.output.value);
        }
        if log > link {
            return Err(WriterError::AboveLinkCoin { log, link });
        }
        let folder = self.folder.join(REFILLS);
        let path = self.refill_file(coin);
        fs::create_dir_all(&folder).and_then(|()| replace(&path, b"")).map_err(|e| WriterError::File(path, e))
    }

    /// Replaces the newest append if the waiting line pays too little. Only output 1 gets lower.
    fn raise(&mut self, view: &View, sales: &mut dyn Sales) -> Result<Step, WriterError> {
        let Some(last) = view.last else { return Ok(Step::Nothing) };
        let Some(entry) = node::entry(&self.network.node, last)? else { return Ok(Step::Nothing) };
        let before = Waiting {
            count: entry.line.count.saturating_sub(1),
            size: entry.line.size.saturating_sub(entry.size),
            fees: entry.line.fees.saturating_sub(entry.fee),
        };
        let needed = before.fee(entry.size, self.form.fee_rate);
        if needed <= entry.fee {
            return Ok(Step::Nothing);
        }
        let old = self.operation(last)?.clone();
        self.carry_version(view, &old, entry.size, needed, sales)
    }

    /// Carries on the append of the journal on this coin, which is not in the network. A signed one stays as it is as long
    /// as the nodes take it, because other appends of the journal can stand behind it.
    fn carry_on(&mut self, view: &View, coin: OutPoint, sales: &mut dyn Sales) -> Result<Step, WriterError> {
        let versions = self.network.journal.versions(coin);
        let Some(best) = versions.max_by_key(|built| (built.is_signed(), built.fee())).cloned() else {
            return Ok(Step::Nothing);
        };
        let size = signed_size(best.tx(), &best.spent, &self.network.log(view.log)?.keys.link_address());
        let needed = self.waiting(coin)?.fee(size, self.form.fee_rate);
        if best.is_signed() {
            match self.carry(view, best.id(), sales)? {
                Carried::Refused(_) if best.fee() < needed => {}
                carried => return Ok(carried.into()),
            }
        }
        self.carry_version(view, &best, size, needed, sales)
    }

    /// Carries the version of an append that pays the needed fee: a signed one, else one that a stop left behind, else
    /// a new one. The signers refuse a rate above their limit, and a lower fee than they have signed.
    fn carry_version(
        &mut self,
        view: &View,
        old: &Built,
        size: u64,
        needed: u64,
        sales: &mut dyn Sales,
    ) -> Result<Step, WriterError> {
        let mut versions: Vec<_> = self.network.journal.versions(old.first_input()).cloned().collect();
        versions.sort_by_key(Built::fee);
        let signed = versions.iter().rfind(|built| built.is_signed());
        let fee = match signed {
            Some(signed) if signed.fee() >= needed => return Ok(self.carry(view, signed.id(), sales)?.into()),
            Some(signed) => fees::replacement(signed.fee(), size, needed),
            None => needed,
        };
        let mut refusal = None;
        for begun in versions.iter().filter(|built| built.fee() >= fee) {
            match self.carry(view, begun.id(), sales)? {
                Carried::Refused(why) => refusal = Some(why),
                Carried::Done(step) => return Ok(step),
            }
        }
        if let Some(why) = refusal.filter(|_| versions.iter().any(|built| built.fee() == fee)) {
            return Ok(Step::Waits(why));
        }
        let value = (old.value() + Amount::from_sat(old.fee())).checked_sub(Amount::from_sat(fee));
        let Some(value) = value.filter(|value| value.to_sat() >= DUST) else {
            return Ok(Step::Waits("the log coin has no money for a higher fee of the newest append".into()));
        };
        let mut built = old.clone();
        built.witness.tx.input.iter_mut().for_each(|input| input.witness.clear());
        built.witness.tx.output.iter_mut().skip(1).take(1).for_each(|output| output.value = value);
        self.network.journal.add_built(&built)?;
        Ok(self.carry(view, built.id(), sales)?.into())
    }

    /// Carries an append of the journal: two signers, two nameservers, the answer for the buyer, the network.
    fn carry(&mut self, view: &View, tx: Txid, sales: &mut dyn Sales) -> Result<Carried, WriterError> {
        // the file with the new append in the place of another version of it
        let coin = self.operation(tx)?.first_input();
        let mut path = self.network.path(view.log);
        path.retain(|other| {
            let built = self.network.journal.operation(other);
            !built.is_some_and(|built| built.kind() == Some(APPEND) && built.first_input() == coin)
        });
        path.push(tx);
        self.network.write_file(view.log, &path)?;
        if !self.operation(tx)?.is_signed() {
            let signatures = match self.signatures(tx)? {
                Ok(signatures) => signatures,
                Err(carried) => return Ok(carried),
            };
            let (built, keys) = (self.operation(tx)?, &self.network.log(view.log)?.keys);
            let pair = signatures.each_ref().map(|own| &own[..]);
            match complete(keys, built.tx(), &built.spent, Way::Daily, pair) {
                Ok(signed) => self.network.journal.add_signed(&signed)?,
                Err(e) => return Ok(Carried::Refused(format!("the signers have other keys: {e}"))),
            }
            self.network.write_file(view.log, &path)?;
        }
        self.send(tx, sales)
    }

    /// Asks one signer after the other for its signatures of this operation, the last one of the files.
    fn signatures(&mut self, tx: Txid) -> Result<Result<[Vec<Signature>; 2], Carried>, WriterError> {
        let request = self.request()?;
        let person = self.operation(tx)?.origin.filter(|origin| matches!(origin, Origin::Person(_)));
        let mut signatures = [vec![], vec![]];
        for (address, own) in self.addresses.signers.iter().zip(&mut signatures) {
            let waits = |why: String| Ok(Err(Carried::Done(Step::Waits(why))));
            // the line of a person that no other signer can have signed; the journal knows it before the signer does
            let unsigned = match person {
                Some(origin) if self.network.journal.ask(origin, address)? => Some(origin),
                _ => None,
            };
            match (ask(address, &request), unsigned) {
                (Ok(AnswerForm::Signatures(found)), _) => *own = found,
                (Ok(AnswerForm::No(why)), Some(origin)) if why == NOT_ALLOWED => {
                    self.network.journal.add(Entry::Unsigned(origin))?;
                    let reason = format!(
                        "the signer at {address} has no permission for it, and a person has to order it again behind \
                         both permissions"
                    );
                    return Ok(Err(Carried::Done(Step::Dropped { reason })));
                }
                (Ok(AnswerForm::No(why)), _) => {
                    return Ok(Err(Carried::Refused(format!("the signer at {address} refuses: {why}"))));
                }
                (Ok(AnswerForm::Later(why)), _) => return waits(format!("the signer at {address} signs later: {why}")),
                (Err(e), _) => return waits(e.to_string()),
            }
        }
        Ok(Ok(signatures))
    }

    /// The complete logs, with the last operation of the files as the newest one.
    pub(crate) fn request(&self) -> Result<Request, WriterError> {
        let files = &self.network.files;
        let logs = files.chain().into_iter().filter_map(|log| files.file(log));
        let logs = logs.map(rgb_names::audit_log::file::save).collect::<Result<_, _>>()?;
        Ok(Request { logs, others: files.copy().others.clone() })
    }

    /// Gives a signed operation to the nameservers, its buyer and the network.
    pub(crate) fn send(&mut self, tx: Txid, sales: &mut dyn Sales) -> Result<Carried, WriterError> {
        let built = self.operation(tx)?.clone();
        let log = built.log();
        if self.network.path(log).last() != Some(&tx) {
            self.network.put_last(&built)?;
        }
        if let Err(missing) = self.nameservers.give(&self.network.files, log, tx, NAMESERVERS) {
            let why: Vec<_> = missing.iter().map(ToString::to_string).collect();
            let why = format!("fewer than {NAMESERVERS} nameservers have the operation: {}", why.join("; "));
            let is_refused = missing.iter().any(Missing::is_by_node);
            return Ok(if is_refused { Carried::Refused(why) } else { Carried::Done(Step::Waits(why)) });
        }
        self.answer(tx, sales)?;
        match node::send(&self.network.node, built.tx()) {
            Ok(()) => Ok(Carried::Done(Step::Sent { tx, fee: built.fee() })),
            Err(SourceError::Refused { message, .. }) => {
                Ok(Carried::Refused(format!("the node refuses it: {message}")))
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// What a step does about the next line.
enum Next {
    Line(Line, Origin),
    Done(Step),
    Nothing,
}

/// How far an operation came.
pub(crate) enum Carried {
    Done(Step),
    /// A signer or a node refuses this version.
    Refused(String),
}

impl From<Carried> for Step {
    fn from(carried: Carried) -> Self {
        match carried {
            Carried::Done(step) => step,
            Carried::Refused(why) => Step::Waits(why),
        }
    }
}

/// Writes a log of the registrar into the journal of a folder. The first one is the root, and each other one lies ready
/// for a link. A log with other offline keys needs a person who wants them.
pub fn add_log(folder: &Path, log: &OwnLog, wants_new_offline_keys: bool) -> Result<(), WriterError> {
    let _held = hold(folder)?;
    let mut journal = Journal::open(folder, None)?;
    let is_same = journal.logs.last().is_none_or(|before| has_same_offline_keys(&before.keys, &log.keys));
    if !is_same && !wants_new_offline_keys {
        return Err(WriterError::OtherOfflineKeys);
    }
    if journal.log(log.id()).is_none() { Ok(journal.add_log(log)?) } else { Ok(()) }
}
