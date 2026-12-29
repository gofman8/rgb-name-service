//! The published record of a name: a delegation of its holder to a record key, and a record of this key with an invoice.
//!
//! The holder never signs a record itself, so that a new delegation can end every record of a stolen record key.
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bitcoin::key::Keypair;
use rgb_lib::{Assignment, ReceiveAmountPolicy, TransferStatus};
use rgb_names::clock::UnixTime;
use rgb_names::select::{Context, Holder, Known, Next, NoNumber, Text, rank};
use rgb_names::text::{Body, RecordKey, Signed, Signer, Statement};
use rgb_names::{bip322, label, uri};

use crate::error::WalletError;
use crate::holding::{Signing, signed};
use crate::nameserver::{Nameserver, NameserverError};
use crate::report::{Deed, End, News, Wait};
use crate::rgb::{PAYMENTS, ReceiveOrder, Target};
use crate::store::{Invoice, Record, RecordOrder};
use crate::wallet::Wallet;

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
/// The RGB proxy takes an invoice for at most 30 days. Its clock can be one minute behind.
pub const MAX_INVOICE_LIFE: u64 = 30 * DAY - 60;
pub const MIN_INVOICE_LIFE: u64 = HOUR;
/// The longest life of a delegation in seconds.
const DELEGATION_LIFE: u64 = 365 * DAY;
/// A delegation lives as long as this number of invoices, so that the list of its records stays short.
const DELEGATION_INVOICES: u64 = 48;
/// The wallet signs a new record when this part of the life of the invoice is left, or this part of its payments.
const LAST_PART: u64 = 4;
/// The time between two looks at the nameservers of a complete record, in seconds.
const LOOK_PAUSE: u64 = HOUR;
/// The same while a nameserver does not keep the record.
const SEND_PAUSE: u64 = 60;
/// The expiry of a record that ends the earlier ones. No clock is before it.
const WITHDRAWN: u64 = 0;
/// The longest time that a new record waits for a nameserver without an answer, in seconds.
const SILENCE: u64 = DAY;
/// The same as a part of the life of the invoice, so that the new record comes before the end of the old one.
const SILENT_PART: u64 = 8;
/// The time between two questions to a nameserver that serves another root, in seconds.
const OTHER_ROOT_PAUSE: u64 = DAY;
/// The time that the answers of one nameserver for one name can take without a rest after them.
const PATIENCE: Duration = Duration::from_secs(10);
/// The shortest rest in seconds, and the least number of times that it is longer than the answers were.
const REST: u64 = 5 * 60;
const REST_TIMES: u64 = 5;
/// After this time for the nameservers of some names, the others wait for the next call of [`Wallet::advance`].
const ROUND: Duration = Duration::from_secs(30);

/// The record that the user wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishRequest<'a> {
    /// A label whose token this wallet holds, or an alias of this wallet.
    pub name: &'a str,
    /// An asset that the wallet knows. None for any asset.
    pub asset_id: Option<&'a str>,
    /// How long one invoice is valid, in seconds. The wallet publishes a new one in time.
    pub valid: u64,
    /// The user accepts a sequence number far above the last one of this wallet.
    pub accept_jump: bool,
}

/// A record of this wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordStatus {
    pub name: String,
    /// The number and the expiry of the last signed record.
    pub signed: Option<(u64, u64)>,
    /// The wallet keeps the record published.
    pub live: bool,
    pub kept_by: Vec<String>,
    /// The nameservers that do not keep the last texts yet.
    pub missing: Vec<String>,
    pub end: Option<String>,
}

/// The texts of a name from every nameserver, and those that gave no answer.
#[derive(Default)]
struct Look {
    texts: Vec<(String, Vec<String>)>,
    silent: Vec<(String, NameserverError)>,
}

/// The time that the nameservers have taken. The wallet is closed for other programs meanwhile.
#[derive(Default)]
pub(crate) struct Asked {
    /// The time of each nameserver for the present name.
    name: BTreeMap<String, Duration>,
    /// The time of all of them in one call of [`Wallet::advance`].
    round: Duration,
}

impl Asked {
    fn ask<T>(&mut self, nameserver: &dyn Nameserver, question: impl FnOnce(&dyn Nameserver) -> T) -> T {
        let start = Instant::now();
        let answer = question(nameserver);
        let time = start.elapsed();
        *self.name.entry(nameserver.address().to_owned()).or_default() += time;
        self.round += time;
        answer
    }
}

impl Look {
    fn all(&self) -> Vec<String> {
        self.texts.iter().flat_map(|(_, texts)| texts).cloned().collect()
    }

    fn silent(&self) -> impl Iterator<Item = News> {
        let silent = self.silent.iter().cloned();
        silent.map(|(address, why)| News::Waits(Wait::Nameserver { address, why }))
    }
}

impl Record {
    /// The last record that this wallet signed.
    fn present(&self) -> Option<Statement> {
        let texts = signed(&self.texts);
        texts.into_iter().map(|text| text.statement().clone()).rfind(Statement::is_record)
    }

    /// The time until which a thief of the record key can sign a record that counts, in Unix seconds.
    fn delegated_until(&self) -> u64 {
        let texts = signed(&self.texts);
        let delegations = texts.iter().map(Signed::statement).filter(|text| !text.is_record());
        delegations.map(|delegation| delegation.expires).max().unwrap_or(0)
    }

    /// True if a nameserver without an answer can still give one that a new record needs. A withdrawal is urgent.
    fn awaits_nameservers(&self, now: u64) -> bool {
        let patience = SILENCE.min(self.valid / SILENT_PART);
        self.live && self.silent.values().any(|since| now < since.saturating_add(patience))
    }

    /// True if nothing is left to do or to tell.
    fn is_over(&self) -> bool {
        let open = self.order.is_some() || self.live || self.end.is_some();
        !open && self.texts.is_empty() && self.invoices.is_empty()
    }
}

impl Wallet {
    /// Orders a record with a new invoice. [`Wallet::advance`] signs and publishes it, and a new one before the invoice
    /// ends.
    pub fn publish(&mut self, request: &PublishRequest, now: u64) -> Result<(), WalletError> {
        let PublishRequest { name, asset_id, valid, accept_jump } = *request;
        if !(MIN_INVOICE_LIFE..=MAX_INVOICE_LIFE).contains(&valid) {
            return Err(WalletError::InvoiceLife { least: MIN_INVOICE_LIFE, most: MAX_INVOICE_LIFE });
        }
        self.settings.rgb_proxy.as_ref().ok_or(WalletError::NoProxy)?;
        if let Some(asset_id) = asset_id {
            self.rgb.check_asset(asset_id)?;
        }
        self.order_record(name, now, |record| {
            (record.order, record.live) = (Some(RecordOrder::Publish), true);
            (record.asset_id, record.valid) = (asset_id.map(str::to_owned), valid);
            record.accept_jump = accept_jump;
        })
    }

    /// Orders the end of every record of a name. [`Wallet::advance`] signs and publishes a record that has expired.
    pub fn withdraw(&mut self, name: &str, accept_jump: bool, now: u64) -> Result<(), WalletError> {
        self.order_record(name, now, |record| {
            (record.order, record.live) = (Some(RecordOrder::Withdraw), false);
            record.accept_jump = accept_jump;
        })
    }

    fn order_record(&mut self, name: &str, now: u64, order: impl FnOnce(&mut Record)) -> Result<(), WalletError> {
        if self.nameservers.is_empty() {
            return Err(WalletError::NoNameserver);
        }
        if label::has_alias_form(name) {
            self.alias_index(name)?;
        } else {
            self.own(name, now)?;
        }
        // the user does not wait for the end of a rest
        self.change(|state| state.resting.clear())?;
        self.change_record(name, |record| {
            (record.end, record.looked) = (None, 0);
            order(record);
        })
    }

    pub(crate) fn change_record(&mut self, name: &str, change: impl FnOnce(&mut Record)) -> Result<(), WalletError> {
        self.change(|state| change(state.records.entry(name.to_owned()).or_default()))
    }

    /// The records that this wallet has signed or will sign.
    pub fn records(&self) -> Vec<RecordStatus> {
        let told = |record: &Record| record.live || record.end.is_some() || !record.texts.is_empty();
        let records = self.state.records.iter().filter(|(_, record)| told(record));
        let status = |(name, record): (&String, &Record)| {
            let addresses = self.nameservers_of(record);
            RecordStatus {
                name: name.clone(),
                signed: record.present().map(|record| (record.seq, record.expires)),
                live: record.live,
                kept_by: addresses.intersection(&record.kept_by).cloned().collect(),
                missing: addresses.difference(&record.kept_by).cloned().collect(),
                end: record.end.clone(),
            }
        };
        records.map(status).collect()
    }

    /// The nameservers that can keep the record.
    fn nameservers_of(&self, record: &Record) -> BTreeSet<String> {
        let addresses = self.nameservers.iter().map(|nameserver| nameserver.address().to_owned());
        addresses.filter(|address| !record.other_root.contains_key(address)).collect()
    }

    /// Lets each nameserver rest that was slow for the last name, so that other programs can open the wallet.
    pub(crate) fn rest_nameservers(&mut self, now: u64) -> Result<(), WalletError> {
        let slow = std::mem::take(&mut self.asked.name).into_iter().filter(|(_, time)| *time >= PATIENCE);
        let rest = |time: Duration| now.saturating_add(time.as_secs().saturating_mul(REST_TIMES).max(REST));
        self.change(|state| {
            state.resting.retain(|_, end| now < *end);
            state.resting.extend(slow.map(|(address, time)| (address, rest(time))));
        })
    }

    /// Signs a new record if one is ordered or needed, and sends the last texts to each nameserver without them.
    pub(crate) fn advance_record(&mut self, name: &str, now: u64) -> Result<Vec<News>, WalletError> {
        self.forget_invoices(name, now)?;
        let Some(record) = self.state.records.get(name).cloned() else {
            return Ok(vec![]);
        };
        if record.order.is_none() && !record.live && record.texts.is_empty() {
            return Ok(vec![]);
        }
        if self.nameservers.is_empty() && (record.live || record.order.is_some()) {
            return Err(WalletError::NoNameserver);
        }
        let complete = self.nameservers_of(&record).is_subset(&record.kept_by);
        let worn = record.live && self.is_worn(&record, now)?;
        let due = record.order.is_some() || worn;
        let pause = if complete { LOOK_PAUSE } else { SEND_PAUSE };
        let guards = record.live || !complete || now < record.delegated_until();
        let rests = !due && (!guards || now < record.looked.saturating_add(pause));
        // a new block can change the holder of a readable name
        let is_checked = record.live && !label::has_alias_form(name);
        let tip = if is_checked { Some(self.tip(now)?.hash) } else { None };
        if rests && (tip.is_none() || record.held_at == tip) {
            return Ok(self.published(name));
        }

        let signing = match self.signing(name, now) {
            Ok(signing) => signing,
            // a complete withdrawal needs the holder only against a thief
            Err(e) if !due && complete && !record.live && !e.stops_all() => return Ok(vec![]),
            Err(WalletError::Logs(why)) => return Ok(vec![News::Waits(Wait::NoLog(why))]),
            Err(WalletError::NotHeld(says)) => return Ok(vec![News::Waits(Wait::Log(says))]),
            Err(WalletError::OtherHolder(token)) => return Ok(vec![News::Waits(Wait::Holder(token))]),
            Err(WalletError::Shallow { at }) => return Ok(vec![News::Waits(Wait::Depth { at })]),
            Err(e) => return Err(e),
        };
        self.change_record(name, |record| record.held_at = tip)?;
        if rests {
            return Ok(self.published(name));
        }
        if self.asked.round >= ROUND {
            return Ok(vec![News::Waits(Wait::Round)]);
        }
        let look = self.look_at_nameservers(name, &record, now);
        self.change_record(name, |record| {
            let since = |address: &String| record.silent.get(address).copied().unwrap_or(now);
            record.silent = look.silent.iter().map(|(address, _)| (address.clone(), since(address))).collect();
        })?;
        let rank = place(&signing.context, &record, &look, complete, now);
        if rank == Place::Replaced && !due {
            self.change_record(name, |record| record.looked = now)?;
            return Ok(vec![]);
        }
        let mut news = vec![];
        if due || rank == Place::Beaten {
            // the number of the next text follows from the texts of every nameserver
            if self.state.records.get(name).is_some_and(|record| record.awaits_nameservers(now)) {
                return Ok(look.silent().collect());
            }
            match self.sign_record(name, &signing.context, &look, worn, now)? {
                News::Did(deed) => news.push(News::Did(deed)),
                other => return Ok(vec![other]),
            }
        }
        let refusals = self.send_texts(&signing, &look, now)?;
        // a record that no nameserver keeps is not published
        let kept = self.state.records.get(name).is_some_and(|record| !record.kept_by.is_empty());
        news.retain(|_| kept);
        news.extend(refusals.into_iter().chain(look.silent()));
        Ok(if news.is_empty() { self.published(name) } else { news })
    }

    /// Drops the invoices that get no payment any more, and a record of which nothing else is left.
    fn forget_invoices(&mut self, name: &str, now: u64) -> Result<(), WalletError> {
        self.change(|state| {
            let Some(record) = state.records.get_mut(name) else { return };
            record.invoices.retain(|invoice| invoice.takes_payments(now));
            if record.is_over() {
                state.records.remove(name);
            }
        })
    }

    /// True if the record needs a new invoice.
    fn is_worn(&self, record: &Record, now: u64) -> Result<bool, WalletError> {
        let Some(invoice) = record.invoices.last() else {
            return Ok(true);
        };
        let transfers = self.rgb.transfers()?;
        let paid = transfers.iter().filter(|transfer| transfer.invoice.as_deref() == Some(&invoice.text));
        let paid = paid.filter(|transfer| transfer.txid.is_some() && transfer.status != TransferStatus::Failed).count();
        Ok(is_worn(invoice.expires, record.valid, paid, now))
    }

    /// What the wallet says about a record without open work.
    fn published(&self, name: &str) -> Vec<News> {
        let Some(record) = self.state.records.get(name) else {
            return vec![];
        };
        let missing: Vec<String> = self.nameservers_of(record).difference(&record.kept_by).cloned().collect();
        if !missing.is_empty() {
            return vec![News::Waits(Wait::Nameservers(missing))];
        }
        if record.kept_by.is_empty() {
            let why = || NameserverError::OtherRoot;
            let refusal = |address: &String| News::Waits(Wait::Nameserver { address: address.clone(), why: why() });
            return record.other_root.keys().map(refusal).collect();
        }
        let live = record.present().filter(|_| record.live);
        live.map(|Statement { seq, expires, .. }| News::Waits(Wait::Record { seq, expires })).into_iter().collect()
    }

    fn look_at_nameservers(&mut self, name: &str, record: &Record, now: u64) -> Look {
        let mut look = Look::default();
        for nameserver in &self.nameservers {
            let address = nameserver.address().to_owned();
            let asked = record.other_root.get(&address);
            if asked.is_some_and(|asked| now < asked.saturating_add(OTHER_ROOT_PAUSE)) {
                continue;
            }
            let rest = self.state.resting.get(&address).filter(|end| now < **end);
            let texts = match rest {
                Some(end) => Err(NameserverError::Rests(UnixTime((*end).into()))),
                None => self.asked.ask(&**nameserver, |nameserver| nameserver.texts(name)),
            };
            match texts {
                Ok(texts) => look.texts.push((address, texts)),
                Err(why) => look.silent.push((address, why)),
            }
        }
        look
    }

    /// Signs the next record, and before it a delegation to a new record key if the last one cannot sign. Gives the deed,
    /// or why it did not sign a record.
    fn sign_record(
        &mut self,
        name: &str,
        context: &Context,
        look: &Look,
        worn: bool,
        now: u64,
    ) -> Result<News, WalletError> {
        let record = self.state.records.get(name).cloned().unwrap_or_default();
        let published = signed(&look.all());
        let withdraws = !record.live;
        let renews = record.order == Some(RecordOrder::Publish) || worn;
        let invoice = record.invoices.last().filter(|_| !renews).cloned();
        let until = match &invoice {
            _ if withdraws => now,
            Some(invoice) => invoice.expires,
            None => now.saturating_add(record.valid),
        };
        // the withdrawal has the URI of a record that it ends, which a new delegation of this wallet can hide already
        let ended = record.present().or_else(|| winner(context, &published, now));
        if withdraws && ended.is_none() {
            // a silent nameserver can have the record
            return look.silent().next().map_or_else(|| self.end_record(name, End::NoRecord), Ok);
        }

        // a thief can have the record key of the ended record
        let mut fresh = withdraws && record.present().is_some();
        let (delegation, record_key, seq) = loop {
            let next = match self.next(name, context, &published, until, fresh)? {
                Ok(next) => next,
                Err(why) => return self.end_record(name, End::Number(why)),
            };
            if next.confirm && !record.accept_jump {
                return Ok(News::Waits(Wait::Jump { seq: next.seq }));
            }
            match next.text {
                Text::Record { delegation, record_key } => break (delegation, record_key, next.seq),
                // it has the highest number and lives longer than the record, so the next text is a record
                Text::Delegation { index } => self.delegate(context, index, next.seq, now)?,
            }
            fresh = false;
        };
        let (uri, expires, new) = match (ended, invoice) {
            (Some(Statement { body: Body::Record { uri }, .. }), _) if withdraws => (uri, WITHDRAWN, None),
            (_, Some(invoice)) => (uri::from_invoice(&invoice.text)?, invoice.expires, None),
            _ => {
                let invoice = self.new_invoice(&record, until)?;
                (uri::from_invoice(&invoice.text)?, until, Some(invoice))
            }
        };
        if uri.len() > uri::MAX_PUBLISHED_URI {
            return Err(WalletError::LongUri);
        }
        let body = Body::Record { uri };
        let (root, name, signer) = (*context.root(), name.to_owned(), Signer::Delegation(delegation));
        let statement = Statement { root, name: name.clone(), signer, seq, expires, body };
        let text = statement.sign_bip340(&self.record_key(&name, &record_key)?)?.encode();
        self.change_record(&name, |record| {
            record.texts.push(text);
            record.invoices.extend(new);
            record.kept_by.clear();
            (record.order, record.accept_jump) = (None, false);
        })?;
        Ok(News::Did(if withdraws { Deed::Withdrawn { seq } } else { Deed::Published { seq, expires } }))
    }

    /// The next text by the texts of this wallet and of the nameservers. A delegation that ends before `until` is too
    /// old for it, and with `fresh` each one is.
    fn next(
        &self,
        name: &str,
        context: &Context,
        published: &[Signed],
        until: u64,
        fresh: bool,
    ) -> Result<Result<Next, NoNumber>, WalletError> {
        let record = self.state.records.get(name).cloned().unwrap_or_default();
        let (own, mut record_keys) = (signed(&record.texts), vec![]);
        for index in record.record_keys.iter().filter(|_| !fresh) {
            record_keys.push(public(&self.keys.record(*index)?));
        }
        let known = Known { own: &own, published, record_keys: &record_keys };
        Ok(context.next(&known, until))
    }

    /// The holder signs a delegation to a new record key, whose index goes to the disk with it.
    fn delegate(&mut self, context: &Context, index: u32, seq: u64, now: u64) -> Result<(), WalletError> {
        let name = context.name();
        let valid = self.state.records.get(name).map(|record| record.valid).unwrap_or_default();
        let life = valid.saturating_mul(DELEGATION_INVOICES).clamp(DAY, DELEGATION_LIFE);
        let statement = Statement {
            root: *context.root(),
            name: name.to_owned(),
            signer: context.signer(),
            seq,
            expires: now.saturating_add(life),
            body: Body::Delegation { record_key: public(&self.keys.record(index)?) },
        };
        let text = match context.holder() {
            Holder::NameKey(_) => statement.sign_bip340(&self.keys.name(self.alias_index(name)?)?)?,
            Holder::Output { script, .. } => {
                let message = statement.text();
                let psbt = self.rgb.sign_psbt(&bip322::psbt(script, message.as_bytes()))?;
                let signature = bip322::from_psbt(script, message.as_bytes(), &psbt)?;
                Signed::new(statement, signature)?
            }
        };
        context.check_delegation(&text)?;
        self.change_record(name, |record| {
            (record.record_keys, record.texts) = (vec![index], vec![text.encode()]);
            record.kept_by.clear();
        })
    }

    fn record_key(&self, name: &str, wanted: &RecordKey) -> Result<Keypair, WalletError> {
        for index in self.state.records.get(name).iter().flat_map(|record| &record.record_keys) {
            let key = self.keys.record(*index)?;
            if public(&key) == *wanted {
                return Ok(key);
            }
        }
        Err(WalletError::NoRecordKey)
    }

    /// An invoice that takes many payments.
    fn new_invoice(&mut self, record: &Record, expires: u64) -> Result<Invoice, WalletError> {
        let proxy = self.settings.rgb_proxy.clone().ok_or(WalletError::NoProxy)?;
        self.check()?;
        let order = ReceiveOrder {
            asset_id: record.asset_id.clone(),
            assignment: Assignment::Any,
            policy: ReceiveAmountPolicy::Whatever,
            expiry: expires,
            proxy,
        };
        let (text, _) = self.rgb.receive(order, Target::Published)?;
        Ok(Invoice { text, expires })
    }

    fn end_record(&mut self, name: &str, end: End) -> Result<News, WalletError> {
        self.change_record(name, |record| {
            (record.order, record.live, record.accept_jump) = (None, false, false);
            record.end = (end != End::NoRecord).then(|| end.to_string());
        })?;
        Ok(News::Ended(end))
    }

    /// Sends the proof with the present texts to each nameserver that answers and does not have them. Gives the reasons
    /// of those that do not keep them.
    fn send_texts(&mut self, signing: &Signing, look: &Look, now: u64) -> Result<Vec<News>, WalletError> {
        let name = signing.context.name();
        let texts: Vec<String> = self.present_texts(&signing.context).iter().map(Signed::encode).collect();
        let (mut proof, mut kept, mut refusals, mut other_root) = (None, vec![], vec![], vec![]);
        for (address, published) in &look.texts {
            if texts.iter().all(|text| published.contains(text)) {
                kept.push((address, true));
                continue;
            }
            if proof.is_none() {
                proof = Some(self.proof_of(signing, now)?);
            }
            let nameserver = self.nameservers.iter().find(|nameserver| nameserver.address() == address);
            let sent = nameserver.zip(proof.as_ref());
            let sent =
                sent.map(|(nameserver, proof)| self.asked.ask(&**nameserver, |nameserver| nameserver.send(proof)));
            kept.push((address, sent == Some(Ok(()))));
            if let Some(Err(why)) = sent {
                if why == NameserverError::OtherRoot {
                    other_root.push((address.clone(), now));
                }
                refusals.push(News::Waits(Wait::Nameserver { address: address.clone(), why }));
            }
        }
        self.change_record(name, |record| {
            record.looked = now;
            record.other_root.extend(other_root);
            for (address, kept) in kept {
                if kept {
                    record.other_root.remove(address);
                    record.kept_by.insert(address.clone());
                } else {
                    record.kept_by.remove(address);
                }
            }
        })?;
        Ok(refusals)
    }
}

/// The record that counts, whether it has expired or not.
fn winner(context: &Context, texts: &[Signed], now: u64) -> Option<Statement> {
    let in_force = context.delegation_in_force(texts, now);
    let records = texts.iter().filter(|text| context.check_record(in_force, text).is_ok()).map(Signed::statement);
    records.max_by_key(|record| rank(record)).cloned()
}

/// The last record of this wallet among all texts of the nameservers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Counts,
    /// Another record wins, or none counts.
    Beaten,
    /// It is a withdrawal, and the holder signed a later delegation with another copy of the wallet.
    Replaced,
}

fn place(context: &Context, record: &Record, look: &Look, complete: bool, now: u64) -> Place {
    let texts = [signed(&record.texts), signed(&look.all())].concat();
    let foreign = context.delegation_in_force(&texts, now).map(Signed::encode);
    let foreign = foreign.filter(|delegation| !record.texts.contains(delegation));
    // a nameserver that kept the withdrawal got every other text after it
    let is_later = |delegation: &String| {
        let mut later = look.texts.iter().filter(|(address, _)| complete || record.kept_by.contains(address));
        later.any(|(_, texts)| texts.contains(delegation))
    };
    let winner = winner(context, &texts, now);
    match winner {
        _ if !record.live && foreign.as_ref().is_some_and(is_later) => Place::Replaced,
        Some(_) if winner == record.present() => Place::Counts,
        None if !record.live => Place::Counts,
        _ => Place::Beaten,
    }
}

/// True in the last part of the life of an invoice, and after all payments but the last part of them.
fn is_worn(expires: u64, valid: u64, payments: usize, now: u64) -> bool {
    let (most, payments) = (u64::from(PAYMENTS), u64::try_from(payments).unwrap_or(u64::MAX));
    expires.saturating_sub(now) < valid / LAST_PART || payments >= most - most / LAST_PART
}

fn public(key: &Keypair) -> RecordKey {
    RecordKey::Bip340(key.x_only_public_key().0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_invoice_comes_before_the_end_of_the_old_one() {
        let (valid, expires) = (8 * DAY, 100 * DAY);
        let worn = |left: u64, payments| is_worn(expires, valid, payments, expires - left);
        assert_eq!([8 * DAY, 2 * DAY, 2 * DAY - 1, 0].map(|left| worn(left, 0)), [false, false, true, true]);
        assert_eq!([1, 74, 75, 100].map(|payments| worn(8 * DAY, payments)), [false, false, true, true]);
        assert!(is_worn(expires, valid, 0, expires + 1));
    }
}
