//! A wallet from its seed or from a backup file. Both can miss a name, a commit or another asset, so no asset moves
//! before the wallet has looked for them.
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::SystemTime;

use bitcoin::{OutPoint, ScriptBuf, Txid};
use rgb_lib::ConsignmentExt;
use rgb_names::replay::Holder;
use rgb_names::token::name_token;
use rgb_names_chain::{Electrum, OutputState, Source, SourceError, Unknown, at_one_tip};
use rgb_names_verify::read_name;

use crate::backup;
use crate::error::WalletError;
use crate::payments::placeholder;
use crate::publisher;
use crate::report::{Deed, End, News, Report, Wait};
use crate::rgb::Rgb;
use crate::store::{self, Record, Restore, Sent, Settings, State};
use crate::transactions::{self, BuildError, Coin};
use crate::wallet::{RGB, SETTINGS, STATE, Wallet, new_folder, read_root};

/// The commit keys that a restore looks at.
const COMMIT_KEYS: u32 = 1_000;
/// With an Electrum server the look ends after this number of keys in a row without a history.
const GAP: usize = 20;
/// rgb-lib always finds an output on one of this number of first owner scripts.
const SCANNED: u32 = 20;
/// Bitcoin Core keeps an unconfirmed transaction for 14 days, in seconds. Until then an earlier one can still confirm.
const MEMPOOL_TIME: u64 = 14 * 24 * 60 * 60;

/// What the user has of the wallet.
#[derive(Clone, Copy, Debug)]
pub struct RestoreOrder<'a> {
    /// The seed file, which only its owner can read.
    pub seed: &'a Path,
    /// The names of the wallet. A claim does not show its label, so the seed alone does not find them.
    pub labels: &'a [String],
    /// The newest backup file and a file with its password.
    pub backup: Option<(&'a Path, &'a Path)>,
    /// The fee rate of the transactions that take the bitcoin of old commits back, in sat/vB.
    pub fee_rate: Option<u64>,
}

/// What the user gave up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Loss {
    /// The outputs that the wallet can spend now.
    pub outputs: Vec<OutPoint>,
    /// The names with an unknown state, for which the wallet does not look any more.
    pub labels: Vec<String>,
}

/// What one look for the names and the commits of a restored wallet found.
#[derive(Default)]
struct Found {
    reports: Vec<Report>,
    /// A transaction that can bring a name from before the restore, whose token is not imported yet.
    claim: Option<Txid>,
    unknown: Vec<(String, Unknown)>,
    /// The server does not tell what a script of the wallet holds.
    hidden: Option<SourceError>,
    /// The outputs of old commits with the index of their key. Only a transaction of this wallet can spend them now.
    commits: Vec<(u32, Coin)>,
}

impl Found {
    fn add(&mut self, label: Option<&str>, news: News) {
        self.reports.push(Report { label: label.map(str::to_owned), news });
    }

    /// The reason why no asset may move, if there is one.
    fn is_open(&self) -> bool {
        self.claim.is_some() || !self.unknown.is_empty() || self.hidden.is_some()
    }
}

impl State {
    /// The claim of a registration that comes from the backup file, until its token is imported.
    fn old_claim(&self, label: &str) -> Option<Txid> {
        let name = self.names.get(label).filter(|name| name.token.is_none())?;
        let attempt = name.attempt.as_ref().filter(|attempt| attempt.commit.old)?;
        Some(attempt.claim.as_ref()?.txid())
    }

    /// True if no transaction from before the restore can confirm any more, every sweep has, and no registration of the
    /// backup file is open.
    fn is_last_look(&self, now: u64) -> bool {
        let over = |restore: &Restore| now.saturating_sub(restore.started) > MEMPOOL_TIME && restore.sweeps.is_empty();
        let mut open = self.names.values().filter_map(|name| name.attempt.as_ref());
        self.restore.as_ref().is_some_and(over) && !open.any(|attempt| attempt.commit.old)
    }

    /// The state of a wallet that starts again. An order of the file without a sent transaction is dropped, because the
    /// wallet may have carried it out after the backup. For the same reason a sent one is marked as old.
    fn restored(mut self, labels: &[String], from_file: bool, fee_rate: Option<u64>, now: u64) -> Self {
        for name in self.names.values_mut() {
            let unsent = |renewal: &store::Renewal| renewal.payment.as_ref().is_none_or(|payment| !payment.sent);
            let dropped = name.renewal.take_if(|renewal| unsent(renewal)).is_some();
            if dropped || (name.wanted && name.attempt.is_none()) {
                name.end = Some(End::OldOrder.to_string());
            }
            name.wanted &= name.attempt.is_some();
            let commit = name.attempt.iter_mut().map(|attempt| &mut attempt.commit);
            let payment = name.renewal.iter_mut().filter_map(|renewal| Some(&mut renewal.payment.as_mut()?.tx));
            commit.chain(payment).for_each(|sent| sent.old = true);
        }
        self.sends.iter_mut().for_each(|sent| sent.old = true);
        for label in labels {
            self.names.entry(label.clone()).or_default();
        }
        // the lost wallet may have signed or withdrawn more, so no text and no record key of the file counts
        for record in self.records.values_mut() {
            let end = (record.live || record.order.is_some()).then(|| End::OldRecord.to_string());
            let invoices = std::mem::take(&mut record.invoices);
            *record = Record { invoices, end: end.or(record.end.take()), ..Record::default() };
        }
        let before = self.restore.take().unwrap_or_default();
        self.importing = None;
        self.gone.clear();
        self.unsent.clear();
        self.restore = Some(Restore {
            started: now,
            from_file,
            labels: self.names.keys().cloned().chain(before.labels).collect(),
            fee_rate,
            sweeps: before.sweeps,
            revealed: None,
            scanned: false,
            seen: None,
            looked: false,
            locked: true,
        });
        self
    }
}

impl Wallet {
    /// Creates a wallet in a new or empty folder from its seed, and from a backup file if there is one. The first
    /// [`Wallet::advance`] looks for its names. After an error the folder is empty again.
    pub fn restore(
        folder: &Path,
        root: &[u8],
        settings: &Settings,
        order: &RestoreOrder,
        now: u64,
    ) -> Result<(), WalletError> {
        let (paid, network) = read_root(root, settings)?;
        publisher::open_all(&settings.publishers)?;
        order.labels.iter().try_for_each(|label| paid.check_label(label))?;
        Self::check_fee_rate(order.fee_rate)?;
        let mnemonic = store::read_seed(order.seed)?;
        let backup = order.backup.map(|(file, password)| Ok::<_, WalletError>((file, store::read_password(password)?)));
        let backup = backup.transpose()?;
        new_folder(folder, root, network, &mnemonic)?;
        let fill = || {
            let state = match &backup {
                Some((file, password)) => {
                    backup::unpack(folder, file, password, &settings.root_id, network, &mnemonic)?
                }
                None => State::default(),
            };
            Rgb::open(&folder.join(RGB), network, &mnemonic, &settings.electrum)?;
            // the lock is on the disk before the first call that goes online
            let state = state.restored(order.labels, backup.is_some(), order.fee_rate, now);
            store::write_json(&folder.join(STATE), &state)?;
            store::write_json(&folder.join(SETTINGS), settings)
        };
        fill().inspect_err(|_| empty(folder))
    }

    /// Looks for more names and for old commits, also in a wallet that was not restored, which knows all its outputs.
    pub fn find(&mut self, labels: &[String], fee_rate: Option<u64>, now: u64) -> Result<(), WalletError> {
        labels.iter().try_for_each(|label| self.root.check_label(label))?;
        Self::check_fee_rate(fee_rate)?;
        self.change(|state| {
            for label in labels {
                state.names.entry(label.clone()).or_default();
            }
            let new = Restore { looked: true, scanned: true, ..Restore::default() };
            let restore = state.restore.get_or_insert(new);
            if restore.looked {
                (restore.started, restore.looked) = (now, false);
            }
            restore.seen = None;
            restore.labels.extend(labels.iter().cloned());
            restore.fee_rate = fee_rate.or(restore.fee_rate);
        })
    }

    /// Lets assets move although unknown outputs can hold an asset, which is lost then. A claim on its way is not lost.
    pub fn accept_loss(&mut self, now: u64) -> Result<Loss, WalletError> {
        if self.state.restore.is_none() {
            return Err(WalletError::NotRestored);
        }
        self.check()?;
        let found = self.look_for_names(now)?;
        if let Some(claim) = found.claim {
            return Err(WalletError::ClaimOnItsWay(claim));
        }
        let labels: Vec<String> = found.unknown.into_iter().map(|(label, _)| label).collect();
        let locked = self.state.restore.as_ref().is_some_and(|restore| restore.locked);
        let outputs = if locked { self.unknown_outputs()? } else { vec![] };
        let loss = Loss { outputs, labels };
        self.change_restore(|restore| {
            restore.locked = false;
            restore.labels.retain(|label| !loss.labels.contains(label));
        })?;
        Ok(loss)
    }

    /// A restored wallet starts with the consistency check of rgb-lib, because its file can be too old. The server
    /// must have the blocks of the own node before the scan, because a scan of a late one hides outputs and sends.
    pub(crate) fn check(&mut self) -> Result<(), WalletError> {
        let Some(restore) = &self.state.restore else {
            return Ok(());
        };
        let (from_file, scanned) = (restore.from_file, restore.scanned);
        if scanned && self.rgb.is_online() {
            return Ok(());
        }
        self.check_server()?;
        if !scanned {
            self.rgb.deep_scan()?;
        }
        match self.rgb.online() {
            Err(rgb_lib::Error::Inconsistency { .. }) if from_file => return Err(WalletError::OldBackup),
            result => result?,
        };
        if scanned { Ok(()) } else { self.change_restore(|restore| restore.scanned = true) }
    }

    /// Comes before each call that sends an asset or puts one on a free output.
    pub(crate) fn before_moving(&mut self, now: u64) -> Result<(), WalletError> {
        if self.state.restore.is_some() {
            self.check()?;
            let found = self.look_for_names(now)?;
            if let Some(claim) = found.claim {
                return Err(WalletError::ClaimOnItsWay(claim));
            }
            if let Some((label, why)) = found.unknown.into_iter().next() {
                return Err(WalletError::NameUnknown { label, why });
            }
            if let Some(why) = found.hidden.filter(|_| self.state.restore.as_ref().is_some_and(|r| r.locked)) {
                return Err(why.into());
            }
            let outputs = self.unlock()?;
            if !outputs.is_empty() {
                return Err(WalletError::Locked(outputs));
            }
        }
        self.before_building()
    }

    /// Imports the names of a restored wallet and takes the bitcoin of old commits back. A look is a scan for Bitcoin
    /// Core, so there is one for each block when no work is open.
    pub(crate) fn advance_restore(&mut self, now: u64) -> Result<Vec<Report>, WalletError> {
        if self.state.restore.is_none() {
            return Ok(vec![]);
        }
        let looked = self.tip(now).and_then(|tip| {
            let seen = self.state.restore.as_ref().is_some_and(|restore| restore.seen == Some(tip.hash));
            let found = if seen { None } else { Some(self.look_for_names(now)?) };
            Ok((tip.hash, found))
        });
        let (tip, found) = match looked {
            Err(e) if !e.stops_all() => return Ok(vec![Report { label: None, news: News::Failed(e) }]),
            looked => looked?,
        };
        let looks = found.is_some();
        let mut found = found.unwrap_or_default();
        for (key, coin) in std::mem::take(&mut found.commits) {
            match self.sweep(key, &coin, now) {
                Err(e) if !e.stops_all() => found.add(None, News::Failed(e)),
                news => news?.into_iter().for_each(|news| found.add(None, news)),
            }
        }
        let seen = found.reports.is_empty().then_some(tip);
        if !found.is_open() {
            match self.unlock() {
                Err(e) if !e.stops_all() => found.add(None, News::Failed(e)),
                outputs => {
                    let outputs = outputs?;
                    if !outputs.is_empty() {
                        found.add(None, News::Waits(Wait::UnknownOutputs(outputs)));
                    }
                }
            }
            let looked = looks && self.state.is_last_look(now);
            self.change_restore(|restore| {
                restore.looked |= looked;
                restore.seen = seen;
            })?;
        }
        Ok(found.reports)
    }

    /// Changes the state of the restore, and drops it when nothing is left to do.
    fn change_restore(&mut self, change: impl FnOnce(&mut Restore)) -> Result<(), WalletError> {
        self.change(|state| {
            if let Some(restore) = &mut state.restore {
                change(restore);
            }
            state.restore.take_if(|restore| restore.looked && !restore.locked);
        })
    }

    /// Removes the lock if each coloured output is known. Else it gives the unknown ones.
    fn unlock(&mut self) -> Result<Vec<OutPoint>, WalletError> {
        if self.state.restore.as_ref().is_none_or(|restore| !restore.locked) {
            return Ok(vec![]);
        }
        let outputs = self.unknown_outputs()?;
        if outputs.is_empty() {
            self.change_restore(|restore| restore.locked = false)?;
        }
        Ok(outputs)
    }

    /// Fails if the Electrum server of rgb-lib does not have the last block of the own node.
    fn check_server(&mut self) -> Result<(), WalletError> {
        if self.settings.core.is_none() {
            return Ok(());
        }
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |time| time.as_secs());
        let tip = self.tip(now)?;
        match Electrum::block_of(&self.settings.electrum, tip.height, &self.limits)? {
            (_, Some(hash)) if hash == tip.hash => Ok(()),
            (_, Some(_)) => Err(SourceError::OtherTip.into()),
            (server, None) => Err(WalletError::ServerLate { server, tip: tip.height }),
        }
    }

    /// The coloured outputs that can hold an asset that rgb-lib does not know. The owner output of a claim that is on
    /// the disk is known.
    pub fn unknown_outputs(&mut self) -> Result<Vec<OutPoint>, WalletError> {
        self.check()?;
        let known = self.own_spends();
        let mut outputs = self.rgb.free_outputs()?;
        outputs.retain(|output| !known.contains(&output.txid));
        Ok(outputs)
    }

    /// The transactions on the disk that spend the output of a commit. An open receive protects the owner output of
    /// such a claim until its import.
    fn own_spends(&self) -> BTreeSet<Txid> {
        let attempts = self.state.names.values().filter_map(|name| name.attempt.as_ref());
        let sent = attempts.flat_map(|attempt| attempt.claim.iter().chain(&attempt.cancel));
        sent.chain(self.state.restore.iter().flat_map(|restore| &restore.sweeps)).flat_map(Sent::versions).collect()
    }

    fn look_for_names(&mut self, now: u64) -> Result<Found, WalletError> {
        let mut found = Found::default();
        let Some(restore) = self.state.restore.clone().filter(|restore| !restore.looked) else {
            return Ok(found);
        };
        let source = self.source()?;
        // the commits come first: a claim that confirms between the two looks then shows in the state of its name
        self.look_at_commits(&*source, now, &mut found)?;
        for label in &restore.labels {
            match self.look_at_name(&*source, label, now, &mut found) {
                Ok(()) => found.claim = found.claim.or_else(|| self.state.old_claim(label)),
                Err(WalletError::Source(why @ SourceError::LongHistory { .. })) => {
                    found.add(Some(label), News::Failed(why.clone().into()));
                    found.hidden = Some(why);
                }
                Err(WalletError::Unknown(why)) => {
                    found.add(Some(label), News::Waits(Wait::Unknown(why.to_string())));
                    found.unknown.push((label.clone(), why));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(found)
    }

    /// Finds the unspent outputs on the commit keys of the seed, and what is on its way from them.
    fn look_at_commits(&mut self, source: &dyn Source, now: u64, found: &mut Found) -> Result<(), WalletError> {
        let script = |index| Ok(transactions::key_script(&self.keys.commit(index)?));
        let scripts = (0..COMMIT_KEYS).map(script).collect::<Result<Vec<_>, WalletError>>()?;
        let mut asked = scripts.clone();
        let outputs = loop {
            match at_one_tip(source, now, |tip| source.unspent(&asked, GAP, tip)) {
                // anybody can pay to the script of a sent commit, so the others count without it
                Err(SourceError::LongScript { script, why }) if asked.contains(&script) => {
                    asked.retain(|other| *other != script);
                    let why = SourceError::LongScript { script, why };
                    found.add(None, News::Failed(why.clone().into()));
                    found.hidden = Some(why);
                }
                found => break found?.1,
            }
        };
        let open: Vec<OutPoint> = self.open_commits().collect();
        let known = self.own_spends();
        let (mut next_key, mut unspent) = (self.state.next_key, vec![]);
        for output in outputs {
            let index = (0u32..).zip(&scripts).find(|(_, script)| **script == output.output.script_pubkey);
            let Some((index, _)) = index else { continue };
            next_key = next_key.max(index.saturating_add(1));
            unspent.push(output.outpoint);
            match source.spender(&output.outpoint)? {
                Some(txid) if !known.contains(&txid) => {
                    found.claim = Some(txid);
                    found.add(None, News::Waits(Wait::ClaimOnItsWay(txid)));
                }
                _ if open.contains(&output.outpoint) => (),
                _ => found.commits.push((index, Coin { outpoint: output.outpoint, output: output.output })),
            }
        }
        self.change(|state| {
            state.next_key = next_key;
            if let Some(restore) = &mut state.restore {
                restore.sweeps.retain(|sweep| spent_by(sweep).is_some_and(|output| unspent.contains(&output)));
            }
        })
    }

    /// The outputs of the commits whose registration is on the disk.
    fn open_commits(&self) -> impl Iterator<Item = OutPoint> {
        self.state.names.values().filter_map(|name| Some(name.attempt.as_ref()?.coin()?.outpoint))
    }

    /// Imports the token of a name if its owner output belongs to the seed and is unspent.
    fn look_at_name(
        &mut self,
        source: &dyn Source,
        label: &str,
        now: u64,
        found: &mut Found,
    ) -> Result<(), WalletError> {
        let standing = read_name(source, &self.root, label, now)?.standing;
        let holder = standing.settled.state.holder_at(standing.tip);
        let output = |holder: Option<&Holder>| holder.map(|holder| holder.owner.outpoint);
        self.forget_import(label, output(holder))?;
        if let Some(latest) = standing.confirmed.state.holder_at(standing.tip)
            && Some(latest.owner.outpoint) != output(holder)
            && !self.own_spends().contains(&latest.owner.outpoint.txid)
            && self.rgb.script_index(&latest.owner.script)?.is_some()
        {
            found.claim = Some(latest.owner.outpoint.txid);
            let at = latest.claimed_at.height.saturating_add(self.root.numbers().confirmations.saturating_sub(1));
            found.add(Some(label), News::Waits(Wait::Depth { at }));
            return Ok(());
        }
        let Some(holder) = holder else {
            return Ok(());
        };
        let outpoint = holder.owner.outpoint;
        if self.rgb.knows(name_token(&self.root, label, outpoint)?.contract_id())? {
            return Ok(());
        }
        let index = self.rgb.script_index(&holder.owner.script)?;
        let output = at_one_tip(source, now, |tip| source.output(&outpoint, tip))?.1;
        if output == OutputState::NotConfirmed {
            // a server that shows no such transaction proves nothing
            found.claim = Some(outpoint.txid);
            found.add(Some(label), News::Waits(Wait::OwnerOutput));
            return Ok(());
        }
        let unspent = matches!(output, OutputState::Unspent(_));
        let attempt = self.state.names.get(label).and_then(|name| name.attempt.clone());
        let attempt = attempt.filter(|attempt| attempt.owner == holder.owner.script);
        let own = match index {
            Some(index) if unspent && source.spender(&outpoint)?.is_none() => index,
            _ => {
                self.forget_import(label, None)?;
                if let Some(attempt) = attempt.filter(|_| !unspent) {
                    // the lost wallet finished the registration of the file and moved the token later
                    self.drop_attempt(label, &attempt, false)?;
                    let news = self.end_name(label, End::Moved)?;
                    news.into_iter().for_each(|news| found.add(Some(label), news));
                    return Ok(());
                }
                let end = Some(End::Moved.to_string());
                if self.state.names.get(label).is_none_or(|name| name.end != end) {
                    self.change_name(label, |name| name.end = end)?;
                    found.add(Some(label), News::Ended(End::Moved));
                }
                return Ok(());
            }
        };
        let revealed = self.state.restore.as_ref().and_then(|restore| restore.revealed);
        if own >= SCANNED && revealed.is_none_or(|index| index < own) && !self.rgb.has_output(&outpoint)? {
            self.rgb.reveal(own, now)?;
            self.change_restore(|restore| restore.revealed = Some(own))?;
            found.claim = Some(outpoint.txid);
            found.add(Some(label), News::Waits(Wait::Start));
            return Ok(());
        }
        // a file from the time of the registration holds the receive of the owner script
        let receive = attempt.map(|attempt| attempt.receive);
        let news = match self.import(label, receive, holder)? {
            Some(asset_id) => News::Did(Deed::Import { asset_id, expiry: holder.expiry }),
            None => {
                found.claim = Some(outpoint.txid);
                News::Waits(Wait::OwnerOutput)
            }
        };
        found.add(Some(label), news);
        Ok(())
    }

    /// Sends the output of an old commit to the wallet, or gives None if it does not pay its fee.
    fn sweep(&mut self, key: u32, coin: &Coin, now: u64) -> Result<Option<News>, WalletError> {
        let Some(restore) = self.state.restore.clone() else {
            return Ok(None);
        };
        let Some(mut rate) = self.fee_rate(restore.fee_rate)? else {
            return Ok(Some(News::Waits(Wait::FeeRate)));
        };
        if restore.fee_rate.is_none() {
            rate = transactions::cancel_rate(rate, coin.output.value.to_sat());
        }
        let before = restore.sweeps.iter().find(|sweep| spent_by(sweep) == Some(coin.outpoint));
        let (coins, replaced) = (std::slice::from_ref(coin), before.map(|before| before.fee));
        let build = |to: &ScriptBuf| transactions::payment(coins, &[], to, Some(rate), replaced);
        let rises = before.is_none_or(|before| before.is_raised_by(rate));
        // anybody can pay an output to the key of a commit that does not hold its fee
        let is_poor = rises && matches!(build(&placeholder()), Err(BuildError::Funds { .. }));
        if let Some(before) = before.filter(|_| is_poor || !rises) {
            match self.broadcast(&before.tx) {
                Err(WalletError::Source(SourceError::Refused { .. })) if is_poor => {
                    self.change_restore(|restore| restore.sweeps.retain(|sweep| sweep != before))?;
                }
                sent => return sent.map(|()| Some(News::Waits(Wait::Cancel(before.txid())))),
            }
        }
        if is_poor {
            return Ok(None);
        }
        let to = match before.and_then(Sent::change) {
            Some(change) => change.clone(),
            None => self.script()?,
        };
        let tip = self.tip(now)?.height;
        let sent = self.sign(build(&to)?, 0, coins, Some(key), tip, before)?;
        let (tx, txid, fee) = (sent.tx.clone(), sent.txid(), sent.fee);
        let value = tx.output.iter().map(|output| output.value.to_sat()).fold(0, u64::saturating_add);
        self.change_restore(|restore| {
            restore.sweeps.retain(|sweep| spent_by(sweep) != Some(coin.outpoint));
            restore.sweeps.push(sent);
        })?;
        self.broadcast(&tx)?;
        Ok(Some(News::Did(Deed::Sweep { txid, value, fee })))
    }
}

/// The output of the old commit that the transaction takes.
fn spent_by(sweep: &Sent) -> Option<OutPoint> {
    Some(sweep.tx.input.first()?.previous_output)
}

/// Removes what a failed restore wrote into its new folder.
fn empty(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        // the first error is the one that counts
        let _ = if path.is_dir() { fs::remove_dir_all(&path) } else { fs::remove_file(&path) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::key::{Keypair, Secp256k1};
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{Transaction, transaction};
    use rgb_names::numbers::Numbers;
    use rgb_names::root::{ChainNet, PaidRoot, Parameters};
    use rgb_names_chain::Limits;
    use std::path::PathBuf;
    use store::{Attempt, Importing, Invoice, Name, Payment, RecordOrder, Renewal, Token};

    const NOW: u64 = 1_900_000_000;

    fn sent(output: u32) -> Sent {
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::from_consensus(output),
            input: vec![],
            output: vec![],
        };
        Sent { tip: 100, ..Sent::of_rgb_lib(tx) }
    }

    fn attempt() -> Attempt {
        Attempt {
            key: 0,
            receive: 1,
            owner: ScriptBuf::new(),
            change: ScriptBuf::new(),
            commit: sent(1),
            claim: None,
            cancel: None,
            reason: None,
        }
    }

    fn renewal(is_sent: Option<bool>) -> Renewal {
        let payment = |is_sent| Payment { tx: sent(2), units: 1, value: 1, sent: is_sent };
        let holder = OutPoint::null();
        Renewal { units: 1, holder, accept_late: false, fee_rate: None, payment: is_sent.map(payment) }
    }

    #[test]
    fn a_file_keeps_only_orders_whose_transaction_was_sent() {
        let order = |wanted, attempt, renewal| Name { wanted, attempt, renewal, ..Name::default() };
        let names = [
            ("ordered", order(true, None, None)),
            ("committed", order(true, Some(attempt()), None)),
            ("unsigned", order(false, None, Some(renewal(None)))),
            ("signed", order(false, None, Some(renewal(Some(false))))),
            ("paid", order(false, None, Some(renewal(Some(true))))),
            ("held", Name::default()),
        ];
        let names = names.map(|(label, name)| (label.into(), name)).into();
        let before = State { names, sends: vec![sent(5)], unsent: vec!["a PSBT".into()], ..State::default() };
        let after = before.clone().restored(&["asked".into(), "held".into()], true, Some(3), NOW);
        for label in ["ordered", "unsigned", "signed"] {
            assert_eq!(after.names[label], Name { end: Some(End::OldOrder.to_string()), ..Name::default() });
        }
        // the lost wallet can have signed a later version of each kept transaction
        let mut kept = before.clone();
        for name in kept.names.values_mut() {
            name.attempt.iter_mut().for_each(|attempt| attempt.commit.old = true);
            let payments = name.renewal.iter_mut().flat_map(|renewal| &mut renewal.payment);
            payments.for_each(|payment| payment.tx.old = true);
        }
        for label in ["committed", "paid", "held"] {
            assert_eq!(after.names[label], kept.names[label]);
        }
        assert_eq!((after.sends, after.unsent), (vec![Sent { old: true, ..sent(5) }], vec![]));
        let restore = after.restore.expect("an open restore");
        let labels: Vec<&str> = restore.labels.iter().map(String::as_str).collect();
        assert_eq!(labels, ["asked", "committed", "held", "ordered", "paid", "signed", "unsigned"]);
        assert_eq!((restore.started, restore.from_file, restore.fee_rate), (NOW, true, Some(3)));
        assert!(restore.locked && !restore.looked);
    }

    #[test]
    fn the_wallet_looks_for_14_days_and_until_each_sweep_and_registration_is_over() {
        let days = |count: u64| NOW + count * 24 * 60 * 60;
        let state = State::default().restored(&[], true, None, NOW);
        assert_eq!(
            [0, days(0), days(14), days(14) + 1].map(|now| state.is_last_look(now)),
            [false, false, false, true]
        );
        let mut sweeps = state.clone();
        sweeps.restore.as_mut().expect("an open restore").sweeps.push(sent(1));
        assert!(!sweeps.is_last_look(days(30)));
        for old in [true, false] {
            let mut registers = state.clone();
            let attempt = Attempt { commit: Sent { old, ..sent(1) }, ..attempt() };
            registers.names.insert("alice".into(), Name { attempt: Some(attempt), ..Name::default() });
            assert_eq!(registers.is_last_look(days(30)), !old);
        }
    }

    #[test]
    fn only_the_claim_of_a_registration_from_the_file_waits_for_its_import() {
        let claim = sent(3);
        let name = Name { wanted: true, attempt: Some(attempt()), ..Name::default() };
        let mut state = State { names: [("alice".into(), name)].into(), ..State::default() };
        let mut waits = |change: &dyn Fn(&mut Name)| {
            change(state.names.get_mut("alice").expect("the name"));
            state.old_claim("alice")
        };
        assert_eq!(waits(&|name| name.attempt.as_mut().expect("a commit").claim = Some(sent(3))), None);
        assert_eq!(waits(&|name| name.attempt.as_mut().expect("a commit").commit.old = true), Some(claim.txid()));
        let token = Token { holder: OutPoint { txid: claim.txid(), vout: 1 }, asset_id: String::new() };
        assert_eq!(waits(&|name| name.token = Some(token.clone())), None);
        assert_eq!(waits(&|name| *name = Name { attempt: Some(attempt()), ..Name::default() }), None);
        assert_eq!(state.old_claim("bobby"), None);
    }

    #[test]
    fn a_backup_file_brings_no_text_and_no_record_key_back() {
        let invoice = Invoice { text: "rgb:~/~/~/one".into(), expires: NOW };
        let signed = Record {
            live: true,
            valid: 10,
            record_keys: vec![7],
            texts: vec!["a text".into()],
            invoices: vec![invoice.clone()],
            kept_by: ["a publisher".to_owned()].into(),
            looked: NOW,
            ..Record::default()
        };
        let withdrawn = Record { live: false, ..signed.clone() };
        let ordered = Record { order: Some(RecordOrder::Publish), ..Record::default() };
        let records = [("signed", signed), ("withdrawn", withdrawn), ("ordered", ordered)];
        let records = records.map(|(name, record)| (name.to_owned(), record)).into();
        let state = State { records, ..State::default() }.restored(&[], true, None, NOW);
        let left = |end: Option<End>, invoices: &[Invoice]| Record {
            end: end.map(|end| end.to_string()),
            invoices: invoices.to_vec(),
            ..Record::default()
        };
        // a payer can still have the old invoice
        assert_eq!(state.records["signed"], left(Some(End::OldRecord), std::slice::from_ref(&invoice)));
        assert_eq!(state.records["withdrawn"], left(None, &[invoice]));
        assert_eq!(state.records["ordered"], left(Some(End::OldRecord), &[]));
    }

    struct Files {
        folder: tempfile::TempDir,
        contract: Vec<u8>,
        settings: Settings,
    }

    impl Files {
        fn new(key: u8) -> Self {
            let secret = SecretKey::from_slice(&[key; 32]).expect("a key");
            let key = Keypair::from_secret_key(&Secp256k1::new(), &secret).x_only_public_key().0.serialize();
            let network = ChainNet::BitcoinRegtest;
            let parameters = Parameters::new(network, 1_750_000_000, key, Numbers::regtest());
            let (root, contract) = PaidRoot::issue(&parameters, network).expect("a root");
            let settings = Settings {
                root_id: root.contract_id(),
                electrum: "127.0.0.1:1".into(),
                trust_electrum: true,
                core: None,
                rgb_proxy: None,
                publishers: vec![],
            };
            Files { folder: tempfile::tempdir().expect("a folder"), contract, settings }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.folder.path().join(name)
        }

        fn password(&self, name: &str) -> PathBuf {
            store::write_seed(&self.path(name), name).expect("a file");
            self.path(name)
        }

        fn restore(&self, to: &str, seed: &Path, backup: (&Path, &Path)) -> Result<(), WalletError> {
            let order = RestoreOrder { seed, labels: &["alice".into()], backup: Some(backup), fee_rate: None };
            Wallet::restore(&self.path(to), &self.contract, &self.settings, &order, NOW)
        }
    }

    #[test]
    fn a_backup_file_opens_with_its_password_its_seed_and_its_root() {
        let files = Files::new(1);
        let open = |name: &str| Wallet::open(&files.path(name), Limits::default()).expect("a wallet");
        for name in ["first", "second"] {
            Wallet::create(&files.path(name), &files.contract, &files.settings, None).expect("a wallet");
        }
        let (password, wrong) = (files.password("password"), files.password("wrong"));
        let (seed, other_seed, file) = (files.path("first/seed"), files.path("second/seed"), files.path("file"));
        let mut wallet = open("first");
        wallet.change_name("carol", |name| name.fee_rate = Some(7)).expect("a write");
        wallet.backup(&file, &password).expect("a backup file");
        assert_eq!(wallet.backup(&file, &password), Err(WalletError::Exists(file.clone())));
        drop(wallet);

        assert!(matches!(files.restore("new", &seed, (&file, &wrong)), Err(WalletError::Rgb(_))));
        assert_eq!(files.restore("new", &other_seed, (&file, &password)), Err(WalletError::OtherSeed));
        let other = Files::new(2);
        let refused = other.restore("new", &seed, (&file, &password));
        assert_eq!(refused, Err(WalletError::OtherRoot));
        // nothing of a refused file stays
        for files in [&files, &other] {
            assert_eq!(fs::read_dir(files.path("new")).expect("the folder").count(), 0);
        }
        assert_eq!(files.restore("first", &seed, (&file, &password)), Err(WalletError::NotEmpty(files.path("first"))));

        files.restore("new", &seed, (&file, &password)).expect("a restored wallet");
        let wallet = open("new");
        assert_eq!(wallet.state().names["carol"].fee_rate, Some(7));
        let restore = wallet.state().restore.as_ref().expect("an open restore");
        assert_eq!(restore.labels, ["alice".to_owned(), "carol".to_owned()].into());
        assert!(restore.locked && restore.from_file);
    }

    #[test]
    fn a_started_import_ends_with_its_output() {
        let files = Files::new(1);
        Wallet::create(&files.path("wallet"), &files.contract, &files.settings, None).expect("a wallet");
        let mut wallet = Wallet::open(&files.path("wallet"), Limits::default()).expect("a wallet");
        let holder = OutPoint { txid: Txid::all_zeros(), vout: 1 };
        let token = Token { holder, asset_id: String::new() };
        let importing = Importing { label: "alice".into(), receive: None, token };
        wallet.change(|state| state.importing = Some(importing.clone())).expect("a write");
        for (label, owner) in [("alice", Some(holder)), ("bobby", None)] {
            wallet.forget_import(label, owner).expect("no write");
            assert_eq!(wallet.state().importing.as_ref(), Some(&importing));
        }
        wallet.forget_import("alice", Some(OutPoint { vout: 0, ..holder })).expect("a write");
        assert_eq!(wallet.state().importing, None);
    }

    #[test]
    fn a_wallet_that_was_not_restored_has_no_loss_to_accept() {
        let files = Files::new(1);
        Wallet::create(&files.path("wallet"), &files.contract, &files.settings, None).expect("a wallet");
        let mut wallet = Wallet::open(&files.path("wallet"), Limits::default()).expect("a wallet");
        assert_eq!(wallet.accept_loss(NOW), Err(WalletError::NotRestored));
        wallet.find(&["alice".into()], Some(2), NOW).expect("an order");
        let restore = wallet.state().restore.clone().expect("an open restore");
        assert!(!restore.locked && !restore.looked && !restore.from_file);
        assert_eq!((restore.started, restore.fee_rate), (NOW, Some(2)));
        assert_eq!(restore.labels, ["alice".to_owned()].into());
    }
}
