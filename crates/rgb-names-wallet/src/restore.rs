//! A wallet from its seed or from a backup file. Both can miss a name or another asset, so no asset moves before each
//! coloured output is known or the user accepts the loss.
use std::fs;
use std::path::Path;
use std::time::SystemTime;

use bitcoin::OutPoint;
use rgb_names_chain::{Electrum, SourceError};

use crate::backup;
use crate::buy::write_orders;
use crate::error::WalletError;
use crate::order::Way;
use crate::report::{Deed, End, News, Report, Wait};
use crate::rgb::Rgb;
use crate::store::{self, Record, Restore, Settings, State};
use crate::wallet::{RGB, SETTINGS, STATE, Wallet, check_settings, new_folder};

/// What the user has of the wallet.
#[derive(Clone, Copy, Debug)]
pub struct RestoreOrder<'a> {
    /// The seed file, which only its owner can read.
    pub seed: &'a Path,
    /// The newest backup file and a file with its password.
    pub backup: Option<(&'a Path, &'a Path)>,
}

impl State {
    /// The state of a wallet that starts again. The lost wallet may have done more after the backup.
    fn restored(mut self, from_file: bool) -> Self {
        self.sends.iter_mut().for_each(|sent| sent.old = true);
        // the lost wallet may have signed or withdrawn more, so no text and no record key of the file counts
        for record in self.records.values_mut() {
            let end = (record.live || record.order.is_some()).then(|| End::OldRecord.to_string());
            let invoices = std::mem::take(&mut record.invoices);
            *record = Record { invoices, end: end.or(record.end.take()), ..Record::default() };
        }
        self.gone.clear();
        self.unsent.clear();
        self.given = None;
        self.restore = Some(Restore { from_file, scanned: false });
        self
    }
}

impl Wallet {
    /// Creates a wallet in a new or empty folder from its seed, and from a backup file if there is one. The first
    /// [`Wallet::advance`] looks for its names. After an error the folder is empty again.
    pub fn restore(folder: &Path, settings: &Settings, order: &RestoreOrder) -> Result<(), WalletError> {
        let network = check_settings(settings)?;
        let mnemonic = store::read_seed(order.seed)?;
        let backup = order.backup.map(|(file, password)| Ok::<_, WalletError>((file, store::read_password(password)?)));
        let backup = backup.transpose()?;
        new_folder(folder, network, &mnemonic)?;
        let fill = || {
            let (state, mut orders) = match &backup {
                Some((file, password)) => {
                    backup::unpack(folder, file, password, &settings.root_id, network, &mnemonic)?
                }
                None => Default::default(),
            };
            Rgb::open(&folder.join(RGB), network, &mnemonic, &settings.electrum)?;
            // the lost wallet may have paid the offer, and an offer gets no second payment
            for order in orders.values_mut().filter(|order| order.end.is_none() && order.payment.is_none()) {
                order.end = Some(End::OldOrder.to_string());
            }
            // it can also have built this payment once more on a later log coin
            for order in orders.values_mut().filter(|order| order.end.is_none() && order.way == Way::Append) {
                order.old = true;
            }
            write_orders(folder, &orders)?;
            // the lock is on the disk before the first call that goes online
            store::write_json(&folder.join(STATE), &state.restored(backup.is_some()))?;
            store::write_json(&folder.join(SETTINGS), settings)
        };
        fill().inspect_err(|_| empty(folder))
    }

    /// Lets assets move although unknown outputs can hold an asset, which is lost then. Gives these outputs.
    pub fn accept_loss(&mut self, now: u64) -> Result<Vec<OutPoint>, WalletError> {
        if self.state.restore.is_none() {
            return Err(WalletError::NotRestored);
        }
        self.check()?;
        self.look_for_names(now)?;
        let outputs = self.unknown_outputs()?;
        self.change(|state| state.restore = None)?;
        Ok(outputs)
    }

    /// A restored wallet starts with the consistency check of rgb-lib, because its file can be too old. The server
    /// must have the blocks of the own node before the scan, because a scan of a late one hides outputs and sends.
    pub(crate) fn check(&mut self) -> Result<(), WalletError> {
        let Some(Restore { from_file, scanned }) = self.state.restore else {
            return Ok(());
        };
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
        self.change(|state| state.restore = Some(Restore { from_file, scanned: true }))
    }

    /// Comes before each call that sends an asset or puts one on a free output.
    pub(crate) fn before_moving(&mut self, now: u64) -> Result<(), WalletError> {
        if self.state.restore.is_some() {
            self.check()?;
            self.look_for_names(now)?;
            let outputs = self.unlock()?;
            if !outputs.is_empty() {
                return Err(WalletError::Locked(outputs));
            }
        }
        Ok(())
    }

    /// Imports the names of a restored wallet, and lets assets move when each coloured output is known.
    pub(crate) fn advance_restore(&mut self, now: u64) -> Result<Vec<Report>, WalletError> {
        if self.state.restore.is_none() {
            return Ok(vec![]);
        }
        let failed = |e: WalletError| if e.stops_all() { Err(e) } else { Ok(News::Failed(e)) };
        let mut reports = match self.look_for_names(now) {
            Ok(reports) => reports,
            Err(e) => return Ok(vec![Report { label: None, news: failed(e)? }]),
        };
        let news = match self.unlock() {
            Ok(outputs) if outputs.is_empty() => None,
            Ok(outputs) => Some(News::Waits(Wait::UnknownOutputs(outputs))),
            Err(e) => Some(failed(e)?),
        };
        reports.extend(news.map(|news| Report { label: None, news }));
        Ok(reports)
    }

    /// Removes the lock if each coloured output is known. Else it gives the unknown ones.
    fn unlock(&mut self) -> Result<Vec<OutPoint>, WalletError> {
        let outputs = self.unknown_outputs()?;
        if outputs.is_empty() {
            self.change(|state| state.restore = None)?;
        }
        Ok(outputs)
    }

    /// Fails if the Electrum server of rgb-lib does not have the last block of the own node.
    pub(crate) fn check_server(&mut self) -> Result<(), WalletError> {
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

    /// The coloured outputs that can hold an asset that rgb-lib does not know.
    pub fn unknown_outputs(&mut self) -> Result<Vec<OutPoint>, WalletError> {
        self.check()?;
        Ok(self.rgb.free_outputs(false)?)
    }

    /// Imports the token of each name in the log whose first coin is an unspent output of this wallet.
    fn look_for_names(&mut self, now: u64) -> Result<Vec<Report>, WalletError> {
        let free = self.unknown_outputs()?;
        if free.is_empty() {
            return Ok(vec![]);
        }
        let names = match self.names(now) {
            // a wallet that has no source for a log never bought a name
            Err(WalletError::NoLogs) => return Ok(vec![]),
            names => names?,
        };
        let next = u64::from(names.tip) + 1;
        let sales = names.later.names.iter().filter(|(_, held)| !held.is_over(next));
        let mut reports = vec![];
        for (label, held) in sales.filter(|(_, held)| free.contains(&held.first.first_coin)) {
            // a sold name has only the letters of the label rules
            let Ok(label) = std::str::from_utf8(label) else { continue };
            let asset_id = self.import(label, &held.first)?;
            let news = News::Did(Deed::Import { asset_id, end: held.end });
            reports.push(Report { label: Some(label.to_owned()), news });
        }
        Ok(reports)
    }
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
    use std::path::PathBuf;

    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::{BlockHash, Transaction, transaction};
    use rgb_names::offer::Currency;
    use rgb_names::root::ChainNet;
    use rgb_names_chain::Limits;

    use super::*;
    use crate::order::{Order, PaidFrom, Payment, Way};
    use crate::store::{Given, Invoice, Name, RecordOrder, Sent};

    const NOW: u64 = 1_900_000_000;

    fn transaction() -> Transaction {
        let (version, lock_time) = (transaction::Version::TWO, LockTime::ZERO);
        Transaction { version, lock_time, input: vec![], output: vec![] }
    }

    #[test]
    fn a_backup_file_keeps_the_payments_and_marks_them_as_old() {
        let sent = Sent::of_rgb_lib(transaction());
        let before = State { sends: vec![sent.clone()], unsent: vec!["a PSBT".into()], ..State::default() };
        let after = before.restored(true);
        assert_eq!((after.sends, after.unsent), (vec![Sent { old: true, ..sent }], vec![]));
        assert_eq!(after.restore, Some(Restore { from_file: true, scanned: false }));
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
            kept_by: ["a nameserver".to_owned()].into(),
            looked: NOW,
            ..Record::default()
        };
        let withdrawn = Record { live: false, ..signed.clone() };
        let ordered = Record { order: Some(RecordOrder::Publish), ..Record::default() };
        let records = [("signed", signed), ("withdrawn", withdrawn), ("ordered", ordered)];
        let records = records.map(|(name, record)| (name.to_owned(), record)).into();
        let given = Some(Given { at: BlockHash::all_zeros(), left: vec![] });
        let state = State { records, given, ..State::default() }.restored(true);
        let left = |end: Option<End>, invoices: &[Invoice]| Record {
            end: end.map(|end| end.to_string()),
            invoices: invoices.to_vec(),
            ..Record::default()
        };
        // a payer can still have the old invoice
        assert_eq!(state.records["signed"], left(Some(End::OldRecord), std::slice::from_ref(&invoice)));
        assert_eq!(state.records["withdrawn"], left(None, &[invoice]));
        assert_eq!(state.records["ordered"], left(Some(End::OldRecord), &[]));
        // the nameservers of the new wallet can lack other parts of the log
        assert_eq!(state.given, None);
    }

    struct Files {
        folder: tempfile::TempDir,
        settings: Settings,
    }

    impl Files {
        fn new(root: u8) -> Self {
            let settings = Settings {
                confirmation_depth: None,
                domains: vec![],
                root_id: [root; 32],
                network: ChainNet::BitcoinRegtest,
                electrum: "127.0.0.1:1".into(),
                trust_electrum: true,
                core: None,
                registrar: None,
                chains: [].into(),
                rgb_proxy: None,
                nameservers: vec![],
            };
            Files { folder: tempfile::tempdir().expect("a folder"), settings }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.folder.path().join(name)
        }

        fn password(&self, name: &str) -> PathBuf {
            store::write_seed(&self.path(name), name).expect("a file");
            self.path(name)
        }

        fn restore(&self, to: &str, seed: &Path, backup: (&Path, &Path)) -> Result<(), WalletError> {
            Wallet::restore(&self.path(to), &self.settings, &RestoreOrder { seed, backup: Some(backup) })
        }
    }

    #[test]
    fn a_backup_file_opens_with_its_password_its_seed_and_its_root() {
        let files = Files::new(1);
        let open = |name: &str| Wallet::open(&files.path(name), Limits::default()).expect("a wallet");
        for name in ["first", "second"] {
            Wallet::create(&files.path(name), &files.settings, None).expect("a wallet");
        }
        let (password, wrong) = (files.password("password"), files.password("wrong"));
        let (seed, other_seed, file) = (files.path("first/seed"), files.path("second/seed"), files.path("file"));
        let mut wallet = open("first");
        let carol = Name { token: Some("rgb:token".into()), ..Name::default() };
        wallet.change_name("carol", |name| *name = carol.clone()).expect("a write");
        let order = Order::new("alice", 11, Way::PayFirst, Currency::Bitcoin, 1);
        let paid_from = PaidFrom::Bitcoin("a PSBT".into());
        let payment = Payment { txid: transaction().compute_txid(), transaction: transaction(), paid_from };
        let paid = Order { payment: Some(payment), ..order.clone() };
        wallet.write_order(1, order.clone()).expect("a write");
        wallet.write_order(2, paid.clone()).expect("a write");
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
        assert_eq!(wallet.state().names["carol"], carol);
        assert_eq!(wallet.state().restore, Some(Restore { from_file: true, scanned: false }));
        // nobody knows if the lost wallet has paid the first order
        let ended = Order { end: Some(End::OldOrder.to_string()), ..order };
        assert_eq!(wallet.orders, [(1, ended), (2, paid)].into());
    }

    #[test]
    fn a_wallet_that_was_not_restored_has_no_loss_to_accept() {
        let files = Files::new(1);
        Wallet::create(&files.path("wallet"), &files.settings, None).expect("a wallet");
        let mut wallet = Wallet::open(&files.path("wallet"), Limits::default()).expect("a wallet");
        assert_eq!(wallet.accept_loss(NOW), Err(WalletError::NotRestored));
    }
}
