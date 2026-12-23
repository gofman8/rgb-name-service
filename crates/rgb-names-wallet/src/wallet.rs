//! The wallet in its folder: how it opens, what it shows, and the one call that advances all open work.
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin::{FeeRate, OutPoint, Transaction, Txid};
use rgb_lib::{BitcoinNetwork, ConsignmentExt};
use rgb_names::keys::NameKeys;
use rgb_names::replay::NameState;
use rgb_names::root::{Header, PaidRoot};
use rgb_names::token::name_token;
use rgb_names_chain::{Core, Electrum, Limits, Source, SourceError, Tip};
use rgb_names_verify::read_name;

use crate::error::WalletError;
use crate::publisher::{FolderPublisher, Publisher};
use crate::report::{Deed, News, Report, Wait};
use crate::rgb::{self, Rgb};
use crate::store::{self, Name, Settings, State, StateFile, Store};

const SEED: &str = "seed";
const ROOT: &str = "root.rgb";
pub(crate) const SETTINGS: &str = "settings.json";
pub(crate) const STATE: &str = "state.json";
pub(crate) const RGB: &str = "rgb-lib";
const ONLY_OWNER: u32 = 0o700;
/// The highest fee rate of a user in sat/vB. Bitcoin Core refuses to send above it by default.
const MAX_FEE_RATE: u64 = 10_000;

pub struct Wallet {
    pub(crate) folder: PathBuf,
    pub(crate) settings: Settings,
    pub(crate) limits: Limits,
    pub(crate) network: BitcoinNetwork,
    pub(crate) root: PaidRoot,
    pub(crate) keys: NameKeys,
    pub(crate) rgb: Rgb,
    source: Option<Arc<dyn Source>>,
    store: Box<dyn Store>,
    pub(crate) publishers: Vec<Box<dyn Publisher>>,
    pub(crate) state: State,
}

/// Bitcoin of the wallet in satoshis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Money {
    /// Confirmed, and free for fees and payments.
    pub confirmed: u64,
    /// Not confirmed.
    pub pending: u64,
    /// On the outputs that hold tokens or can take one.
    pub coloured: u64,
    /// In commits that no claim or cancel spends yet.
    pub commits: u64,
}

/// What the wallet knows about one of its names at the present tip.
#[derive(Clone, Debug, PartialEq)]
pub struct NameStatus {
    pub label: String,
    /// The state, or why it is unknown.
    pub state: Result<NameState, String>,
    /// The last holder with the confirmation depth, and the height until which the name resolves.
    pub holder: Option<(OutPoint, u64)>,
    /// The token, if the chain and rgb-lib both show that this wallet holds the name.
    pub own: Option<String>,
    /// The token has moved to the wallet, so the seed alone does not bring it back.
    pub moved: bool,
    /// The server that can hide a payment.
    pub on_trust_of: Option<String>,
    /// The open work, or how the last work ended.
    pub work: Vec<String>,
}

impl Wallet {
    /// Creates a wallet in a new or empty folder. `root` is the contract file of the paid root. Without a seed file
    /// it makes a new seed.
    pub fn create(folder: &Path, root: &[u8], settings: &Settings, seed: Option<&Path>) -> Result<(), WalletError> {
        let (_, network) = read_root(root, settings)?;
        let mnemonic = match seed {
            Some(seed) => store::read_seed(seed)?,
            None => rgb::new_mnemonic(network),
        };
        new_folder(folder, root, network, &mnemonic)?;
        Rgb::open(&folder.join(RGB), network, &mnemonic, &settings.electrum)?;
        store::write_json(&folder.join(STATE), &State::default())?;
        store::write_json(&folder.join(SETTINGS), settings)
    }

    /// Opens a wallet. Its folder stays locked for other programs until the value is dropped.
    pub fn open(folder: &Path, limits: Limits) -> Result<Self, WalletError> {
        let settings: Settings = store::read_json(&folder.join(SETTINGS))?;
        let (root, network) = read_root(&store::read_file(&folder.join(ROOT))?, &settings)?;
        let mnemonic = store::read_seed(&folder.join(SEED))?;
        let keys = NameKeys::from_mnemonic(&mnemonic, bitcoin::Network::from(network))?;
        // the lock of rgb-lib also protects the state file
        let rgb = Rgb::open(&folder.join(RGB), network, &mnemonic, &settings.electrum)?;
        let path = folder.join(STATE);
        let state: State = store::read_json(&path)?;
        let folder = folder.to_owned();
        let store = Box::new(StateFile(path));
        let folders = settings.publishers.iter();
        let publishers = folders.map(|folder| Box::new(FolderPublisher::new(folder)) as Box<dyn Publisher>).collect();
        let wallet =
            Wallet { folder, settings, limits, network, root, keys, rgb, source: None, store, publishers, state };
        // a stop before the write of a signed payment leaves its inputs reserved
        let signed = wallet.state.names.values().filter_map(|name| name.renewal.as_ref()?.payment.as_ref());
        wallet.rgb.drop_payments(&signed.map(|payment| payment.txid).collect::<Vec<_>>())?;
        Ok(wallet)
    }

    /// Reads names from another source than the one of the settings.
    pub fn use_source(&mut self, source: Arc<dyn Source>) {
        self.source = Some(source);
    }

    /// Writes the state to another place than the file in the folder.
    pub fn use_store(&mut self, store: Box<dyn Store>) {
        self.store = store;
    }

    /// Publishes the records at other publishers than those of the settings.
    pub fn use_publishers(&mut self, publishers: Vec<Box<dyn Publisher>>) {
        self.publishers = publishers;
    }

    pub fn root(&self) -> &PaidRoot {
        &self.root
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// The source of the settings: the own node, or else the Electrum server.
    pub(crate) fn source(&mut self) -> Result<Arc<dyn Source>, WalletError> {
        if let Some(source) = &self.source {
            return Ok(source.clone());
        }
        let network = bitcoin::Network::from(self.network);
        let source: Arc<dyn Source> = match &self.settings.core {
            Some(core) => {
                let login = store::read_file(&core.login)?;
                let login = String::from_utf8_lossy(&login);
                let (user, password) =
                    login.trim().split_once(':').ok_or_else(|| WalletError::Login(core.login.clone()))?;
                Arc::new(Core::new(&core.url, user, password, network, self.limits.clone()))
            }
            None => {
                let (server, trusted) = (&self.settings.electrum, self.settings.trust_electrum);
                Arc::new(Electrum::connect(server, trusted, network, self.limits.clone())?)
            }
        };
        self.source = Some(source.clone());
        Ok(source)
    }

    /// The present chain tip of the source.
    pub fn tip(&mut self, now: u64) -> Result<Tip, WalletError> {
        Ok(self.source()?.tip(now)?)
    }

    /// Writes the changed state to the disk before it counts.
    pub(crate) fn change(&mut self, change: impl FnOnce(&mut State)) -> Result<(), WalletError> {
        let mut next = self.state.clone();
        change(&mut next);
        if next != self.state {
            self.store.save(&next)?;
            self.state = next;
        }
        Ok(())
    }

    pub(crate) fn change_name(&mut self, label: &str, change: impl FnOnce(&mut Name)) -> Result<(), WalletError> {
        self.change(|state| change(state.names.entry(label.to_owned()).or_default()))
    }

    /// Checks a fee rate of the user in sat/vB.
    pub(crate) fn check_fee_rate(fee_rate: Option<u64>) -> Result<(), WalletError> {
        match fee_rate {
            Some(rate) if !(1..=MAX_FEE_RATE).contains(&rate) => Err(WalletError::FeeRate(MAX_FEE_RATE)),
            _ => Ok(()),
        }
    }

    /// The rate of the user, or else the estimate of the source for the next block.
    pub(crate) fn fee_rate(&mut self, user: Option<u64>) -> Result<Option<FeeRate>, WalletError> {
        match user {
            Some(rate) => Ok(FeeRate::from_sat_per_vb(rate)),
            None => Ok(self.source()?.fee_rate()?),
        }
    }

    /// Sends a transaction, also if it was sent before.
    pub(crate) fn broadcast(&mut self, tx: &Transaction) -> Result<(), WalletError> {
        let source = self.source()?;
        match source.broadcast(tx) {
            Err(SourceError::Refused { .. }) if is_waiting(&*source, tx)? => Ok(()),
            result => Ok(result?),
        }
    }

    /// Takes every open work one step further by the present state of the chain, and tells what it did and what it
    /// waits for. After an error the wallet must be opened again.
    pub fn advance(&mut self, now: u64) -> Result<Vec<Report>, WalletError> {
        let mut reports = self.advance_restore(now)?;
        let mut add = |label: Option<&str>, news: Result<Vec<News>, WalletError>| {
            let news = news.or_else(|e| if e.stops_all() { Err(e) } else { Ok(vec![News::Failed(e)]) })?;
            reports.extend(news.into_iter().map(|news| Report { label: label.map(str::to_owned), news }));
            Ok::<_, WalletError>(())
        };
        let mut labels: Vec<String> = self.state.names.keys().cloned().collect();
        let importing = self.state.importing.as_ref().map(|importing| importing.label.clone());
        labels.sort_by_key(|label| importing.as_ref() != Some(label));
        for label in &labels {
            add(Some(label), self.advance_registration(label, now))?;
        }
        for label in &labels {
            add(Some(label), self.advance_renewal(label, now))?;
        }
        match self.advance_transfers(now) {
            Ok(moved) => {
                for Report { label, news } in moved {
                    add(label.as_deref(), Ok(vec![news]))?;
                }
            }
            Err(e) => add(None, Err(e))?,
        }
        for label in &labels {
            add(Some(label), self.advance_purchase(label, now))?;
            add(Some(label), self.advance_sale(label))?;
        }
        let names: Vec<String> = self.state.records.keys().cloned().collect();
        for name in &names {
            add(Some(name), self.advance_record(name, now))?;
        }
        add(None, self.advance_outputs())?;
        Ok(reports)
    }

    /// Creates the free coloured output for the next transfer, and ends the receives that nobody waits for.
    fn advance_outputs(&mut self) -> Result<Vec<News>, WalletError> {
        let mut news = vec![];
        // a new free output looks like an unknown one to a wallet that is locked
        let locked = self.state.restore.as_ref().is_some_and(|restore| restore.locked);
        if let Some(spare) = self.state.spare.clone().filter(|_| !locked) {
            let Some(rate) = self.fee_rate(spare.fee_rate)? else {
                return Ok(vec![News::Waits(Wait::FeeRate)]);
            };
            self.before_payment()?;
            let created = match self.rgb.create_outputs(1, true, whole(rate)) {
                Err(rgb_lib::Error::InsufficientBitcoins { needed, available }) => {
                    return Ok(vec![News::Waits(Wait::Money { needed, available })]);
                }
                result => result?,
            };
            self.change(|state| state.spare = None)?;
            if created > 0 {
                news.push(News::Did(Deed::Spare));
            }
        }
        // the call sends the hash of each coloured script, so it waits for the open claims
        if !self.state.old_receives.is_empty() && self.state.names.values().all(|name| name.attempt.is_none()) {
            for receive in self.state.old_receives.clone() {
                self.rgb.end_receive(receive)?;
            }
            self.change(|state| state.old_receives.clear())?;
        }
        Ok(news)
    }

    /// The outputs that signed transactions of open work spend.
    pub(crate) fn used_coins(&self) -> Result<Vec<OutPoint>, WalletError> {
        let mut used = vec![];
        for name in self.state.names.values() {
            used.extend(name.attempt.iter().flat_map(|attempt| attempt.coins.iter().copied()));
            if let Some(payment) = name.renewal.as_ref().and_then(|renewal| renewal.payment.as_ref()) {
                let tx = rgb::signed(&payment.psbt)?;
                used.extend(tx.input.iter().map(|input| input.previous_output));
            }
        }
        Ok(used)
    }

    /// Comes before each call that builds a transaction. An output whose token is not imported would be free.
    pub(crate) fn before_building(&mut self) -> Result<(), WalletError> {
        self.check()?;
        if let Some(importing) = &self.state.importing {
            let label = importing.label.clone();
            if !self.finish_import()? {
                return Err(WalletError::ImportFirst(label));
            }
        }
        Ok(())
    }

    /// Comes before each payment whose inputs rgb-lib selects. It must not spend an input of an open commit.
    pub(crate) fn before_payment(&mut self) -> Result<(), WalletError> {
        self.before_building()?;
        let mut commits = vec![];
        for attempt in self.state.names.values().filter_map(|name| name.attempt.as_ref()) {
            commits.push((attempt.commit.tx.clone(), attempt.coins.clone()));
        }
        if commits.is_empty() {
            return Ok(());
        }
        let coins = self.rgb.coins(0)?;
        let free = |inputs: &[OutPoint]| coins.iter().map(|coin| coin.outpoint).find(|coin| inputs.contains(coin));
        let open: Vec<_> = commits.iter().filter_map(|(tx, inputs)| Some((tx, free(inputs)?))).collect();
        for (tx, _) in &open {
            self.broadcast(tx)?;
        }
        match open.first() {
            Some((_, coin)) => Err(WalletError::ServerBehind(*coin)),
            None => Ok(()),
        }
    }

    /// A new address for bitcoin. Only a restored wallet needs its server, to find its last used address.
    pub fn address(&mut self) -> Result<String, WalletError> {
        self.check()?;
        Ok(self.rgb.address()?)
    }

    pub fn balance(&mut self) -> Result<Money, WalletError> {
        self.check()?;
        let balance = self.rgb.balance()?;
        let open = self.state.names.values().filter_map(|name| name.attempt.as_ref());
        let open = open.filter(|attempt| attempt.claim.is_none() && attempt.cancel.is_none());
        let commits = open.filter_map(|attempt| Some(attempt.coin()?.output.value.to_sat()));
        Ok(Money {
            confirmed: balance.vanilla.settled,
            pending: balance.vanilla.future.saturating_sub(balance.vanilla.settled),
            coloured: balance.colored.future,
            commits: commits.fold(0, u64::saturating_add),
        })
    }

    /// Pays bitcoin to an address.
    pub fn send(&mut self, address: &str, value: u64, fee_rate: Option<u64>) -> Result<Txid, WalletError> {
        Self::check_fee_rate(fee_rate)?;
        let rate = self.fee_rate(fee_rate)?.ok_or(WalletError::NoFeeRate)?;
        self.before_payment()?;
        let txid = self.rgb.send(address.to_owned(), value, whole(rate))?;
        txid.parse().map_err(|_| WalletError::Psbt)
    }

    /// Creates free coloured outputs.
    pub fn create_outputs(&mut self, count: u8, fee_rate: Option<u64>) -> Result<u8, WalletError> {
        Self::check_fee_rate(fee_rate)?;
        let rate = self.fee_rate(fee_rate)?.ok_or(WalletError::NoFeeRate)?;
        self.before_payment()?;
        // a new output would look like an unknown one
        if self.state.restore.as_ref().is_some_and(|restore| restore.locked) {
            return Err(WalletError::Locked(self.unknown_outputs()?));
        }
        Ok(self.rgb.create_outputs(count, false, whole(rate))?)
    }

    /// The names that the wallet works for or whose token it has. It shows a name as its own only while the chain
    /// confirms the claim and the output with the token.
    pub fn status(&mut self, now: u64) -> Result<Vec<NameStatus>, WalletError> {
        self.check()?;
        let source = self.source()?;
        let labels: BTreeSet<String> = self.state.names.keys().cloned().chain(self.token_labels()?).collect();
        let mut names = vec![];
        for label in labels {
            let name = self.state.names.get(&label).cloned().unwrap_or_default();
            let mut work = open_work(&name);
            work.extend(name.end);
            let reading = read_name(&*source, &self.root, &label, now);
            let (state, holder, on_trust_of) = match reading {
                Ok(reading) => {
                    let holder = reading.standing.settled.state.holder.map(|h| (h.owner.outpoint, h.expiry));
                    (Ok(reading.standing.state), holder, reading.on_trust_of)
                }
                Err(e) => (Err(e.to_string()), None, None),
            };
            // the wallet shows a bought name only after its last check
            let shown = matches!(state, Ok(NameState::Held | NameState::Grace)) && name.purchase.is_none();
            let (mut own, mut moved) = (None, false);
            if let Some((holder, _)) = holder.filter(|_| shown) {
                let asset_id = name_token(&self.root, &label, holder)?.contract_id().to_string();
                if let Some(output) = self.token_output(&asset_id)?.filter(|_| self.token_balance(&asset_id) == Ok(1)) {
                    (own, moved) = (Some(asset_id), output != holder);
                }
            }
            if own.is_none() && state.is_ok() && name.token.is_some() {
                work.push("this wallet had the token of the name, and the chain does not show it as the holder".into());
            }
            names.push(NameStatus { label, state, holder, own, moved, on_trust_of, work });
        }
        Ok(names)
    }

    /// The unspent output of this wallet that holds a token. After a transfer it is not the output of the claim.
    pub fn token_output(&mut self, asset_id: &str) -> Result<Option<OutPoint>, WalletError> {
        Ok(self.rgb.token_output(asset_id)?)
    }

    /// The units of an asset that the wallet can send, which is 1 for the token of its name.
    pub fn token_balance(&self, asset_id: &str) -> Result<u64, WalletError> {
        Ok(self.rgb.asset_balance(asset_id)?)
    }
}

/// The paid root in a contract file, and its network.
pub(crate) fn read_root(root: &[u8], settings: &Settings) -> Result<(PaidRoot, BitcoinNetwork), WalletError> {
    let root = PaidRoot::read(root, &settings.root_id, Header::read(root)?.network)?;
    let network = BitcoinNetwork::try_from(root.network())?;
    Ok((root, network))
}

/// Writes the seed and the root into a new or empty folder, after a check of the seed.
pub(crate) fn new_folder(
    folder: &Path,
    root: &[u8],
    network: BitcoinNetwork,
    mnemonic: &str,
) -> Result<(), WalletError> {
    NameKeys::from_mnemonic(mnemonic, bitcoin::Network::from(network))?;
    let file = |error: std::io::Error| WalletError::File { path: folder.to_owned(), error: error.to_string() };
    DirBuilder::new().recursive(true).mode(ONLY_OWNER).create(folder).map_err(file)?;
    if fs::read_dir(folder).map_err(file)?.next().is_some() {
        return Err(WalletError::NotEmpty(folder.to_owned()));
    }
    store::write_seed(&folder.join(SEED), mnemonic)?;
    store::write_file(&folder.join(ROOT), root)?;
    DirBuilder::new().mode(ONLY_OWNER).create(folder.join(RGB)).map_err(file)
}

/// True if the transaction is in the mempool of the source.
pub(crate) fn is_waiting(source: &dyn Source, tx: &Transaction) -> Result<bool, SourceError> {
    let Some(input) = tx.input.first() else {
        return Ok(false);
    };
    Ok(source.spender(&input.previous_output)? == Some(tx.compute_txid()))
}

/// The fee rate for rgb-lib, which takes whole satoshis.
pub(crate) fn whole(rate: FeeRate) -> u64 {
    rate.to_sat_per_vb_ceil().max(1)
}

fn open_work(name: &Name) -> Vec<String> {
    let mut work = vec![];
    match &name.attempt {
        Some(attempt) => {
            work.push(format!("commit {}", attempt.commit.txid()));
            work.extend(attempt.claim.iter().map(|claim| format!("claim {}", claim.txid())));
            work.extend(attempt.cancel.iter().map(|cancel| format!("cancel {}", cancel.txid())));
        }
        None if name.wanted => work.push("the registration has no commit yet".into()),
        None => (),
    }
    if name.purchase.is_some() {
        work.push("the wallet waits for the token of the name".into());
    }
    if let Some(renewal) = &name.renewal {
        work.push(match &renewal.payment {
            Some(payment) => format!("renewal {}", payment.txid),
            None => "the renewal is not signed yet".into(),
        });
    }
    work
}
