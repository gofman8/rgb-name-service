//! The wallet in its folder: how it opens, what it shows, and the one call that advances all open work.
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin::{Amount, BlockHash, FeeRate, OutPoint, Transaction, TxOut};
use rgb_lib::{BitcoinNetwork, TransferStatus};
use rgb_names::keys::NameKeys;
use rgb_names_chain::{Core, Electrum, Limits, Source, SourceError, Tip};
use rgb_names_resolver::http::Address;
use rgb_names_verify::log_files::{Lacking, LogFiles};
use rgb_names_verify::logs::{Known, Names, Says};

use crate::buy;
use crate::error::WalletError;
use crate::names;
use crate::nameserver::{self, Nameserver};
use crate::order::Order;
use crate::payments::placeholder;
use crate::record::Asked;
use crate::report::{Deed, Move, News, Report, Wait};
use crate::rgb::{self, Moving, Rgb, SPARE_VALUE};
use crate::service::Service;
use crate::store::{self, Name, Settings, Spare, State};
use crate::transactions::{BuildError, Coin};

const SEED: &str = "seed";
pub(crate) const SETTINGS: &str = "settings.json";
pub(crate) const STATE: &str = "state.json";
pub(crate) const RGB: &str = "rgb-lib";
pub(crate) const ONLY_OWNER: u32 = 0o700;
/// The highest fee rate of a user in sat/vB. Bitcoin Core refuses to send above it by default.
const MAX_FEE_RATE: u64 = 10_000;
/// The highest estimate in sat/vB that counts without a question to the user. A wrong one costs bitcoin.
pub(crate) const MAX_ESTIMATE: u64 = 300;

pub struct Wallet {
    pub(crate) folder: PathBuf,
    pub(crate) settings: Settings,
    pub(crate) limits: Limits,
    pub(crate) network: BitcoinNetwork,
    pub(crate) keys: NameKeys,
    pub(crate) rgb: Rgb,
    pub(crate) source: Option<Arc<dyn Source>>,
    pub(crate) nameservers: Vec<Box<dyn Nameserver>>,
    pub(crate) asked: Asked,
    pub(crate) service: Option<Service>,
    pub(crate) state: State,
    /// The orders for names by their numbers.
    pub(crate) orders: BTreeMap<u32, Order>,
    pub(crate) logs: LogFiles,
    pub(crate) known: Known,
    /// What the logs said at this newest block.
    pub(crate) names: Option<(BlockHash, Arc<Names>)>,
    /// What the nameservers lacked at the last reading of the logs, or why one did not say so, until the wallet gives it
    /// to them.
    pub(crate) behind: Vec<(Address, Result<Lacking, String>)>,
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
}

/// What the wallet knows about one of its names at the newest block.
#[derive(Clone, Debug, PartialEq)]
pub struct NameStatus {
    pub label: String,
    /// The answer of the log, or why there is none.
    pub says: Result<Says, String>,
    /// The next append has the entry too. Else a held name works, and its sale is not final yet.
    pub is_final: bool,
    /// The end of the last term and the last grace block, by all appends that the log has.
    pub term: Option<(u32, u64)>,
    /// The token, if the log and rgb-lib both show that this wallet holds the name.
    pub own: Option<Own>,
    /// The server that can hide a payment.
    pub on_trust_of: Option<String>,
    /// The open work, or how the last work ended.
    pub work: Vec<String>,
}

/// A name that this wallet holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Own {
    pub asset_id: String,
    pub end: u32,
    /// The token has moved to the wallet, so the seed alone does not bring it back.
    pub moved: bool,
}

impl Wallet {
    /// Creates a wallet in a new or empty folder. Without a seed file it makes a new seed.
    pub fn create(folder: &Path, settings: &Settings, seed: Option<&Path>) -> Result<(), WalletError> {
        let network = check_settings(settings)?;
        let mnemonic = match seed {
            Some(seed) => store::read_seed(seed)?,
            None => rgb::new_mnemonic(network),
        };
        new_folder(folder, network, &mnemonic)?;
        Rgb::open(&folder.join(RGB), network, &mnemonic, &settings.electrum)?;
        store::write_json(&folder.join(STATE), &State::default())?;
        store::write_json(&folder.join(SETTINGS), settings)
    }

    /// Opens a wallet. Its folder stays locked for other programs until the value is dropped.
    pub fn open(folder: &Path, limits: Limits) -> Result<Self, WalletError> {
        let settings: Settings = store::read_json(&folder.join(SETTINGS))?;
        let network = check_settings(&settings)?;
        let mnemonic = store::read_seed(&folder.join(SEED))?;
        // the lock of rgb-lib also protects the other files
        let mut rgb = Rgb::open(&folder.join(RGB), network, &mnemonic, &settings.electrum)?;
        rgb.set_chains(&settings.chains.clone().into_iter().collect());
        Ok(Wallet {
            folder: folder.to_owned(),
            limits,
            network,
            keys: NameKeys::from_mnemonic(&mnemonic, bitcoin::Network::from(network))?,
            rgb,
            source: None,
            nameservers: nameserver::open_all(&settings.nameservers)?,
            asked: Asked::default(),
            service: buy::service(&settings)?,
            state: store::read_json(&folder.join(STATE))?,
            orders: buy::read_orders(folder)?,
            logs: names::open(folder, &settings)?,
            known: Known::default(),
            names: None,
            behind: vec![],
            settings,
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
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
            store::write_json(&self.folder.join(STATE), &next)?;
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

    /// The rate of the user, or else the estimate of the source for the next block. None without a credible estimate.
    pub(crate) fn fee_rate(&mut self, user: Option<u64>) -> Result<Option<FeeRate>, WalletError> {
        if let Some(rate) = user {
            return Ok(FeeRate::from_sat_per_vb(rate));
        }
        match self.source()?.fee_rate() {
            Err(SourceError::Form(_) | SourceError::Refused { .. }) => Ok(None),
            estimate => Ok(estimate?.filter(|rate| rate.to_sat_per_vb_ceil() <= MAX_ESTIMATE)),
        }
    }

    /// Sends a transaction, also if it was sent before.
    pub(crate) fn broadcast(&mut self, tx: &Transaction) -> Result<(), WalletError> {
        let source = self.source()?;
        match source.broadcast(tx) {
            // a server can also refuse to tell what waits in its mempool
            Err(SourceError::Refused { .. }) if is_waiting(&*source, tx).unwrap_or(false) => Ok(()),
            result => Ok(result?),
        }
    }

    /// Takes every open work one step further by the present state of the chain, and tells what it did and what it
    /// waits for. After an error the wallet must be opened again.
    pub fn advance(&mut self, now: u64) -> Result<Vec<Report>, WalletError> {
        match self.check() {
            // nothing can start before the scan of a restored wallet, so the next call tries again
            Err(e @ (WalletError::ServerLate { .. } | WalletError::Source(_))) => {
                return Ok(vec![Report { label: None, news: News::Failed(e) }]);
            }
            checked => checked?,
        }
        let mut reports = self.advance_restore(now)?;
        let mut add = |label: Option<&str>, news: Result<Vec<News>, WalletError>| {
            let news = news.or_else(|e| if e.stops_all() { Err(e) } else { Ok(vec![News::Failed(e)]) })?;
            for news in news {
                let report = Report { label: label.map(str::to_owned), news };
                // a sale and a renewal of the same name can wait for the same block
                if !reports.contains(&report) {
                    reports.push(report);
                }
            }
            Ok::<_, WalletError>(())
        };
        // a nameserver takes an append and a record only behind the log
        add(None, self.give_logs(now))?;
        add(None, self.free_unknown_exchanges().and_then(|()| self.keep_signed(now)).map(|()| vec![]))?;
        for news in self.advance_payments(now)? {
            add(None, Ok(vec![news]))?;
        }
        for Report { label, news } in self.advance_orders(now)? {
            add(label.as_deref(), Ok(vec![news]))?;
        }
        match self.advance_transfers(now) {
            Ok(moved) => {
                for Report { label, news } in moved {
                    add(label.as_deref(), Ok(vec![news]))?;
                }
            }
            Err(e) => add(None, Err(e))?,
        }
        let labels: Vec<String> = self.state.names.keys().cloned().collect();
        for label in &labels {
            add(Some(label), self.advance_purchase(label, now))?;
            add(Some(label), self.advance_ask(label, now))?;
            add(Some(label), self.advance_sale(label))?;
        }
        self.asked = Asked::default();
        let mut names: Vec<String> = self.state.records.keys().cloned().collect();
        // an order of the user does not wait for slow nameservers of other names
        names.sort_by_key(|name| self.state.records.get(name).is_none_or(|record| record.order.is_none()));
        for name in &names {
            add(Some(name), self.advance_record(name, now))?;
            self.rest_nameservers(now)?;
        }
        add(None, self.advance_outputs())?;
        Ok(reports)
    }

    /// Creates the free coloured output for the next transfer.
    fn advance_outputs(&mut self) -> Result<Vec<News>, WalletError> {
        // a new free output looks like an unknown one to a restored wallet
        let spare = self.state.spare.clone().filter(|_| self.state.restore.is_none());
        Ok(spare.map(|spare| self.create_spare(&spare)).transpose()?.flatten().into_iter().collect())
    }

    fn create_spare(&mut self, spare: &Spare) -> Result<Option<News>, WalletError> {
        let Some(rate) = self.fee_rate(spare.fee_rate)? else {
            // an output that no command asked for waits for an estimate, or for the rate of the first payment
            return Ok(spare.value.map(|_| News::Waits(Wait::FeeRate)));
        };
        let created = self.make_outputs(1, spare.value.unwrap_or(SPARE_VALUE), spare.value.is_none(), rate);
        if let Err(WalletError::Build(BuildError::Funds { needed, available })) = created {
            return Ok(Some(News::Waits(Wait::SpareMoney { needed, available })));
        }
        let (count, fee) = created?;
        self.change(|state| state.spare = None)?;
        Ok((count > 0).then_some(News::Did(Deed::Spare { fee })))
    }

    /// A new address for bitcoin. Only a restored wallet needs its server, to find its last used address.
    pub fn address(&mut self) -> Result<String, WalletError> {
        self.check()?;
        Ok(self.rgb.address()?)
    }

    pub fn balance(&mut self) -> Result<Money, WalletError> {
        self.check()?;
        let confirmed = self.free_coins()?.iter().map(|coin| coin.output.value.to_sat()).fold(0, u64::saturating_add);
        let balance = self.rgb.balance()?;
        Ok(Money {
            confirmed,
            pending: balance.vanilla.future.saturating_sub(balance.vanilla.settled),
            coloured: balance.colored.future,
        })
    }

    /// Creates coloured outputs, with `up_to` only until `count` are free. Gives the number of new ones and the fee.
    pub(crate) fn make_outputs(
        &mut self,
        count: u8,
        value: u64,
        up_to: bool,
        rate: FeeRate,
    ) -> Result<(u8, Option<u64>), WalletError> {
        self.check()?;
        let output = TxOut { value: Amount::from_sat(value), script_pubkey: placeholder() };
        let least = TxOut { value: output.script_pubkey.minimal_non_dust(), ..output.clone() };
        let mut outputs = vec![output; count.into()];
        // rgb-lib adds the change
        outputs.push(least);
        let rate = whole(rate);
        let (coins, missing) = match self.coins_for(&outputs, FeeRate::from_sat_per_vb(rate), vec![], None) {
            Err(WalletError::Build(missing @ BuildError::Funds { .. })) => (vec![], Some(missing)),
            coins => (coins?, None),
        };
        let inputs: Vec<OutPoint> = coins.iter().map(|coin| coin.outpoint).collect();
        let value = u32::try_from(value).unwrap_or(u32::MAX);
        match (self.rgb.create_outputs(&inputs, count, value, up_to, rate), missing) {
            (Err(rgb_lib::Error::InsufficientBitcoins { .. }), Some(missing)) => Err(missing.into()),
            (created, _) => {
                let spends = |tx: &Transaction| tx.input.iter().any(|input| inputs.contains(&input.previous_output));
                let made = self.rgb.unconfirmed().into_iter().find(spends);
                Ok((created?, made.and_then(|made| fee(&made, &coins))))
            }
        }
    }

    /// The names whose token the wallet has or had. It shows a name as its own only while the log gives the name to the
    /// token and an unspent output of the wallet holds it, or no block has the transaction that sends the token away.
    pub fn status(&mut self, now: u64) -> Result<Vec<NameStatus>, WalletError> {
        self.check()?;
        let labels: Vec<(String, Name)> = self.state.names.clone().into_iter().collect();
        if labels.is_empty() {
            return Ok(vec![]);
        }
        let on_trust_of = self.source()?.server().map(str::to_owned);
        let names = self.names(now);
        let mut found = vec![];
        for (label, name) in labels {
            let held = names.as_ref().ok().and_then(|names| names.later.names.get(label.as_bytes()));
            let term = held.map(|held| (held.end, held.last));
            let is_final = names.as_ref().is_ok_and(|names| names.is_final(label.as_bytes()));
            let says = names.as_ref().map(|names| names.says(label.as_bytes())).map_err(ToString::to_string);
            let mut work: Vec<String> = name.end.into_iter().collect();
            work.extend(name.purchase.as_ref().map(|_| "the wallet waits for the token of the name".into()));
            // the wallet shows a bought name only after its last check
            let own = match (&says, &name.purchase, &names) {
                (Ok(Says::Held(held)), None, Ok(names)) => {
                    let asset_id = names.token(label.as_bytes(), held)?.to_string();
                    let own = self.own_token(asset_id, &mut work)?;
                    let promises = self.promises(&label, names).into_iter().filter(|_| own.is_some());
                    work.extend(promises.map(|(promised, _)| format!("the registrar promised {promised}")));
                    own.map(|(asset_id, moved)| Own { asset_id, end: held.end, moved })
                }
                _ => None,
            };
            if own.is_none() && matches!(says, Ok(Says::Held(_))) && name.token.is_some() {
                work.push("this wallet had the token of the name, and it does not hold the name any more".into());
            }
            found.push(NameStatus { label, says, is_final, term, own, on_trust_of: on_trust_of.clone(), work });
        }
        Ok(found)
    }

    /// The token if an output of this wallet holds it, and true if it has moved to the wallet.
    fn own_token(&mut self, asset_id: String, work: &mut Vec<String>) -> Result<Option<(String, bool)>, WalletError> {
        let transfers = self.rgb.moves_of(&asset_id)?;
        let sent = transfers.last().filter(|last| !last.incoming && last.can_confirm());
        let txid = sent.and_then(|sent| sent.txid.as_deref());
        let left = txid.map(|txid| self.rgb.is_confirmed(txid)).transpose()?.unwrap_or_default();
        if left || self.token_output(&asset_id)?.is_none() {
            return Ok(None);
        }
        work.extend(sent.map(|sent| Move::from(sent.clone()).to_string()));
        let bought = |transfer: &Moving| transfer.incoming && transfer.status == TransferStatus::Settled;
        Ok(Some((asset_id, transfers.iter().any(bought))))
    }

    /// The unspent output of this wallet that holds a token. After a transfer it is not the first coin of the token.
    pub(crate) fn token_output(&mut self, asset_id: &str) -> Result<Option<OutPoint>, WalletError> {
        self.check()?;
        Ok(self.rgb.token_output(asset_id)?)
    }
}

/// Checks every address of the settings and gives the network of rgb-lib.
pub(crate) fn check_settings(settings: &Settings) -> Result<BitcoinNetwork, WalletError> {
    buy::service(settings)?;
    nameserver::open_all(&settings.nameservers)?;
    BitcoinNetwork::try_from(settings.network).map_err(|_| WalletError::Network)
}

/// Writes the seed into a new or empty folder, after a check of the seed.
pub(crate) fn new_folder(folder: &Path, network: BitcoinNetwork, mnemonic: &str) -> Result<(), WalletError> {
    NameKeys::from_mnemonic(mnemonic, bitcoin::Network::from(network))?;
    let file = |error: std::io::Error| WalletError::File { path: folder.to_owned(), error: error.to_string() };
    DirBuilder::new().recursive(true).mode(ONLY_OWNER).create(folder).map_err(file)?;
    if fs::read_dir(folder).map_err(file)?.next().is_some() {
        return Err(WalletError::NotEmpty(folder.to_owned()));
    }
    store::write_seed(&folder.join(SEED), mnemonic)?;
    DirBuilder::new().mode(ONLY_OWNER).create(folder.join(RGB)).map_err(file)
}

/// True if the transaction is in the mempool of the source.
pub(crate) fn is_waiting(source: &dyn Source, tx: &Transaction) -> Result<bool, SourceError> {
    // the first input of an append is the log coin, and the history of its address is long
    let Some(input) = tx.input.last() else {
        return Ok(false);
    };
    Ok(source.spender(&input.previous_output)? == Some(tx.compute_txid()))
}

/// The fee of a transaction with these inputs.
fn fee(tx: &Transaction, coins: &[Coin]) -> Option<u64> {
    let spent = coins.iter().map(|coin| coin.output.value).try_fold(Amount::ZERO, Amount::checked_add)?;
    let paid = tx.output.iter().map(|output| output.value).try_fold(Amount::ZERO, Amount::checked_add)?;
    spent.checked_sub(paid).filter(|_| tx.input.len() == coins.len()).map(Amount::to_sat)
}

/// The fee rate for rgb-lib, which takes whole satoshis.
pub(crate) fn whole(rate: FeeRate) -> u64 {
    rate.to_sat_per_vb_ceil().max(1)
}
