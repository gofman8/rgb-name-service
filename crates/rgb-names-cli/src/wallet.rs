//! `rgb-names wallet`: a wallet in a folder that registers, renews, buys and sells names and publishes their records.
use std::fs;
use std::io::{Write, stderr, stdout};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bitcoin::{BlockHash, OutPoint, Txid};
use clap::{Args, Subcommand};
use rgb_names::replay::NameState;
use rgb_names_chain::Limits;
use rgb_names_wallet::{
    Asset, CoreLogin, NameStatus, News, Pause, ReceiveRequest, RenewalRequest, Report, RestoreOrder, SendRequest,
    SentAsset, Settings, Wait, Wallet, WalletError, store::Sent,
};

use crate::Outcome;
use crate::root::RootFile;

mod name;
mod publishers;
mod record;

/// How long a command waits for another program that has the wallet open, such as `run` with a slow publisher.
const IN_USE: Duration = Duration::from_secs(3 * 60);
const POLL: Duration = Duration::from_millis(100);
const MINUTE: Duration = Duration::from_secs(60);

#[derive(Subcommand)]
pub enum Command {
    /// Create a wallet in a new folder, with a new seed or the seed of a file
    Create(Create),
    /// Create a wallet in a new folder from its seed or its newest backup file, and look for its names
    Restore(Restore),
    /// Look for names and old commits of the seed that the wallet does not know
    Find(Find),
    /// Give up the assets that unknown outputs can hold, so that a restored wallet moves assets again
    AcceptLoss(Folder),
    /// Write a new encrypted backup file. Only the newest one is good, and the seed is not in it
    Backup(Backup),
    /// Print a new address for bitcoin
    Address(Folder),
    /// Print the bitcoin of the wallet
    Balance(Folder),
    /// Pay bitcoin to an address; `advance` or `run` sends the payment again until it is confirmed
    Send(Send),
    /// Take a payment of bitcoin back that has no confirmation: its bitcoin goes to the wallet with a higher fee
    TakeBack(TakeBack),
    /// Register a readable name that nobody holds: send its commit now; the claim and the token follow with `advance` or `run`
    Register(Register),
    /// End the registration of a name before its claim is confirmed, and take the bitcoin of its commit back
    GiveUp(GiveUp),
    /// Pay more term units for a name, also for the name of another wallet
    Renew(Renew),
    /// The purchase, the sale and the proof of a name
    #[command(subcommand)]
    Name(name::Command),
    /// Print a free name of the wallet. It is a public key, costs nothing and never ends
    Alias(Alias),
    /// The published record of a name
    #[command(subcommand)]
    Record(record::Command),
    /// The publishers that keep the records of the wallet
    #[command(subcommand)]
    Publishers(publishers::Command),
    /// Print the names that this wallet holds, with the height until which each one resolves
    Names(Folder),
    /// Print the state of each name and record of the wallet and its open work
    Status(Folder),
    /// Print the other RGB assets of the wallet
    Assets(Folder),
    /// Print an invoice for another RGB asset
    Receive(Receive),
    /// Send another RGB asset to an invoice; the transaction follows with `advance` or `run`
    SendAsset(SendAsset),
    /// Take all open work one step further and print what the wallet did and what it waits for
    Advance(Folder),
    /// Advance all open work after each new block until the program is stopped
    Run(Run),
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Create(create) => create.run(),
            Command::Restore(restore) => restore.run(),
            Command::Find(find) => find.run(),
            Command::AcceptLoss(folder) => accept_loss(&folder),
            Command::Backup(backup) => backup.run(),
            Command::Address(folder) => line(folder.open()?.address()?),
            Command::Balance(folder) => balance(&folder),
            Command::Send(send) => send.run(),
            Command::TakeBack(back) => back.run(),
            Command::Register(register) => register.run(),
            Command::GiveUp(end) => end.run(),
            Command::Renew(renew) => renew.run(),
            Command::Name(command) => command.run(),
            Command::Alias(alias) => line(alias.folder.open()?.alias(alias.index)?),
            Command::Record(command) => command.run(),
            Command::Publishers(command) => command.run(),
            Command::Names(folder) => names(&folder),
            Command::Status(folder) => status(&mut folder.open()?),
            Command::Assets(folder) => assets(&folder),
            Command::Receive(receive) => receive.run(),
            Command::SendAsset(send) => send.run(),
            Command::Advance(folder) => advance(&folder, folder.open()?).map(|_| ()),
            Command::Run(run) => run.run(),
        }
    }
}

#[derive(Args)]
pub struct Folder {
    /// Folder of the wallet
    #[arg(long = "wallet", value_name = "FOLDER")]
    path: PathBuf,
}

impl Folder {
    /// Waits for a short time while another program, such as `run`, has the wallet open.
    pub fn open(&self) -> Result<Wallet, WalletError> {
        let end = Instant::now() + IN_USE;
        loop {
            match Wallet::open(&self.path, Limits::default()) {
                Err(WalletError::InUse) if Instant::now() < end => thread::sleep(POLL),
                wallet => return wallet,
            }
        }
    }
}

/// The clock in Unix seconds.
pub fn now() -> Result<u64, Box<dyn std::error::Error>> {
    Ok(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs())
}

fn seconds(hours: u64) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(hours.checked_mul(60 * 60).ok_or("too many hours")?)
}

pub fn line(text: impl std::fmt::Display) -> Outcome {
    Ok(writeln!(stdout(), "{text}")?)
}

/// Prints the rest about a transaction on its way. If nobody reads the output any more, the command still ends well,
/// because a second one would pay once more.
pub fn sent(txid: &Txid, print: impl FnOnce() -> Outcome) -> Outcome {
    if let Err(e) = print() {
        writeln!(stderr(), "the transaction {txid} is on its way, so do not repeat this command: {e}").ok();
    }
    Ok(())
}

/// Prints a transfer of an asset, first its transaction.
fn sent_asset(wallet: &Wallet, SentAsset { txid, fee }: &SentAsset) -> Outcome {
    sent(txid, || {
        line(txid)?;
        fee.iter().try_for_each(|fee| line(format_args!("fee: {fee} sat")))?;
        ask_for_backup(wallet)
    })
}

/// Advances all open work and prints what the wallet did and what it waits for. Gives the wallet for more calls.
fn advance(folder: &Folder, wallet: Wallet) -> Result<Wallet, Box<dyn std::error::Error>> {
    work(folder, wallet).map(|(wallet, _)| wallet)
}

/// Advances as `advance` does, and gives the printed reports too.
pub fn work(folder: &Folder, mut wallet: Wallet) -> Result<(Wallet, Vec<Report>), Box<dyn std::error::Error>> {
    let mut reports = wallet.advance(now()?)?;
    if reports.iter().any(|report| report.news == News::Waits(Wait::Start)) {
        // the lock of the folder ends before the second start
        drop(wallet);
        wallet = folder.open()?;
        reports = wallet.advance(now()?)?;
    }
    reports.iter().try_for_each(line)?;
    remind(&wallet, &reports)?;
    Ok((wallet, reports))
}

/// Asks for a new backup after a step that moved an asset.
fn remind(wallet: &Wallet, reports: &[Report]) -> Outcome {
    if reports.iter().any(|report| report.news.moves_asset()) { ask_for_backup(wallet) } else { Ok(()) }
}

pub fn ask_for_backup(wallet: &Wallet) -> Outcome {
    if wallet.needs_backup()? { line("wallet: an asset moved, so make a new backup file") } else { Ok(()) }
}

/// The root of a new wallet and the servers that it uses.
#[derive(Args)]
struct NewWallet {
    #[command(flatten)]
    folder: Folder,
    #[command(flatten)]
    root: RootFile,
    /// Electrum server
    #[arg(long, value_name = "HOST:PORT")]
    electrum: String,
    /// Trust the Electrum server to show that a name is free
    #[arg(long)]
    trust_electrum: bool,
    /// RPC interface of an own Bitcoin Core with -txindex and -blockfilterindex, which shows the state of names
    #[arg(long, value_name = "URL", requires = "core_login")]
    core: Option<String>,
    /// File with user:password for Bitcoin Core, such as its cookie file
    #[arg(long, value_name = "FILE", requires = "core")]
    core_login: Option<PathBuf>,
    /// RGB proxy that passes transfers on
    #[arg(long, value_name = "URL")]
    rgb_proxy: Option<String>,
    /// Publisher for the records of the wallet: the address of its interface, or a folder; repeat it for each publisher
    #[arg(long = "publisher", value_name = "URL|FOLDER")]
    publishers: Vec<String>,
}

impl NewWallet {
    /// The contract file of the root and the settings.
    fn read(self) -> Result<(Folder, Vec<u8>, Settings), Box<dyn std::error::Error>> {
        let (root, contract) = self.root.read_with_bytes()?;
        let core = self.core.zip(self.core_login);
        let core = core.map(|(url, login)| Ok::<_, std::io::Error>(CoreLogin { url, login: fs::canonicalize(login)? }));
        let settings = Settings {
            root_id: root.contract_id(),
            electrum: self.electrum,
            trust_electrum: self.trust_electrum,
            core: core.transpose()?,
            rgb_proxy: self.rgb_proxy,
            publishers: self.publishers.iter().map(|text| publishers::address(text)).collect::<Result<_, _>>()?,
        };
        Ok((self.folder, contract, settings))
    }
}

#[derive(Args)]
pub struct Create {
    #[command(flatten)]
    new: NewWallet,
    /// File with the mnemonic, which only its owner can read; without it the wallet makes a new seed
    #[arg(long, value_name = "FILE")]
    seed: Option<PathBuf>,
}

impl Create {
    fn run(self) -> Outcome {
        let (folder, root, settings) = self.new.read()?;
        let folder: &Path = &folder.path;
        Wallet::create(folder, &root, &settings, self.seed.as_deref())?;
        line(format_args!("created the wallet in {}. Keep a copy of its file seed", folder.display()))
    }
}

#[derive(Args)]
pub struct Restore {
    #[command(flatten)]
    new: NewWallet,
    /// File with the mnemonic of the wallet, which only its owner can read
    #[arg(long, value_name = "FILE")]
    seed: PathBuf,
    /// A name of the wallet, without a domain; repeat it for each name, because the seed does not show them
    #[arg(long = "name", value_name = "NAME")]
    names: Vec<String>,
    /// The newest backup file; without it only names that the wallet claimed and never moved come back
    #[arg(long, value_name = "FILE", requires = "password")]
    backup: Option<PathBuf>,
    /// File with the password of the backup file in its first line, which only its owner can read
    #[arg(long = "password-file", value_name = "FILE", requires = "backup", id = "password")]
    password: Option<PathBuf>,
    #[command(flatten)]
    fee: Fee,
}

impl Restore {
    fn run(self) -> Outcome {
        let (folder, root, settings) = self.new.read()?;
        let backup = self.backup.as_deref().zip(self.password.as_deref());
        let order = RestoreOrder { seed: &self.seed, labels: &self.names, backup, fee_rate: self.fee.fee_rate };
        Wallet::restore(&folder.path, &root, &settings, &order, now()?)?;
        line(format_args!("created the wallet in {}. Use only this folder from now on", folder.path.display()))?;
        let (mut wallet, reports) = work(&folder, folder.open()?)?;
        // a wallet that waits for its server has nothing to show yet
        let waits = |report: &Report| matches!(report.news, News::Failed(WalletError::ServerLate { .. }));
        if reports.iter().any(waits) { Ok(()) } else { status(&mut wallet) }
    }
}

#[derive(Args)]
pub struct Find {
    #[command(flatten)]
    folder: Folder,
    /// Names without a domain
    names: Vec<String>,
    #[command(flatten)]
    fee: Fee,
}

impl Find {
    fn run(self) -> Outcome {
        let mut wallet = self.folder.open()?;
        wallet.find(&self.names, self.fee.fee_rate, now()?)?;
        advance(&self.folder, wallet).map(|_| ())
    }
}

fn accept_loss(folder: &Folder) -> Outcome {
    let loss = folder.open()?.accept_loss(now()?)?;
    for label in &loss.labels {
        line(format_args!("{label}: its state is unknown, and the wallet does not look for it any more"))?;
    }
    for output in &loss.outputs {
        line(format_args!("the wallet can spend the output {output} now"))?;
    }
    line("the wallet moves assets again")
}

#[derive(Args)]
pub struct Backup {
    #[command(flatten)]
    folder: Folder,
    /// New backup file
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    /// File with the password in its first line, which only its owner can read
    #[arg(long, value_name = "FILE")]
    password_file: PathBuf,
}

impl Backup {
    fn run(self) -> Outcome {
        self.folder.open()?.backup(&self.out, &self.password_file)?;
        line(format_args!(
            "wrote {}. A send of an asset makes every older backup file useless. Keep the seed too",
            self.out.display()
        ))
    }
}

fn balance(folder: &Folder) -> Outcome {
    let money = folder.open()?.balance()?;
    line(format_args!("confirmed: {} sat", money.confirmed))?;
    line(format_args!("not confirmed: {} sat", money.pending))?;
    line(format_args!("on coloured outputs: {} sat", money.coloured))?;
    line(format_args!("in open commits: {} sat", money.commits))
}

#[derive(Args)]
pub struct Send {
    #[command(flatten)]
    folder: Folder,
    address: String,
    /// Amount in satoshis
    #[arg(long, value_name = "SAT")]
    amount: u64,
    #[command(flatten)]
    fee: Fee,
}

impl Send {
    fn run(self) -> Outcome {
        paid(&self.folder.open()?.send(&self.address, self.amount, self.fee.fee_rate, now()?)?)
    }
}

fn paid(payment: &Sent) -> Outcome {
    let txid = payment.txid();
    sent(&txid, || {
        line(txid)?;
        line(format_args!("fee: {} sat", payment.fee))
    })
}

#[derive(Args)]
pub struct TakeBack {
    #[command(flatten)]
    folder: Folder,
    /// ID of the payment
    payment: Txid,
    #[command(flatten)]
    fee: HigherFee,
}

impl TakeBack {
    fn run(self) -> Outcome {
        paid(&self.folder.open()?.take_back(&self.payment, self.fee.fee_rate, now()?)?)
    }
}

#[derive(Args)]
pub struct Fee {
    /// Fee rate in satoshis for a virtual byte; without it the estimate for the next block counts
    #[arg(long, value_name = "SAT")]
    pub fee_rate: Option<u64>,
}

/// The fee of a transaction that can replace an open one.
#[derive(Args)]
struct HigherFee {
    /// Fee rate in satoshis for a virtual byte; without it a transaction that replaces another one pays only the
    /// smallest step more
    #[arg(long, value_name = "SAT")]
    fee_rate: Option<u64>,
}

#[derive(Args)]
pub struct Register {
    #[command(flatten)]
    folder: Folder,
    /// The name to register, without a domain
    name: String,
    #[command(flatten)]
    fee: Fee,
}

impl Register {
    fn run(self) -> Outcome {
        let (mut wallet, now) = (self.folder.open()?, now()?);
        if let Some(payment) = wallet.register(&self.name, self.fee.fee_rate, now)? {
            line(format_args!("the claim pays at most {payment} sat"))?;
        }
        advance(&self.folder, wallet).map(|_| ())
    }
}

#[derive(Args)]
pub struct GiveUp {
    #[command(flatten)]
    folder: Folder,
    /// The name whose registration ends, without a domain
    name: String,
    #[command(flatten)]
    fee: HigherFee,
}

impl GiveUp {
    fn run(self) -> Outcome {
        let mut wallet = self.folder.open()?;
        wallet.give_up(&self.name, self.fee.fee_rate)?;
        advance(&self.folder, wallet).map(|_| ())
    }
}

#[derive(Args)]
pub struct Renew {
    #[command(flatten)]
    folder: Folder,
    /// The name to renew, without a domain
    name: String,
    /// Term units to pay
    #[arg(long, value_name = "NUMBER")]
    units: u64,
    /// Output of the holder; a name of another wallet needs it
    #[arg(long, value_name = "TXID:VOUT")]
    holder: Option<OutPoint>,
    /// Pay also if the payment can confirm too late and is lost then
    #[arg(long)]
    accept_late: bool,
    #[command(flatten)]
    fee: Fee,
}

impl Renew {
    fn run(self) -> Outcome {
        let (mut wallet, now) = (self.folder.open()?, now()?);
        let Renew { units, holder, accept_late, .. } = self;
        let request = RenewalRequest { units, holder, accept_late, fee_rate: self.fee.fee_rate };
        let quote = wallet.renew(&self.name, &request, now)?;
        if quote.units < units {
            line(format_args!("{} of {units} term units are paid, because more units buy nothing", quote.units))?;
        }
        if quote.cut > 0 {
            line(format_args!("the maximum term ahead cuts {} blocks of the last term unit", quote.cut))?;
        }
        advance(&self.folder, wallet).map(|_| ())
    }
}

#[derive(Args)]
pub struct Alias {
    #[command(flatten)]
    folder: Folder,
    /// Number of the name key, below 100
    #[arg(long, value_name = "NUMBER", default_value_t = 0)]
    index: u32,
}

/// The seed alone does not bring back a name whose token has moved.
const MOVED: &str = "the seed alone does not bring this name back, only a new backup file does";

fn names(folder: &Folder) -> Outcome {
    let mut wallet = folder.open()?;
    for NameStatus { label, holder, own, moved, .. } in wallet.status(now()?)? {
        if let Some((asset_id, (_, expiry))) = own.zip(holder) {
            line(format_args!("{label}: until height {expiry}, token {asset_id}"))?;
            if moved {
                line(format_args!("{label}: {MOVED}"))?;
            }
        }
    }
    Ok(())
}

fn assets(folder: &Folder) -> Outcome {
    for asset in folder.open()?.assets()? {
        let Asset { asset_id, ticker, name, precision, single, settled, spendable } = asset;
        let amount = if single { "exists once".into() } else { format!("{precision} decimals") };
        line(format_args!("{asset_id}: {ticker}, {name}, {amount}, settled {settled}, spendable {spendable}"))?;
    }
    Ok(())
}

#[derive(Args)]
pub struct Receive {
    #[command(flatten)]
    folder: Folder,
    /// An asset that the wallet knows; without it the invoice is for any asset
    #[arg(long, value_name = "ID")]
    asset: Option<String>,
    /// Least amount in the smallest unit of the asset
    #[arg(long, value_name = "NUMBER")]
    amount: Option<u64>,
    /// Hide the output: the asset goes to a free coloured output that the wallet has
    #[arg(long)]
    blind: bool,
    /// Time until the invoice ends
    #[arg(long, value_name = "HOURS", default_value_t = 24)]
    hours: u64,
    #[command(flatten)]
    fee: Fee,
}

impl Receive {
    fn run(self) -> Outcome {
        let mut wallet = self.folder.open()?;
        let Receive { asset: asset_id, amount, blind, hours, fee: Fee { fee_rate }, .. } = self;
        let valid = seconds(hours)?;
        line(wallet.receive_asset(&ReceiveRequest { asset_id, amount, blind, valid, fee_rate }, now()?)?)
    }
}

#[derive(Args)]
pub struct SendAsset {
    #[command(flatten)]
    folder: Folder,
    /// Invoice of the other wallet
    invoice: String,
    /// The asset, if the invoice names none
    #[arg(long, value_name = "ID")]
    asset: Option<String>,
    /// Amount in the smallest unit of the asset, if the invoice has none
    #[arg(long, value_name = "NUMBER")]
    amount: Option<u64>,
    #[command(flatten)]
    fee: Fee,
}

impl SendAsset {
    fn run(self) -> Outcome {
        let mut wallet = self.folder.open()?;
        let request = SendRequest {
            invoice: &self.invoice,
            asset_id: self.asset.as_deref(),
            amount: self.amount,
            fee_rate: self.fee.fee_rate,
        };
        let transfer = wallet.send_asset(&request, now()?)?;
        sent_asset(&wallet, &transfer)
    }
}

fn status(wallet: &mut Wallet) -> Outcome {
    for NameStatus { label, state, holder, own, moved, on_trust_of, work } in wallet.status(now()?)? {
        let state = match (state, holder) {
            (Ok(NameState::Held), Some((holder, expiry))) => format!("held by {holder} until height {expiry}"),
            (Ok(NameState::Grace), Some((holder, expiry))) => {
                format!("in the grace period of {holder} after height {expiry}")
            }
            (Ok(NameState::Free), _) => "free".into(),
            (Ok(_), _) => "pending".into(),
            (Err(why), _) => format!("unknown: {why}"),
        };
        let trust = on_trust_of.map(|server| format!(", on trust of {server}")).unwrap_or_default();
        line(format_args!("{label}: {state}{trust}"))?;
        if let Some(asset_id) = own {
            line(format_args!("{label}: this wallet holds the name with the token {asset_id}"))?;
        }
        if moved {
            line(format_args!("{label}: {MOVED}"))?;
        }
        for work in work {
            line(format_args!("{label}: {work}"))?;
        }
    }
    let unchecked: Vec<String> = wallet.unchecked_labels()?.into_iter().collect();
    if !unchecked.is_empty() {
        line(format_args!(
            "wallet: received assets look like the tokens of {}: `name accept` checks one of these names",
            unchecked.join(", ")
        ))?;
    }
    for txid in wallet.stopped_transfers()? {
        line(format_args!(
            "wallet: the program stopped during the transfer {txid}, whose receiver can have it already: advance the \
             work of the wallet, which goes on with it"
        ))?;
    }
    for sent in &wallet.state().sends {
        line(format_args!("wallet: the payment {} waits for its confirmations", sent.txid()))?;
    }
    record::status(wallet)
}

#[derive(Args)]
pub struct Run {
    #[command(flatten)]
    folder: Folder,
    /// Pause between two looks at the chain
    #[arg(long, value_name = "SECONDS", default_value_t = 10)]
    pause: u64,
}

/// The wallet skips its rounds at this tip, up to the end if there is one.
struct Rest {
    tip: BlockHash,
    end: Option<Instant>,
}

impl Run {
    /// Opens the wallet for each round, so that a start after a stop is the same call.
    fn run(self) -> Outcome {
        let (mut rest, mut last) = (None, vec![]);
        loop {
            if let Err(e) = self.round(&mut rest, &mut last) {
                line(format_args!("tries again later: {e}"))?;
            }
            thread::sleep(Duration::from_secs(self.pause));
        }
    }

    /// Prints only the lines that the round before did not print.
    fn round(&self, rest: &mut Option<Rest>, last: &mut Vec<Report>) -> Outcome {
        let (mut wallet, now) = (self.folder.open()?, now()?);
        let hash = wallet.tip(now)?.hash;
        if rest.as_ref().is_some_and(|rest| rest.tip == hash && rest.end.is_none_or(|end| Instant::now() < end)) {
            return Ok(());
        }
        let reports = wallet.advance(now)?;
        reports.iter().filter(|report| !last.contains(report)).try_for_each(line)?;
        remind(&wallet, &reports)?;
        let pause = reports.iter().map(|report| report.news.pause()).min().unwrap_or(Pause::Block);
        let end = (pause == Pause::Minute).then(|| Instant::now() + MINUTE);
        *rest = (pause != Pause::None).then_some(Rest { tip: hash, end });
        *last = reports;
        Ok(())
    }
}
