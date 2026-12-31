//! `rgb-names wallet`: a wallet in a folder that buys, renews and sells names and publishes their records.
use std::fs;
use std::io::{Write, stderr, stdout};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bitcoin::{BlockHash, Txid};
use clap::{Args, Subcommand};
use rgb_names::input::read_domain;
use rgb_names::offer::Currency;
use rgb_names::root::ChainNet;
use rgb_names_chain::Limits;
use rgb_names_verify::logs::Says;
use rgb_names_wallet::report::unit;
use rgb_names_wallet::{
    Asset, CoreLogin, Kind, NameStatus, News, OrderRequest, OrderStatus, Own, Pause, Priced, ReceiveRequest, Report,
    RestoreOrder, SendRequest, SentAsset, Settings, Wallet, WalletError, Way, store::Sent,
};
use rgbstd::ContractId;

use crate::Outcome;
use crate::root::{hex32, network};

mod name;
mod nameservers;
mod payment;
mod record;

/// How long a command waits for another program that has the wallet open, such as `run` with a slow nameserver.
const IN_USE: Duration = Duration::from_secs(3 * 60);
const POLL: Duration = Duration::from_millis(100);
const MINUTE: Duration = Duration::from_secs(60);

#[derive(Subcommand)]
pub enum Command {
    /// Create a wallet in a new folder, with a new seed or the seed of a file
    Create(Create),
    /// Create a wallet in a new folder from its seed or its newest backup file, and look for its names
    Restore(Restore),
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
    /// Print the price of a name at the registrar. It orders nothing and pays nothing
    Price(Price),
    /// Buy a free name from the registrar; the steps that wait for an answer or a block follow with `advance` or `run`
    Buy(Buy),
    /// End an order for a name that is not paid yet; `advance` or `run` takes back what waits for a signature
    GiveUp(GiveUp),
    /// Pay the registrar for more blocks of a name, also of the name of another wallet
    Renew(Renew),
    /// The proof of a payment for a third person
    #[command(subcommand)]
    Payment(payment::Command),
    /// The purchase from another wallet, the sale and the proof of a name
    #[command(subcommand)]
    Name(name::Command),
    /// Print a free name of the wallet. It is a public key, costs nothing and never ends
    Alias(Alias),
    /// The published record of a name
    #[command(subcommand)]
    Record(record::Command),
    /// The nameservers that keep the records of the wallet
    #[command(subcommand)]
    Nameservers(nameservers::Command),
    /// Print the names that this wallet holds, with the height at which each term ends
    Names(Folder),
    /// Print the state of each name, order and record of the wallet and its open work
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
            Command::AcceptLoss(folder) => accept_loss(&folder),
            Command::Backup(backup) => backup.run(),
            Command::Address(folder) => line(folder.open()?.address()?),
            Command::Balance(folder) => balance(&folder),
            Command::Send(send) => send.run(),
            Command::TakeBack(back) => back.run(),
            Command::Price(price) => price.run(),
            Command::Buy(buy) => buy.run(),
            Command::GiveUp(end) => end.run(),
            Command::Renew(renew) => renew.run(),
            Command::Payment(command) => command.run(),
            Command::Name(command) => command.run(),
            Command::Alias(alias) => line(alias.folder.open()?.alias(alias.index)?),
            Command::Record(command) => command.run(),
            Command::Nameservers(command) => command.run(),
            Command::Names(folder) => names(&folder),
            Command::Status(folder) => status(&mut folder.open()?),
            Command::Assets(folder) => assets(&folder),
            Command::Receive(receive) => receive.run(),
            Command::SendAsset(send) => send.run(),
            Command::Advance(folder) => advance(folder.open()?).map(|_| ()),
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
    pub fn path(&self) -> &Path {
        &self.path
    }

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
fn advance(wallet: Wallet) -> Result<Wallet, Box<dyn std::error::Error>> {
    work(wallet).map(|(wallet, _)| wallet)
}

/// Advances as `advance` does, and gives the printed reports too.
pub fn work(mut wallet: Wallet) -> Result<(Wallet, Vec<Report>), Box<dyn std::error::Error>> {
    let reports = wallet.advance(now()?)?;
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

/// A contract ID as hex digits, or as the wallet prints the ID of an asset.
fn contract(text: &str) -> Result<[u8; 32], String> {
    let id = |_| text.parse::<ContractId>().map(|id| id.to_byte_array());
    hex32(text).or_else(id).map_err(|_| "expected a contract ID".into())
}

fn currency(text: &str) -> Result<Currency, String> {
    Currency::parse(text).or_else(|_| contract(text).map(Currency::Asset)).map_err(|e| format!("{e}, or bitcoin"))
}

/// A server of another chain as `CHAIN=URL`.
fn chain(text: &str) -> Result<(u64, String), String> {
    let (id, url) = text.split_once('=').ok_or("expected CHAIN=URL")?;
    Ok((id.parse().map_err(|_| "expected the number of a chain")?, url.to_owned()))
}

/// The root of a new wallet and the servers that it uses.
#[derive(Args)]
struct NewWallet {
    #[command(flatten)]
    folder: Folder,
    /// Contract ID of the root, which is the first log of the registrar
    #[arg(long, value_name = "HEX", value_parser = hex32)]
    root_id: [u8; 32],
    /// Network of the root
    #[arg(long, value_name = "NAME", value_parser = network)]
    network: ChainNet,
    /// Electrum server
    #[arg(long, value_name = "HOST:PORT")]
    electrum: String,
    /// Trust the Electrum server to show every payment of a log coin
    #[arg(long)]
    trust_electrum: bool,
    /// RPC interface of an own Bitcoin Core with -txindex, which shows the state of names
    #[arg(long, value_name = "URL", requires = "core_login")]
    core: Option<String>,
    /// File with user:password for Bitcoin Core, such as its cookie file
    #[arg(long, value_name = "FILE", requires = "core")]
    core_login: Option<PathBuf>,
    /// Address of the program of the registrar, which sells names
    #[arg(long, value_name = "URL")]
    registrar: Option<String>,
    /// Server of another chain on which an asset is locked, as CHAIN=URL; repeat it for each chain
    #[arg(long = "chain", value_name = "CHAIN=URL", value_parser = chain)]
    chains: Vec<(u64, String)>,
    /// RGB proxy that passes transfers on
    #[arg(long, value_name = "URL")]
    rgb_proxy: Option<String>,
    /// Nameserver for the logs and for the records of the wallet: the address of its interface, or a folder for the
    /// records only; repeat it for each nameserver. Without this option it is the program of the registrar, and with it
    /// only what you name
    #[arg(long = "nameserver", value_name = "URL|FOLDER")]
    nameservers: Vec<String>,
    /// Domain whose names are from this registrar, so that a payment to them needs no DNS server; repeat it for each
    /// domain. Take it from the registrar, as the root
    #[arg(long = "domain", value_name = "DOMAIN", value_parser = read_domain)]
    domains: Vec<String>,
    /// Confirmations that an entry of the log needs before it counts for you. Without it 6, and on regtest the smallest
    /// number of the root
    #[arg(long, value_name = "NUMBER", value_parser = clap::value_parser!(u8).range(1..))]
    confirmations: Option<u8>,
}

impl NewWallet {
    fn read(self) -> Result<(Folder, Settings), Box<dyn std::error::Error>> {
        let nameservers = self.nameservers.iter().map(|text| nameservers::address(text)).collect::<Result<_, _>>()?;
        // the program of a registrar shows its log and the names
        let nameservers =
            if self.nameservers.is_empty() { Vec::from_iter(self.registrar.clone()) } else { nameservers };
        let core = self.core.zip(self.core_login);
        let core = core.map(|(url, login)| Ok::<_, std::io::Error>(CoreLogin { url, login: fs::canonicalize(login)? }));
        let settings = Settings {
            root_id: self.root_id,
            network: self.network,
            electrum: self.electrum,
            trust_electrum: self.trust_electrum,
            core: core.transpose()?,
            registrar: self.registrar,
            chains: self.chains.into_iter().collect(),
            rgb_proxy: self.rgb_proxy,
            nameservers,
            domains: self.domains,
            confirmation_depth: self.confirmations,
        };
        Ok((self.folder, settings))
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
        let (folder, settings) = self.new.read()?;
        let folder: &Path = &folder.path;
        Wallet::create(folder, &settings, self.seed.as_deref())?;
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
    /// The newest backup file; without it only names come back that the wallet bought with --pay-first and never moved
    #[arg(long, value_name = "FILE", requires = "password")]
    backup: Option<PathBuf>,
    /// File with the password of the backup file in its first line, which only its owner can read
    #[arg(long = "password-file", value_name = "FILE", requires = "backup", id = "password")]
    password: Option<PathBuf>,
}

impl Restore {
    fn run(self) -> Outcome {
        let (folder, settings) = self.new.read()?;
        let backup = self.backup.as_deref().zip(self.password.as_deref());
        Wallet::restore(&folder.path, &settings, &RestoreOrder { seed: &self.seed, backup })?;
        line(format_args!("created the wallet in {}. Use only this folder from now on", folder.path.display()))?;
        let (mut wallet, reports) = work(folder.open()?)?;
        // a wallet that waits for its server has nothing to show yet
        let waits = |report: &Report| matches!(report.news, News::Failed(WalletError::ServerLate { .. }));
        if reports.iter().any(waits) { Ok(()) } else { status(&mut wallet) }
    }
}

fn accept_loss(folder: &Folder) -> Outcome {
    for output in folder.open()?.accept_loss(now()?)? {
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
    line(format_args!("on coloured outputs: {} sat", money.coloured))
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
    /// Fee rate in satoshis for a virtual byte; without it the estimate for the next block counts, and for a renewal also
    /// the lowest rate of the registrar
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

/// The wanted blocks and the currency of the payment.
#[derive(Args)]
struct Term {
    /// Blocks to pay
    #[arg(long, value_name = "BLOCKS")]
    term: u32,
    /// `bitcoin`, or the contract ID of the asset
    #[arg(long, value_name = "bitcoin|ID", value_parser = currency)]
    currency: Currency,
}

#[derive(Args)]
pub struct Price {
    #[command(flatten)]
    folder: Folder,
    /// The name, without a domain
    name: String,
    #[command(flatten)]
    term: Term,
    /// The price of more blocks for a name that has a token. It is the same with and without `--pay-first`
    #[arg(long)]
    renewal: bool,
    /// The price for a payment that comes before the entry
    #[arg(long, conflicts_with = "renewal")]
    pay_first: bool,
}

impl Price {
    fn run(self) -> Outcome {
        let Term { term, currency } = self.term;
        let way = match (self.renewal, self.pay_first) {
            (true, _) => Way::Append,
            (_, true) => Way::PayFirst,
            _ => Way::Exchange,
        };
        let Priced { price, fee_rate } = self.folder.open()?.price(&self.name, term, &currency, way)?;
        line(format_args!("price: {price} {}", unit(&currency.to_string())))?;
        fee_rate.map_or(Ok(()), |least| line(format_args!("fee rate: {least} sat/vB or more")))
    }
}

/// The wanted blocks and what the wallet pays for them.
#[derive(Args)]
struct Order {
    #[command(flatten)]
    term: Term,
    /// Pay no more than this amount, in satoshis or in the smallest unit of the asset. The network fee comes on top.
    /// `price` prints the price
    #[arg(long, value_name = "AMOUNT")]
    at_most: u64,
    #[command(flatten)]
    fee: Fee,
}

impl Order {
    fn open(self, folder: &Folder, name: &str, kind: Kind) -> Outcome {
        let mut wallet = folder.open()?;
        let Order { term: Term { term, currency }, at_most, fee: Fee { fee_rate } } = self;
        wallet.order(&OrderRequest { name, term, currency, kind, fee_rate, at_most }, now()?)?;
        advance(wallet).map(|_| ())
    }
}

#[derive(Args)]
pub struct Buy {
    #[command(flatten)]
    folder: Folder,
    /// The name to buy, without a domain
    name: String,
    /// Pay before the registrar writes the entry. Without it the name and the payment change hands in one transaction,
    /// when the entry is final
    #[arg(long)]
    pay_first: bool,
    #[command(flatten)]
    order: Order,
}

impl Buy {
    fn run(self) -> Outcome {
        let kind = if self.pay_first { Kind::PayFirst } else { Kind::Exchange };
        self.order.open(&self.folder, &self.name, kind)
    }
}

#[derive(Args)]
pub struct GiveUp {
    #[command(flatten)]
    folder: Folder,
    /// The name, without a domain
    name: String,
}

impl GiveUp {
    fn run(self) -> Outcome {
        let end = if self.folder.open()?.give_up(&self.name, now()?)? {
            "the order has ended, and the wallet paid nothing"
        } else {
            "the wallet takes its payment back with the next step of its work"
        };
        line(format_args!("{}: {end}", self.name))
    }
}

#[derive(Args)]
pub struct Renew {
    #[command(flatten)]
    folder: Folder,
    /// The name to renew, without a domain
    name: String,
    /// Contract ID of the token of the name; the name of another wallet needs it
    #[arg(long, value_name = "ID", value_parser = contract)]
    token: Option<[u8; 32]>,
    /// Pay before the registrar writes the line. Without it the payment and the line stand in one transaction, so nobody
    /// pays without the line
    #[arg(long)]
    pay_first: bool,
    #[command(flatten)]
    order: Order,
}

impl Renew {
    fn run(self) -> Outcome {
        let Renew { folder, name, token, pay_first, order } = self;
        order.open(&folder, &name, Kind::Renewal { token, pay_first })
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

/// How far the sale or the renewal of a held name is.
fn stage(is_final: bool) -> &'static str {
    if is_final { "final" } else { "working, final with the next append" }
}

fn names(folder: &Folder) -> Outcome {
    let mut wallet = folder.open()?;
    for NameStatus { label, is_final, own, .. } in wallet.status(now()?)? {
        if let Some(Own { asset_id, end, moved }) = own {
            line(format_args!("{label}: until height {end}, {}, token {asset_id}", stage(is_final)))?;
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
        let ticker = ticker.map(|ticker| ticker + ", ").unwrap_or_default();
        line(format_args!("{asset_id}: {ticker}{name}, {amount}, settled {settled}, spendable {spendable}"))?;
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
    for NameStatus { label, says, is_final, term, own, on_trust_of, work } in wallet.status(now()?)? {
        let says = match says {
            Ok(says @ Says::Held(_)) => format!("{says}, {}", stage(is_final)),
            Ok(says) => says.to_string(),
            Err(why) => format!("unknown: {why}"),
        };
        let term = term.map(|(end, last)| format!(", term until height {end}, grace period until height {last}"));
        let trust = on_trust_of.map(|server| format!(", on trust of {server}"));
        line(format_args!("{label}: {says}{}{}", term.unwrap_or_default(), trust.unwrap_or_default()))?;
        if let Some(Own { asset_id, moved, .. }) = own {
            line(format_args!("{label}: this wallet holds the name with the token {asset_id}"))?;
            if moved {
                line(format_args!("{label}: {MOVED}"))?;
            }
        }
        for work in work {
            line(format_args!("{label}: {work}"))?;
        }
    }
    for OrderStatus { number, name, state } in wallet.orders() {
        line(format_args!("{name}: order {number}, {state}"))?;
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
