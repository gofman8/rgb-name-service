//! The program `rgb-names-registrar`.
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Amount, Network, OutPoint, Txid, XOnlyPublicKey};
use clap::{Args, Parser, Subcommand};
use rgb_names::audit_log::{Line, LogKeys, Rules, file, reader_depth};
use rgb_names::clock::now;
use rgb_names::root::{ChainNet, bitcoin_network, network};
use rgb_names::spec::RULE_SET;
use rgb_names_chain::{Core, Source};
use rgb_names_nameserver::clock::Clock;
use rgb_names_nameserver::config::Config;
use rgb_names_nameserver::{Nameserver, http};
use rgb_names_registrar::journal::OwnLog;
use rgb_names_registrar::keys::OwnKey;
use rgb_names_registrar::new_log::{address, check_keys, coins, genesis};
use rgb_names_registrar::numbers::Numbers;
use rgb_names_registrar::offline::{Made, RequestForm, SignaturesForm};
use rgb_names_registrar::sales::NoSales;
use rgb_names_registrar::service_http::Limits;
use rgb_names_registrar::settings::{
    RegistrarForm, SETTINGS, SettingsError, SignerForm, connect, network_of, read, read_secret, root_of,
};
use rgb_names_registrar::signer::Signer;
use rgb_names_registrar::writer::{Writer, add_log};
use rgb_names_registrar::{lines, offline, service, service_http, signer_http};
use rgbstd::Operation;

type Outcome = Result<(), Box<dyn Error>>;

/// Sells and renews readable names, and writes each sale into a public log.
#[derive(Parser)]
#[command(name = "rgb-names-registrar", version)]
struct Program {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the public key of a file with a secret key
    Key(KeyFile),
    /// Print the rules field of a root with the numbers of a file
    Rules(RulesOf),
    /// Print the log address and the link address of six keys
    Addresses(Keys),
    /// Write the file of a new log, whose two coins stand in one payment
    NewLog(NewLog),
    /// Run the program that holds one daily key and signs the appends
    Signer(Folder),
    /// Allow one signature for a key line or a settings line on the computer of a signer
    Allow(LineOf),
    /// Order a key line or a settings line, which both signers have to allow
    Line(LineOf),
    /// Name a payment to the log address, which the next append spends
    Refill(Refill),
    /// Sell and renew names, and show the log and the names to everybody, as long as the program runs
    Serve(Folder),
    /// Print the bitcoin of the wallet that takes the payments, and a new address of it
    Wallet(Folder),
    /// Fill the folder of the settings from the copy of a lost folder: the journal, the offers and the wallet
    TakeCopy(Folder),
    /// Write into the log what is possible now, one step after the other
    Step(Folder),
    /// Say what happened to the last log coin
    Look(Folder),
    /// Compare a text with the terms with its hash in the log
    Terms(Terms),
    /// Write the request that puts the link right on another coin
    Move(MakeRequest),
    /// Write the request that ends this log and goes on in the newest one that was made to follow it
    Link(MakeLink),
    /// Show a request in words, and sign it with an offline key after a yes
    Offline(Offline),
    /// Send a link or a move with the signatures of two offline keys
    Finish(Finish),
}

#[derive(Args)]
struct KeyFile {
    /// The file with the secret key
    file: PathBuf,
    /// Make a new secret key and write it into this new file
    #[arg(long)]
    new: bool,
}

impl KeyFile {
    fn run(self) -> Outcome {
        if self.new {
            OwnKey::random().save(&self.file).map_err(|e| SettingsError::File(self.file.clone(), e))?;
        }
        println!("{}", OwnKey::read(&read_secret(&self.file)?)?.public());
        Ok(())
    }
}

/// The two public files of a step with the offline keys.
#[derive(Args)]
struct MakeRequest {
    #[command(flatten)]
    folder: Folder,
    /// The fee in satoshis in the place of the lowest one
    #[arg(long, value_name = "SAT")]
    fee: Option<u64>,
    /// The new file with the request
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

#[derive(Args)]
struct MakeLink {
    #[command(flatten)]
    request: MakeRequest,
    #[command(flatten)]
    payments: Payments,
}

#[derive(Args)]
struct Payments {
    /// Do not wait for a renewal whose payer can still end the link, because the log cannot go on without it
    #[arg(long)]
    at_once: bool,
}

#[derive(Args)]
struct Offline {
    #[command(flatten)]
    folder: Folder,
    /// The file with the request
    #[arg(long, value_name = "FILE")]
    request: PathBuf,
    /// Show a link to a log with other offline keys too
    #[arg(long)]
    new_offline_keys: bool,
    /// Sign the transaction with this ID, which the program has shown
    #[arg(long, value_name = "TXID", requires = "out")]
    yes: Option<Txid>,
    /// The new file with the signatures
    #[arg(long, value_name = "FILE", requires = "yes")]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct Finish {
    #[command(flatten)]
    folder: Folder,
    /// The file with the request
    #[arg(long, value_name = "FILE")]
    request: PathBuf,
    /// The two files with signatures
    #[arg(long, value_name = "FILE", num_args = 2, required = true)]
    signatures: Vec<PathBuf>,
    #[command(flatten)]
    payments: Payments,
}

#[derive(Args)]
struct Refill {
    #[command(flatten)]
    folder: Folder,
    /// The output at the log address
    #[arg(long, value_name = "TXID:VOUT")]
    coin: OutPoint,
}

#[derive(Args)]
struct Terms {
    #[command(flatten)]
    folder: Folder,
    /// The file with the terms
    #[arg(long, value_name = "FILE")]
    text: PathBuf,
}

#[derive(Args)]
struct Folder {
    /// The folder of the program with its file settings.json
    #[arg(long, value_name = "DIR")]
    folder: PathBuf,
}

/// A line that only a person can ask for.
#[derive(Args)]
struct LineOf {
    #[command(flatten)]
    folder: Folder,
    #[command(subcommand)]
    line: PersonLine,
}

#[derive(Subcommand)]
enum PersonLine {
    /// The next offer key
    Key {
        /// The public key, x-only
        #[arg(value_name = "KEY")]
        key: XOnlyPublicKey,
    },
    /// The maximum term, the grace period and the text with the terms
    Settings {
        /// The maximum term in blocks
        #[arg(long, value_name = "BLOCKS")]
        term: u32,
        /// The grace period in blocks
        #[arg(long, value_name = "BLOCKS")]
        grace: u32,
        /// The file with the terms, whose SHA-256 stands in the line
        #[arg(long, value_name = "FILE")]
        terms: PathBuf,
    },
}

impl PersonLine {
    fn read(&self) -> Result<Line, Box<dyn Error>> {
        Ok(match self {
            PersonLine::Key { key } => Line::Key(key.serialize()),
            PersonLine::Settings { term, grace, terms } => {
                let terms = hash_of(terms)?;
                Line::Settings { term: *term, grace: *grace, terms }
            }
        })
    }
}

/// The public keys behind the addresses of a log.
#[derive(Args)]
struct Keys {
    #[arg(long, value_name = "NAME", value_parser = network_name)]
    network: ChainNet,
    /// The three daily keys, x-only: two of them sign each append
    #[arg(long, value_name = "KEY", num_args = 3, required = true)]
    daily: Vec<XOnlyPublicKey>,
    /// The three offline keys, x-only: two of them sign a link
    #[arg(long, value_name = "KEY", num_args = 3, required = true)]
    offline: Vec<XOnlyPublicKey>,
}

#[derive(Args)]
struct RulesOf {
    /// JSON file with the numbers of the root, for example spec/recommended.json
    #[arg(long, value_name = "FILE")]
    numbers: PathBuf,
    /// The first offer key, x-only
    #[arg(long, value_name = "KEY")]
    offer_key: XOnlyPublicKey,
}

#[derive(Args)]
struct NewLog {
    #[command(flatten)]
    keys: Keys,
    /// The rules field in hexadecimal digits
    #[arg(long, value_name = "HEX")]
    rules: String,
    /// The contract ID of the log that this one can follow, for a next log. Without it the log is a first one, a root
    #[arg(long, value_name = "ID")]
    after: Option<String>,
    /// The transaction that pays the log address and the link address, the link address at least as much
    #[arg(long, value_name = "TXID")]
    payment: Txid,
    /// The RPC interface of an own Bitcoin Core node, for example http://127.0.0.1:8332
    #[arg(long, value_name = "URL")]
    node: String,
    /// File with `user:password` for the node, as its cookie file
    #[arg(long, value_name = "FILE")]
    node_login: PathBuf,
    /// The new file of the log
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    /// The folder of the registrar. The first log is its root, and each later one lies ready for a link of
    /// the log that `--after` names
    #[arg(long, value_name = "DIR")]
    folder: Option<PathBuf>,
    /// The next log gets other offline keys, for example after the loss of one
    #[arg(long, requires = "folder")]
    new_offline_keys: bool,
}

/// The SHA-256 of a file.
fn hash_of(path: &Path) -> std::io::Result<[u8; 32]> {
    Ok(sha256::Hash::hash(&fs::read(path)?).to_byte_array())
}

/// Writes a file that does not exist yet.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::OpenOptions::new().write(true).create_new(true).open(path)?.write_all(bytes)
}

fn network_name(name: &str) -> Result<ChainNet, String> {
    network(name).ok_or(format!("there is no network {name}"))
}

impl Keys {
    fn read(&self) -> Result<LogKeys, Box<dyn Error>> {
        let three = |keys: &[XOnlyPublicKey]| <[_; 3]>::try_from(keys).map_err(|_| "three keys are needed");
        let keys = LogKeys { daily: three(&self.daily)?, offline: three(&self.offline)? };
        check_keys(&keys)?;
        Ok(keys)
    }

    fn addresses(&self) -> Outcome {
        let keys = self.read()?;
        let mut out = std::io::stdout().lock();
        writeln!(out, "log address: {}", address(&keys.log_address(), self.network)?)?;
        writeln!(out, "link address: {}", address(&keys.link_address(), self.network)?)?;
        Ok(())
    }
}

impl RulesOf {
    fn run(&self) -> Outcome {
        let numbers: Numbers = serde_json::from_slice(&fs::read(&self.numbers)?)?;
        let rules = numbers.rules(self.offer_key)?;
        writeln!(std::io::stdout(), "{}", rules.write().as_hex())?;
        Ok(())
    }
}

/// A connection to an own node with the login of a file.
fn core(url: &str, login: &Path, network: Network) -> Result<Core, SettingsError> {
    connect(url, &read_secret(login)?, network)
}

impl NewLog {
    fn run(&self) -> Outcome {
        let field = Vec::from_hex(&self.rules).map_err(|_| "the rules field is not in hexadecimal digits")?;
        let rules = Rules::read(&field, &RULE_SET)?;
        let before = self.after.as_deref().map(root_of).transpose();
        let before = before.map_err(|_| "--after is no contract ID with 64 hexadecimal digits")?;
        let (keys, network) = (self.keys.read()?, self.keys.network);
        let node = bitcoin_network(network).ok_or("there is no such network")?;
        let node = core(&self.node, &self.node_login, node)?;
        let coins = coins(&node, &keys, reader_depth(network, None).max(rules.smallest_depth), self.payment, now())?;
        let genesis = genesis(network, &rules, before, &keys, &coins)?;
        let own = match &self.folder {
            Some(folder) => {
                let payment = node.transaction(&self.payment)?.ok_or("the node does not have the payment")?;
                Some((folder, OwnLog::new(genesis.clone(), keys, &coins, payment)))
            }
            None => None,
        };
        // a look finds out if a link has ended the log before this one
        if let Some((folder, _)) = own.as_ref().filter(|(folder, _)| before.is_some() && folder.join(SETTINGS).exists())
        {
            let look = Writer::open(folder).and_then(|mut writer| writer.explain());
            look.map_err(|e| format!("the look at the log before it with the node and the copy of {SETTINGS}: {e}"))?;
        }
        write_new(&self.out, &file::save(&file::assemble(&genesis, vec![])?)?)?;
        if let Some((folder, log)) = own
            && let Err(e) = add_log(folder, &log, self.new_offline_keys)
        {
            // the same command has to work after a correction
            fs::remove_file(&self.out)?;
            return Err(e.into());
        }
        let mut out = std::io::stdout().lock();
        writeln!(out, "contract ID: {}", genesis.contract_id().to_byte_array().as_hex())?;
        writeln!(out, "log coin: {} with {} sat", coins.log.outpoint, coins.log.output.value.to_sat())?;
        writeln!(out, "link coin: {} with {} sat", coins.link.outpoint, coins.link.output.value.to_sat())?;
        Ok(())
    }
}

impl Folder {
    fn signer(&self) -> Outcome {
        let form = SignerForm::load(&self.folder)?;
        let signer = Signer::open(&self.folder, &form)?;
        let runtime = tokio::runtime::Runtime::new()?;
        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind(form.listen).await?;
            let (address, root, count) = (listener.local_addr()?, signer.root(), signer.count());
            println!("the signer of the root {root} with {count} signed appends listens on http://{address}");
            Ok(signer_http::serve(signer, listener).await?)
        })
    }
}

impl Folder {
    /// The seller works in this thread, and the interface has threads of its own. It answers for the nameserver too.
    fn serve(&self) -> Outcome {
        let form = RegistrarForm::load(&self.folder)?;
        let config = form.nameserver(&self.folder)?;
        if let Some(warning) = config.as_ref().and_then(Config::warning) {
            eprintln!("warning: {warning}");
        }
        let (front, mut worker) = service::open(&self.folder)?;
        // the database takes the first root for good, and now the journal is known to have this one
        let nameserver = config.map(|config| Nameserver::open(config, Clock::default())).transpose()?;
        let sales = form.sales.ok_or(SettingsError::NoSales)?;
        let limits = Limits::of(&sales)?;
        let runtime = tokio::runtime::Runtime::new()?;
        let listener = runtime.block_on(tokio::net::TcpListener::bind(sales.listen))?;
        println!("the service listens on http://{}", listener.local_addr()?);
        if let Some(own) = &nameserver {
            worker.set_own(own.clone());
        }
        let _tasks = nameserver.as_ref().map(Nameserver::start).transpose()?;
        runtime.spawn(async move {
            let ended = match nameserver {
                Some(own) => http::serve(own, service_http::more(front, limits), listener).await,
                None => service_http::serve(front, limits, listener).await,
            };
            // the seller could not see it as long as one client holds a connection
            let why = ended.map_or_else(|e| e.to_string(), |()| "a part of the program has stopped".into());
            // a panic of this line would keep the other part alive
            let _ = writeln!(std::io::stderr(), "error: the interface has ended: {why}");
            std::process::exit(1)
        });
        worker.run();
        Err("the interface has ended".into())
    }

    fn take_copy(&self) -> Outcome {
        service::take_copy(&self.folder)?;
        println!("the folder has the journal, the offers and the wallet of the copy");
        Ok(())
    }

    fn wallet(&self) -> Outcome {
        let form = RegistrarForm::load(&self.folder)?;
        let sales = form.sales.ok_or(SettingsError::NoSales)?;
        let mut wallet = service::open_wallet(&self.folder, &sales, network_of(&form.log.network)?.0)?;
        // the wallet does not see its refunds in bitcoin before it asks for their scripts
        wallet.sync_bitcoin()?;
        let balance = wallet.balance()?;
        println!("free: {} sat, all: {} sat", balance.vanilla.spendable, balance.vanilla.future);
        println!("address: {}", wallet.address()?);
        Ok(())
    }
}

impl MakeRequest {
    /// Writes the request and says what it does.
    fn write(&self, made: &Made) -> Outcome {
        write_new(&self.out, &serde_json::to_vec(&made.request)?)?;
        print!("{}", made.text);
        if made.missing > Amount::ZERO {
            println!(
                "the link coin of the next log holds {} sat too little for the money of both logs",
                made.missing.to_sat()
            );
        }
        println!("the request for {} waits for two offline keys", made.tx);
        Ok(())
    }

    fn make_move(&self) -> Outcome {
        self.write(&Writer::open(&self.folder.folder)?.make_move(self.fee)?)
    }
}

impl MakeLink {
    fn run(&self) -> Outcome {
        let mut writer = Writer::open(&self.request.folder.folder)?;
        self.request.write(&writer.make_link(self.request.fee, self.payments.at_once)?)
    }
}

impl Offline {
    fn run(&self) -> Outcome {
        let program = offline::Offline::open(&self.folder.folder)?;
        let request: RequestForm = read(&self.request)?;
        let checked = program.read(&request, self.new_offline_keys)?;
        print!("{}", checked.text);
        match (&self.out, self.yes) {
            (Some(out), Some(yes)) => {
                write_new(out, &serde_json::to_vec(&program.sign(&request, &checked, yes)?)?)?;
                println!("signed with one offline key");
            }
            _ => println!("nothing is signed: --yes with the transaction ID signs it"),
        }
        Ok(())
    }
}

impl Finish {
    fn run(&self) -> Outcome {
        let request: RequestForm = read(&self.request)?;
        let [first, second] = &self.signatures[..] else { return Err("two files with signatures are needed".into()) };
        let signatures: [SignaturesForm; 2] = [read(first)?, read(second)?];
        let mut writer = Writer::open(&self.folder.folder)?;
        println!("{}", writer.finish(&request, signatures.each_ref(), self.payments.at_once)?);
        writer.close();
        Ok(())
    }
}

impl Folder {
    /// Takes one step after the other until there is nothing more to do now.
    fn step(&self) -> Outcome {
        let mut writer = Writer::open(&self.folder)?;
        loop {
            let step = writer.step(&mut NoSales)?;
            println!("{step}");
            if !step.goes_on() {
                writer.close();
                return Ok(());
            }
        }
    }

    fn look(&self) -> Outcome {
        println!("{}", Writer::open(&self.folder)?.explain()?);
        Ok(())
    }
}

impl Refill {
    fn run(&self) -> Outcome {
        Writer::open(&self.folder.folder)?.refill(self.coin)?;
        println!("the next append after its first block spends {}", self.coin);
        Ok(())
    }
}

impl Terms {
    fn run(&self) -> Outcome {
        let (own, there) = (hash_of(&self.text)?, Writer::open(&self.folder.folder)?.terms()?);
        match there {
            Some(there) if there == own => println!("the text is the one of the newest settings line in the log"),
            Some(there) => {
                return Err(format!("the log has the hash {} and not {}", there.as_hex(), own.as_hex()).into());
            }
            None => return Err("the log has no settings line".into()),
        }
        Ok(())
    }
}

impl LineOf {
    fn order(&self) -> Outcome {
        lines::order(&self.folder.folder, &self.line.read()?)?;
        println!("the next free step writes this line, if both signers allow it");
        Ok(())
    }

    fn allow(&self) -> Outcome {
        lines::allow(&self.folder.folder, &self.line.read()?)?;
        println!("this signer signs this line once");
        Ok(())
    }
}

fn main() -> ExitCode {
    let outcome = match Program::parse().command {
        Command::Key(key) => key.run(),
        Command::Rules(rules) => rules.run(),
        Command::Addresses(keys) => keys.addresses(),
        Command::NewLog(log) => log.run(),
        Command::Signer(folder) => folder.signer(),
        Command::Allow(line) => line.allow(),
        Command::Line(line) => line.order(),
        Command::Refill(refill) => refill.run(),
        Command::Serve(folder) => folder.serve(),
        Command::Wallet(folder) => folder.wallet(),
        Command::TakeCopy(folder) => folder.take_copy(),
        Command::Step(folder) => folder.step(),
        Command::Look(folder) => folder.look(),
        Command::Terms(terms) => terms.run(),
        Command::Move(request) => request.make_move(),
        Command::Link(link) => link.run(),
        Command::Offline(request) => request.run(),
        Command::Finish(finish) => finish.run(),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
