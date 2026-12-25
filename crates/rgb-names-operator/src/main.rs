//! The program `rgb-names-operator`.
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Network, Txid, XOnlyPublicKey};
use clap::{Args, Parser, Subcommand};
use rgb_names::audit_log::{LogKeys, Rules, file};
use rgb_names::clock::now;
use rgb_names::root::{ChainNet, bitcoin_network, network};
use rgb_names::spec::RULE_SET;
use rgb_names_chain::{Core, Limits};
use rgb_names_operator::new_log::{address, check_keys, coins, genesis};
use rgb_names_operator::numbers::Numbers;
use rgbstd::Operation;

type Outcome = Result<(), Box<dyn Error>>;

/// Sells and renews readable names, and writes each sale into a public log.
#[derive(Parser)]
#[command(name = "rgb-names-operator", version)]
struct Program {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the rules field of a root with the numbers of a file
    Rules(RulesOf),
    /// Print the log address and the link address of six keys
    Addresses(Keys),
    /// Write the file of a new log, whose two coins stand in one payment
    NewLog(NewLog),
}

/// The public keys behind the addresses of a log.
#[derive(Args)]
struct Keys {
    #[arg(long, value_name = "NAME", value_parser = network_of)]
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
}

fn network_of(name: &str) -> Result<ChainNet, String> {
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
fn core(url: &str, login: &PathBuf, network: Network) -> Result<Core, Box<dyn Error>> {
    let text = fs::read_to_string(login)?;
    let (user, password) =
        text.trim_end().split_once(':').ok_or("the login file does not have the form user:password")?;
    Ok(Core::new(url, user, password, network, Limits::default()))
}

impl NewLog {
    fn run(&self) -> Outcome {
        let field = Vec::from_hex(&self.rules).map_err(|_| "the rules field is not in hexadecimal digits")?;
        let rules = Rules::read(&field, &RULE_SET)?;
        let (keys, network) = (self.keys.read()?, self.keys.network);
        let node = bitcoin_network(network).ok_or("there is no such network")?;
        let node = core(&self.node, &self.node_login, node)?;
        let coins = coins(&node, &keys, rules.depth, self.payment, now())?;
        let genesis = genesis(network, &rules, &keys, &coins)?;
        let bytes = file::save(&file::assemble(&genesis, vec![])?)?;
        fs::OpenOptions::new().write(true).create_new(true).open(&self.out)?.write_all(&bytes)?;
        let mut out = std::io::stdout().lock();
        writeln!(out, "contract ID: {}", genesis.contract_id().to_byte_array().as_hex())?;
        writeln!(out, "log coin: {} with {} sat", coins.log.outpoint, coins.log.output.value.to_sat())?;
        writeln!(out, "link coin: {} with {} sat", coins.link.outpoint, coins.link.output.value.to_sat())?;
        Ok(())
    }
}

fn main() -> ExitCode {
    let outcome = match Program::parse().command {
        Command::Rules(rules) => rules.run(),
        Command::Addresses(keys) => keys.addresses(),
        Command::NewLog(log) => log.run(),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
