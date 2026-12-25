//! `rgb-names root`: show the content of the file of a root.
use std::error::Error;
use std::fmt::Display;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Address, OutPoint};
use clap::{Args, Subcommand};
use rgb_names::audit_log::file::{self, FileError};
use rgb_names::audit_log::{FORMAT, Limits, Log};
use rgb_names::clock::UnixTime;
use rgb_names::root::{
    ChainNet, FreeRoot, Header, Kind, MAX_FILE, NETWORKS, PaidRoot, RootError, bitcoin_network, network_name,
};
use rgb_names::spec::{FREE_ROOT_TIMESTAMP, FREE_RULE_SET, RULE_SET};
use rgbstd::Genesis;

use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Check the file of a root and print every field of it: the log of an operator, or the free root
    Show(Show),
}

impl Command {
    pub fn run(self) -> Outcome {
        let Command::Show(show) = self;
        show.run()
    }
}

/// 64 hex digits.
pub fn hex32(text: &str) -> Result<[u8; 32], String> {
    FromHex::from_hex(text).map_err(|_| "expected 64 hex digits".into())
}

/// A network by its name.
pub fn network(name: &str) -> Result<ChainNet, String> {
    let names = NETWORKS.map(|(_, name)| name).join(", ");
    rgb_names::root::network(name).ok_or(format!("the network {name} is none of: {names}"))
}

/// The bytes of a contract file. It reads no more than `MAX_FILE` and one byte, also from an endless device.
fn contract_file(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut file = Vec::new();
    if File::open(path)?.take(MAX_FILE + 1).read_to_end(&mut file)? as u64 > MAX_FILE {
        return Err(format!("the file has more than {MAX_FILE} bytes").into());
    }
    Ok(file)
}

/// A paid root in a local file.
#[derive(Args)]
pub struct RootFile {
    /// Contract file of the paid root
    #[arg(long = "root", value_name = "FILE")]
    file: PathBuf,
    #[command(flatten)]
    expected: Expected,
}

impl RootFile {
    /// The root and the content of its file.
    pub fn read_with_bytes(&self) -> Result<(PaidRoot, Vec<u8>), Box<dyn Error>> {
        let file = contract_file(&self.file)?;
        let (contract_id, network) = self.expected.or(&Header::read(&file)?);
        Ok((PaidRoot::read(&file, &contract_id, network)?, file))
    }
}

/// What the user knows about the root from another source.
#[derive(Args)]
struct Expected {
    /// Contract ID that the root must have; without it the ID of the file counts
    #[arg(long, value_name = "HEX", value_parser = hex32)]
    root_id: Option<[u8; 32]>,
    /// Network that the root must belong to; without it the network of the file counts
    #[arg(long, value_name = "NAME", value_parser = network)]
    network: Option<ChainNet>,
}

impl Expected {
    fn check_id(&self, found: [u8; 32]) -> Result<(), RootError> {
        match self.root_id {
            Some(expected) if expected != found => Err(RootError::ContractId { found, expected }),
            _ => Ok(()),
        }
    }

    fn or(&self, header: &Header) -> ([u8; 32], ChainNet) {
        (self.root_id.unwrap_or(header.contract_id), self.network.unwrap_or(header.network))
    }
}

#[derive(Args)]
pub struct Show {
    /// Contract file of a root
    file: PathBuf,
    #[command(flatten)]
    expected: Expected,
}

impl Show {
    fn run(self) -> Outcome {
        let bytes = contract_file(&self.file)?;
        let fields = match file::load(&bytes, file::MAX_FILE) {
            Ok(log) => self.log(&log.genesis)?,
            Err(FileError::Form(_)) => self.free(&bytes)?,
            Err(e) => return Err(e.into()),
        };
        let mut out = std::io::stdout().lock();
        fields.iter().try_for_each(|(field, value)| writeln!(out, "{field}: {value}"))?;
        Ok(())
    }

    /// The fields of the root that the first log of an operator holds.
    fn log(&self, genesis: &Genesis) -> Result<Fields, Box<dyn Error>> {
        let network = self.expected.network.unwrap_or(genesis.chain_net);
        let log = Log::new(network, &RULE_SET, genesis)?;
        let found = log.id().to_byte_array();
        self.expected.check_id(found)?;
        let rules = log.rules();
        let address = bitcoin_network(network).and_then(|network| Address::from_script(log.address(), network).ok());
        let blocks = |limits: &Limits| {
            format!("{} blocks at first, {} to {} later", limits.first, limits.smallest, limits.largest)
        };
        let coin = |coin: Option<OutPoint>| coin.map_or("hidden".into(), |coin| coin.to_string());
        Ok(vec![
            field("root", "names of an operator"),
            field("contract ID", found.as_hex()),
            network_field(network),
            field("name", log.name()),
            field("format", FORMAT),
            field("log address", address.map_or_else(|| "no address".into(), |address| address.to_string())),
            field("script of the log address", format_args!("{:x}", log.address())),
            field("first log coin", coin(log.last(0).1)),
            field("link coin", coin(log.link_coin())),
            field("rule-set hash", rules.rule_set.as_hex()),
            field("confirmation depth", format_args!("{} blocks", rules.depth)),
            field("label length", format_args!("{} to {} bytes", rules.smallest_label, rules.largest_label)),
            field("maximum term", blocks(&rules.term)),
            field("grace period", blocks(&rules.grace)),
            field("first offer key", rules.offer_key),
        ])
    }

    fn free(&self, bytes: &[u8]) -> Result<Fields, Box<dyn Error>> {
        let header = Header::read(bytes)?;
        if header.kind != Kind::Free {
            return Err(RootError::Schema.into());
        }
        self.expected.check_id(header.contract_id)?;
        let root = FreeRoot::read(bytes, self.expected.network.unwrap_or(header.network))?;
        Ok(vec![
            field("root", "free names"),
            field("contract ID", root.contract_id().as_hex()),
            network_field(root.network()),
            field("timestamp", UnixTime(FREE_ROOT_TIMESTAMP.into())),
            field("rule-set hash", FREE_RULE_SET.as_hex()),
        ])
    }
}

type Fields = Vec<(&'static str, String)>;

fn field(name: &'static str, value: impl Display) -> (&'static str, String) {
    (name, value.to_string())
}

fn network_field(network: ChainNet) -> (&'static str, String) {
    field("network", network_name(network).unwrap_or("unknown"))
}
