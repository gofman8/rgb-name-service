//! `rgb-names root`: issue a paid root and show the content of a contract file.
use std::error::Error;
use std::fmt::Display;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use bitcoin::ScriptBuf;
use bitcoin::hex::{DisplayHex, FromHex};
use clap::{Args, Subcommand};
use rgb_names::address::TreeLeaf;
use rgb_names::clock::UnixTime;
use rgb_names::numbers::Numbers;
use rgb_names::root::{
    ChainNet, FreeRoot, Header, Kind, MAX_FILE, NETWORKS, PaidRoot, Parameters, RootError, TokenTemplate, network_name,
};
use rgb_names::spec::{FREE_ROOT_TIMESTAMP, RULE_SET};
use serde::Deserialize;

use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Write the contract file of a new paid root
    Issue(Issue),
    /// Check a contract file and print every field of the root
    Show(Show),
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Issue(issue) => issue.run(),
            Command::Show(show) => show.run(),
        }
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

fn leaf(text: &str) -> Result<TreeLeaf, String> {
    let mut parts = text.split(':');
    let (Some(depth), Some(version), Some(script), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("expected DEPTH:VERSION:SCRIPT".into());
    };
    Ok(TreeLeaf {
        depth: depth.parse().map_err(|_| "the depth is not a number from 0 to 255")?,
        version: u8::from_str_radix(version, 16).map_err(|_| "the leaf version is not one byte in hex")?,
        script: ScriptBuf::from_hex(script).map_err(|_| "the script is not in hex")?,
    })
}

/// The bytes of a contract file. It reads no more than `MAX_FILE` and one byte, also from an endless device.
fn contract_file(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut file = Vec::new();
    if File::open(path)?.take(MAX_FILE + 1).read_to_end(&mut file)? as u64 > MAX_FILE {
        return Err(format!("the contract file has more than {MAX_FILE} bytes").into());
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
    pub fn read(&self) -> Result<PaidRoot, Box<dyn Error>> {
        Ok(self.read_with_bytes()?.0)
    }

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
    fn or(&self, header: &Header) -> ([u8; 32], ChainNet) {
        (self.root_id.unwrap_or(header.contract_id), self.network.unwrap_or(header.network))
    }
}

#[derive(Args)]
pub struct Issue {
    /// JSON file with the network, the numbers, the reserved list and the token template
    #[arg(long, value_name = "FILE")]
    parameters: PathBuf,
    /// Network that the root must belong to
    #[arg(long, value_name = "NAME", value_parser = network)]
    network: ChainNet,
    /// The x-only root key
    #[arg(long, value_name = "HEX", value_parser = hex32)]
    root_key: [u8; 32],
    /// A leaf of the script tree; repeat it for each leaf in depth-first order. Version and script are in hex
    #[arg(long = "leaf", value_name = "DEPTH:VERSION:SCRIPT", value_parser = leaf)]
    leaves: Vec<TreeLeaf>,
    /// Unix time of the genesis in seconds
    #[arg(long, value_name = "SECONDS")]
    timestamp: i64,
    /// Start height, if the parameters have none
    #[arg(long, value_name = "HEIGHT")]
    start_height: Option<u64>,
    /// New contract file
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ParametersFile {
    network: String,
    numbers: NumbersFile,
    reserved: Vec<String>,
    token_template: TokenTemplate,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NumbersFile {
    min_label: u8,
    max_label: u8,
    prices: Vec<u64>,
    term_unit: u64,
    grace: u64,
    max_ahead: u64,
    commit_min: u64,
    commit_max: u64,
    premium: u64,
    premium_half: u64,
    premium_window: u64,
    confirmations: u64,
    start_height: Option<u64>,
}

impl NumbersFile {
    fn with(self, start_height: Option<u64>) -> Result<Numbers, &'static str> {
        let start_height = match (self.start_height, start_height) {
            (Some(height), None) | (None, Some(height)) => height,
            (None, None) => return Err("the parameters have no start height: add --start-height"),
            (Some(_), Some(_)) => return Err("the parameters have a start height: leave out --start-height"),
        };
        Ok(Numbers {
            min_label: self.min_label,
            max_label: self.max_label,
            prices: self.prices,
            term_unit: self.term_unit,
            grace: self.grace,
            max_ahead: self.max_ahead,
            commit_min: self.commit_min,
            commit_max: self.commit_max,
            premium: self.premium,
            premium_half: self.premium_half,
            premium_window: self.premium_window,
            confirmations: self.confirmations,
            start_height,
        })
    }
}

impl Issue {
    fn run(self) -> Outcome {
        let file: ParametersFile = serde_json::from_slice(&fs::read(&self.parameters)?)?;
        let parameters = Parameters {
            network: network(&file.network)?,
            timestamp: self.timestamp,
            key: self.root_key,
            tree: self.leaves,
            numbers: file.numbers.with(self.start_height)?,
            reserved: file.reserved,
            token: TokenTemplate { timestamp: self.timestamp, ..file.token_template },
        };
        let (root, contract) = PaidRoot::issue(&parameters, self.network)?;
        fs::OpenOptions::new().write(true).create_new(true).open(&self.out)?.write_all(&contract)?;
        writeln!(std::io::stdout(), "contract ID: {}", root.contract_id().as_hex())?;
        Ok(())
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
        let file = contract_file(&self.file)?;
        let header = Header::read(&file)?;
        let (contract_id, network) = self.expected.or(&header);
        let mut out = std::io::stdout().lock();
        for (field, value) in match header.kind {
            Kind::Paid => paid_fields(&PaidRoot::read(&file, &contract_id, network)?)?,
            Kind::Free if contract_id != header.contract_id => {
                return Err(RootError::ContractId { found: header.contract_id, expected: contract_id }.into());
            }
            Kind::Free => free_fields(&FreeRoot::read(&file, network)?),
        } {
            writeln!(out, "{field}: {value}")?;
        }
        Ok(())
    }
}

type Fields = Vec<(String, String)>;

fn field(name: impl Into<String>, value: impl Display) -> (String, String) {
    (name.into(), value.to_string())
}

fn network_field(network: ChainNet) -> (String, String) {
    field("network", network_name(network).unwrap_or("unknown"))
}

fn free_fields(root: &FreeRoot) -> Fields {
    vec![
        field("root", "free"),
        field("contract ID", root.contract_id().as_hex()),
        network_field(root.network()),
        field("timestamp", UnixTime(FREE_ROOT_TIMESTAMP.into())),
        field("rule-set hash", RULE_SET.as_hex()),
    ]
}

fn paid_fields(root: &PaidRoot) -> Result<Fields, serde_json::Error> {
    let (n, token) = (root.numbers(), root.token());
    let mut fields = vec![
        field("root", "paid"),
        field("contract ID", root.contract_id().as_hex()),
        network_field(root.network()),
        field("timestamp", UnixTime(root.timestamp().into())),
        field("issuer", root.issuer()),
        field("rule-set hash", root.rule_set().as_hex()),
        field("root key", root.key().key()),
        field("leaves of the script tree", root.key().tree().len()),
    ];
    for leaf in root.key().tree() {
        let text = format!("depth {}, version {:02x}, script {:x}", leaf.depth, leaf.version, leaf.script);
        fields.push(field("leaf", text));
    }
    fields.push(field("label length", format_args!("{} to {} bytes", n.min_label, n.max_label)));
    for (length, price) in (n.min_label..=n.max_label).zip(&n.prices) {
        fields.push(field(format!("price of a term unit, length {length}"), format_args!("{price} sat")));
    }
    let longer = usize::from(n.min_label) + n.prices.len();
    if let Some(price) = n.prices.last().filter(|_| longer <= n.max_label.into()) {
        let name = format!("price of a term unit, length {longer} to {}", n.max_label);
        fields.push(field(name, format_args!("{price} sat")));
    }
    fields.extend([
        field("term unit", format_args!("{} blocks", n.term_unit)),
        field("grace period", format_args!("{} blocks", n.grace)),
        field("maximum term ahead", format_args!("{} blocks", n.max_ahead)),
        field("minimum commit age", format_args!("{} blocks", n.commit_min)),
        field("maximum commit age", format_args!("{} blocks", n.commit_max)),
        field("premium", format_args!("{} sat", n.premium)),
        field("halving interval of the premium", format_args!("{} blocks", n.premium_half)),
        field("premium window", format_args!("{} blocks", n.premium_window)),
        field("confirmation depth", format_args!("{} blocks", n.confirmations)),
        field("start height", n.start_height),
        field("token template, schema", token.schema),
        field("token template, timestamp", UnixTime(token.timestamp.into())),
        field("token template, issuer", &token.issuer),
        field("token template, ticker", token.spec.ticker()),
        field("token template, name", token.spec.name()),
        field("token template, details", token.spec.details().unwrap_or("none")),
        field("token template, precision", token.spec.precision.decimals()),
        field("token template, terms", serde_json::to_string(&token.terms)?),
        field("token template, token data", serde_json::to_string(&token.token)?),
        field("token template, seal blinding", token.blinding),
        field("reserved labels", root.reserved().len()),
    ]);
    fields.extend(root.reserved().iter().map(|label| field("reserved label", label)));
    Ok(fields)
}
