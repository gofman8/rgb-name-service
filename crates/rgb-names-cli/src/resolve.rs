//! `rgb-names resolve`: the payment instruction of a name, checked in light or in full mode.
use std::error::Error;
use std::io::{StdoutLock, Write, stdout};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::SystemTime;

use bitcoin::hex::DisplayHex;
use clap::Args;
use rgb_names::clock::UnixTime;
use rgb_names::root::{ChainNet, network_name};
use rgb_names_publisher::config::SourceConfig;
use rgb_names_publisher::open_source;
use rgb_names_resolver::{Anchor, Answer, Checked, Domains, Full, FullAnswer, Resolver};

use crate::Outcome;
use crate::root::network;

#[derive(Args)]
pub struct Resolve {
    #[command(flatten)]
    query: Query,
    /// Network that the invoice must belong to
    #[arg(long, value_name = "NAME", value_parser = network, default_value = "mainnet")]
    network: ChainNet,
}

/// A name, and how its payment instruction is found and checked.
#[derive(Args)]
pub struct Query {
    /// The readable name or the alias with its domain
    #[arg(value_name = "NAME@DOMAIN")]
    name: String,
    /// Address and port of a recursive DNS server that answers over TCP
    #[arg(long, value_name = "IP:PORT")]
    server: SocketAddr,
    /// Key of the DNS root as key tag, algorithm, digest type and digest; without it the keys of the public root count
    #[arg(long = "anchor", value_name = "DS")]
    anchors: Vec<Anchor>,
    /// The user has compared a name that is nearly an alias
    #[arg(long)]
    confirmed: bool,
    /// Print the DNSSEC proof in hexadecimal digits
    #[arg(long)]
    show_proof: bool,
    /// Also check the proof of the name with the roots in this local JSON file, which names the root of each domain
    #[arg(long, value_name = "FILE")]
    full: Option<PathBuf>,
    #[command(flatten)]
    source: Source,
}

/// The own source of Bitcoin data for a readable name.
#[derive(Args)]
struct Source {
    /// RPC interface of an own Bitcoin Core with -txindex and -blockfilterindex
    #[arg(long, value_name = "URL", requires = "core_login", requires = "full", conflicts_with = "electrum")]
    core: Option<String>,
    /// File with user:password for Bitcoin Core, such as its cookie file
    #[arg(long, value_name = "FILE", requires = "core")]
    core_login: Option<PathBuf>,
    /// Electrum server
    #[arg(long, value_name = "HOST:PORT", requires = "full")]
    electrum: Option<String>,
    /// Trust the Electrum server to show that a name is free
    #[arg(long, requires = "electrum")]
    trust_electrum: bool,
}

impl Source {
    fn config(self) -> Option<SourceConfig> {
        let core = self.core.zip(self.core_login).map(|(url, login_file)| SourceConfig::Core { url, login_file });
        let trusted = self.trust_electrum;
        core.or(self.electrum.map(|address| SourceConfig::Electrum { address, trusted }))
    }
}

/// The clock in Unix seconds. Before 1970 no signature is valid yet.
fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

impl Resolve {
    pub fn run(self) -> Outcome {
        self.query.answer(self.network).map(|_| ())
    }
}

impl Query {
    /// Finds the payment instruction for this network, and prints it with what was checked.
    pub fn answer(self, network: ChainNet) -> Result<Answer, Box<dyn Error>> {
        let (name, confirmed, show_proof) = (&self.name, self.confirmed, self.show_proof);
        let mut resolver = Resolver::new(self.server);
        if !self.anchors.is_empty() {
            resolver = resolver.with_anchors(self.anchors);
        }
        let Some(file) = self.full else {
            let answer = resolver.resolve(name, confirmed, network, now)?;
            let mut out = stdout().lock();
            print(&mut out, &answer, show_proof)?;
            writeln!(out, "checked: only the DNS, not the root and the holder of the name")?;
            return Ok(answer);
        };
        let full = Full::new(resolver, Domains::read(&file)?);
        let config = self.source.config();
        let open = config.as_ref().map(|config| || open_source(config, network));
        let source = open.as_ref().map(|open| open as rgb_names_resolver::full::Open);
        let found = full.resolve(name, confirmed, network, source, now)?;
        print_full(&found, show_proof)?;
        Ok(found.answer)
    }
}

fn print(out: &mut StdoutLock, answer: &Answer, show_proof: bool) -> Outcome {
    writeln!(out, "name: {}@{}", answer.input.name.text(), answer.input.domain)?;
    writeln!(out, "URI: {}", answer.uri)?;
    // the text comes from the network and can hold characters that control a terminal
    writeln!(out, "invoice: {}", answer.invoice.text.escape_debug())?;
    writeln!(out, "network: {}", network_name(answer.invoice.network).unwrap_or("unknown"))?;
    let expiry = answer.invoice.expiry.map_or("none".into(), |expiry| UnixTime(expiry.into()).to_string());
    writeln!(out, "invoice expiry: {expiry}")?;
    writeln!(out, "cache until: {}", UnixTime(answer.cache_until.into()))?;
    let proof = if show_proof { answer.proof.to_lower_hex_string() } else { "checked".into() };
    writeln!(out, "DNSSEC proof: {proof}")?;
    Ok(())
}

fn print_full(FullAnswer { answer, root, checked }: &FullAnswer, show_proof: bool) -> Outcome {
    let mut out = stdout().lock();
    print(&mut out, answer, show_proof)?;
    writeln!(out, "root: {}", root.as_hex())?;
    let record = checked.selected().record.statement();
    writeln!(out, "record: {}", record.digest().as_hex())?;
    match &checked.selected().delegation {
        Some(delegation) => {
            writeln!(out, "signed by: a record key under {}", delegation.statement().digest().as_hex())?
        }
        None => writeln!(out, "signed by: the holder")?,
    }
    match checked {
        Checked::Paid(verified) => {
            writeln!(out, "holder: utxo:{}", verified.output.outpoint)?;
            writeln!(out, "expiry height: {}", verified.held.holder.expiry)?;
            writeln!(out, "on trust of: {}", verified.on_trust_of.as_deref().unwrap_or("no server"))?;
            writeln!(out, "checked: the DNS, and the proof of the name against the local root file")?;
        }
        Checked::Free(_) => {
            writeln!(out, "holder: the key of the alias")?;
            writeln!(out, "checked: the DNS, and the record against the key in the alias")?;
        }
    }
    Ok(())
}
