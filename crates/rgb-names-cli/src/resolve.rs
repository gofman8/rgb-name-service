//! `rgb-names resolve`: the payment instruction of a name, checked in light or in full mode.
use std::error::Error;
use std::io::{self, Write, stdout};
use std::net::SocketAddr;
use std::path::PathBuf;

use bitcoin::hex::DisplayHex;
use clap::Args;
use rgb_names::clock::{UnixTime, now};
use rgb_names::input::{Input, Name};
use rgb_names::root::{ChainNet, network_name};
use rgb_names_nameserver::config::SourceConfig;
use rgb_names_nameserver::open_source;
use rgb_names_resolver::http::Address;
use rgb_names_resolver::{Anchor, Answer, Checked, Domains, Entry, Full, FullAnswer, ResolveError, Resolver, light};
use rgb_names_wallet::Settings;

use crate::Outcome;
use crate::root::{hex32, network};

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
    /// Address and port of a recursive DNS server that answers over TCP. The light mode needs it. With it the full mode
    /// compares the invoice in the DNS with the one that the holder of the name signed, and without it asks no DNS
    #[arg(long, value_name = "IP:PORT")]
    server: Option<SocketAddr>,
    /// Key of the DNS root as key tag, algorithm, digest type and digest; without it the keys of the public root count
    #[arg(long = "anchor", value_name = "DS", requires = "server")]
    anchors: Vec<Anchor>,
    /// The user has compared a name that is nearly an alias
    #[arg(long)]
    confirmed: bool,
    /// Print the DNSSEC proof in hexadecimal digits
    #[arg(long, requires = "server")]
    show_proof: bool,
    #[command(flatten)]
    root: Root,
    /// Folder that keeps the logs of the roots, so that the next check gets only what is new
    #[arg(long, value_name = "FOLDER", requires = "full_mode")]
    logs: Option<PathBuf>,
    /// Confirmations that an entry of the log needs before it counts for you. Without it 6, and on regtest the smallest
    /// number of the root
    #[arg(long, value_name = "NUMBER", value_parser = clap::value_parser!(u8).range(1..))]
    confirmations: Option<u8>,
    #[command(flatten)]
    source: Source,
}

/// What the user knows about the root of the domain. Each of these arguments chooses the full mode.
#[derive(Args)]
#[group(id = "full_mode", multiple = true)]
struct Root {
    /// Also check who holds the name, with the root ID of the domain and the nameservers in this local JSON file
    #[arg(long, value_name = "FILE", conflicts_with_all = ["root_id", "nameservers"])]
    full: Option<PathBuf>,
    /// Also check who holds the name, under the root with this ID
    #[arg(long, value_name = "HEX", value_parser = hex32)]
    root_id: Option<[u8; 32]>,
    /// Address of a nameserver that gives the log and the proof, also of a copy; repeat it for each one. Without it the
    /// DNS names one
    #[arg(long = "nameserver", value_name = "URL", id = "nameservers")]
    nameservers: Vec<Address>,
    /// The root comes from the settings of the wallet.
    #[arg(skip)]
    of_wallet: bool,
}

impl Root {
    /// The mode in words for the user.
    fn mode(&self, asks_dns: bool) -> &'static str {
        match (self, asks_dns) {
            (Root { of_wallet: true, .. }, true) => {
                "full, with the root of the wallet; --root-id names another root, and --light asks only the DNS"
            }
            (Root { of_wallet: true, .. }, false) => {
                "full without the DNS, with the root of the wallet; --server compares it with the DNS"
            }
            (Root { full: None, root_id: None, nameservers, .. }, true) if nameservers.is_empty() => "light",
            (_, true) => "full",
            (_, false) => "full without the DNS",
        }
    }

    /// None: the user names nothing for the full mode.
    fn domains(self) -> Result<Option<Domains>, Box<dyn Error>> {
        let Root { full, root_id: root, nameservers, .. } = self;
        Ok(match full {
            Some(file) => Some(Domains::read(&file)?),
            None if root.is_none() && nameservers.is_empty() => None,
            None => Some(Domains::One(Entry { root, nameservers })),
        })
    }
}

/// The own source of Bitcoin data for a readable name.
#[derive(Args)]
struct Source {
    /// RPC interface of an own Bitcoin Core
    #[arg(long, value_name = "URL", requires = "core_login", requires = "full_mode", conflicts_with = "electrum")]
    core: Option<String>,
    /// File with user:password for Bitcoin Core, such as its cookie file
    #[arg(long, value_name = "FILE", requires = "core")]
    core_login: Option<PathBuf>,
    /// Electrum server
    #[arg(long, value_name = "HOST:PORT", requires = "full_mode")]
    electrum: Option<String>,
    /// Trust the Electrum server that it hides no spend and no block; without it the answer is unknown
    #[arg(long, requires = "electrum")]
    trust_electrum: bool,
}

impl Source {
    /// The source that the wallet reads the state of names from.
    fn of(settings: &Settings) -> Self {
        let core = settings.core.as_ref();
        Source {
            core: core.map(|core| core.url.clone()),
            core_login: core.map(|core| core.login.clone()),
            electrum: core.is_none().then(|| settings.electrum.clone()),
            trust_electrum: settings.trust_electrum,
        }
    }

    fn config(self) -> Option<SourceConfig> {
        let core = self.core.zip(self.core_login).map(|(url, login_file)| SourceConfig::Core { url, login_file });
        let trusted = self.trust_electrum;
        core.or(self.electrum.map(|address| SourceConfig::Electrum { address, trusted }))
    }
}

/// The error for a readable name of which the user says nothing more.
const NOTHING_TO_ASK: &str = "a readable name needs the root of its domain (--root-id or --full), or a DNS server for \
                              the light mode (--server)";

/// The error for a domain that the user did not name for the wallet.
fn other_domain(Input { domain, .. }: &Input) -> String {
    format!(
        "nothing in this wallet says that the names of {domain} are from its registrar, and another registrar can have \
         sold the same name: name a DNS server (--server), or the root of this domain (--root-id or --full)"
    )
}

impl Resolve {
    pub fn run(self) -> Outcome {
        self.query.answer(self.network).map(|_| ())
    }
}

impl Query {
    /// Reads the name and asks nobody. A name that is nearly an alias needs the confirmation of the user.
    pub fn check_name(&self) -> Result<(), ResolveError> {
        light::read(&self.name, self.confirmed).map(|_| ())
    }

    /// Takes from the wallet what the user leaves out: the root for a readable name, the nameservers and the source.
    /// The folder keeps the logs of this root. A free name has no root of a registrar.
    pub fn with_wallet(mut self, settings: &Settings, logs: PathBuf) -> Result<Self, Box<dyn Error>> {
        let input = light::read(&self.name, self.confirmed)?;
        let is_own = settings.domains.contains(&input.domain);
        let asks_nameservers = match input.name {
            _ if self.root.full.is_some() || self.root.root_id.is_some() => false,
            // another registrar can have sold the same name, and only the DNS or the user knows whose domain this is
            Name::Label(_) if self.server.is_none() && !is_own => return Err(other_domain(&input).into()),
            Name::Label(_) => {
                (self.root.root_id, self.root.of_wallet) = (Some(settings.root_id), true);
                self.logs.get_or_insert(logs);
                true
            }
            Name::Alias(_) => self.server.is_none() && is_own,
        };
        if asks_nameservers && self.root.nameservers.is_empty() {
            // a nameserver that is a folder takes records and gives no log
            self.root.nameservers = settings.nameservers.iter().filter_map(|text| text.parse().ok()).collect();
        }
        self.confirmations = self.confirmations.or(settings.confirmation_depth);
        if self.source.core.is_none() && self.source.electrum.is_none() {
            self.source = Source::of(settings);
        }
        Ok(self)
    }

    /// Finds the payment instruction for this network, and prints it with what was checked.
    pub fn answer(self, network: ChainNet) -> Result<Answer, Box<dyn Error>> {
        let (name, confirmed, show_proof) = (&self.name, self.confirmed, self.show_proof);
        let input = light::read(name, confirmed)?;
        let resolver = self.server.map(Resolver::new);
        let resolver =
            if self.anchors.is_empty() { resolver } else { resolver.map(|dns| dns.with_anchors(self.anchors)) };
        let mode = self.root.mode(resolver.is_some());
        let domains = match (self.root.domains()?, &resolver, &input.name) {
            (Some(domains), ..) => domains,
            (None, Some(resolver), _) => {
                writeln!(stdout(), "mode: {mode}")?;
                let answer = resolver.resolve(name, confirmed, network, now)?;
                let mut out = stdout().lock();
                print(&mut out, &answer, show_proof)?;
                print_light(&mut out, &answer)?;
                return Ok(answer);
            }
            // the key in the alias is enough
            (None, None, Name::Alias(_)) => Domains::One(Entry::default()),
            (None, None, Name::Label(_)) => return Err(NOTHING_TO_ASK.into()),
        };
        // before the first question, so that it also stands in front of a refusal
        writeln!(stdout(), "mode: {mode}")?;
        let config = self.source.config();
        let open = config.as_ref().map(|config| || open_source(config, network));
        let source = open.as_ref().map(|open| open as rgb_names_resolver::full::Open);
        let mut full = Full::new(domains).with_depth(self.confirmations);
        if let Some(resolver) = resolver {
            full = full.with_dns(resolver);
        }
        if let Some(folder) = self.logs {
            full = full.with_logs(folder);
        }
        let found = full.resolve(name, confirmed, network, source, now)?;
        let mut out = stdout().lock();
        print(&mut out, &found.answer, show_proof)?;
        print_full(&mut out, &found)?;
        Ok(found.answer)
    }
}

fn print(out: &mut impl Write, answer: &Answer, show_proof: bool) -> io::Result<()> {
    writeln!(out, "name: {}@{}", answer.input.name.text(), answer.input.domain)?;
    writeln!(out, "URI: {}", answer.uri)?;
    // the text comes from the network and can hold characters that control a terminal
    writeln!(out, "invoice: {}", answer.invoice.text.escape_debug())?;
    writeln!(out, "network: {}", network_name(answer.invoice.network).unwrap_or("unknown"))?;
    let expiry = answer.invoice.expiry.map_or("none".into(), |expiry| UnixTime(expiry.into()).to_string());
    writeln!(out, "invoice expiry: {expiry}")?;
    writeln!(out, "cache until: {}", UnixTime(answer.cache_until.into()))?;
    let proof = match &answer.proof {
        None => "none, nobody asked the DNS".into(),
        Some(proof) if show_proof => proof.to_lower_hex_string(),
        Some(_) => "checked".into(),
    };
    writeln!(out, "DNSSEC proof: {proof}")
}

/// What the light mode checked, and whom its answer trusts.
fn print_light(out: &mut impl Write, answer: &Answer) -> io::Result<()> {
    let domain = &answer.input.domain;
    writeln!(out, "checked: the signatures of the DNS from its root key down to this record")?;
    writeln!(out, "trust: the owner of {domain}, who can put any invoice here; nothing shows who holds the name")?;
    let end = match answer.input.name {
        Name::Alias(_) => "none",
        Name::Label(_) => "not checked, only the full mode shows it",
    };
    writeln!(out, "end of the name: {end}")
}

/// What the full mode checked, whom its answer trusts, and the end of the name.
fn print_full(out: &mut impl Write, found: &FullAnswer) -> io::Result<()> {
    let FullAnswer { answer, root, checked, nameservers, faults } = found;
    let dns = if answer.proof.is_some() { "the signatures of the DNS, " } else { "" };
    writeln!(out, "root: {}", root.as_hex())?;
    let from: Vec<_> = nameservers.iter().map(ToString::to_string).collect();
    writeln!(out, "proof from: {}", from.join(", "))?;
    let record = checked.selected().record.statement();
    writeln!(out, "record: {}", record.digest().as_hex())?;
    match &checked.selected().delegation {
        Some(delegation) => {
            writeln!(out, "signed by: a record key under {}", delegation.statement().digest().as_hex())?
        }
        None => writeln!(out, "signed by: the holder")?,
    }
    match checked {
        Checked::Readable(verified) => {
            let holder = &verified.holder;
            writeln!(out, "holder: utxo:{}", holder.output.outpoint)?;
            writeln!(
                out,
                "checked: {dns}the log of the root, the token of the name and the record; the holder of the name \
                 signed this invoice"
            )?;
            let server = holder.on_trust_of.as_ref();
            let source = server.map_or("only your own node".into(), |server| {
                format!("the server {server}, which can hide a spend or a new block")
            });
            let registrar = if holder.is_final {
                ""
            } else {
                "; and the registrar of the root, who can still take back the newest sale or renewal of the name"
            };
            writeln!(out, "trust: {source}{registrar}")?;
            let (end, newest) = (holder.held.end, holder.newest.height);
            writeln!(out, "end of the name: block {end}; the newest block is {newest}")?;
        }
        Checked::Free(_) => {
            writeln!(out, "holder: the key of the alias")?;
            writeln!(out, "checked: {dns}the record; the key in the alias signed this invoice")?;
            writeln!(out, "trust: nobody else")?;
            writeln!(out, "end of the name: none")?;
        }
    }
    faults.0.iter().try_for_each(|(address, why)| writeln!(out, "nameserver without a good answer: {address}: {why}"))
}
