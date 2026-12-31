//! The full mode: the user has the root ID, gets the logs and the proof of the name from nameservers and checks them
//! with an own source of Bitcoin data. If the user asks the DNS too, its answer has to be the record that counts, and it
//! says where a nameserver is if the user does not.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bitcoin::hex::FromHex;
use rgb_names::audit_log::reader_depth;
use rgb_names::clock::UnixTime;
use rgb_names::input::{self, Input, Name};
use rgb_names::root::ChainNet;
use rgb_names::select::Selected;
use rgb_names::spec::{RULE_SET, free_root_id};
use rgb_names_chain::{Source, SourceError};
use rgb_names_verify::log_files::{LogFiles, LogFilesError};
use rgb_names_verify::logs::{Known, ReadError, Says};
use rgb_names_verify::readable::{self, Logs, Verified};
use rgb_names_verify::{MAX_CONSIGNMENT, MAX_PROOF, Proof, Refusal, verify_free};
use rgbstd::ContractId;
use serde::Deserialize;

use crate::http::{Address, Client, HttpError, plain};
use crate::light::{self, Answer, ResolveError, Resolver};
use crate::logs::{AskError, Asked, FetchError, id_text};

/// The most bytes of the local file about the domains.
const MAX_DOMAINS: u64 = 1 << 20;
/// The most bytes of the proof of a free name, which has no consignment.
pub const MAX_FREE_PROOF: usize = MAX_PROOF - MAX_CONSIGNMENT.div_ceil(3) * 4;
/// The time for the start of an answer of a nameserver, so that a silent one does not hold up the others.
const ANSWER_LIMIT: Duration = Duration::from_secs(20);

/// Opens the source of Bitcoin data that the user chose. Only a readable name needs it.
pub type Open<'a> = &'a dyn Fn() -> Result<Box<dyn Source>, SourceError>;

#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("{file}: {why}")]
    Read { file: PathBuf, why: io::Error },
    #[error("{0}: the file has more bytes than the limit")]
    TooLong(PathBuf),
    #[error("{file}: {why}")]
    Form { file: PathBuf, why: serde_json::Error },
    #[error("{0} is no domain, or the file names it twice")]
    Domain(String),
    #[error("the root ID for {0} has no 64 hexadecimal digits")]
    RootId(String),
    #[error("{domain}: {why}")]
    Address { domain: String, why: HttpError },
}

/// The nameservers without a usable answer, and why. The text has no control characters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Faults(pub Vec<(Address, String)>);

impl Faults {
    fn add(&mut self, address: &Address, why: impl fmt::Display) {
        self.0.push((address.clone(), plain(&why.to_string())));
    }
}

impl From<Vec<(Address, FetchError)>> for Faults {
    fn from(silent: Vec<(Address, FetchError)>) -> Self {
        let mut faults = Faults::default();
        silent.iter().for_each(|(address, why)| faults.add(address, why));
        faults
    }
}

impl fmt::Display for Faults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|(address, why)| write!(f, "; {address}: {why}"))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FullError {
    #[error(transparent)]
    Light(#[from] ResolveError),
    #[error("the user names no root ID for the domain {0}, and a readable name needs one")]
    NoEntry(String),
    #[error("a readable name needs a source of Bitcoin data")]
    NoSource,
    #[error("the folder with the logs: {0}")]
    Logs(#[from] LogFilesError),
    #[error("this network has no free root")]
    NoFreeRoot,
    #[error("nobody says where the log of {0} is: name a DNS server that knows it, or a nameserver")]
    NoNameserver(String),
    #[error("the DNS does not say where the log of {domain} is: {why}")]
    Address { domain: String, why: ResolveError },
    /// Another computer sends the user to a server of this computer.
    #[error("the DNS says that the log of {0} is on this computer, and a domain must not lead there")]
    OwnComputer(String),
    #[error("the domain {domain} serves another root than {expected}, which the user names{faults}")]
    OtherRoot { domain: String, expected: String, faults: Faults },
    /// There is no sure answer that somebody holds the name.
    #[error("the answer for {name} is \"{says}\": {}, so nobody is paid ({why}{faults})", sentence(says))]
    NotHeld { name: String, says: Box<Says>, why: String, faults: Faults },
    /// The root, the label or the record is the fault.
    #[error("{}{faults}", plain(&refusal.to_string()))]
    Refused { refusal: Box<Refusal>, faults: Faults },
    #[error("the record or its invoice ended during the check")]
    Ended,
    /// The zone is wrong, or a cache of the DNS still has an older record. `ask_again` is the end of the answer of the
    /// DNS in Unix seconds.
    #[error(
        "the DNS gives {dns} and the record that the holder signed gives {signed}; pay to neither: the DNS can be up to \
         one TTL behind, so ask again at the Unix time {}", UnixTime((*ask_again).into())
    )]
    OtherUri { dns: String, signed: String, ask_again: u64 },
}

/// What an answer about a name means for a payer.
fn sentence(says: &Says) -> &'static str {
    match says {
        Says::Held(_) => "somebody holds the name",
        Says::Pending => "a sale or a renewal waits for its confirmations, ask again in some blocks",
        Says::Free => "nobody holds the name",
        Says::Ended => "the term of the name has ended and nobody has renewed it",
        Says::NotProven => "nothing proves who holds the name now, ask another nameserver too",
        Says::Unknown => "the source of Bitcoin data gives no sure answer, ask again later",
    }
}

/// The root of a domain and the nameservers of its names, as the user knows them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// The root ID for readable names.
    pub root: Option<[u8; 32]>,
    /// Without a nameserver the DNS names one.
    pub nameservers: Vec<Address>,
}

/// Which root counts for a domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Domains {
    /// The entries of a local file:
    ///
    /// ```json
    /// { "domains": { "names.example": {
    ///     "root": "64 hexadecimal digits",
    ///     "nameservers": ["https://nameserver.example", "https://mirror.example"]
    /// } } }
    /// ```
    File(BTreeMap<String, Entry>),
    /// One entry for the domain of the question.
    One(Entry),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    domains: BTreeMap<String, EntryForm>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryForm {
    root: Option<String>,
    #[serde(default)]
    nameservers: Vec<String>,
}

/// The bytes of a file, which can also be an endless device.
fn read_file(file: &Path, limit: u64) -> Result<Vec<u8>, FileError> {
    let error = |why| FileError::Read { file: file.into(), why };
    let mut bytes = vec![];
    let opened = File::open(file).map_err(error)?;
    let count = opened.take(limit.saturating_add(1)).read_to_end(&mut bytes).map_err(error)?;
    if count as u64 > limit { Err(FileError::TooLong(file.into())) } else { Ok(bytes) }
}

impl Domains {
    pub fn read(file: &Path) -> Result<Self, FileError> {
        let json = read_file(file, MAX_DOMAINS)?;
        let form: Form = serde_json::from_slice(&json).map_err(|why| FileError::Form { file: file.into(), why })?;
        let mut domains = BTreeMap::new();
        for (text, entry) in form.domains {
            // the domain of a name goes through the same rules
            let Ok(domain) = input::read_domain(&text) else {
                return Err(FileError::Domain(text));
            };
            let root = entry.root.map(|id| <[u8; 32]>::from_hex(&id)).transpose();
            let root = root.map_err(|_| FileError::RootId(domain.clone()))?;
            let nameservers = entry.nameservers.iter().map(|address| address.parse()).collect::<Result<_, _>>();
            let nameservers = nameservers.map_err(|why| FileError::Address { domain: domain.clone(), why })?;
            if domains.insert(domain, Entry { root, nameservers }).is_some() {
                return Err(FileError::Domain(text));
            }
        }
        Ok(Domains::File(domains))
    }

    fn entry(&self, domain: &str) -> Option<&Entry> {
        match self {
            Domains::File(entries) => entries.get(domain),
            Domains::One(entry) => Some(entry),
        }
    }
}

/// What the checks gave.
#[derive(Clone, Debug)]
pub enum Checked {
    /// The six checks of a readable name.
    Readable(Box<Verified>),
    /// No source and no log took part.
    Free(Box<Selected>),
}

impl Checked {
    pub fn selected(&self) -> &Selected {
        match self {
            Checked::Readable(verified) => &verified.selected,
            Checked::Free(selected) => selected,
        }
    }
}

/// The payment instruction of the holder of the name. The DNS gives the same one, if the user asked it.
#[derive(Clone, Debug)]
pub struct FullAnswer {
    /// `cache_until` also ends with the record and its delegation.
    pub answer: Answer,
    /// The root ID.
    pub root: [u8; 32],
    pub checked: Checked,
    /// The nameservers that the program asked, and what was wrong with some of them.
    pub nameservers: Vec<Address>,
    pub faults: Faults,
}

/// What the nameservers and the checks gave, before the DNS counts.
struct Held {
    root: [u8; 32],
    checked: Checked,
    nameservers: Vec<Address>,
    faults: Faults,
}

/// The Unix second in which the record stops to count: the earliest end of the record, its delegation and its invoice.
pub fn live_until(selected: &Selected) -> u64 {
    let delegation = selected.delegation.as_ref().map(|text| text.statement().expires);
    let invoice = selected.invoice.expiry.map(|expiry| u64::try_from(expiry).unwrap_or(0));
    [delegation, invoice].into_iter().flatten().fold(selected.record.statement().expires, u64::min)
}

/// The full mode for the roots that one user knows.
#[derive(Clone, Debug)]
pub struct Full {
    domains: Domains,
    dns: Option<Resolver>,
    client: Client,
    logs: Option<PathBuf>,
    /// The confirmation depth that the user wants.
    depth: Option<u8>,
}

/// What all nameservers together have for a name. Nothing of it is checked but the root ID and the name.
struct Given {
    /// The histories of the token. The first one is that of a token that never moved.
    consignments: BTreeSet<Option<Vec<u8>>>,
    texts: Vec<String>,
}

impl Full {
    pub fn new(domains: Domains) -> Self {
        Full { domains, dns: None, client: Client::default().answers_in(ANSWER_LIMIT), logs: None, depth: None }
    }

    /// Also asks the DNS, and gives no answer if it has another payment instruction than the holder of the name.
    pub fn with_dns(self, resolver: Resolver) -> Self {
        Full { dns: Some(resolver), ..self }
    }

    /// Uses this client for the questions to a nameserver.
    pub fn with_client(self, client: Client) -> Self {
        Full { client, ..self }
    }

    /// Takes this confirmation depth, or a larger one that the root asks for.
    pub fn with_depth(self, depth: Option<u8>) -> Self {
        Full { depth, ..self }
    }

    /// Keeps the logs of each root in this folder, so that a nameserver sends only what is new.
    pub fn with_logs(self, folder: PathBuf) -> Self {
        Full { logs: Some(folder), ..self }
    }

    /// Reads `name@domain` as [`Resolver::resolve`] does. Then it checks the name with the data of the nameservers. If
    /// it asks the DNS, the answer has to be the URI of the record that counts.
    ///
    /// A readable name needs a root ID and a source. A free name needs neither.
    pub fn resolve(
        &self,
        name: &str,
        confirmed: bool,
        network: ChainNet,
        source: Option<Open>,
        clock: impl Fn() -> u64,
    ) -> Result<FullAnswer, FullError> {
        let input = light::read(name, confirmed)?;
        let Held { root, checked, nameservers, faults } = match &input.name {
            Name::Alias(_) => self.free(&input, network, &clock)?,
            Name::Label(_) => self.readable(&input, network, source, &clock)?,
        };
        let dns = self.dns.as_ref().map(|resolver| resolver.answer(input.clone(), network, &clock)).transpose()?;
        // the servers can take longer than the rest of the time of an invoice
        let end = live_until(checked.selected());
        if clock() >= end {
            return Err(FullError::Ended);
        }
        let Selected { uri, invoice, .. } = checked.selected();
        let answer = match dns {
            Some(Answer { uri: dns, cache_until, .. }) if *uri != dns => {
                return Err(FullError::OtherUri { dns, signed: uri.clone(), ask_again: cache_until });
            }
            Some(dns) => Answer { cache_until: dns.cache_until.min(end), ..dns },
            None => Answer { input, uri: uri.clone(), invoice: invoice.clone(), cache_until: end, proof: None },
        };
        Ok(FullAnswer { answer, root, checked, nameservers, faults })
    }

    /// Checks a free name. It asks only for the texts of the name.
    fn free(&self, input: &Input, network: ChainNet, clock: &dyn Fn() -> u64) -> Result<Held, FullError> {
        let root = free_root_id(network).ok_or(FullError::NoFreeRoot)?;
        let (name, mut faults) = (input.name.text(), Faults::default());
        let nameservers = self.nameservers(&input.domain, network, clock)?;
        let given = self.given(&nameservers, &root, &name, MAX_FREE_PROOF, &mut faults);
        match verify_free(network, &name, &given.texts, clock()) {
            Ok(selected) => Ok(Held { root, checked: Checked::Free(Box::new(selected)), nameservers, faults }),
            Err(refusal) => Err(refused(name, refusal, faults)),
        }
    }

    /// Takes the best copy of the logs, and runs the six checks with what the nameservers have for the name.
    fn readable(
        &self,
        input: &Input,
        network: ChainNet,
        source: Option<Open>,
        clock: &dyn Fn() -> u64,
    ) -> Result<Held, FullError> {
        let root = self.domains.entry(&input.domain).and_then(|entry| entry.root);
        let root = root.ok_or_else(|| FullError::NoEntry(input.domain.clone()))?;
        let (open, id, name) = (source.ok_or(FullError::NoSource)?, ContractId::from(root), input.name.text());
        let not_held =
            |says, why: String, faults| FullError::NotHeld { name: name.clone(), says: Box::new(says), why, faults };
        let nameservers = self.nameservers(&input.domain, network, clock)?;
        let source = open().map_err(|e| not_held(Says::Unknown, e.to_string(), Faults::default()))?;
        let (folder, known) = (self.logs.as_ref().map(|folder| folder.join(id_text(id))), Known::default());
        let depth = reader_depth(network, self.depth);
        let own = match &folder {
            Some(folder) => {
                fs::create_dir_all(folder).map_err(LogFilesError::from)?;
                LogFiles::load(network, RULE_SET, id, depth, folder)?
            }
            None => LogFiles::new(network, RULE_SET, id, depth),
        };
        let only = Some(name.as_bytes());
        let asked = self.client.newest_logs(&nameservers, own, source.as_ref(), only, &known, clock());
        let Asked { files, names, is_own, silent, .. } = asked.map_err(|AskError { why, silent }| {
            let is_other = silent.iter().any(|(_, why)| matches!(why, FetchError::OtherRoot));
            match (&why, Faults::from(silent)) {
                (ReadError::NoRoot, faults) if is_other => {
                    FullError::OtherRoot { domain: input.domain.clone(), expected: id_text(id), faults }
                }
                (ReadError::NoRoot, faults) => not_held(Says::NotProven, why.to_string(), faults),
                (ReadError::Source(_), faults) => not_held(Says::Unknown, why.to_string(), faults),
            }
        })?;
        if let Some(folder) = folder.filter(|_| !is_own) {
            files.save(&folder)?;
        }
        let mut faults = Faults::from(silent);
        match names.says(name.as_bytes()) {
            Says::Held(_) => (),
            says => return Err(not_held(says, format!("the newest block has the height {}", names.tip), faults)),
        }
        let is_good = |address: &&Address| faults.0.iter().all(|(silent, _)| silent != *address);
        let good: Vec<_> = nameservers.iter().filter(is_good).cloned().collect();
        let Given { consignments, texts } = self.given(&good, &root, &name, MAX_PROOF, &mut faults);
        let logs = Logs { network, root: id, rule_set: &RULE_SET, copy: files.copy(), known: &known };
        let mut proof = Proof { root, name: name.clone(), consignment: None, texts };
        let mut last: Option<Refusal> = None;
        for consignment in consignments {
            proof.consignment = consignment;
            match readable::verify(source.as_ref(), &logs, &proof, clock()) {
                Ok(verified) => {
                    return Ok(Held { root, checked: Checked::Readable(Box::new(verified)), nameservers, faults });
                }
                // the history that comes furthest has the reason for the user
                Err(refusal) if last.as_ref().is_none_or(|last| last.check <= refusal.check) => last = Some(refusal),
                Err(_) => (),
            }
        }
        Err(match last {
            Some(refusal) => refused(name, refusal, faults),
            None => not_held(Says::NotProven, "nobody gives a history of the token".into(), faults),
        })
    }

    /// Asks each nameserver for its proof of the name. An answer that does not fit is a fault of this nameserver.
    fn given(&self, nameservers: &[Address], root: &[u8; 32], name: &str, limit: usize, faults: &mut Faults) -> Given {
        let mut given = Given { consignments: BTreeSet::from([None]), texts: vec![] };
        for address in nameservers {
            let json = self.client.get(address, &format!("/v1/names/{name}"), limit as u64);
            let proof = json.map_err(|e| e.to_string()).and_then(|json| {
                let proof = Proof::from_json(&json).map_err(|e| e.to_string())?;
                let fits = proof.root == *root && proof.name == name;
                fits.then_some(proof).ok_or_else(|| "the proof is for another root or another name".into())
            });
            match proof {
                Ok(proof) => {
                    given.consignments.insert(proof.consignment);
                    given.texts.extend(proof.texts);
                }
                Err(why) => faults.add(address, why),
            }
        }
        given
    }

    /// The nameservers that the user names, or else the one that the DNS names. Nobody trusts them.
    fn nameservers(&self, domain: &str, network: ChainNet, clock: &dyn Fn() -> u64) -> Result<Vec<Address>, FullError> {
        if let Some(entry) = self.domains.entry(domain).filter(|entry| !entry.nameservers.is_empty()) {
            return Ok(entry.nameservers.clone());
        }
        let dns = self.dns.as_ref().ok_or_else(|| FullError::NoNameserver(domain.into()))?;
        let address = dns.address(domain, clock).map_err(|why| FullError::Address { domain: domain.into(), why })?;
        allowed(domain, network, address).map(|address| vec![address])
    }
}

/// The error for a refusal: a word for the payer if there is no sure holder.
fn refused(name: String, refusal: Refusal, faults: Faults) -> FullError {
    match refusal.says() {
        Some(says) => FullError::NotHeld { name, says: Box::new(says), why: plain(&refusal.to_string()), faults },
        None => FullError::Refused { refusal: Box::new(refusal), faults },
    }
}

/// An address that the DNS names for a domain. Only on the test network of one computer it can be on this computer.
fn allowed(domain: &str, network: ChainNet, address: Address) -> Result<Address, FullError> {
    let is_allowed = !address.is_local() || network == ChainNet::BitcoinRegtest;
    is_allowed.then_some(address).ok_or_else(|| FullError::OwnComputer(domain.into()))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rgb_names_check::equal;
    use serde_json::json;

    use super::*;

    /// Reads a local file with this content.
    fn read(json: serde_json::Value) -> Result<Domains, FileError> {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("domains.json");
        fs::write(&file, json.to_string()).unwrap();
        Domains::read(&file)
    }

    #[test]
    fn the_local_file() {
        let id = "ab".repeat(32);
        let nameservers = ["http://127.0.0.1:1", "https://mirror.example"];
        let entry = json!({ "root": id, "nameservers": nameservers });
        let domains = read(json!({ "domains": { "Names.Example": entry, "free.example": {} } })).unwrap();
        let entry = domains.entry("names.example").unwrap();
        assert_eq!(entry.root, Some([0xab; 32]));
        assert_eq!(entry.nameservers.iter().map(Address::to_string).collect::<Vec<_>>(), nameservers);
        assert_eq!(domains.entry("free.example"), Some(&Entry::default()));
        assert_eq!(domains.entry("below.names.example"), None);
        for (json, why) in [
            (json!({}), "missing field `domains`"),
            (json!({ "domains": {}, "network": "regtest" }), "unknown field `network`"),
            (json!({ "domains": { "a..b": {} } }), "a..b is no domain"),
            (json!({ "domains": { "a.b": {}, "A.b": {} } }), "a.b is no domain, or the file names it twice"),
            (json!({ "domains": { "a.b": { "nameserver": "https://a.b" } } }), "unknown field `nameserver`"),
            (json!({ "domains": { "a.b": { "root": "ab" } } }), "no 64 hexadecimal digits"),
            (json!({ "domains": { "a.b": { "nameservers": ["http://mirror.example"] } } }), "starts with https://"),
        ] {
            let found = read(json).unwrap_err().to_string();
            assert!(found.contains(why), "{found}");
        }
        assert!(matches!(Domains::read(Path::new("/dev/zero")), Err(FileError::TooLong(_))));
        assert!(matches!(Domains::read(Path::new("/nowhere/file")), Err(FileError::Read { .. })));
    }

    #[test]
    fn a_domain_cannot_lead_to_this_computer() {
        let address = |network, address: &str| {
            allowed("names.example", network, address.parse().unwrap()).map(|address| address.to_string())
        };
        let own = ["http://127.0.0.1:8353", "https://localhost", "https://[::1]:8353"];
        assert_eq!(own.map(|own| address(ChainNet::BitcoinRegtest, own).unwrap()), own);
        let networks = [ChainNet::BitcoinMainnet, ChainNet::BitcoinSignet, ChainNet::BitcoinTestnet4];
        let far = "https://a.example/names";
        let taken =
            networks.map(|network| [far].iter().chain(&own).filter_map(|to| address(network, to).ok()).collect());
        let fact = format!("taken of {far} and {} on mainnet, signet and testnet4: {taken:?}", own.join(", "));
        equal("REQ-144", "own-computer-refused", taken, [(); 3].map(|()| vec![far.to_owned()]), fact);
        let refused = address(ChainNet::BitcoinMainnet, own[0]);
        assert!(matches!(refused, Err(FullError::OwnComputer(domain)) if domain == "names.example"));
    }
}
