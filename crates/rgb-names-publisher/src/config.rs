//! The configuration of a publisher: one JSON file. A secret stands only in a file of its own.
use std::fs::File;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::HeaderName;
use bitcoin::hex::FromHex;
use rgb_names::audit_log::file::{self, FileError};
use rgb_names::root::{ChainNet, MAX_FILE, PaidRoot, RootError, bitcoin_network, network};
use rgb_names::spec::free_root_id;
use rgb_names::uri::MAX_PUBLISHED_URI;
use rgb_names_resolver::http::{Address, HttpError};
use rgb_names_verify::log_files::LogFilesError;
use rgb_names_verify::{MAX_CONSIGNMENT, MAX_PROOF, MAX_TEXTS};
use rgbstd::{ContractId, Genesis, Operation};
use serde::{Deserialize, Serialize};

use crate::dns::{DnsError, Key, KeyError, Zone};
use crate::logs::Node;
use crate::texts::KEPT_TEXTS;

/// The most bytes of the configuration and of a file with a secret.
const MAX_TEXT: u64 = 1 << 20;
const PORT: u16 = 8353;
/// The most bytes of an upload of operations of a log.
pub const MAX_LOG_PART: usize = 1 << 20;
/// More bytes than a proof has beside its consignment and its texts.
const FRAME: usize = 256;
/// The highest value of `check_seconds`.
const MAX_CHECK: u64 = 60 * 60;
/// The longest time that a client can stop in a transfer.
const PATIENCE: Duration = Duration::from_secs(20);

/// The configuration file. A relative path counts from the folder of this file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// The network of all roots.
    pub network: String,
    /// The DNS domain behind the names. A publisher without a zone, for example a mirror, has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// The address of the HTTP interface for the clients, without a slash at the end.
    pub url: String,
    /// The interface speaks HTTP/1.1 without TLS here.
    #[serde(default = "Config::local")]
    pub listen: SocketAddr,
    /// The database file. The program makes a new one.
    pub database: PathBuf,
    /// Without it the publisher serves no readable names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_root: Option<RootFile>,
    #[serde(default = "yes")]
    pub free_root: bool,
    /// The public log of an operator. Without it the publisher keeps no log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_root: Option<LogRoot>,
    /// The source of Bitcoin data for the paid root and for the log. The log needs a Bitcoin Core node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceConfig>,
    /// The zone of the domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsConfig>,
    /// Copies the log and the proofs of another publisher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_of: Option<MirrorConfig>,
    /// Seconds between two questions for a new block.
    #[serde(default = "Config::poll")]
    pub poll_seconds: u64,
    /// Seconds between two comparisons of the zone with the database.
    #[serde(default = "Config::compare")]
    pub compare_seconds: u64,
    /// Seconds after the last complete reading of the chain until the record of a paid name leaves the zone.
    #[serde(default = "Config::unknown")]
    pub unknown_seconds: u64,
    /// Lists all names for everyone: the feed of changes and the directory.
    #[serde(default)]
    pub lists: bool,
    /// The header in which the proxy in front names the client. Its last address counts. Only the proxy may reach the
    /// interface then, because a client can send any header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_header: Option<String>,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootFile {
    /// The contract file of the root.
    pub file: PathBuf,
    /// Its contract ID: 64 hexadecimal digits.
    pub id: String,
}

/// The root of a log. The ID decides which log it is, so the first log can come from anybody.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogRoot {
    /// The contract ID of the first log: 64 hexadecimal digits.
    pub id: String,
    /// The file of the first log, of which only the genesis counts. Without it the first log comes from the publisher
    /// of `mirrorOf` or with the first upload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum SourceConfig {
    /// The paid root needs a node with `-txindex` and `-blockfilterindex`. The log needs no index, and the node may
    /// prune. The login file has the form `user:password`, as the cookie file of the node.
    Core { url: String, login_file: PathBuf },
    /// `address` is `host:port`. Only a trusted server shows that a name is no longer held.
    Electrum { address: String, trusted: bool },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsConfig {
    pub server: SocketAddr,
    /// The TSIG key in the form `hmac-sha256:NAME:SECRET`.
    pub key_file: PathBuf,
}

/// The publisher whose log and proofs this one copies. It has to list its names.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MirrorConfig {
    /// The address of its HTTP interface.
    pub url: String,
    /// Seconds between two questions for new operations and proofs.
    #[serde(default = "MirrorConfig::poll")]
    pub poll_seconds: u64,
}

impl MirrorConfig {
    fn poll() -> u64 {
        60
    }
}

/// What strangers can use up. An address is one IPv4 address or one IPv6 network: of 64 bits for what counts by the
/// minute or the day, and of 56 bits for what runs at one time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Limits {
    pub uri_bytes: usize,
    /// The texts of one name in one upload or in one copy.
    pub texts: usize,
    /// Their bytes, and the bytes of an upload without a consignment.
    pub text_bytes: usize,
    /// An upload needs these bytes of memory while it waits for its check, and `queue` and `parallel_checks` together
    /// bound the uploads that wait or run at one time.
    pub consignment_bytes: usize,
    /// The bytes of all uploads that arrive at one time. They need up to four times this memory until they are read.
    pub receiving_bytes: usize,
    pub writes_per_minute: u32,
    pub reads_per_minute: u32,
    /// Seconds between two texts of one kind, holder and signer.
    pub text_seconds: u64,
    pub texts_per_day: u32,
    pub parallel_checks: usize,
    /// Complete uploads that wait for a check.
    pub queue: usize,
    /// Uploads of one address at one time, also after an answer without a result while the check still runs. It is lower
    /// than `parallel_checks`, so that one address never holds every check.
    pub parallel_uploads: u32,
    /// Seconds for the upload of a body, for the wait in the queue and for one check. The upload of a proof gets more by
    /// [`more_time`](rgb_names_resolver::http::more_time).
    pub check_seconds: u64,
    pub new_aliases_per_day: u32,
    pub aliases: u64,
    /// Days until an alias without a live record leaves the count of the aliases.
    pub alias_days: u64,
    pub connections: usize,
    pub connections_per_address: u32,
    /// Large proofs that clients read at one time. Each stays in memory until its client has read it.
    pub proofs: usize,
    /// Proofs of any size.
    pub proofs_per_address: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            uri_bytes: MAX_PUBLISHED_URI,
            texts: 8,
            text_bytes: 8 << 10,
            consignment_bytes: 5 << 20,
            receiving_bytes: 128 << 20,
            writes_per_minute: 30,
            reads_per_minute: 300,
            text_seconds: 10,
            texts_per_day: 200,
            parallel_checks: 4,
            queue: 100,
            parallel_uploads: 2,
            check_seconds: 60,
            new_aliases_per_day: 20,
            aliases: 100_000,
            alias_days: 30,
            connections: 1_000,
            connections_per_address: 100,
            proofs: 100,
            proofs_per_address: 10,
        }
    }
}

impl Limits {
    /// The most bytes of the JSON form of a proof. A free name has no consignment.
    pub fn proof_bytes(&self, free: bool) -> usize {
        // Base64 has 4 characters for 3 bytes
        let consignment = if free { 0 } else { (self.consignment_bytes / 3).saturating_add(1).saturating_mul(4) };
        consignment.saturating_add(self.text_bytes).saturating_add(FRAME).min(MAX_PROOF)
    }

    pub fn check_time(&self) -> Duration {
        Duration::from_secs(self.check_seconds)
    }

    /// The time that a client can stop in a transfer before it ends.
    pub fn patience(&self) -> Duration {
        self.check_time().min(PATIENCE)
    }
}

fn yes() -> bool {
    true
}

impl Config {
    fn local() -> SocketAddr {
        (Ipv4Addr::LOCALHOST, PORT).into()
    }

    fn poll() -> u64 {
        10
    }

    fn compare() -> u64 {
        60 * 60
    }

    fn unknown() -> u64 {
        24 * 60 * 60
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{file}: {why}")]
    File { file: PathBuf, why: io::Error },
    #[error("{0}: the file has more bytes than the limit")]
    TooLong(PathBuf),
    #[error("{file}: {why}")]
    Json { file: PathBuf, why: serde_json::Error },
    #[error("{0} is no network of a root")]
    Network(String),
    #[error("the ID of the paid root has no 64 hexadecimal digits")]
    RootId,
    #[error("the ID of the root of the log has no 64 hexadecimal digits")]
    LogId,
    #[error("the file of the first log: {0}")]
    LogFile(#[from] FileError),
    #[error("the file of the first log belongs to another log")]
    OtherLog,
    #[error("the first log: {0}")]
    Log(#[from] LogFilesError),
    #[error("a log needs a Bitcoin Core node as the source")]
    NoNode,
    #[error("the paid root: {0}")]
    Root(#[from] RootError),
    #[error("the network has no free root")]
    NoFreeRoot,
    #[error("the configuration has neither a paid root nor the free root nor a log")]
    NoRoot,
    #[error("a paid root needs a source of Bitcoin data")]
    NoSource,
    #[error("the address of the interface does not start with https:// or http://, or ends with a slash")]
    Url,
    #[error("a domain and its zone stand together: one of the fields domain and dns is missing")]
    HalfZone,
    #[error("the publisher that this one copies: {0}")]
    Mirror(#[from] HttpError),
    #[error("the field clientHeader is not the name of a header: {0:?}")]
    Header(String),
    #[error("{0}: the login file does not have the form user:password")]
    Login(PathBuf),
    #[error("the limit {0} is too low or too high")]
    Limit(&'static str),
    #[error("the TSIG key: {0}")]
    Key(#[from] KeyError),
    #[error("the zone: {0}")]
    Zone(#[from] DnsError),
}

/// The bytes of a file, which can also be an endless device.
fn read(file: &Path, limit: u64) -> Result<Vec<u8>, ConfigError> {
    let error = |why| ConfigError::File { file: file.into(), why };
    let mut bytes = vec![];
    let opened = File::open(file).map_err(error)?;
    let count = opened.take(limit.saturating_add(1)).read_to_end(&mut bytes).map_err(error)?;
    if count as u64 > limit { Err(ConfigError::TooLong(file.into())) } else { Ok(bytes) }
}

pub(crate) fn read_text(file: &Path) -> Result<String, ConfigError> {
    let not_text = |_| ConfigError::File { file: file.into(), why: io::ErrorKind::InvalidData.into() };
    String::from_utf8(read(file, MAX_TEXT)?).map_err(not_text)
}

/// The roots that a publisher serves.
#[derive(Clone, Debug)]
pub struct Roots {
    pub network: ChainNet,
    pub paid: Option<PaidRoot>,
    /// The contract ID of the free root.
    pub free: Option<[u8; 32]>,
    /// The contract ID of the first log.
    pub log: Option<ContractId>,
}

impl Roots {
    /// The IDs as the database keeps them. It belongs to them from the first start on.
    pub(crate) fn ids(&self) -> [(&'static str, Option<[u8; 32]>); 3] {
        let (paid, log) = (self.paid.as_ref().map(PaidRoot::contract_id), self.log.map(|id| id.to_byte_array()));
        [("paid_root", paid), ("free_root", self.free), ("log_root", log)]
    }
}

impl Config {
    pub fn read(file: &Path) -> Result<Self, ConfigError> {
        let json = read(file, MAX_TEXT)?;
        let error = |why| ConfigError::Json { file: file.into(), why };
        let mut config: Config = serde_json::from_slice(&json).map_err(error)?;
        let folder = file.parent().unwrap_or(Path::new(""));
        let login = match &mut config.source {
            Some(SourceConfig::Core { login_file, .. }) => Some(login_file),
            _ => None,
        };
        let root = config.paid_root.as_mut().map(|root| &mut root.file);
        let log = config.log_root.as_mut().and_then(|root| root.file.as_mut());
        let key = config.dns.as_mut().map(|dns| &mut dns.key_file);
        for path in [&mut config.database].into_iter().chain(key).chain(root).chain(log).chain(login) {
            // an absolute path stays as it is
            *path = folder.join(&*path);
        }
        Ok(config)
    }

    /// Checks everything that needs no file.
    pub fn check(&self) -> Result<(), ConfigError> {
        let host = self.url.strip_prefix("https://").or(self.url.strip_prefix("http://"));
        if host.is_none_or(str::is_empty) || self.url.ends_with('/') {
            return Err(ConfigError::Url);
        }
        if self.domain.is_some() != self.dns.is_some() {
            return Err(ConfigError::HalfZone);
        }
        self.other()?;
        if self.paid_root.is_some() && self.source.is_none() {
            return Err(ConfigError::NoSource);
        }
        if self.log_root.is_some() && !matches!(self.source, Some(SourceConfig::Core { .. })) {
            return Err(ConfigError::NoNode);
        }
        if self.paid_root.is_none() && !self.free_root && self.log_root.is_none() {
            return Err(ConfigError::NoRoot);
        }
        if let Some(name) = self.client_header.as_ref().filter(|name| HeaderName::try_from(*name).is_err()) {
            return Err(ConfigError::Header(name.clone()));
        }
        let limits = &self.limits;
        // a semaphore of the runtime takes no larger count
        let most = usize::MAX >> 4;
        let largest = limits.proof_bytes(false).max(if self.log_root.is_some() { MAX_LOG_PART } else { 0 });
        for (name, good) in [
            ("uriBytes", (1..=MAX_PUBLISHED_URI).contains(&limits.uri_bytes)),
            ("texts", (KEPT_TEXTS..=MAX_TEXTS).contains(&limits.texts)),
            ("textBytes", (1..=MAX_PROOF).contains(&limits.text_bytes)),
            ("consignmentBytes", (1..=MAX_CONSIGNMENT).contains(&limits.consignment_bytes)),
            ("receivingBytes", (largest..=most).contains(&limits.receiving_bytes)),
            ("parallelChecks", (1..=most).contains(&limits.parallel_checks)),
            ("queue", limits.queue <= most),
            ("parallelUploads", (1..limits.parallel_checks).contains(&(limits.parallel_uploads as usize))),
            ("checkSeconds", (1..=MAX_CHECK).contains(&limits.check_seconds)),
            ("connections", (1..=most).contains(&limits.connections)),
            ("connectionsPerAddress", limits.connections_per_address > 0),
            ("proofs", (1..=most).contains(&limits.proofs)),
            ("proofsPerAddress", limits.proofs_per_address > 0),
            ("pollSeconds", self.poll_seconds > 0),
            ("compareSeconds", self.compare_seconds > 0),
            ("mirrorOf.pollSeconds", self.mirror_of.as_ref().is_none_or(|mirror| mirror.poll_seconds > 0)),
        ] {
            if !good {
                return Err(ConfigError::Limit(name));
            }
        }
        Ok(())
    }

    /// What can be wrong in a good configuration.
    pub fn warning(&self) -> Option<&'static str> {
        (self.url.starts_with("https://") && self.client_header.is_none()).then_some(
            "the address of the interface starts with https://, so a proxy stands in front of the publisher, and the \
             field clientHeader is missing: unless the proxy keeps the addresses of the clients, all of them count as \
             one and share its limits",
        )
    }

    pub fn roots(&self) -> Result<Roots, ConfigError> {
        let network = network(&self.network).ok_or_else(|| ConfigError::Network(self.network.clone()))?;
        let paid = self.paid_root.as_ref().map(|root| -> Result<PaidRoot, ConfigError> {
            let id = <[u8; 32]>::from_hex(&root.id).map_err(|_| ConfigError::RootId)?;
            Ok(PaidRoot::read(&read(&root.file, MAX_FILE)?, &id, network)?)
        });
        let free = self.free_root.then(|| free_root_id(network).ok_or(ConfigError::NoFreeRoot));
        Ok(Roots { network, paid: paid.transpose()?, free: free.transpose()?, log: self.log_id()? })
    }

    pub(crate) fn log_id(&self) -> Result<Option<ContractId>, ConfigError> {
        let id = self.log_root.as_ref().map(|root| <[u8; 32]>::from_hex(&root.id).map_err(|_| ConfigError::LogId));
        Ok(id.transpose()?.map(ContractId::from))
    }

    /// The genesis of the first log, if the configuration has its file.
    pub fn first_log(&self) -> Result<Option<Genesis>, ConfigError> {
        let Some(path) = self.log_root.as_ref().and_then(|root| root.file.as_ref()) else { return Ok(None) };
        let genesis = file::load(&read(path, file::MAX_FILE as u64)?, file::MAX_FILE)?.genesis;
        if self.log_id()? == Some(genesis.contract_id()) { Ok(Some(genesis)) } else { Err(ConfigError::OtherLog) }
    }

    /// The node that the log needs. None: the configuration has no log.
    pub(crate) fn node(&self) -> Result<Option<Node>, ConfigError> {
        let (Some(_), Some(SourceConfig::Core { url, login_file })) = (&self.log_root, &self.source) else {
            return Ok(None);
        };
        let unknown = || ConfigError::Network(self.network.clone());
        let network = network(&self.network).and_then(bitcoin_network).ok_or_else(unknown)?;
        Ok(Some(Node { url: url.clone(), login_file: login_file.clone(), network }))
    }

    /// The zone, or None for a publisher that serves its names over HTTP only.
    pub fn zone(&self) -> Result<Option<Zone>, ConfigError> {
        let (Some(domain), Some(dns)) = (&self.domain, &self.dns) else { return Ok(None) };
        let key: Key = read_text(&dns.key_file)?.parse()?;
        Ok(Some(Zone::new(dns.server, domain, &key)?))
    }

    /// Reads the login file of the node, which a start does not need.
    pub fn login(&self) -> Result<(), ConfigError> {
        let Some(SourceConfig::Core { login_file, .. }) = &self.source else { return Ok(()) };
        if self.paid_root.is_none() && self.log_root.is_none() {
            return Ok(());
        }
        let good = read_text(login_file)?.contains(':');
        good.then_some(()).ok_or_else(|| ConfigError::Login(login_file.clone()))
    }

    /// Looks for the folder of a new database.
    pub fn new_database(&self) -> Result<(), ConfigError> {
        let folder = self.database.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let error = |why| ConfigError::File { file: folder.into(), why };
        let found = folder.metadata().map_err(error)?;
        if found.is_dir() { Ok(()) } else { Err(error(io::ErrorKind::NotADirectory.into())) }
    }

    /// The address of the publisher whose proofs this one copies.
    pub fn other(&self) -> Result<Option<Address>, ConfigError> {
        Ok(self.mirror_of.as_ref().map(|mirror| mirror.url.parse()).transpose()?)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use bitcoin::hex::DisplayHex;
    use rgb_names_testkit::{Operator, regtest_rules};
    use serde_json::{Value, json};

    use super::*;

    fn whole() -> Value {
        json!({
            "network": "regtest",
            "domain": "names.example",
            "url": "https://publisher.example",
            "database": "store",
            "paidRoot": { "file": "root.rgb", "id": "00".repeat(32) },
            "source": { "core": { "url": "http://127.0.0.1:18443", "loginFile": "/node/.cookie" } },
            "dns": { "server": "127.0.0.1:5353", "keyFile": "keys/zone.key" },
        })
    }

    fn read(change: impl FnOnce(&mut Value)) -> Result<Config, ConfigError> {
        let folder = tempfile::tempdir().unwrap();
        let mut json = whole();
        change(&mut json);
        let file = folder.path().join("publisher.json");
        fs::write(&file, json.to_string()).unwrap();
        let config = Config::read(&file)?;
        config.check()?;
        let start = folder.path().to_str().unwrap();
        // a path of the folder in the place of its name
        let text = serde_json::to_string(&config).unwrap().replace(start, "FOLDER");
        Ok(serde_json::from_str(&text).unwrap())
    }

    #[test]
    fn the_paths_and_the_defaults() {
        let config = read(|_| {}).unwrap();
        assert_eq!(config.database, Path::new("FOLDER/store"));
        assert_eq!(config.paid_root.unwrap().file, Path::new("FOLDER/root.rgb"));
        assert_eq!(config.dns.unwrap().key_file, Path::new("FOLDER/keys/zone.key"));
        let Some(SourceConfig::Core { login_file, .. }) = config.source else { panic!() };
        assert_eq!(login_file, Path::new("/node/.cookie"));
        assert!(config.listen.ip().is_loopback() && config.free_root && !config.lists);
        assert_eq!((config.limits, config.unknown_seconds), (Limits::default(), 86_400));
        let config = read(|json| json["limits"] = json!({ "aliases": 7 })).unwrap();
        assert_eq!(config.limits, Limits { aliases: 7, ..Limits::default() });

        // the proof of a free name has no consignment, which has the form of Base64
        let limits = Limits { consignment_bytes: 300, text_bytes: 1_000, ..Limits::default() };
        assert_eq!([true, false].map(|free| limits.proof_bytes(free)), [1_000 + FRAME, 1_404 + FRAME]);
        let most = Limits { consignment_bytes: MAX_CONSIGNMENT, text_bytes: MAX_PROOF, ..Limits::default() };
        assert_eq!(most.proof_bytes(false), MAX_PROOF);

        // a mirror without a zone
        let mirror = read(|json| {
            (json["domain"], json["dns"]) = (Value::Null, Value::Null);
            json["mirrorOf"] = json!({ "url": "https://publisher.example" });
        });
        let mirror = mirror.unwrap();
        assert!(mirror.zone().unwrap().is_none());
        assert_eq!(mirror.other().unwrap().unwrap().to_string(), "https://publisher.example");
        assert_eq!(mirror.mirror_of.unwrap().poll_seconds, 60);
    }

    #[test]
    fn a_wrong_configuration() {
        let refused = |change: fn(&mut Value)| read(change).unwrap_err().to_string();
        for (change, why) in [
            // a secret has no place in the configuration
            ((|json| json["source"]["core"]["password"] = "x".into()) as fn(&mut Value), "unknown field `password`"),
            (|json| json["dns"]["key"] = "x".into(), "unknown field `key`"),
            (|json| json["limits"] = json!({ "alias": 1 }), "unknown field `alias`"),
            (|json| json["url"] = "https://publisher.example/".into(), "ends with a slash"),
            (|json| json["url"] = "publisher.example".into(), "does not start with https://"),
            (|json| json["source"] = Value::Null, "needs a source"),
            (|json| json["dns"] = Value::Null, "a domain and its zone stand together"),
            (|json| json["domain"] = Value::Null, "a domain and its zone stand together"),
            (|json| json["mirrorOf"] = json!({ "url": "http://other.example" }), "starts with https://"),
            (
                |json| json["mirrorOf"] = json!({ "url": "https://other.example", "pollSeconds": 0 }),
                "the limit mirrorOf.pollSeconds is too low",
            ),
            (|json| json["limits"] = json!({ "parallelChecks": 0 }), "the limit parallelChecks is too low"),
            (|json| json["limits"] = json!({ "uriBytes": 901 }), "the limit uriBytes is too low or too high"),
            (|json| json["limits"] = json!({ "texts": KEPT_TEXTS - 1 }), "the limit texts is too low"),
            (|json| json["limits"] = json!({ "texts": MAX_TEXTS + 1 }), "the limit texts is too low or too high"),
            (
                |json| json["limits"] = json!({ "consignmentBytes": MAX_CONSIGNMENT + 1 }),
                "the limit consignmentBytes is too low or too high",
            ),
            // one address must not hold every place for checks
            (
                |json| json["limits"] = json!({ "parallelChecks": 4, "parallelUploads": 4 }),
                "the limit parallelUploads is too low or too high",
            ),
            (|json| json["limits"] = json!({ "proofs": 0 }), "the limit proofs is too low"),
            (|json| json["limits"] = json!({ "proofsPerAddress": 0 }), "the limit proofsPerAddress is too low"),
            (|json| json["pollSeconds"] = 0.into(), "the limit pollSeconds is too low"),
            (|json| json["limits"] = json!({ "checkSeconds": 0 }), "the limit checkSeconds is too low"),
            (
                |json| json["limits"] = json!({ "checkSeconds": MAX_CHECK + 1 }),
                "the limit checkSeconds is too low or too high",
            ),
            // the largest proof has to fit
            (|json| json["limits"] = json!({ "receivingBytes": 6 << 20 }), "the limit receivingBytes is too low"),
            (|json| json["clientHeader"] = "".into(), "clientHeader is not the name of a header: \"\""),
            (
                |json| json["clientHeader"] = "X-Client:".into(),
                "clientHeader is not the name of a header: \"X-Client:\"",
            ),
            (
                |json| json["clientHeader"] = "X-Client ".into(),
                "clientHeader is not the name of a header: \"X-Client \"",
            ),
            (
                |json| (json["paidRoot"], json["freeRoot"]) = (Value::Null, false.into()),
                "neither a paid root nor the free root nor a log",
            ),
            (|json| json["logRoot"] = json!({ "id": "00", "url": "x" }), "unknown field `url`"),
            (
                |json| {
                    json["logRoot"] = json!({ "id": "00".repeat(32) });
                    json["source"] = json!({ "electrum": { "address": "server.example:50002", "trusted": true } });
                },
                "a log needs a Bitcoin Core node",
            ),
            (
                |json| {
                    (json["logRoot"], json["paidRoot"]) = (json!({ "id": "00".repeat(32) }), Value::Null);
                    json["limits"] = json!({ "consignmentBytes": 1, "textBytes": 1_000, "receivingBytes": 9_000 });
                },
                "the limit receivingBytes is too low",
            ),
        ] {
            let found = refused(change);
            assert!(found.contains(why), "{found}");
        }
        let missing = Config::read(Path::new("/nowhere/publisher.json"));
        assert!(matches!(missing, Err(ConfigError::File { .. })));
        assert!(matches!(super::read(Path::new("/dev/zero"), 1_000), Err(ConfigError::TooLong(_))));
    }

    #[test]
    fn an_interface_behind_a_proxy_without_the_address_of_the_client() {
        let warns = |url: &str, header: Value| {
            let config = read(|json| (json["url"], json["clientHeader"]) = (url.into(), header));
            config.unwrap().warning().is_some()
        };
        assert!(warns("https://publisher.example", Value::Null));
        assert!(!warns("https://publisher.example", "X-Forwarded-For".into()));
        assert!(!warns("http://127.0.0.1:8353", Value::Null));
    }

    #[test]
    fn the_login_file_of_the_node() {
        let folder = tempfile::tempdir().unwrap();
        let login_file = folder.path().join("login");
        let core = SourceConfig::Core { url: "http://127.0.0.1:1".into(), login_file: login_file.clone() };
        let config = Config { source: Some(core), ..read(|_| {}).unwrap() };
        let error = |config: &Config| config.login().map_err(|e| e.to_string());
        assert!(error(&config).unwrap_err().contains("login: No such file"));
        fs::write(&login_file, "secret\n").unwrap();
        let wrong = error(&config).unwrap_err();
        assert!(wrong.ends_with("the login file does not have the form user:password") && !wrong.contains("secret"));
        fs::write(&login_file, "user:secret\n").unwrap();
        assert_eq!(error(&config), Ok(()));
        fs::remove_file(&login_file).unwrap();
        // nobody reads it without a paid root and a log
        let config = Config { paid_root: None, ..config };
        assert_eq!(error(&config), Ok(()));
        let log_root = Some(LogRoot { id: "00".repeat(32), file: None });
        assert!(error(&Config { log_root, ..config }).unwrap_err().contains("login: No such file"));
    }

    #[test]
    fn the_files_of_the_configuration() {
        let config = read(|json| json["paidRoot"] = Value::Null).unwrap();
        let roots = config.roots().unwrap();
        assert!(roots.paid.is_none() && roots.free.is_some());
        let other = Config { network: "moon".into(), ..config.clone() };
        assert!(matches!(other.roots(), Err(ConfigError::Network(_))));
        let folder = tempfile::tempdir().unwrap();
        let key_file = folder.path().join("key");
        fs::write(&key_file, "hmac-sha256:names:c2hvcnQ=").unwrap();
        let dns = DnsConfig { key_file, ..config.dns.clone().unwrap() };
        let config = Config { dns: Some(dns), ..config };
        assert!(matches!(config.zone(), Err(ConfigError::Key(KeyError::Short))));
    }

    #[test]
    fn the_first_log() {
        let operator = Operator::new(regtest_rules(2), 1_000);
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("log.rgb");
        fs::write(&path, file::save(&operator.log().file(&operator.chain)).unwrap()).unwrap();
        let config = |id: &str| {
            let log_root = json!({ "id": id, "file": path });
            read(|json| (json["logRoot"], json["paidRoot"]) = (log_root, Value::Null)).unwrap()
        };
        let good = config(&operator.root().to_byte_array().to_lower_hex_string());
        assert_eq!(good.first_log().unwrap().unwrap().contract_id(), operator.root());
        assert_eq!(good.log_id().unwrap(), Some(operator.root()));
        assert!(matches!(config(&"00".repeat(32)).first_log(), Err(ConfigError::OtherLog)));
        assert!(matches!(config("00").log_id(), Err(ConfigError::LogId)));
        fs::write(&path, "a text").unwrap();
        assert!(matches!(good.first_log(), Err(ConfigError::LogFile(_))));
        // the other publisher or the first upload can bring it
        let config = read(|json| json["logRoot"] = json!({ "id": "00".repeat(32) })).unwrap();
        assert!(config.first_log().unwrap().is_none() && config.node().unwrap().is_some());
    }
}
