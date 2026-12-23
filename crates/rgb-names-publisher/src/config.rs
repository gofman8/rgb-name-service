//! The configuration of a publisher: one JSON file. A secret stands only in a file of its own.
use std::fs::File;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bitcoin::hex::FromHex;
use rgb_names::root::{ChainNet, MAX_FILE, PaidRoot, RootError, network};
use rgb_names::spec::free_root_id;
use rgb_names::uri::MAX_PUBLISHED_URI;
use rgb_names_resolver::http::{Address, HttpError};
use rgb_names_verify::{MAX_CONSIGNMENT, MAX_PROOF, MAX_TEXTS};
use serde::{Deserialize, Serialize};

use crate::dns::{DnsError, Key, KeyError, Zone};
use crate::texts::KEPT_TEXTS;

/// The most bytes of the configuration and of a file with a secret.
const MAX_TEXT: u64 = 1 << 20;
const PORT: u16 = 8353;
/// More bytes than a proof has beside its consignment and its texts.
const FRAME: usize = 256;

/// The configuration file. A relative path counts from the folder of this file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// The network of both roots.
    pub network: String,
    /// The DNS domain behind the names. A publisher without a zone, for example a mirror, has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// The address of the HTTP interface for the clients, without a slash at the end.
    pub url: String,
    #[serde(default = "Config::local")]
    pub listen: SocketAddr,
    /// The database file. The program makes a new one.
    pub database: PathBuf,
    /// Without it the publisher serves no readable names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_root: Option<RootFile>,
    #[serde(default = "yes")]
    pub free_root: bool,
    /// The source of Bitcoin data for the paid root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceConfig>,
    /// The zone of the domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsConfig>,
    /// Copies the proofs of another publisher.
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
    /// The header in which the proxy in front names the client. Its last address counts.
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum SourceConfig {
    /// A node with `-txindex` and `-blockfilterindex`. The login file has the form `user:password`, as the cookie file
    /// of the node.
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

/// The publisher whose proofs this one copies. It has to list its names.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MirrorConfig {
    /// The address of its HTTP interface.
    pub url: String,
    /// Seconds between two questions for new proofs.
    #[serde(default = "MirrorConfig::poll")]
    pub poll_seconds: u64,
}

impl MirrorConfig {
    fn poll() -> u64 {
        60
    }
}

/// What strangers can use up. An address is one IPv4 address or one IPv6 network of 64 bits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Limits {
    pub uri_bytes: usize,
    /// The texts of one name in one upload or in one copy.
    pub texts: usize,
    /// Their bytes, and the bytes of an upload without a consignment.
    pub text_bytes: usize,
    /// An upload needs up to four times these bytes of memory while it is read and once while it waits, which is 256 MiB
    /// and 64 MiB at [`MAX_CONSIGNMENT`], and `queue` and `parallel_checks` together bound the uploads at one time.
    pub consignment_bytes: usize,
    pub writes_per_minute: u32,
    pub reads_per_minute: u32,
    /// Seconds between two texts of one kind, holder and signer.
    pub text_seconds: u64,
    pub texts_per_day: u32,
    pub parallel_checks: usize,
    /// Uploads that wait for a check.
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
    /// Proofs that clients read at one time. Each stays in memory until its client has read it.
    pub proofs: usize,
    pub proofs_per_address: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            uri_bytes: MAX_PUBLISHED_URI,
            texts: 8,
            text_bytes: 8 << 10,
            consignment_bytes: 5 << 20,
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
    #[error("the paid root: {0}")]
    Root(#[from] RootError),
    #[error("the network has no free root")]
    NoFreeRoot,
    #[error("the configuration has neither a paid root nor the free root")]
    NoRoot,
    #[error("a paid root needs a source of Bitcoin data")]
    NoSource,
    #[error("the address of the interface does not start with https:// or http://, or ends with a slash")]
    Url,
    #[error("a domain and its zone stand together: one of the fields domain and dns is missing")]
    HalfZone,
    #[error("the publisher that this one copies: {0}")]
    Mirror(#[from] HttpError),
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
        let key = config.dns.as_mut().map(|dns| &mut dns.key_file);
        for path in [&mut config.database].into_iter().chain(key).chain(root).chain(login) {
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
        if self.paid_root.is_none() && !self.free_root {
            return Err(ConfigError::NoRoot);
        }
        let limits = &self.limits;
        // a semaphore of the runtime takes no larger count
        let most = usize::MAX >> 4;
        for (name, good) in [
            ("uriBytes", (1..=MAX_PUBLISHED_URI).contains(&limits.uri_bytes)),
            ("texts", (KEPT_TEXTS..=MAX_TEXTS).contains(&limits.texts)),
            ("textBytes", (1..=MAX_PROOF).contains(&limits.text_bytes)),
            ("consignmentBytes", (1..=MAX_CONSIGNMENT).contains(&limits.consignment_bytes)),
            ("parallelChecks", (1..=most).contains(&limits.parallel_checks)),
            ("queue", limits.queue <= most),
            ("parallelUploads", (1..limits.parallel_checks).contains(&(limits.parallel_uploads as usize))),
            ("checkSeconds", limits.check_seconds > 0),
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

    pub fn roots(&self) -> Result<Roots, ConfigError> {
        let network = network(&self.network).ok_or_else(|| ConfigError::Network(self.network.clone()))?;
        let paid = self.paid_root.as_ref().map(|root| -> Result<PaidRoot, ConfigError> {
            let id = <[u8; 32]>::from_hex(&root.id).map_err(|_| ConfigError::RootId)?;
            Ok(PaidRoot::read(&read(&root.file, MAX_FILE)?, &id, network)?)
        });
        let free = self.free_root.then(|| free_root_id(network).ok_or(ConfigError::NoFreeRoot));
        Ok(Roots { network, paid: paid.transpose()?, free: free.transpose()? })
    }

    /// The zone, or None for a publisher that serves its names over HTTP only.
    pub fn zone(&self) -> Result<Option<Zone>, ConfigError> {
        let (Some(domain), Some(dns)) = (&self.domain, &self.dns) else { return Ok(None) };
        let key: Key = read_text(&dns.key_file)?.parse()?;
        Ok(Some(Zone::new(dns.server, domain, &key)?))
    }

    /// The address of the publisher whose proofs this one copies.
    pub fn other(&self) -> Result<Option<Address>, ConfigError> {
        Ok(self.mirror_of.as_ref().map(|mirror| mirror.url.parse()).transpose()?)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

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
            (
                |json| (json["paidRoot"], json["freeRoot"]) = (Value::Null, false.into()),
                "neither a paid root nor the free root",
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
}
