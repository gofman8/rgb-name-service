//! The settings files of the folders. An unknown field is an error. Paths begin at the folder of the file.
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use axum::http::HeaderName;
use bitcoin::hex::FromHex;
use bitcoin::{Network, XOnlyPublicKey};
use rgb_names::audit_log::LogKeys;
use rgb_names::root::{ChainNet, bitcoin_network, network};
use rgb_names_chain::{Core, Limits};
use rgb_names_nameserver::config::Config;
use rgb_names_resolver::http::{Address, HttpError};
use rgb_names_wallet::offer::MAX_WAIT;
use rgbstd::ContractId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::fees::DUST;
use crate::new_log::{NewLogError, check_keys};

/// The settings file of a folder.
pub const SETTINGS: &str = "settings.json";
/// The database of the nameserver in the program, if the settings name no other file.
const DATABASE: &str = "names.db";
/// The bits of a file mode for the group and for everybody.
const OTHERS: u32 = 0o077;

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("the file {0}: {1}")]
    File(PathBuf, io::Error),
    #[error("the file {0} has a wrong form: {1}")]
    Form(PathBuf, serde_json::Error),
    #[error("others can read the file {0}: it needs the mode 0600")]
    Mode(PathBuf),
    #[error("the login file does not have the form user:password")]
    Login,
    #[error("there is no network {0}")]
    Network(String),
    #[error("the root is not a contract ID with 64 hexadecimal digits")]
    Root,
    #[error("the program listens on localhost only, and {0} is another address")]
    Listen(SocketAddr),
    #[error("a fee rate is at least 1 sat/vB")]
    FeeRate,
    #[error("the log needs a nameserver: the part names, or an address in the list nameservers, each one once")]
    Nameservers,
    #[error("the log needs two different signers on this computer")]
    Signers,
    #[error("the settings have no part for the sale of names")]
    NoSales,
    #[error("the value of {0} in the part for the sale of names cannot be used")]
    Sales(&'static str),
    #[error("the part names must not have the field {0}, which follows from the other parts")]
    Given(&'static str),
    #[error("the part names has a wrong form: {0}")]
    Names(serde_json::Error),
    #[error(transparent)]
    Address(#[from] HttpError),
    #[error(transparent)]
    Keys(#[from] NewLogError),
}

/// An own Bitcoin Core node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeForm {
    /// The RPC interface, for example `http://127.0.0.1:8332`.
    pub url: String,
    /// The file with `user:password`, as the cookie file of the node.
    pub login_file: PathBuf,
}

/// The six public keys of a log, x-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysForm {
    pub daily: [XOnlyPublicKey; 3],
    pub offline: [XOnlyPublicKey; 3],
}

impl From<LogKeys> for KeysForm {
    fn from(keys: LogKeys) -> Self {
        KeysForm { daily: keys.daily, offline: keys.offline }
    }
}

impl KeysForm {
    pub fn read(&self) -> Result<LogKeys, NewLogError> {
        let keys = LogKeys { daily: self.daily, offline: self.offline };
        check_keys(&keys)?;
        Ok(keys)
    }
}

/// The settings of a signer program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignerForm {
    pub network: String,
    /// The contract ID of the first log.
    pub root: String,
    pub node: NodeForm,
    /// The public keys of the log that goes on.
    pub keys: KeysForm,
    /// The file with the secret daily key of this signer, 64 hexadecimal digits.
    pub key_file: PathBuf,
    /// The most satoshis for a virtual byte of the waiting appends.
    pub highest_fee_rate: u64,
    /// The confirmation depth that this program takes. Without it: 6, and on regtest the smallest one of the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_depth: Option<u8>,
    /// The address on localhost, for example `127.0.0.1:8361`.
    pub listen: SocketAddr,
}

/// The settings of a program with an offline key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfflineForm {
    pub network: String,
    /// The contract ID of the first log.
    pub root: String,
    /// The file with the secret offline key, 64 hexadecimal digits.
    pub key_file: PathBuf,
    /// The confirmation depth that this program takes. Without it: 6, and on regtest the smallest one of the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_depth: Option<u8>,
}

/// The settings of the registrar program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrarForm {
    pub log: LogForm,
    /// Without it the program writes only the lines of a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sales: Option<SalesForm>,
    /// With it the program is a nameserver too, at the address of the sales: it shows the log and the names to everybody.
    /// It has the fields of a nameserver that do not follow from the other parts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Map<String, Value>>,
}

/// What the writer of the log needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogForm {
    pub network: String,
    /// The contract ID of the first log.
    pub root: String,
    pub node: NodeForm,
    /// The addresses of the two signers.
    pub signers: [String; 2],
    /// The addresses of other nameservers that get each append too. One of all nameservers has it before its transaction
    /// goes to the network, so without the part `names` there is at least one here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    /// The satoshis for a virtual byte of the waiting appends.
    pub fee_rate: u64,
    /// The confirmation depth that this program takes. Without it: 6, and on regtest the smallest one of the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_depth: Option<u8>,
    /// A folder on another disk that gets each record of the journal too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy: Option<PathBuf>,
}

/// What the part that sells names needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesForm {
    /// The address on localhost, for example `127.0.0.1:8360`.
    pub listen: SocketAddr,
    /// The header in which the proxy in front names the client. Its last address counts. Only the proxy may reach the
    /// program then, because a client can send any header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_header: Option<String>,
    /// The most questions of one client address in a minute.
    pub questions_per_minute: u32,
    /// The file with the secret offer key, 64 hexadecimal digits.
    pub offer_key_file: PathBuf,
    /// The text whose hash stands in the newest settings line of the log.
    pub terms_file: PathBuf,
    /// The names that the registrar sells to nobody and renews for nobody.
    #[serde(default)]
    pub refused_names: BTreeSet<String>,
    /// The blocks of the smallest term. Each term is a multiple of it.
    pub term_unit: u32,
    /// The satoshis for one unit of the term. Without it the program takes no bitcoin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin: Option<u64>,
    #[serde(default)]
    pub assets: Vec<AssetForm>,
    /// The confirmations that a payment and a first coin need.
    pub confirmations: u8,
    /// The blocks from an offer to its last payment block.
    pub pay_blocks: u32,
    /// The blocks from an offer to its last append block.
    pub append_blocks: u32,
    /// The least satoshis for a virtual byte of a payment.
    pub lowest_fee_rate: u64,
    /// Without it the program sells only for a payment that comes first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange: Option<ExchangeSettings>,
    /// Each offer promises the next renewal by the same term for the price of its day, up to the end of the grace period.
    /// The program keeps such a promise also behind a change of the prices, the term unit or the refused names.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub promise_renewals: bool,
    pub wallet: WalletForm,
    /// The file with the password of the wallet backups in the folder `copy` of the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_password_file: Option<PathBuf>,
}

/// The limits of the exchanges, in which the token and the payment move in one transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExchangeSettings {
    /// The most exchanges that wait for their payment, all together and for each client address.
    pub open_orders: u32,
    pub open_orders_per_client: u32,
    /// The blocks from the last append block to the last payment block.
    pub pay_blocks: u32,
    /// The largest term of an exchange, in blocks.
    pub largest_term: u32,
}

/// An RGB asset that pays for names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssetForm {
    /// The contract ID, 64 hexadecimal digits.
    pub id: String,
    /// The units of the asset for one unit of the term.
    pub units: u64,
    pub contract_file: PathBuf,
    /// The other chain on which the asset is locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<ChainForm>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainForm {
    pub id: u64,
    /// The address of its server.
    pub server: String,
}

/// The wallet that takes the payments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletForm {
    pub folder: PathBuf,
    /// The file with the words of the seed.
    pub seed_file: PathBuf,
    /// `host:port` of the own Electrum server, which follows the node of the log.
    pub electrum: String,
}

impl SalesForm {
    /// Checks what the program cannot use.
    pub fn check(&self, log: &LogForm) -> Result<(), SettingsError> {
        if !self.listen.ip().is_loopback() {
            return Err(SettingsError::Listen(self.listen));
        }
        let header = self.client_header.as_ref().is_none_or(|name| HeaderName::try_from(name).is_ok());
        let is_exchange = |is_good: fn(&ExchangeSettings) -> bool| self.exchange.as_ref().is_none_or(is_good);
        let ids: BTreeSet<_> = self.assets.iter().map(|asset| &asset.id).collect();
        let is_id = |id: &String| root_of(id).is_ok() && *id == id.to_lowercase();
        for (name, is_good) in [
            ("clientHeader", header),
            ("questionsPerMinute", self.questions_per_minute > 0),
            ("termUnit", self.term_unit > 0),
            ("bitcoin", self.bitcoin.is_none_or(|satoshis| satoshis >= DUST)),
            ("assets", self.bitcoin.is_some() || !ids.is_empty()),
            ("assets", ids.len() == self.assets.len() && ids.into_iter().all(is_id)),
            ("units", self.assets.iter().all(|asset| asset.units > 0)),
            ("confirmations", self.confirmations > 0),
            ("payBlocks", self.pay_blocks > 0),
            // else no payment block stands in front of the last append block
            ("appendBlocks", self.append_blocks > u32::from(self.confirmations) + 1),
            // no wallet takes an offer that ends later
            ("appendBlocks", self.append_blocks <= MAX_WAIT),
            ("openOrders", is_exchange(|exchange| exchange.open_orders > 0)),
            ("openOrdersPerClient", is_exchange(|exchange| exchange.open_orders_per_client > 0)),
            ("payBlocks", is_exchange(|exchange| (1..=MAX_WAIT).contains(&exchange.pay_blocks))),
            ("copyPasswordFile", self.copy_password_file.is_some() == log.copy.is_some()),
        ] {
            if !is_good {
                return Err(SettingsError::Sales(name));
            }
        }
        Ok(())
    }
}

/// Reads a JSON file.
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T, SettingsError> {
    let bytes = fs::read(path).map_err(|e| SettingsError::File(path.into(), e))?;
    serde_json::from_slice(&bytes).map_err(|e| SettingsError::Form(path.into(), e))
}

/// Reads a file with a secret, which only its owner may read.
pub fn read_secret(path: &Path) -> Result<String, SettingsError> {
    let error = |e| SettingsError::File(path.into(), e);
    if fs::metadata(path).map_err(error)?.permissions().mode() & OTHERS != 0 {
        return Err(SettingsError::Mode(path.into()));
    }
    fs::read_to_string(path).map_err(error)
}

/// The network with this name.
pub fn network_of(name: &str) -> Result<(ChainNet, Network), SettingsError> {
    let found = network(name).and_then(|network| Some((network, bitcoin_network(network)?)));
    found.ok_or_else(|| SettingsError::Network(name.into()))
}

/// The contract ID of a root.
pub fn root_of(text: &str) -> Result<ContractId, SettingsError> {
    <[u8; 32]>::from_hex(text).map(ContractId::from).map_err(|_| SettingsError::Root)
}

/// A connection to a node with a login of the form `user:password`.
pub fn connect(url: &str, login: &str, network: Network) -> Result<Core, SettingsError> {
    let (user, password) = login.trim_end().split_once(':').ok_or(SettingsError::Login)?;
    Ok(Core::new(url, user, password, network, Limits::default()))
}

impl NodeForm {
    /// A connection to the node. The login file begins at `folder`.
    pub fn connect(&self, folder: &Path, network: Network) -> Result<Core, SettingsError> {
        connect(&self.url, &read_secret(&folder.join(&self.login_file))?, network)
    }
}

impl SignerForm {
    /// Reads the settings of a folder and checks what the program cannot use.
    pub fn load(folder: &Path) -> Result<Self, SettingsError> {
        let form: SignerForm = read(&folder.join(SETTINGS))?;
        if !form.listen.ip().is_loopback() {
            return Err(SettingsError::Listen(form.listen));
        }
        if form.highest_fee_rate == 0 {
            return Err(SettingsError::FeeRate);
        }
        Ok(form)
    }
}

/// The addresses that the writer uses.
#[derive(Clone, Debug)]
pub struct Addresses {
    pub signers: [Address; 2],
    /// The program itself comes first if it is a nameserver.
    pub nameservers: Vec<Address>,
    /// The header in which it finds its clients then.
    pub client_header: Option<String>,
}

impl RegistrarForm {
    /// Reads the settings of a folder.
    pub fn load(folder: &Path) -> Result<Self, SettingsError> {
        read(&folder.join(SETTINGS))
    }

    /// The settings of the nameserver in the program. Its paths begin at the folder. None: the program is no nameserver.
    pub fn nameserver(&self, folder: &Path) -> Result<Option<Config>, SettingsError> {
        let Some(mut form) = self.names.clone() else { return Ok(None) };
        let sales = self.sales.as_ref().ok_or(SettingsError::NoSales)?;
        let LogForm { network, root, node, confirmation_depth, .. } = &self.log;
        for (field, value) in [
            ("network", json!(network)),
            ("logRoot", json!({ "id": root })),
            ("confirmationDepth", json!(confirmation_depth)),
            ("listen", json!(sales.listen)),
            ("clientHeader", json!(sales.client_header)),
        ] {
            if form.insert(field.into(), value).is_some() {
                return Err(SettingsError::Given(field));
            }
        }
        form.entry("database").or_insert_with(|| DATABASE.into());
        // it can have a node of its own
        let source = || json!({ "core": { "url": node.url, "loginFile": node.login_file } });
        form.entry("source").or_insert_with(source);
        let config: Config = serde_json::from_value(form.into()).map_err(SettingsError::Names)?;
        Ok(Some(config.in_folder(folder)))
    }

    /// Checks the fee rate and the addresses.
    pub fn addresses(&self) -> Result<Addresses, SettingsError> {
        let RegistrarForm { log, sales, names } = self;
        if log.fee_rate == 0 {
            return Err(SettingsError::FeeRate);
        }
        let [first, second] = &log.signers;
        let signers: [Address; 2] = [first.parse()?, second.parse()?];
        if signers[0] == signers[1] || !signers.iter().all(Address::is_local) {
            return Err(SettingsError::Signers);
        }
        let own = match (names, sales) {
            (None, _) => None,
            (Some(_), None) => return Err(SettingsError::NoSales),
            (Some(_), Some(sales)) if !sales.listen.ip().is_loopback() => {
                return Err(SettingsError::Listen(sales.listen));
            }
            // the other commands of the program have to find it too
            (Some(_), Some(sales)) if sales.listen.port() == 0 => return Err(SettingsError::Sales("listen")),
            (Some(_), Some(sales)) => Some(sales),
        };
        let address = own.map(|sales| format!("http://{}", sales.listen));
        let nameservers = address.iter().chain(&log.nameservers).map(|text| text.parse());
        let nameservers = nameservers.collect::<Result<Vec<Address>, _>>()?;
        let is_new = |(n, address): (usize, &Address)| !nameservers[..n].contains(address);
        if nameservers.is_empty() || !nameservers.iter().enumerate().all(is_new) {
            return Err(SettingsError::Nameservers);
        }
        Ok(Addresses { signers, nameservers, client_header: own.and_then(|sales| sales.client_header.clone()) })
    }
}

#[cfg(test)]
mod tests {
    use rgb_names_nameserver::config::SourceConfig;

    use super::*;

    const LOG: &str = r#"{"log": {"network": "regtest", "root": "ab", "node": {"url": "http://127.0.0.1:1",
        "loginFile": "login"}, "signers": ["http://127.0.0.1:2", "http://127.0.0.1:3"],
        "nameservers": ["https://a.example", "https://b.example"], "feeRate": 2}}"#;

    fn addresses(from: &str, to: &str) -> Result<Addresses, SettingsError> {
        assert!(LOG.contains(from));
        serde_json::from_str::<RegistrarForm>(&LOG.replace(from, to)).unwrap().addresses()
    }

    #[test]
    fn the_settings_of_the_writer() {
        let good = addresses("ab", "cd").unwrap();
        assert_eq!((good.signers.len(), good.nameservers.len()), (2, 2));
        assert!(matches!(addresses("\"feeRate\": 2", "\"feeRate\": 0"), Err(SettingsError::FeeRate)));
        assert!(matches!(addresses("1:3", "1:2"), Err(SettingsError::Signers)));
        assert!(matches!(addresses("http://127.0.0.1:3", "https://c.example"), Err(SettingsError::Signers)));
        assert!(matches!(addresses("b.example", "a.example"), Err(SettingsError::Nameservers)));
        assert_eq!(addresses(", \"https://b.example\"", "").unwrap().nameservers.len(), 1);
        assert!(matches!(
            addresses("\"https://a.example\", \"https://b.example\"", ""),
            Err(SettingsError::Nameservers)
        ));
        assert!(matches!(addresses("https://b", "http://b"), Err(SettingsError::Address(_))));
        for unknown in [LOG.replace("\"feeRate\"", "\"rate\": 1, \"feeRate\""), LOG.replace("\"log\"", "\"logs\"")] {
            assert!(serde_json::from_str::<RegistrarForm>(&unknown).is_err());
        }
    }

    fn sale() -> Value {
        json!({
            "listen": "127.0.0.1:0", "clientHeader": "x-client", "questionsPerMinute": 60, "offerKeyFile": "offer.key",
            "termsFile": "terms.txt", "refusedNames": ["admin"], "termUnit": 11, "bitcoin": 10_000,
            "assets": [{"id": "ab".repeat(32), "units": 20, "contractFile": "asset.rgb",
                "chain": {"id": 1, "server": "a"}}],
            "confirmations": 3, "payBlocks": 6, "appendBlocks": 12, "lowestFeeRate": 1,
            "wallet": {"folder": "wallet", "seedFile": "seed", "electrum": "127.0.0.1:1"},
        })
    }

    /// The program is a nameserver at the address of its sales, and most of its settings follow from the other parts.
    #[test]
    fn the_settings_of_the_nameserver() {
        let mut good: Value = serde_json::from_str(LOG).unwrap();
        (good["log"]["root"], good["log"]["confirmationDepth"]) = ("ab".repeat(32).into(), 6.into());
        good["sales"] = sale();
        good["sales"]["listen"] = "127.0.0.1:7000".into();
        good["names"] = json!({
            "domain": "names.example", "url": "https://names.example", "dns": {"server": "127.0.0.1:53", "keyFile": "key"},
        });
        let read = |form: &Value| serde_json::from_value::<RegistrarForm>(form.clone()).unwrap();
        let folder = Path::new("/registrar");
        let config = read(&good).nameserver(folder).unwrap().unwrap();
        config.check().unwrap();
        let all = json!({
            "network": "regtest", "domain": "names.example", "url": "https://names.example", "listen": "127.0.0.1:7000",
            "database": "/registrar/names.db", "logRoot": {"id": "ab".repeat(32)}, "confirmationDepth": 6,
            "source": {"core": {"url": "http://127.0.0.1:1", "loginFile": "/registrar/login"}},
            "dns": {"server": "127.0.0.1:53", "keyFile": "/registrar/key"}, "clientHeader": "x-client",
        });
        assert_eq!(format!("{config:?}"), format!("{:?}", serde_json::from_value::<Config>(all).unwrap()));

        // it comes first, and no other one is needed
        let found = |form: &Value| {
            let Addresses { nameservers, client_header, .. } = read(form).addresses()?;
            Ok((nameservers.iter().map(Address::to_string).collect::<Vec<_>>(), client_header))
        };
        let (own, others) = ("http://127.0.0.1:7000", ["https://a.example", "https://b.example"]);
        let header = Some("x-client".to_owned());
        let all = [own, others[0], others[1]].map(String::from).to_vec();
        assert_eq!(found(&good).unwrap(), (all, header.clone()));
        good["log"].as_object_mut().unwrap().remove("nameservers");
        assert_eq!(found(&good).unwrap(), (vec![own.to_owned()], header));
        good["log"]["nameservers"] = json!([own]);
        assert!(matches!(found(&good), Err(SettingsError::Nameservers)));
        good["log"]["nameservers"] = json!([others[0]]);

        let changed = |part: &str, field: &str, value: Value| {
            let mut form = good.clone();
            form[part][field] = value;
            read(&form)
        };
        for field in ["network", "logRoot", "confirmationDepth", "listen", "clientHeader"] {
            let error = changed("names", field, "a".into()).nameserver(folder).unwrap_err();
            assert!(matches!(error, SettingsError::Given(given) if given == field), "{field}: {error}");
        }
        let unknown = changed("names", "port", 1.into()).nameserver(folder).unwrap_err().to_string();
        assert!(unknown.contains("unknown field `port`"), "{unknown}");
        let other = changed("names", "database", "/other/names.db".into()).nameserver(folder).unwrap().unwrap();
        assert_eq!(other.database, Path::new("/other/names.db"));
        let node = json!({ "core": { "url": "http://127.0.0.1:2", "loginFile": "/other/login" } });
        let other = changed("names", "source", node).nameserver(folder).unwrap().unwrap();
        assert!(matches!(other.source, Some(SourceConfig::Core { url, .. }) if url.ends_with(":2")));
        let random = changed("sales", "listen", "127.0.0.1:0".into()).addresses();
        assert!(matches!(random, Err(SettingsError::Sales("listen"))));
        let open = changed("sales", "listen", "192.0.2.1:80".into()).addresses();
        assert!(matches!(open, Err(SettingsError::Listen(_))));

        // without a sale there is no interface
        good.as_object_mut().unwrap().remove("sales");
        assert!(matches!(read(&good).addresses(), Err(SettingsError::NoSales)));
        assert!(matches!(read(&good).nameserver(folder), Err(SettingsError::NoSales)));
        good.as_object_mut().unwrap().remove("names");
        assert!(read(&good).nameserver(folder).unwrap().is_none());
        assert_eq!(found(&good).unwrap(), (vec![others[0].to_owned()], None));
    }

    #[test]
    fn the_settings_of_a_sale() {
        let (id, good) = ("ab".repeat(32), sale());
        let log = serde_json::from_str::<RegistrarForm>(LOG).unwrap().log;
        let read = |text: serde_json::Value| serde_json::from_value::<SalesForm>(text).map_err(|e| e.to_string());
        let check = |field: &str, value: serde_json::Value| {
            let mut form = good.clone();
            form[field] = value;
            read(form).map(|form| form.check(&log).map_err(|e| e.to_string()))
        };
        assert_eq!(read(good.clone()).unwrap().check(&log).map_err(|e| e.to_string()), Ok(()));
        let asset = |id: &str, units: u64| serde_json::json!({"id": id, "units": units, "contractFile": "a"});
        for (field, value) in [
            ("clientHeader", "a b".into()),
            ("questionsPerMinute", 0.into()),
            ("termUnit", 0.into()),
            ("bitcoin", (DUST - 1).into()),
            ("assets", vec![asset(&id, 1), asset(&id, 1)].into()),
            ("assets", vec![asset(&id.to_uppercase(), 1)].into()),
            ("confirmations", 0.into()),
            ("payBlocks", 0.into()),
            ("appendBlocks", 4.into()),
            ("appendBlocks", (MAX_WAIT + 1).into()),
            ("copyPasswordFile", "password".into()),
        ] {
            let why = format!("the value of {field} in the part for the sale of names cannot be used");
            assert_eq!(check(field, value), Ok(Err(why)));
        }
        assert!(check("assets", vec![asset(&id, 0)].into()).unwrap().is_err());
        assert!(check("listen", "192.0.2.1:80".into()).unwrap().unwrap_err().contains("localhost only"));
        assert!(check("rate", 1.into()).unwrap_err().contains("unknown field `rate`"));
        let mut none = good.clone();
        (none["bitcoin"], none["assets"]) = (serde_json::Value::Null, serde_json::json!([]));
        assert!(read(none).unwrap().check(&log).is_err());
    }

    #[test]
    fn a_secret_file_belongs_to_its_owner() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("login");
        fs::write(&path, "user:word\n").unwrap();
        for (mode, is_good) in [(0o600, true), (0o400, true), (0o640, false), (0o604, false), (0o610, false)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(read_secret(&path).is_ok(), is_good, "{mode:o}");
        }
        assert!(connect("http://127.0.0.1:1", "user:word\n", Network::Regtest).is_ok());
        assert!(matches!(connect("http://127.0.0.1:1", "word", Network::Regtest), Err(SettingsError::Login)));
        assert!(matches!(root_of("ab"), Err(SettingsError::Root)));
        assert!(matches!(network_of("other"), Err(SettingsError::Network(_))));
    }
}
