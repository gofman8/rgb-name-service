//! The settings files of the folders. An unknown field is an error. Paths begin at the folder of the file.
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use bitcoin::hex::FromHex;
use bitcoin::{Network, XOnlyPublicKey};
use rgb_names::audit_log::LogKeys;
use rgb_names::root::{ChainNet, bitcoin_network, network};
use rgb_names_chain::{Core, Limits};
use rgb_names_resolver::http::{Address, HttpError};
use rgbstd::ContractId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::new_log::{NewLogError, check_keys};

/// The settings file of a folder.
pub const SETTINGS: &str = "settings.json";
/// The publishers that have an append before its transaction goes to the network.
pub const PUBLISHERS: usize = 2;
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
    #[error("the signer listens on localhost only, and {0} is another address")]
    Listen(SocketAddr),
    #[error("a fee rate is at least 1 sat/vB")]
    FeeRate,
    #[error("the log needs at least {PUBLISHERS} publishers, each one once")]
    Publishers,
    #[error("the log needs two different signers on this computer")]
    Signers,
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
}

/// The settings of the operator program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorForm {
    pub log: LogForm,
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
    /// The addresses of at least two publishers.
    pub publishers: Vec<String>,
    /// The satoshis for a virtual byte of the waiting appends.
    pub fee_rate: u64,
    /// A folder on another disk that gets each record of the journal too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy: Option<PathBuf>,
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
    pub publishers: Vec<Address>,
}

impl OperatorForm {
    /// Reads the settings of a folder.
    pub fn load(folder: &Path) -> Result<Self, SettingsError> {
        read(&folder.join(SETTINGS))
    }
}

impl LogForm {
    /// Checks the fee rate and the addresses.
    pub fn addresses(&self) -> Result<Addresses, SettingsError> {
        if self.fee_rate == 0 {
            return Err(SettingsError::FeeRate);
        }
        let [first, second] = &self.signers;
        let signers: [Address; 2] = [first.parse()?, second.parse()?];
        if signers[0] == signers[1] || !signers.iter().all(Address::is_local) {
            return Err(SettingsError::Signers);
        }
        let publishers = self.publishers.iter().map(|text| text.parse()).collect::<Result<Vec<Address>, _>>()?;
        let is_new = |(n, address): (usize, &Address)| !publishers[..n].contains(address);
        if publishers.len() < PUBLISHERS || !publishers.iter().enumerate().all(is_new) {
            return Err(SettingsError::Publishers);
        }
        Ok(Addresses { signers, publishers })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = r#"{"log": {"network": "regtest", "root": "ab", "node": {"url": "http://127.0.0.1:1",
        "loginFile": "login"}, "signers": ["http://127.0.0.1:2", "http://127.0.0.1:3"],
        "publishers": ["https://a.example", "https://b.example"], "feeRate": 2}}"#;

    fn addresses(from: &str, to: &str) -> Result<Addresses, SettingsError> {
        assert!(LOG.contains(from));
        serde_json::from_str::<OperatorForm>(&LOG.replace(from, to)).unwrap().log.addresses()
    }

    #[test]
    fn the_settings_of_the_writer() {
        let good = addresses("ab", "cd").unwrap();
        assert_eq!((good.signers.len(), good.publishers.len()), (2, 2));
        assert!(matches!(addresses("\"feeRate\": 2", "\"feeRate\": 0"), Err(SettingsError::FeeRate)));
        assert!(matches!(addresses("1:3", "1:2"), Err(SettingsError::Signers)));
        assert!(matches!(addresses("http://127.0.0.1:3", "https://c.example"), Err(SettingsError::Signers)));
        assert!(matches!(addresses("b.example", "a.example"), Err(SettingsError::Publishers)));
        assert!(matches!(addresses(", \"https://b.example\"", ""), Err(SettingsError::Publishers)));
        assert!(matches!(addresses("https://b", "http://b"), Err(SettingsError::Address(_))));
        for unknown in [LOG.replace("\"feeRate\"", "\"rate\": 1, \"feeRate\""), LOG.replace("\"log\"", "\"logs\"")] {
            assert!(serde_json::from_str::<OperatorForm>(&unknown).is_err());
        }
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
