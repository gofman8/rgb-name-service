//! The networks of a root, and the free root: an RGB contract with a genesis only.
use bitcoin::Network;
pub use rgbstd::ChainNet;
use rgbstd::containers::{Contract, FileContent, ValidContract};
use rgbstd::contract::ContractBuilder;
use rgbstd::validation::{ValidationConfig, Validity};
use rgbstd::{Genesis, Identity, Operation};

use crate::spec::{FREE_ROOT_TIMESTAMP, FREE_RULE_SET, free_root_id};
use layout::RuleSet;

pub mod layout;

/// The bytes of the longest contract file: the first bytes of its format and the most that the RGB reader takes.
pub const MAX_FILE: u64 = 7 + (64 << 20);
/// The networks of a root with their names in commands and files.
pub const NETWORKS: [(ChainNet, &str); 5] = [
    (ChainNet::BitcoinMainnet, "mainnet"),
    (ChainNet::BitcoinTestnet3, "testnet3"),
    (ChainNet::BitcoinTestnet4, "testnet4"),
    (ChainNet::BitcoinSignet, "signet"),
    (ChainNet::BitcoinRegtest, "regtest"),
];

/// The network of a root as the Bitcoin library names it.
pub fn bitcoin_network(network: ChainNet) -> Option<Network> {
    match network {
        ChainNet::BitcoinMainnet => Some(Network::Bitcoin),
        ChainNet::BitcoinTestnet3 => Some(Network::Testnet),
        ChainNet::BitcoinTestnet4 => Some(Network::Testnet4),
        ChainNet::BitcoinSignet => Some(Network::Signet),
        ChainNet::BitcoinRegtest => Some(Network::Regtest),
        _ => None,
    }
}

/// The name of a network, if a root can belong to it.
pub fn network_name(network: ChainNet) -> Option<&'static str> {
    NETWORKS.iter().find(|(n, _)| *n == network).map(|(_, name)| *name)
}

/// The network with this name.
pub fn network(name: &str) -> Option<ChainNet> {
    NETWORKS.iter().find(|(_, n)| *n == name).map(|(network, _)| *network)
}

fn name(network: &ChainNet) -> String {
    network_name(*network).map_or_else(|| format!("{network:?}"), str::to_owned)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RootError {
    #[error("the file is no RGB contract: {0}")]
    File(String),
    #[error("the file has {0} bytes after the contract")]
    BytesAfterContract(usize),
    #[error("the contract ID of the genesis is {}, not the expected {}", hex(.found), hex(.expected))]
    ContractId { found: [u8; 32], expected: [u8; 32] },
    #[error("a root cannot belong to the network {0:?}")]
    UnknownNetwork(ChainNet),
    #[error("the root belongs to another network: {}, not {}", name(.found), name(.expected))]
    OtherNetwork { found: ChainNet, expected: ChainNet },
    #[error("the contract does not have the schema of a free root")]
    Schema,
    #[error("RGB validation refuses the genesis: {0}")]
    Validation(String),
    #[error("the log has the name {0}, so it follows another log and is no root")]
    NextLog(String),
    #[error("the root names the rule set {}, and this software implements {}", hex(.found), hex(.expected))]
    RuleSet { found: [u8; 32], expected: [u8; 32] },
    #[error("RGB cannot issue the root: {0}")]
    Issue(String),
}

/// What the file of a free root says about itself, before any check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub contract_id: [u8; 32],
    pub network: ChainNet,
}

impl Header {
    /// Reads only what names the root. `FreeRoot::read` checks it.
    pub fn read(file: &[u8]) -> Result<Header, RootError> {
        let genesis = load(file)?.genesis;
        check_schema(&genesis)?;
        Ok(Header { contract_id: genesis.contract_id().to_byte_array(), network: genesis.chain_net })
    }
}

fn load(file: &[u8]) -> Result<Contract, RootError> {
    let mut rest = file;
    let contract = Contract::load(&mut rest).map_err(|e| RootError::File(e.to_string()))?;
    if !rest.is_empty() {
        return Err(RootError::BytesAfterContract(rest.len()));
    }
    Ok(contract)
}

fn check_network(found: ChainNet, expected: ChainNet) -> Result<(), RootError> {
    network_name(found).ok_or(RootError::UnknownNetwork(found))?;
    if found != expected {
        return Err(RootError::OtherNetwork { found, expected });
    }
    Ok(())
}

fn check_schema(genesis: &Genesis) -> Result<(), RootError> {
    if genesis.schema_id == layout::FREE_RULES.schema_id() { Ok(()) } else { Err(RootError::Schema) }
}

/// Checks the file with RGB validation, which needs no network for a contract without bundles.
fn validate(file: &[u8], contract_id: &[u8; 32], network: ChainNet) -> Result<(), RootError> {
    let contract = load(file)?;
    let found = contract.genesis.contract_id().to_byte_array();
    if found != *contract_id {
        return Err(RootError::ContractId { found, expected: *contract_id });
    }
    check_network(contract.genesis.chain_net, network)?;
    check_schema(&contract.genesis)?;
    let config = ValidationConfig { chain_net: network, ..Default::default() };
    let pending = contract.validate_deterministic(&layout::FREE_RULES, &config);
    let mut pending = pending.map_err(|e| RootError::Validation(format!("{e:?}")))?;
    if !pending.pending().is_resolved() {
        return Err(RootError::Validation("the contract has more than a genesis".into()));
    }
    let valid = pending.finalize();
    if valid.validation_status().validity() != Validity::Valid {
        return Err(RootError::Validation(format!("{:?}", valid.validation_status().warnings)));
    }
    // the contract ID commits to the rule set
    Ok(())
}

fn save(contract: &ValidContract) -> Result<Vec<u8>, RootError> {
    let mut file = Vec::new();
    FileContent::save(&**contract, &mut file).map_err(|e| RootError::Issue(e.to_string()))?;
    Ok(file)
}

/// The free root of a network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeRoot {
    contract_id: [u8; 32],
    network: ChainNet,
}

impl FreeRoot {
    /// Reads a contract file and refuses every contract but the free root of the rule set for this network.
    pub fn read(file: &[u8], network: ChainNet) -> Result<Self, RootError> {
        let contract_id = free_root_id(network).ok_or(RootError::UnknownNetwork(network))?;
        validate(file, &contract_id, network)?;
        Ok(FreeRoot { contract_id, network })
    }

    /// Gives the free root of a network with the bytes of its contract file.
    pub fn issue(network: ChainNet) -> Result<(Self, Vec<u8>), RootError> {
        let file = free_root_file(&FREE_RULE_SET, network)?;
        Ok((Self::read(&file, network)?, file))
    }

    pub fn contract_id(&self) -> [u8; 32] {
        self.contract_id
    }

    pub fn network(&self) -> ChainNet {
        self.network
    }
}

/// The contract file of the free root that belongs to a rule set.
pub fn free_root_file(rule_set: &[u8; 32], network: ChainNet) -> Result<Vec<u8>, RootError> {
    check_network(network, network)?;
    let rule_set = RuleSet::from(amplify::Bytes32::from(*rule_set));
    let contract = ContractBuilder::with(Identity::default(), layout::FREE_RULES.clone(), network)
        .add_global_state("ruleSet", rule_set)
        .and_then(|b| b.issue_contract_raw(FREE_ROOT_TIMESTAMP))
        .map_err(|e| RootError::Issue(e.to_string()))?;
    save(&contract)
}
