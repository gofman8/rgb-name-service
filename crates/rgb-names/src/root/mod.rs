//! The paid root and the free root: RGB contracts with a genesis only.
use amplify::Wrapper;
use amplify::confinement::{Confined, SmallBlob};
use bitcoin::{Network, ScriptBuf, XOnlyPublicKey};
pub use rgbstd::ChainNet;
use rgbstd::containers::{Contract, FileContent, ValidContract};
use rgbstd::contract::ContractBuilder;
use rgbstd::validation::{SchemaRules, ValidationConfig, Validity};
use rgbstd::{Genesis, GlobalStateType, Identity, Operation};
use strict_encoding::{StreamWriter, StrictDeserialize, StrictEncode};

use crate::address::{RootKey, TreeError, TreeLeaf};
use crate::label::{self, LabelError, MAX_LABEL};
use crate::numbers::Numbers;
use crate::spec::{FREE_ROOT_TIMESTAMP, FREE_RULE_SET, RULE_SET, free_root_id};
pub use layout::TokenTemplate;
use layout::{Label, LabelPage, RootNumbers, RuleSet};

pub mod layout;

/// The dust limit of a Taproot output in satoshis.
pub const MIN_PRICE: u64 = 330;
/// 21,000,000 BTC in satoshis.
pub const MAX_AMOUNT: u64 = 2_100_000_000_000_000;
/// The largest number of blocks that a relative lock of BIP 68 holds.
pub const MAX_COMMIT_AGE: u64 = 65_535;
/// The largest confirmation depth.
pub const MAX_DEPTH: u64 = 255;
/// The bytes of the longest contract file: the first bytes of its format and the most that the RGB reader takes.
pub const MAX_FILE: u64 = 7 + (64 << 20);
/// The bytes of one global state item.
const PAGE_BYTES: usize = 65_535;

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
    #[error("the contract does not have the schema of such a root")]
    Schema,
    #[error("RGB validation refuses the genesis: {0}")]
    Validation(String),
    #[error("the root names the rule set {}, and this software implements {}", hex(.found), hex(.expected))]
    RuleSet { found: [u8; 32], expected: [u8; 32] },
    #[error("the confirmation depth is not in the range 1 to 255")]
    Depth,
    #[error("the confirmation depth is above the term unit")]
    DepthAboveUnit,
    #[error("the label lengths are not a range inside 1 to 63")]
    LabelRange,
    #[error("the root has no price")]
    NoPrice,
    #[error("the root has more prices than label lengths")]
    TooManyPrices,
    #[error("a price is below the dust limit of 330 satoshis")]
    PriceBelowDust,
    #[error("a price is above 21,000,000 BTC")]
    PriceAboveSupply,
    #[error("the grace period is not shorter than the term unit")]
    Grace,
    #[error("the maximum term ahead is below one term unit")]
    MaxAhead,
    #[error("the minimum commit age is below one block")]
    CommitMin,
    #[error("the maximum commit age is not above the minimum commit age")]
    CommitMax,
    #[error("the maximum commit age is above the 65,535 blocks of a relative lock")]
    CommitAgeAboveLock,
    #[error("the premium is above 21,000,000 BTC")]
    PremiumAboveSupply,
    #[error("the halving interval of the premium is below one block")]
    PremiumHalf,
    #[error("the {0} is too large for the genesis")]
    TooLarge(&'static str),
    #[error("the root key is not a valid BIP 340 key")]
    Key,
    #[error(transparent)]
    Tree(#[from] TreeError),
    #[error("the reserved list is not sorted by bytes or has a repeat")]
    Reserved,
    #[error("the reserved list has a text that is no label: {0:?}")]
    ReservedText(String),
    #[error("the token template differs from the rule set in this field: {0}")]
    Template(&'static str),
    #[error("RGB cannot issue the root: {0}")]
    Issue(String),
}

/// The two kinds of roots, by their schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Paid,
    Free,
}

impl Kind {
    fn rules(self) -> &'static SchemaRules {
        match self {
            Kind::Paid => &layout::PAID_RULES,
            Kind::Free => &layout::FREE_RULES,
        }
    }

    /// The hash that a root of this kind names.
    fn rule_set(self) -> [u8; 32] {
        match self {
            Kind::Paid => RULE_SET,
            Kind::Free => FREE_RULE_SET,
        }
    }
}

/// What a contract file says about itself, before any check of the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub contract_id: [u8; 32],
    pub network: ChainNet,
}

impl Header {
    /// Reads only what names the root. `PaidRoot::read` and `FreeRoot::read` check it.
    pub fn read(file: &[u8]) -> Result<Header, RootError> {
        let genesis = load(file)?.genesis;
        let kind = [Kind::Paid, Kind::Free].into_iter().find(|k| k.rules().schema_id() == genesis.schema_id);
        Ok(Header {
            kind: kind.ok_or(RootError::Schema)?,
            contract_id: genesis.contract_id().to_byte_array(),
            network: genesis.chain_net,
        })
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

/// Reads the file and gives its genesis after RGB validation, which needs no network for a contract without bundles.
fn validated(file: &[u8], kind: Kind, contract_id: &[u8; 32], network: ChainNet) -> Result<Genesis, RootError> {
    let contract = load(file)?;
    let found = contract.genesis.contract_id().to_byte_array();
    if found != *contract_id {
        return Err(RootError::ContractId { found, expected: *contract_id });
    }
    check_network(contract.genesis.chain_net, network)?;
    if contract.genesis.schema_id != kind.rules().schema_id() {
        return Err(RootError::Schema);
    }
    let config = ValidationConfig { chain_net: network, ..Default::default() };
    let mut pending =
        contract.validate_deterministic(kind.rules(), &config).map_err(|e| RootError::Validation(format!("{e:?}")))?;
    if !pending.pending().is_resolved() {
        return Err(RootError::Validation("the contract has more than a genesis".into()));
    }
    let valid = pending.finalize();
    if valid.validation_status().validity() != Validity::Valid {
        return Err(RootError::Validation(format!("{:?}", valid.validation_status().warnings)));
    }
    let genesis = valid.into_consignment().genesis;
    let (found, expected) = (one::<RuleSet>(&genesis, layout::RULE_SET)?.to_byte_array(), kind.rule_set());
    if found != expected {
        return Err(RootError::RuleSet { found, expected });
    }
    Ok(genesis)
}

fn all<T: StrictDeserialize>(genesis: &Genesis, ty: GlobalStateType) -> Result<Vec<T>, RootError> {
    let decode = |bytes: SmallBlob| T::from_strict_serialized(bytes).map_err(|e| RootError::File(e.to_string()));
    genesis.globals.get(&ty).into_iter().flat_map(|v| v.iter()).map(|v| decode(v.clone().into_inner())).collect()
}

fn one<T: StrictDeserialize>(genesis: &Genesis, ty: GlobalStateType) -> Result<T, RootError> {
    all(genesis, ty)?.pop().ok_or_else(|| RootError::File("a global state is missing".into()))
}

fn save(contract: &ValidContract) -> Result<Vec<u8>, RootError> {
    let mut file = Vec::new();
    FileContent::save(&**contract, &mut file).map_err(|e| RootError::Issue(e.to_string()))?;
    Ok(file)
}

/// The content of a paid root before the check of its bounds: what the issue command takes.
#[derive(Clone, Debug, PartialEq)]
pub struct Parameters {
    pub network: ChainNet,
    /// The timestamp of the genesis in Unix seconds.
    pub timestamp: i64,
    /// The x-only root key.
    pub key: [u8; 32],
    /// The script tree in depth-first order. An empty tree allows the key path only.
    pub tree: Vec<TreeLeaf>,
    pub numbers: Numbers,
    /// Sorted by bytes, without a repeat.
    pub reserved: Vec<String>,
    pub token: TokenTemplate,
}

impl Parameters {
    /// A root without a script tree and without a reserved list, with the token template of the rule set.
    pub fn new(network: ChainNet, timestamp: i64, key: [u8; 32], numbers: Numbers) -> Self {
        let token = TokenTemplate::of_rule_set(timestamp);
        Parameters { network, timestamp, key, tree: Vec::new(), numbers, reserved: Vec::new(), token }
    }

    /// Checks every bound of the rule set.
    fn check(&self) -> Result<RootKey, RootError> {
        check_numbers(&self.numbers)?;
        let key = XOnlyPublicKey::from_slice(&self.key).map_err(|_| RootError::Key)?;
        let key = RootKey::new(key, self.tree.clone())?;
        if !self.reserved.is_sorted_by(|a, b| a.as_bytes() < b.as_bytes()) {
            return Err(RootError::Reserved);
        }
        match differing_field(&self.token, &TokenTemplate::of_rule_set(self.timestamp)) {
            Some(field) => Err(RootError::Template(field)),
            None => Ok(key),
        }
    }

    fn from_genesis(genesis: &Genesis) -> Result<Self, RootError> {
        let key: layout::RootKey = one(genesis, layout::ROOT_KEY)?;
        let leaf = |l: &layout::TreeLeaf| TreeLeaf {
            depth: l.depth,
            version: l.version,
            script: ScriptBuf::from_bytes(l.script.to_vec()),
        };
        let pages: Vec<LabelPage> = all(genesis, layout::RESERVED)?;
        Ok(Parameters {
            network: genesis.chain_net,
            timestamp: genesis.timestamp,
            key: key.key.to_byte_array(),
            tree: key.tree.iter().map(leaf).collect(),
            numbers: Numbers::from(one::<RootNumbers>(genesis, layout::NUMBERS)?),
            reserved: pages.iter().flat_map(|p| p.iter()).map(|l| l.as_str().to_owned()).collect(),
            token: one(genesis, layout::TOKEN_TEMPLATE)?,
        })
    }

    fn contract(&self) -> Result<ValidContract, RootError> {
        let issue = |e: &dyn std::fmt::Display| RootError::Issue(e.to_string());
        let mut tree = Vec::new();
        for leaf in &self.tree {
            let script = SmallBlob::try_from(leaf.script.to_bytes()).map_err(|_| RootError::TooLarge("script tree"))?;
            tree.push(layout::TreeLeaf { depth: leaf.depth, version: leaf.version, script });
        }
        let tree = Confined::try_from(tree).map_err(|_| RootError::TooLarge("script tree"))?;
        let mut builder = ContractBuilder::with(Identity::default(), layout::PAID_RULES.clone(), self.network)
            .add_global_state("ruleSet", RuleSet::from(amplify::Bytes32::from(RULE_SET)))
            .and_then(|b| b.add_global_state("rootKey", layout::RootKey { key: self.key.into(), tree }))
            .map_err(|e| issue(&e))?
            .add_global_state("numbers", RootNumbers::try_from(&self.numbers)?)
            .and_then(|b| b.add_global_state("tokenTemplate", self.token.clone()))
            .map_err(|e| issue(&e))?;
        for page in pages(&self.reserved)? {
            builder = builder.add_global_state("reserved", page).map_err(|e| issue(&e))?;
        }
        builder.issue_contract_raw(self.timestamp).map_err(|e| issue(&e))
    }
}

fn check_numbers(n: &Numbers) -> Result<(), RootError> {
    let lengths = usize::from(n.max_label.saturating_sub(n.min_label)) + 1;
    let bounds = [
        ((1..=MAX_DEPTH).contains(&n.confirmations), RootError::Depth),
        (n.confirmations <= n.term_unit, RootError::DepthAboveUnit),
        (
            1 <= n.min_label && n.min_label <= n.max_label && usize::from(n.max_label) <= MAX_LABEL,
            RootError::LabelRange,
        ),
        (!n.prices.is_empty(), RootError::NoPrice),
        (n.prices.len() <= lengths, RootError::TooManyPrices),
        (n.prices.iter().all(|p| *p >= MIN_PRICE), RootError::PriceBelowDust),
        (n.prices.iter().all(|p| *p <= MAX_AMOUNT), RootError::PriceAboveSupply),
        (n.grace < n.term_unit, RootError::Grace),
        (n.term_unit <= n.max_ahead, RootError::MaxAhead),
        (n.commit_min >= 1, RootError::CommitMin),
        (n.commit_min < n.commit_max, RootError::CommitMax),
        (n.commit_max <= MAX_COMMIT_AGE, RootError::CommitAgeAboveLock),
        (n.premium <= MAX_AMOUNT, RootError::PremiumAboveSupply),
        (n.premium_half >= 1, RootError::PremiumHalf),
    ];
    match bounds.into_iter().find(|(holds, _)| !holds) {
        Some((_, broken)) => Err(broken),
        None => Ok(()),
    }
}

/// Compares the encoded fields, because `==` ignores the case of a ticker.
fn differing_field(found: &TokenTemplate, expected: &TokenTemplate) -> Option<&'static str> {
    fn bytes<T: StrictEncode>(field: &T) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        field.strict_write(StreamWriter::new::<{ usize::MAX }>(&mut out)).ok()?;
        Some(out)
    }
    type Encode = fn(&TokenTemplate) -> Option<Vec<u8>>;
    let fields: [(&'static str, Encode); 7] = [
        ("schema", |t| bytes(&t.schema)),
        ("timestamp", |t| bytes(&t.timestamp)),
        ("issuer", |t| bytes(&t.issuer)),
        ("asset specification", |t| bytes(&t.spec)),
        ("terms", |t| bytes(&t.terms)),
        ("token data", |t| bytes(&t.token)),
        ("seal blinding", |t| bytes(&t.blinding)),
    ];
    let differs = |encode: Encode| encode(found).is_none() || encode(found) != encode(expected);
    fields.into_iter().find(|(_, encode)| differs(*encode)).map(|(name, _)| name)
}

/// Splits the reserved list into pages that fit one global state item each.
fn pages(reserved: &[String]) -> Result<Vec<LabelPage>, RootError> {
    let too_large = |_| RootError::TooLarge("reserved list");
    let (mut pages, mut page, mut size) = (Vec::new(), Vec::new(), 2);
    for text in reserved {
        let label: Label = text.parse().map_err(|_| RootError::ReservedText(text.clone()))?;
        if size + 1 + text.len() > PAGE_BYTES {
            pages.push(LabelPage(Confined::try_from(std::mem::take(&mut page)).map_err(too_large)?));
            size = 2;
        }
        size += 1 + text.len();
        page.push(label);
    }
    if !page.is_empty() {
        pages.push(LabelPage(Confined::try_from(page).map_err(too_large)?));
    }
    Ok(pages)
}

impl TryFrom<&Numbers> for RootNumbers {
    type Error = RootError;

    fn try_from(n: &Numbers) -> Result<Self, RootError> {
        fn fits<T: TryFrom<u64>>(value: u64, name: &'static str) -> Result<T, RootError> {
            T::try_from(value).map_err(|_| RootError::TooLarge(name))
        }
        Ok(RootNumbers {
            min_label: n.min_label,
            max_label: n.max_label,
            prices: Confined::try_from(n.prices.clone()).map_err(|_| RootError::TooManyPrices)?,
            term_unit: fits(n.term_unit, "term unit")?,
            grace: fits(n.grace, "grace period")?,
            max_ahead: fits(n.max_ahead, "maximum term ahead")?,
            commit_min: fits(n.commit_min, "minimum commit age")?,
            commit_max: fits(n.commit_max, "maximum commit age")?,
            premium: n.premium,
            premium_half: fits(n.premium_half, "halving interval of the premium")?,
            premium_window: fits(n.premium_window, "premium window")?,
            confirmations: fits(n.confirmations, "confirmation depth")?,
            start_height: fits(n.start_height, "start height")?,
        })
    }
}

impl From<RootNumbers> for Numbers {
    fn from(n: RootNumbers) -> Self {
        Numbers {
            min_label: n.min_label,
            max_label: n.max_label,
            prices: n.prices.to_vec(),
            term_unit: n.term_unit.into(),
            grace: n.grace.into(),
            max_ahead: n.max_ahead.into(),
            commit_min: n.commit_min.into(),
            commit_max: n.commit_max.into(),
            premium: n.premium,
            premium_half: n.premium_half.into(),
            premium_window: n.premium_window.into(),
            confirmations: n.confirmations.into(),
            start_height: n.start_height.into(),
        }
    }
}

/// A paid root that passed RGB validation and every bound of the rule set.
#[derive(Clone, Debug)]
pub struct PaidRoot {
    contract_id: [u8; 32],
    key: RootKey,
    issuer: Identity,
    content: Parameters,
}

impl PaidRoot {
    /// Reads a contract file. It refuses another contract ID, another network, another rule set and a broken bound.
    pub fn read(file: &[u8], contract_id: &[u8; 32], network: ChainNet) -> Result<Self, RootError> {
        let genesis = validated(file, Kind::Paid, contract_id, network)?;
        let content = Parameters::from_genesis(&genesis)?;
        Ok(PaidRoot { contract_id: *contract_id, key: content.check()?, issuer: genesis.issuer, content })
    }

    /// Issues a root for `network` and gives it with the bytes of its contract file.
    pub fn issue(parameters: &Parameters, network: ChainNet) -> Result<(Self, Vec<u8>), RootError> {
        check_network(parameters.network, network)?;
        parameters.check()?;
        let contract = parameters.contract()?;
        let file = save(&contract)?;
        let root = Self::read(&file, &contract.genesis.contract_id().to_byte_array(), network)?;
        Ok((root, file))
    }

    pub fn contract_id(&self) -> [u8; 32] {
        self.contract_id
    }

    pub fn network(&self) -> ChainNet {
        self.content.network
    }

    /// The timestamp of the genesis in Unix seconds.
    pub fn timestamp(&self) -> i64 {
        self.content.timestamp
    }

    /// The issuer that the genesis names. No rule reads it.
    pub fn issuer(&self) -> &Identity {
        &self.issuer
    }

    /// The hash of the rule set, which is always `RULE_SET`.
    pub fn rule_set(&self) -> [u8; 32] {
        RULE_SET
    }

    pub fn key(&self) -> &RootKey {
        &self.key
    }

    pub fn numbers(&self) -> &Numbers {
        &self.content.numbers
    }

    /// The labels that nobody can claim, sorted by bytes.
    pub fn reserved(&self) -> &[String] {
        &self.content.reserved
    }

    pub fn token(&self) -> &TokenTemplate {
        &self.content.token
    }

    /// The label rule of this root.
    pub fn check_label(&self, label: &str) -> Result<(), LabelError> {
        label::check(label, self.numbers().min_label, self.numbers().max_label, self.reserved())
    }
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
        validated(file, Kind::Free, &contract_id, network)?;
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
