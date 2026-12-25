//! The name token: a UDA whose genesis follows from the root, the label and the sale.
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::LazyLock;

use amplify::confinement::Confined;
use amplify::none;
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Txid};
use rgbstd::containers::{Contract, FileContent, ValidContract};
use rgbstd::contract::{ContractBuilder, IssuerWrapper};
use rgbstd::stl::{AssetSpec, ContractTerms, Details, TokenData};
use rgbstd::validation::SchemaRules;
use rgbstd::{
    Allocation, Assign, ChainNet, Genesis, GenesisSeal, Identity, Operation, OwnedFraction, Precision, RevealedData,
    TokenIndex, TypedAssigns,
};
use schemata::{GS_NOMINAL, OS_ASSET, UniqueDigitalAsset};
use strict_encoding::StrictSerialize;

use crate::label::{LabelError, check_form};

/// The most bytes of one state value.
const MAX_STATE: usize = 65_535;

static UDA_RULES: LazyLock<SchemaRules> = LazyLock::new(UniqueDigitalAsset::schema_rules);

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error(transparent)]
    Label(#[from] LabelError),
    #[error("RGB cannot issue the name token: {0}")]
    Issue(String),
}

/// The issuer of every name token.
const ISSUER: &str = "ssi:anonymous";
/// The ticker of every name token.
pub const TICKER: &str = "NAME";
/// The name of the asset, the same for every name token.
pub const NAME: &str = "RGB name";

/// The text in the details of a name token.
pub fn details(root: &[u8; 32], label: &str) -> String {
    let root: String = root.iter().map(|b| format!("{b:02x}")).collect();
    format!("rgb-names:1:{root}:{label}")
}

/// The three values of a sale that make its token, beside the root and the label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sale {
    /// The output that holds the token first.
    pub first_coin: OutPoint,
    /// The time of the genesis in Unix seconds.
    pub time: i64,
    pub random_number: u64,
}

/// The three values in the contract file of a token. None: it is damaged, or its first coin is hidden. The other fields
/// are not checked: compare the contract ID with `sold_token_id`.
pub fn sale_of(contract: &[u8]) -> Option<Sale> {
    let contract = Contract::load(contract).ok()?;
    let genesis = &contract.genesis;
    let [owned] = genesis.assignments.get(&OS_ASSET)?.as_structured() else { return None };
    let (seal, _) = owned.as_revealed()?;
    Some(Sale { first_coin: seal.to_outpoint(), time: genesis.timestamp, random_number: seal.blinding })
}

/// The contract of the name token of a sale under the root with this contract ID.
pub fn sold_token(root: &[u8; 32], network: ChainNet, label: &str, sale: &Sale) -> Result<ValidContract, TokenError> {
    check_form(label)?;
    let whole = Allocation::with(TokenIndex::from(0), OwnedFraction::from(1));
    ContractBuilder::with(Identity::from_str(ISSUER).map_err(issue)?, UDA_RULES.clone(), network)
        .add_global_state("spec", spec(root, label)?)
        .and_then(|b| b.add_global_state("terms", ContractTerms { text: none!(), media: None }))
        .and_then(|b| b.add_global_state("tokens", TokenData::default()))
        .and_then(|b| b.add_data("assetOwner", seal(sale), whole))
        .and_then(|b| b.issue_contract_raw(sale.time))
        .map_err(issue)
}

fn issue(e: impl std::fmt::Display) -> TokenError {
    TokenError::Issue(e.to_string())
}

fn spec(root: &[u8; 32], label: &str) -> Result<AssetSpec, TokenError> {
    let details = Details::from_str(&details(root, label)).map_err(issue)?;
    Ok(AssetSpec { details: Some(details), ..AssetSpec::new(TICKER, NAME, Precision::Indivisible) })
}

fn seal(sale: &Sale) -> GenesisSeal {
    GenesisSeal::with_blinding(sale.first_coin.txid, sale.first_coin.vout, sale.random_number)
}

/// The contract ID of the name token of a sale.
pub fn sold_token_id(root: &[u8; 32], network: ChainNet, label: &str, sale: &Sale) -> Result<[u8; 32], TokenError> {
    Ok(sold_token(root, network, label, sale)?.genesis.contract_id().to_byte_array())
}

/// The genesis of `sold_token`, written field by field: the builder checks the constant parts again for each token.
pub fn token_genesis(root: &[u8; 32], network: ChainNet, label: &str, sale: &Sale) -> Result<Genesis, TokenError> {
    check_form(label)?;
    let spec = spec(root, label)?.to_strict_serialized::<MAX_STATE>().map_err(issue)?;
    let mut genesis = PATTERN.clone();
    genesis.globals.remove(&GS_NOMINAL).map_err(issue)?;
    genesis.globals.add_state(GS_NOMINAL, spec.into()).map_err(issue)?;
    let whole = Allocation::with(TokenIndex::from(0), OwnedFraction::from(1));
    let whole = whole.to_strict_serialized::<MAX_STATE>().map_err(issue)?;
    let owned = Confined::<Vec<_>, 1, MAX_STATE>::with(Assign::revealed(seal(sale), RevealedData::from(whole)));
    let owned = BTreeMap::from([(OS_ASSET, TypedAssigns::Structured(owned.into()))]);
    genesis.assignments = Confined::try_from(owned).map_err(issue)?.into();
    (genesis.timestamp, genesis.chain_net) = (sale.time, network);
    Ok(genesis)
}

/// The genesis of a token with the constant parts of every token.
static PATTERN: LazyLock<Genesis> = LazyLock::new(|| {
    let first_coin = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
    let sale = Sale { first_coin, time: 0, random_number: 0 };
    let token = sold_token(&[0; 32], ChainNet::BitcoinRegtest, "a", &sale);
    token.expect("the constant parts give a token").into_consignment().genesis
});

#[cfg(test)]
mod tests {
    use bitcoin::hex::DisplayHex;
    use rgb_names_check::equal;
    use rgbstd::containers::{ConsignmentExt, Contract, FileContent};
    use rgbstd::{Genesis, GlobalStateType};
    use schemata::{GS_NOMINAL, GS_TERMS, GS_TOKENS, OS_ASSET};
    use strict_encoding::{StrictDeserialize, StrictSerialize};

    use super::*;

    fn owner(vout: u32) -> OutPoint {
        let txid: [u8; 32] = std::array::from_fn(|i| i as u8);
        OutPoint::new(bitcoin::consensus::deserialize(&txid).unwrap(), vout)
    }

    fn global<T: StrictDeserialize>(genesis: &Genesis, ty: GlobalStateType) -> T {
        let [value] = &genesis.globals[&ty][..] else { panic!("more than one value") };
        T::from_strict_serialized(amplify::Wrapper::to_inner(value)).unwrap()
    }

    #[test]
    fn every_field_of_a_sold_token_is_the_one_of_the_rules() {
        let sale = Sale { first_coin: owner(7), time: 1_799_999_999, random_number: 0x0102_0304_0506_0708 };
        let mut file = Vec::new();
        sold_token(&[0x5a; 32], ChainNet::BitcoinRegtest, "-alice", &sale).unwrap().save(&mut file).unwrap();
        let contract = Contract::load(&file[..]).unwrap();
        let genesis = &contract.genesis;
        assert_eq!(sale_of(&file), Some(sale));
        assert_eq!(sale_of(&file[..file.len() - 1]), None);
        let spec: AssetSpec = global(genesis, GS_NOMINAL);
        let json = |fields: Result<String, serde_json::Error>| fields.unwrap();
        let found = [
            ("schema", genesis.schema_id.to_byte_array().to_lower_hex_string()),
            ("ticker", spec.ticker().to_owned()),
            ("name", spec.name().to_owned()),
            ("precision", spec.precision.decimals().to_string()),
            ("details", spec.details().unwrap().to_owned()),
            ("issuer", genesis.issuer.to_string()),
            ("terms", json(serde_json::to_string(&global::<ContractTerms>(genesis, GS_TERMS)))),
            ("token", json(serde_json::to_string(&global::<TokenData>(genesis, GS_TOKENS)))),
        ];
        let no_media = r#""preview":null,"media":null,"attachments":{},"reserves":null}"#;
        let expected = [
            ("schema", "ffaae3ca67f719313ce3495be49a179b6685c04f1e5829379828ce7fe994ced1".to_owned()),
            ("ticker", "NAME".to_owned()),
            ("name", "RGB name".to_owned()),
            ("precision", "0".to_owned()),
            ("details", format!("rgb-names:1:{}:-alice", "5a".repeat(32))),
            ("issuer", "ssi:anonymous".to_owned()),
            ("terms", r#"{"text":"","media":null}"#.to_owned()),
            ("token", format!(r#"{{"index":0,"ticker":null,"name":null,"details":null,{no_media}"#)),
        ];
        let id = contract.contract_id().to_byte_array().to_lower_hex_string();
        let fact = format!("token {id}, {} fields, {}", found.len(), found[4].1);
        equal("REQ-20", "fields-equal-the-rules", found, expected, fact);

        let [assign] = genesis.assignments[&OS_ASSET].as_structured() else { panic!("not one owned state") };
        let (seal, state) = assign.as_revealed().unwrap();
        let from_genesis =
            Sale { first_coin: seal.to_outpoint(), time: genesis.timestamp, random_number: seal.blinding };
        assert_eq!((from_genesis, genesis.chain_net), (sale, ChainNet::BitcoinRegtest));
        let whole = Allocation::with(rgbstd::TokenIndex::from(0), OwnedFraction::from(1));
        assert_eq!(state.as_slice(), whole.to_strict_serialized::<65_535>().unwrap().as_slice());
        assert_eq!((genesis.globals.len(), genesis.assignments.len()), (3, 1));
        assert_eq!((genesis.metadata.len(), contract.bundles.len()), (0, 0));
    }
}
