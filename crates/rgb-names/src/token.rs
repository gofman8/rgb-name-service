//! The name token: a UDA whose genesis follows from the root, the label and the first owner.
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::LazyLock;

use amplify::confinement::Confined;
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Txid};
use rgbstd::containers::{Contract, FileContent, ValidContract};
use rgbstd::contract::{ContractBuilder, IssuerWrapper};
use rgbstd::stl::Details;
use rgbstd::validation::SchemaRules;
use rgbstd::{
    Allocation, Assign, ChainNet, Genesis, GenesisSeal, Identity, Operation, OwnedFraction, RevealedData, TokenIndex,
    TypedAssigns,
};
use schemata::{GS_NOMINAL, OS_ASSET, UniqueDigitalAsset};
use strict_encoding::StrictSerialize;

use crate::label::{LabelError, check_form};
use crate::root::{PaidRoot, TokenTemplate};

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

/// The ticker of every name token.
pub const TICKER: &str = "NAME";
/// The name of the asset, the same for every name token.
pub const NAME: &str = "RGB name";

/// The text in the details of a name token.
pub fn details(root: &[u8; 32], label: &str) -> String {
    let root: String = root.iter().map(|b| format!("{b:02x}")).collect();
    format!("rgb-names:1:{root}:{label}")
}

/// The contract of the name token of a label whose holder is `owner`.
pub fn name_token(root: &PaidRoot, label: &str, owner: OutPoint) -> Result<ValidContract, TokenError> {
    root.check_label(label)?;
    from_template(&root.contract_id(), root.network(), root.token(), label, owner)
}

/// The contract ID of the name token of a label whose holder is `owner`.
pub fn name_token_id(root: &PaidRoot, label: &str, owner: OutPoint) -> Result<[u8; 32], TokenError> {
    Ok(name_token(root, label, owner)?.genesis.contract_id().to_byte_array())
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
    let template = TokenTemplate { blinding: sale.random_number, ..TokenTemplate::of_rule_set(sale.time) };
    from_template(root, network, &template, label, sale.first_coin)
}

/// The contract ID of the name token of a sale.
pub fn sold_token_id(root: &[u8; 32], network: ChainNet, label: &str, sale: &Sale) -> Result<[u8; 32], TokenError> {
    Ok(sold_token(root, network, label, sale)?.genesis.contract_id().to_byte_array())
}

/// The genesis of `sold_token`, written field by field: the builder checks the constant parts again for each token.
pub fn token_genesis(root: &[u8; 32], network: ChainNet, label: &str, sale: &Sale) -> Result<Genesis, TokenError> {
    let issue = |e: &dyn std::fmt::Display| TokenError::Issue(e.to_string());
    check_form(label)?;
    let mut spec = TokenTemplate::of_rule_set(sale.time).spec;
    spec.details = Some(Details::from_str(&details(root, label)).map_err(|e| issue(&e))?);
    let spec = spec.to_strict_serialized::<MAX_STATE>().map_err(|e| issue(&e))?;
    let mut genesis = PATTERN.clone();
    genesis.globals.remove(&GS_NOMINAL).map_err(|e| issue(&e))?;
    genesis.globals.add_state(GS_NOMINAL, spec.into()).map_err(|e| issue(&e))?;
    let seal = GenesisSeal::with_blinding(sale.first_coin.txid, sale.first_coin.vout, sale.random_number);
    let whole = Allocation::with(TokenIndex::from(0), OwnedFraction::from(1));
    let whole = whole.to_strict_serialized::<MAX_STATE>().map_err(|e| issue(&e))?;
    let owned = Confined::<Vec<_>, 1, MAX_STATE>::with(Assign::revealed(seal, RevealedData::from(whole)));
    let owned = BTreeMap::from([(OS_ASSET, TypedAssigns::Structured(owned.into()))]);
    genesis.assignments = Confined::try_from(owned).map_err(|e| issue(&e))?.into();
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

fn from_template(
    root: &[u8; 32],
    network: ChainNet,
    template: &TokenTemplate,
    label: &str,
    owner: OutPoint,
) -> Result<ValidContract, TokenError> {
    let issue = |e: &dyn std::fmt::Display| TokenError::Issue(e.to_string());
    let issuer = Identity::from_str(template.issuer.as_str()).map_err(|e| issue(&e))?;
    let mut spec = template.spec.clone();
    spec.details = Some(Details::from_str(&details(root, label)).map_err(|e| issue(&e))?);
    let seal = GenesisSeal::with_blinding(owner.txid, owner.vout, template.blinding);
    let whole = Allocation::with(template.token.index, OwnedFraction::from(1));
    ContractBuilder::with(issuer, UDA_RULES.clone(), network)
        .add_global_state("spec", spec)
        .and_then(|b| b.add_global_state("terms", template.terms.clone()))
        .and_then(|b| b.add_global_state("tokens", template.token.clone()))
        .and_then(|b| b.add_data("assetOwner", seal, whole))
        .and_then(|b| b.issue_contract_raw(template.timestamp))
        .map_err(|e| issue(&e))
}

#[cfg(test)]
mod tests {
    use bitcoin::hex::{DisplayHex, FromHex};
    use rgb_names_check::equal;
    use rgbstd::containers::{ConsignmentExt, Contract, FileContent};
    use rgbstd::stl::{AssetSpec, ContractTerms, TokenData};
    use rgbstd::{Genesis, GlobalStateType};
    use schemata::{GS_NOMINAL, GS_TERMS, GS_TOKENS, OS_ASSET, UDA_SCHEMA_ID};
    use strict_encoding::{StrictDeserialize, StrictSerialize};

    use super::*;
    use crate::numbers::Numbers;
    use crate::root::Parameters;

    fn root() -> PaidRoot {
        let key = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        let key = FromHex::from_hex(key).unwrap();
        let numbers = Numbers { min_label: 3, max_label: 8, ..Numbers::signet(200_000) };
        let parameters = Parameters::new(ChainNet::BitcoinSignet, 1_799_999_999, key, numbers);
        PaidRoot::issue(&parameters, ChainNet::BitcoinSignet).unwrap().0
    }

    fn owner(vout: u32) -> OutPoint {
        let txid: [u8; 32] = std::array::from_fn(|i| i as u8);
        OutPoint::new(bitcoin::consensus::deserialize(&txid).unwrap(), vout)
    }

    fn global<T: StrictDeserialize>(genesis: &Genesis, ty: GlobalStateType) -> T {
        let [value] = &genesis.globals[&ty][..] else { panic!("more than one value") };
        T::from_strict_serialized(amplify::Wrapper::to_inner(value)).unwrap()
    }

    #[test]
    fn every_field_of_the_token_comes_from_the_root_the_name_and_the_output() {
        let (root, owner) = (root(), owner(7));
        let mut file = Vec::new();
        name_token(&root, "-alice", owner).unwrap().save(&mut file).unwrap();
        let contract = Contract::load(&file[..]).unwrap();
        let (genesis, template) = (&contract.genesis, root.token());

        assert_eq!(genesis.schema_id, UDA_SCHEMA_ID);
        let spec: AssetSpec = global(genesis, GS_NOMINAL);
        let [assign] = genesis.assignments[&OS_ASSET].as_structured() else { panic!("not one owned state") };
        let (seal, state) = assign.as_revealed().unwrap();
        let from_genesis = TokenTemplate {
            schema: genesis.schema_id.to_byte_array().into(),
            timestamp: genesis.timestamp,
            issuer: genesis.issuer.to_string().parse().unwrap(),
            spec: AssetSpec { details: None, ..spec.clone() },
            terms: global::<ContractTerms>(genesis, GS_TERMS),
            token: global::<TokenData>(genesis, GS_TOKENS),
            blinding: seal.blinding,
        };
        // `==` ignores the case of a ticker, so its text stands beside the template
        let found = (&from_genesis, spec.ticker(), spec.details(), seal.to_outpoint(), genesis.chain_net);
        let text = format!("rgb-names:1:{}:-alice", root.contract_id().as_hex());
        let expected = (template, template.spec.ticker(), Some(&text[..]), owner, root.network());
        assert_eq!(found, expected);

        let whole = Allocation::with(template.token.index, OwnedFraction::from(1));
        assert_eq!(state.as_slice(), whole.to_strict_serialized::<65_535>().unwrap().as_slice());
        assert_eq!((genesis.globals.len(), genesis.assignments.len()), (3, 1));
        assert_eq!((genesis.metadata.len(), contract.bundles.len()), (0, 0));
        assert_eq!(
            (template.timestamp, template.spec.ticker(), template.spec.name()),
            (1_799_999_999, "NAME", "RGB name")
        );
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

    #[test]
    fn a_label_that_the_root_does_not_sell_has_no_token() {
        let root = root();
        let refusal = |label| name_token_id(&root, label, owner(0)).err();
        assert_eq!(["abc", "abcdefgh"].map(refusal), [None, None]);
        for (label, reason) in [
            ("", LabelError::Empty),
            ("xn--a", LabelError::Punycode),
            ("ab", LabelError::BelowMinimum),
            ("abcdefghi", LabelError::AboveMaximum),
        ] {
            assert_eq!(refusal(label), Some(TokenError::Label(reason)));
        }
    }
}
