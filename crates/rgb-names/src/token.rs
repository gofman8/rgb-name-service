//! The name token: a UDA whose genesis follows from the root, the label and the first owner.
use std::str::FromStr;
use std::sync::LazyLock;

use bitcoin::OutPoint;
use rgbstd::containers::ValidContract;
use rgbstd::contract::{ContractBuilder, IssuerWrapper};
use rgbstd::stl::Details;
use rgbstd::validation::SchemaRules;
use rgbstd::{Allocation, ChainNet, GenesisSeal, Identity, Operation, OwnedFraction};
use schemata::UniqueDigitalAsset;

use crate::label::{LabelError, check_form};
use crate::root::{PaidRoot, TokenTemplate};

static UDA_RULES: LazyLock<SchemaRules> = LazyLock::new(UniqueDigitalAsset::schema_rules);

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error(transparent)]
    Label(#[from] LabelError),
    #[error("RGB cannot issue the name token: {0}")]
    Issue(String),
}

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sale {
    /// The output that holds the token first.
    pub first_coin: OutPoint,
    /// The time of the genesis in Unix seconds.
    pub time: i64,
    pub random_number: u64,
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

    const VECTORS: &str = include_str!("../../../spec/v1/tokens.json");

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

    #[test]
    fn the_token_equals_the_golden_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let network = crate::root::network(vectors["network"].as_str().unwrap()).unwrap();
        let template = TokenTemplate::of_rule_set(vectors["timestamp"].as_i64().unwrap());
        let tokens = vectors["tokens"].as_array().unwrap();
        assert_eq!(tokens.len(), 7);
        for token in tokens {
            let text = |field: &str| token[field].as_str().unwrap();
            let root = FromHex::from_hex(text("root")).unwrap();
            assert_eq!(details(&root, text("label")), text("details"));
            let owner = text("owner").parse().unwrap();
            let contract = from_template(&root, network, &template, text("label"), owner).unwrap();
            let genesis = contract.genesis.to_strict_serialized::<65_535>().unwrap();
            assert_eq!(genesis.to_lower_hex_string(), text("genesis"));
            assert_eq!(contract.contract_id().to_byte_array().to_lower_hex_string(), text("contractId"));
        }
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
