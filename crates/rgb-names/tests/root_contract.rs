//! The free root as an RGB contract, and files that no honest program writes.
use amplify::Wrapper;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use bitcoin::{OutPoint, Txid};
use rgb_names::root::{ChainNet, FreeRoot, Header, NETWORKS, RootError, free_root_file, layout};
use rgb_names::spec::free_root_id;
use rgb_names::token::{Sale, sold_token};
use rgb_names_check::holds;
use rgbstd::Operation;
use rgbstd::containers::{Contract, FileContent, ValidContract};
use rgbstd::validation::{SchemaDefinition, SchemaRules, ValidationConfig, ValidationError, Validity};

const NETWORK: ChainNet = ChainNet::BitcoinRegtest;
/// The RGB validation of the pinned release, without a call of the code under test.
fn validate(contract: Contract, rules: &SchemaRules) -> Result<ValidContract, ValidationError> {
    let config = ValidationConfig { chain_net: contract.genesis.chain_net, ..Default::default() };
    contract.validate_deterministic(rules, &config).map(|pending| pending.finalize())
}

fn changed(file: &[u8], change: impl FnOnce(&mut Contract)) -> Vec<u8> {
    let mut contract = Contract::load(file).unwrap();
    change(&mut contract);
    let mut out = Vec::new();
    contract.save(&mut out).unwrap();
    out
}

/// What a contract can do beyond its genesis: owned state in the genesis, owned types, transitions, bundles.
fn beyond_genesis(contract: &Contract, schema: &SchemaDefinition) -> (usize, usize, usize, usize) {
    let schema = &schema.schema;
    let owned = schema.owned_types.len() + schema.genesis.assignments.len();
    (contract.genesis.assignments.len(), owned, schema.transitions.len(), contract.bundles.len())
}

#[test]
fn the_free_root_is_a_genesis_only() {
    let manifest = sha256::Hash::hash(include_bytes!("../../../spec/free-v1/MANIFEST"));
    let mut accepted = Vec::new();
    for (network, name) in NETWORKS {
        let (root, file) = FreeRoot::issue(network).unwrap();
        let contract = Contract::load(&file[..]).unwrap();
        assert_eq!(beyond_genesis(&contract, &layout::FREE), (0, 0, 0, 0));
        assert_eq!((contract.genesis.globals.len(), contract.genesis.timestamp), (1, 1_798_000_000));
        let [rule_set] = &contract.genesis.globals[&layout::RULE_SET][..] else { panic!("not one rule set") };
        assert_eq!(rule_set.as_inner().as_slice(), manifest.as_byte_array());
        let valid = validate(contract, &layout::FREE_RULES).unwrap();
        let id = valid.genesis.contract_id().to_byte_array();
        let good = valid.validation_status().validity() == Validity::Valid && Some(id) == free_root_id(network);
        accepted.push((good && id == root.contract_id(), format!("{name} {}", id.as_hex())));
    }
    let ids: Vec<_> = accepted.iter().map(|(_, id)| id.as_str()).collect();
    holds("REQ-55", "free-root-accepted", accepted.iter().all(|(good, _)| *good), ids.join(", "));
}

#[test]
fn a_free_root_is_the_one_of_its_network() {
    let (_, regtest) = FreeRoot::issue(NETWORK).unwrap();
    let (_, signet) = FreeRoot::issue(ChainNet::BitcoinSignet).unwrap();
    let sale = Sale { first_coin: OutPoint::new(Txid::from_byte_array([1; 32]), 0), time: 0, random_number: 0 };
    let mut token = Vec::new();
    sold_token(&[0; 32], NETWORK, "alice", &sale).unwrap().save(&mut token).unwrap();
    let later = changed(&regtest, |c| c.genesis.timestamp += 1);
    let other_rules = free_root_file(&[7; 32], NETWORK).unwrap();
    for file in [&signet, &token, &later, &other_rules] {
        assert!(matches!(FreeRoot::read(file, NETWORK), Err(RootError::ContractId { .. })));
    }
    assert_eq!((Header::read(&token), Header::read(&later).is_ok()), (Err(RootError::Schema), true));
    assert!(matches!(FreeRoot::issue(ChainNet::LiquidMainnet), Err(RootError::UnknownNetwork(_))));
}

#[test]
fn a_file_with_more_than_a_genesis_is_refused() {
    let (root, file) = FreeRoot::issue(NETWORK).unwrap();
    let longer = [&file[..], &[0]].concat();
    assert_eq!(FreeRoot::read(&longer, NETWORK), Err(RootError::BytesAfterContract(1)));
    let transfer = changed(&file, |c| c.transfer = true);
    let refusal = FreeRoot::read(&transfer, NETWORK).unwrap_err();
    assert!(matches!(refusal, RootError::Validation(_)), "{refusal}");
    assert_eq!(FreeRoot::read(&file, NETWORK), Ok(root));
}

#[test]
fn no_changed_or_short_file_passes_or_panics() {
    let (_, file) = FreeRoot::issue(NETWORK).unwrap();
    for length in 0..file.len() {
        assert!(FreeRoot::read(&file[..length], NETWORK).is_err(), "{length} bytes");
        assert!(Header::read(&file[..length]).is_err(), "{length} bytes");
    }
    for at in 0..file.len() {
        for change in [1, 0x80, 0xff] {
            let mut bytes = file.clone();
            bytes[at] ^= change;
            assert!(FreeRoot::read(&bytes, NETWORK).is_err(), "byte {at}");
            // the file can name another root
            let _ = Header::read(&bytes);
        }
    }
}
