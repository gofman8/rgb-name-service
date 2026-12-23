//! Both roots as RGB contracts, and files that no honest program writes.
use bitcoin::ScriptBuf;
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::address::TreeLeaf;
use rgb_names::label::LabelError;
use rgb_names::numbers::Numbers;
use rgb_names::root::layout::{self, LabelPage};
use rgb_names::root::{
    ChainNet, FreeRoot, Header, NETWORKS, PaidRoot, Parameters, RootError, TokenTemplate, free_root_file,
};
use rgb_names::spec::free_root_id;
use rgb_names_check::{equal, holds};
use rgbstd::containers::{Contract, FileContent, ValidContract};
use rgbstd::validation::{SchemaDefinition, SchemaRules, ValidationConfig, ValidationError, Validity};
use rgbstd::{Operation, RevealedData};
use strict_encoding::StrictSerialize;

const NETWORK: ChainNet = ChainNet::BitcoinRegtest;
/// The x-only key of the generator times 2.
const KEY: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

type Change<T> = fn(&mut T);

fn parameters() -> Parameters {
    let mut parameters = Parameters::new(NETWORK, 1_798_000_000, FromHex::from_hex(KEY).unwrap(), Numbers::regtest());
    parameters.tree = vec![TreeLeaf { depth: 0, version: 0xc0, script: ScriptBuf::from_bytes(vec![0x51]) }];
    parameters.reserved = vec!["admin".into(), "www".into()];
    parameters
}

fn read(file: &[u8]) -> Result<PaidRoot, RootError> {
    let header = Header::read(file)?;
    PaidRoot::read(file, &header.contract_id, header.network)
}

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
fn the_paid_root_is_a_genesis_only() {
    let (root, file) = PaidRoot::issue(&parameters(), NETWORK).unwrap();
    let contract = Contract::load(&file[..]).unwrap();
    let id = root.contract_id().to_lower_hex_string();
    let valid = validate(contract.clone(), &layout::PAID_RULES).map(|valid| {
        let status = valid.validation_status();
        (valid.genesis.contract_id().to_byte_array(), status.validity(), status.warnings.len())
    });
    equal("REQ-01", "accepted", valid.ok(), Some((root.contract_id(), Validity::Valid, 0)), format!("contract {id}"));

    let schema = &layout::PAID;
    assert_eq!(contract.genesis.schema_id, schema.schema_id());
    let (assigned, owned, transitions, bundles) = beyond_genesis(&contract, schema);
    let fact = format!("schema {}", schema.schema_id().to_byte_array().as_hex());
    equal("REQ-01", "no-owned-state", (assigned, owned), (0, 0), format!("{assigned} assignments, {fact}"));
    equal("REQ-01", "no-transition", (transitions, bundles), (0, 0), format!("{transitions} transitions, {fact}"));

    let mut broken = contract;
    broken.genesis.globals.remove(&layout::NUMBERS).unwrap();
    assert!(validate(broken, &layout::PAID_RULES).is_err());
}

#[test]
fn the_free_root_is_a_genesis_only() {
    let mut accepted = Vec::new();
    for (network, name) in NETWORKS {
        let (root, file) = FreeRoot::issue(network).unwrap();
        let contract = Contract::load(&file[..]).unwrap();
        assert_eq!(beyond_genesis(&contract, &layout::FREE), (0, 0, 0, 0));
        assert_eq!((contract.genesis.globals.len(), contract.genesis.timestamp), (1, 1_798_000_000));
        let valid = validate(contract, &layout::FREE_RULES).unwrap();
        let id = valid.genesis.contract_id().to_byte_array();
        let good = valid.validation_status().validity() == Validity::Valid && Some(id) == free_root_id(network);
        accepted.push((good && id == root.contract_id(), format!("{name} {}", id.as_hex())));
    }
    let ids: Vec<_> = accepted.iter().map(|(_, id)| id.as_str()).collect();
    holds("REQ-68", "free-root-accepted", accepted.iter().all(|(good, _)| *good), ids.join(", "));
}

#[test]
fn a_free_root_is_the_one_of_its_network() {
    let (_, regtest) = FreeRoot::issue(NETWORK).unwrap();
    let (_, signet) = FreeRoot::issue(ChainNet::BitcoinSignet).unwrap();
    let (_, paid) = PaidRoot::issue(&parameters(), NETWORK).unwrap();
    let later = changed(&regtest, |c| c.genesis.timestamp += 1);
    let other_rules = free_root_file(&[7; 32], NETWORK).unwrap();
    for file in [signet, paid, later, other_rules] {
        assert!(matches!(FreeRoot::read(&file, NETWORK), Err(RootError::ContractId { .. })));
    }
    assert!(matches!(read(&regtest), Err(RootError::Schema)));
    assert!(matches!(FreeRoot::issue(ChainNet::LiquidMainnet), Err(RootError::UnknownNetwork(_))));
}

#[test]
fn a_paid_root_reads_back_what_it_was_issued_with() {
    let parameters = parameters();
    let (root, file) = PaidRoot::issue(&parameters, NETWORK).unwrap();
    for root in [root, read(&file).unwrap()] {
        assert_eq!((root.network(), root.timestamp()), (NETWORK, parameters.timestamp));
        assert_eq!((root.key().key().serialize(), root.key().tree()), (parameters.key, &parameters.tree[..]));
        assert_eq!((root.numbers(), root.reserved()), (&parameters.numbers, &parameters.reserved[..]));
        assert_eq!(root.token(), &parameters.token);
        assert!(root.check_label("alice").is_ok() && root.check_label("admin").is_err());
    }
}

#[test]
fn a_root_sells_the_labels_of_its_range_that_are_not_reserved() {
    let root = |(min_label, max_label), reserved: [&str; 2]| {
        let mut parameters = parameters();
        parameters.numbers = Numbers { min_label, max_label, ..parameters.numbers };
        parameters.reserved = reserved.map(str::to_owned).to_vec();
        PaidRoot::issue(&parameters, NETWORK).unwrap().0
    };
    let (narrow, wide) = (root((3, 8), ["admin", "root"]), root((1, 63), ["bank", "www"]));
    for label in ["abc", "abcdefgh", "admins", "roo", "bank"] {
        assert_eq!(narrow.check_label(label), Ok(()), "{label}");
    }
    // the wide root sells each label that the narrow one refuses
    for (id, case, label, reason) in [
        ("REQ-06", "below-root-minimum-refused", "ab", LabelError::BelowMinimum),
        ("REQ-06", "above-root-maximum-refused", "abcdefghi", LabelError::AboveMaximum),
        ("REQ-07", "reserved-refused", "admin", LabelError::Reserved),
        ("REQ-07", "reserved-refused", "root", LabelError::Reserved),
    ] {
        let found = (narrow.check_label(label), wide.check_label(label));
        equal(id, case, found, (Err(reason), Ok(())), format!("{label} under two roots: {found:?}"));
    }
}

#[test]
fn a_long_reserved_list_takes_several_pages() {
    let mut parameters = parameters();
    parameters.reserved = (0..8_000).map(|i| format!("{i:08}")).collect();
    let (root, file) = PaidRoot::issue(&parameters, NETWORK).unwrap();
    assert_eq!(root.reserved(), parameters.reserved);
    let pages = |file: &[u8]| Contract::load(file).unwrap().genesis.globals[&layout::RESERVED].len();
    assert_eq!(pages(&file), 2);

    let swapped = changed(&file, |c| {
        let pages = c.genesis.globals.get_mut(&layout::RESERVED).unwrap();
        let first = pages[0].clone();
        pages[0] = pages[1].clone();
        pages[1] = first;
    });
    assert_eq!((pages(&swapped), read(&swapped).unwrap_err()), (2, RootError::Reserved));

    let twice = changed(&file, |c| {
        let page = LabelPage(amplify::confinement::Confined::with("00007999".parse().unwrap()));
        let page = RevealedData::new(page.to_strict_serialized::<65_535>().unwrap());
        c.genesis.globals.add_state(layout::RESERVED, page).unwrap();
    });
    assert_eq!((pages(&twice), read(&twice).unwrap_err()), (3, RootError::Reserved));

    parameters.reserved = vec!["no_label".into()];
    let refusal = PaidRoot::issue(&parameters, NETWORK).unwrap_err();
    assert_eq!(refusal, RootError::ReservedText("no_label".into()));
}

#[test]
fn a_number_above_its_field_is_refused() {
    let faults: [(Change<Numbers>, &str); 7] = [
        (|n| n.commit_max = 65_536, "above the 65,535 blocks of a relative lock"),
        (|n| n.max_ahead = 1 << 32, "maximum term ahead is too large"),
        (|n| (n.term_unit, n.max_ahead) = (1 << 32, 1 << 32), "term unit is too large"),
        (|n| n.premium_half = 1 << 32, "halving interval of the premium is too large"),
        (|n| n.premium_window = 1 << 32, "premium window is too large"),
        (|n| n.start_height = 1 << 32, "start height is too large"),
        (|n| n.prices.clear(), "no price"),
    ];
    for (fault, reason) in faults {
        let mut parameters = parameters();
        fault(&mut parameters.numbers);
        let refusal = PaidRoot::issue(&parameters, NETWORK).unwrap_err().to_string();
        assert!(refusal.contains(reason), "{refusal}");
    }
    let mut largest = parameters();
    largest.numbers.commit_max = 65_535;
    (largest.numbers.max_ahead, largest.numbers.premium_half) = (u32::MAX.into(), u32::MAX.into());
    (largest.numbers.premium_window, largest.numbers.start_height) = (u32::MAX.into(), u32::MAX.into());
    let (root, _) = PaidRoot::issue(&largest, NETWORK).unwrap();
    assert_eq!(root.numbers(), &largest.numbers);
}

#[test]
fn a_template_is_refused_by_the_name_of_its_field() {
    let faults: [(&str, Change<TokenTemplate>); 7] = [
        ("schema", |t| t.schema = [0; 32].into()),
        ("timestamp", |t| t.timestamp -= 1),
        ("issuer", |t| t.issuer = "ssi:Anonymous".parse().unwrap()),
        ("asset specification", |t| t.spec.ticker = "name".into()),
        ("terms", |t| t.terms.text = " ".parse().unwrap()),
        ("token data", |t| t.token.index = 1.into()),
        ("seal blinding", |t| t.blinding = 1),
    ];
    for (field, fault) in faults {
        let mut parameters = parameters();
        assert!(PaidRoot::issue(&parameters, NETWORK).is_ok());
        fault(&mut parameters.token);
        assert_eq!(PaidRoot::issue(&parameters, NETWORK).unwrap_err(), RootError::Template(field));
    }
}

#[test]
fn a_file_with_more_than_a_genesis_is_refused() {
    let (root, file) = PaidRoot::issue(&parameters(), NETWORK).unwrap();
    let (id, network) = (root.contract_id(), root.network());
    let longer = [&file[..], &[0]].concat();
    assert_eq!(PaidRoot::read(&longer, &id, network).unwrap_err(), RootError::BytesAfterContract(1));
    let transfer = changed(&file, |c| c.transfer = true);
    let refusal = PaidRoot::read(&transfer, &id, network).unwrap_err();
    assert!(matches!(refusal, RootError::Validation(_)), "{refusal}");
    assert!(PaidRoot::read(&file, &id, network).is_ok());
}

#[test]
fn no_changed_or_short_file_passes_or_panics() {
    let (root, file) = PaidRoot::issue(&parameters(), NETWORK).unwrap();
    for length in 0..file.len() {
        assert!(PaidRoot::read(&file[..length], &root.contract_id(), NETWORK).is_err(), "{length} bytes");
        assert!(read(&file[..length]).is_err(), "{length} bytes");
    }
    for at in 0..file.len() {
        for change in [1, 0x80, 0xff] {
            let mut bytes = file.clone();
            bytes[at] ^= change;
            assert!(PaidRoot::read(&bytes, &root.contract_id(), NETWORK).is_err(), "byte {at}");
            // the file can be another good root under its own contract ID
            let _ = read(&bytes);
        }
    }
}
