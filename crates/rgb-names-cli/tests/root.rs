//! The program `rgb-names root`: what it prints, and what the issue command and the verifier refuse.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use amplify::Bytes32;
use amplify::confinement::Confined;
use bitcoin::ScriptBuf;
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::address::TreeLeaf;
use rgb_names::numbers::Numbers;
use rgb_names::root::layout::{self, LabelPage, RootNumbers, RuleSet};
use rgb_names::root::{ChainNet, FreeRoot, MAX_FILE, PaidRoot, Parameters, RootError, network_name};
use rgb_names::spec::RULE_SET;
use rgb_names_check::{equal, holds, refused};
use rgbstd::containers::{ConsignmentExt, Contract, FileContent};
use rgbstd::stl::TokenData;
use rgbstd::validation::ValidationConfig;
use rgbstd::{Genesis, GlobalStateType, Precision, RevealedData};
use serde_json::{Value, json};
use strict_encoding::{StrictDumb, StrictSerialize};
use tempfile::TempDir;

const NETWORK: ChainNet = ChainNet::BitcoinRegtest;
const TIMESTAMP: i64 = 1_798_000_000;
/// The x-only keys of the generator times 2 and times 3.
const KEY: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const LEAF_KEY: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

fn rgb_names(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rgb-names")).args(args).output().unwrap()
}

/// The standard output of the program, or its error.
fn answer(output: Output) -> Result<String, String> {
    let text = |bytes| String::from_utf8(bytes).unwrap();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

fn leaf(depth: u8) -> TreeLeaf {
    let script = format!("20{LEAF_KEY}ac");
    TreeLeaf { depth, version: 0xc0, script: ScriptBuf::from_hex(&script).unwrap() }
}

fn parameters() -> Parameters {
    let mut parameters = Parameters::new(NETWORK, TIMESTAMP, FromHex::from_hex(KEY).unwrap(), Numbers::regtest());
    parameters.tree = vec![leaf(1), leaf(1)];
    parameters.reserved = vec!["admin".into(), "www".into()];
    parameters
}

fn json_of(p: &Parameters) -> Value {
    let n = &p.numbers;
    json!({
        "network": network_name(p.network),
        "numbers": {
            "minLabel": n.min_label, "maxLabel": n.max_label, "prices": n.prices,
            "termUnit": n.term_unit, "grace": n.grace, "maxAhead": n.max_ahead,
            "commitMin": n.commit_min, "commitMax": n.commit_max,
            "premium": n.premium, "premiumHalf": n.premium_half, "premiumWindow": n.premium_window,
            "confirmations": n.confirmations, "startHeight": n.start_height,
        },
        "reserved": p.reserved,
        "tokenTemplate": p.token,
    })
}

/// Runs the issue command for a root on regtest and gives the contract file.
fn issue(folder: &TempDir, p: &Parameters) -> Result<Vec<u8>, String> {
    let path = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
    let (parameters, out) = (path("parameters.json"), path("root.rgb"));
    fs::write(&parameters, json_of(p).to_string()).unwrap();
    let _ = fs::remove_file(&out);
    let (key, timestamp) = (p.key.to_lower_hex_string(), p.timestamp.to_string());
    let leaves: Vec<_> = p.tree.iter().map(|l| format!("{}:{:02x}:{:x}", l.depth, l.version, l.script)).collect();
    let mut args = vec!["root", "issue", "--parameters", &parameters, "--network", "regtest", "--root-key", &key];
    args.extend(["--timestamp", &timestamp, "--out", &out]);
    args.extend(leaves.iter().flat_map(|l| ["--leaf", l]));
    let answer = answer(rgb_names(&args));
    assert_eq!(answer.is_ok(), Path::new(&out).exists(), "a refused root leaves no file");
    let file = answer.map(|text| (text, fs::read(&out).unwrap()));
    file.map(|(text, file)| {
        assert_eq!(text, format!("contract ID: {}\n", id_of(&file)));
        file
    })
}

/// Runs the verifier on a contract file.
fn show(folder: &TempDir, file: &[u8], args: &[&str]) -> Result<String, String> {
    let path = folder.path().join("shown.rgb");
    fs::write(&path, file).unwrap();
    answer(rgb_names(&[&["root", "show", path.to_str().unwrap()], args].concat()))
}

fn id_of(file: &[u8]) -> String {
    Contract::load(file).unwrap().contract_id().to_byte_array().to_lower_hex_string()
}

fn set(genesis: &mut Genesis, ty: GlobalStateType, value: &impl StrictSerialize) {
    let value = RevealedData::new(value.to_strict_serialized::<65_535>().unwrap());
    genesis.globals.get_mut(&ty).unwrap()[0] = value;
}

/// Changes the genesis without a check of the bounds. RGB validation accepts the result.
fn unchecked(file: &[u8], change: impl FnOnce(&mut Genesis)) -> Vec<u8> {
    let mut contract = Contract::load(file).unwrap();
    change(&mut contract.genesis);
    let mut out = Vec::new();
    contract.save(&mut out).unwrap();
    let config = ValidationConfig { chain_net: contract.genesis.chain_net, ..Default::default() };
    if let Err(e) = contract.validate_deterministic(&layout::PAID_RULES, &config) {
        panic!("RGB validation refuses the genesis: {e:?}");
    }
    out
}

/// The contract file with this content, from a file with another content.
fn unchecked_root(file: &[u8], p: &Parameters) -> Vec<u8> {
    let leaf = |l: &TreeLeaf| layout::TreeLeaf {
        depth: l.depth,
        version: l.version,
        script: Confined::try_from(l.script.to_bytes()).unwrap(),
    };
    let tree = Confined::try_from(p.tree.iter().map(leaf).collect::<Vec<_>>()).unwrap();
    let labels: Vec<_> = p.reserved.iter().map(|l| l.parse().unwrap()).collect();
    unchecked(file, |genesis| {
        genesis.chain_net = p.network;
        genesis.timestamp = p.timestamp;
        set(genesis, layout::ROOT_KEY, &layout::RootKey { key: Bytes32::from(p.key), tree });
        set(genesis, layout::NUMBERS, &RootNumbers::try_from(&p.numbers).unwrap());
        set(genesis, layout::RESERVED, &LabelPage(Confined::try_from(labels).unwrap()));
        set(genesis, layout::TOKEN_TEMPLATE, &p.token);
    })
}

type Change = fn(&mut Parameters);

struct Bound {
    case: &'static str,
    reason: &'static str,
    /// The change that brings the root to the bound; the root is still good.
    good: Change,
    /// Changes of the good root that break the bound.
    faults: &'static [Change],
}

const SAME: Change = |_| ();

const BOUNDS: &[Bound] = &[
    Bound {
        case: "price-329-refused",
        reason: "a price is below the dust limit of 330 satoshis",
        good: |p| p.numbers.prices = vec![4_000, 330],
        faults: &[|p| p.numbers.prices[1] = 329],
    },
    Bound {
        case: "grace-equal-unit-refused",
        reason: "the grace period is not shorter than the term unit",
        good: |p| p.numbers.grace = 19,
        faults: &[|p| p.numbers.grace = 20],
    },
    Bound {
        case: "maximum-below-unit-refused",
        reason: "the maximum term ahead is below one term unit",
        good: |p| p.numbers.max_ahead = 20,
        faults: &[|p| p.numbers.max_ahead = 19],
    },
    Bound {
        case: "minimum-age-0-refused",
        reason: "the minimum commit age is below one block",
        good: |p| p.numbers.commit_min = 1,
        faults: &[|p| p.numbers.commit_min = 0],
    },
    Bound {
        case: "equal-ages-refused",
        reason: "the maximum commit age is not above the minimum commit age",
        good: |p| p.numbers.commit_min = 9,
        faults: &[|p| p.numbers.commit_min = 10, |p| p.numbers.commit_min = 11],
    },
    Bound {
        case: "halving-0-refused",
        reason: "the halving interval of the premium is below one block",
        good: |p| p.numbers.premium_half = 1,
        faults: &[|p| p.numbers.premium_half = 0],
    },
    Bound {
        case: "depth-0-refused",
        reason: "the confirmation depth is not in the range 1 to 255",
        good: |p| p.numbers.confirmations = 1,
        faults: &[|p| p.numbers.confirmations = 0],
    },
    Bound {
        case: "depth-256-refused",
        reason: "the confirmation depth is not in the range 1 to 255",
        good: |p| (p.numbers.term_unit, p.numbers.max_ahead, p.numbers.confirmations) = (300, 300, 255),
        faults: &[|p| p.numbers.confirmations = 256, |p| p.numbers.confirmations = 258],
    },
    Bound {
        case: "depth-above-unit-refused",
        reason: "the confirmation depth is above the term unit",
        good: |p| p.numbers.confirmations = 20,
        faults: &[|p| p.numbers.confirmations = 21],
    },
    Bound {
        case: "bad-root-key-refused",
        reason: "the root key is not a valid BIP 340 key",
        good: SAME,
        // zero, a number above the field, and 5, which is the x of no point
        faults: &[|p| p.key = [0; 32], |p| p.key = [0xff; 32], |p| (p.key, p.key[31]) = ([0; 32], 5)],
    },
    Bound {
        case: "incomplete-tree-refused",
        reason: "the script tree is not complete",
        good: SAME,
        faults: &[|p| p.tree.truncate(1), |p| p.tree.push(leaf(1)), |p| p.tree[1].depth = 2, |p| p.tree[0].depth = 0],
    },
    Bound {
        case: "unsorted-reserved-refused",
        reason: "the reserved list is not sorted by bytes or has a repeat",
        good: SAME,
        faults: &[|p| p.reserved.reverse(), |p| p.reserved[1] = "admin".into()],
    },
    Bound {
        case: "wrong-network-refused",
        reason: "the root belongs to another network: ",
        good: SAME,
        faults: &[|p| p.network = ChainNet::BitcoinSignet, |p| p.network = ChainNet::BitcoinMainnet],
    },
    Bound {
        case: "label-range-refused",
        reason: "the label lengths are not a range inside 1 to 63",
        good: |p| (p.numbers.min_label, p.numbers.max_label, p.numbers.prices) = (3, 3, vec![500]),
        faults: &[
            |p| p.numbers.min_label = 0,
            |p| p.numbers.min_label = 4,
            |p| p.numbers.max_label = 64,
            |p| p.numbers.max_label = 255,
        ],
    },
    Bound {
        case: "too-many-prices-refused",
        reason: "the root has more prices than label lengths",
        good: |p| (p.numbers.min_label, p.numbers.max_label) = (3, 7),
        faults: &[|p| p.numbers.max_label = 6, |p| p.numbers.prices.push(1_000)],
    },
    Bound {
        case: "wrong-template-refused",
        reason: "the token template differs from the rule set in this field",
        good: SAME,
        faults: &[
            |p| p.token.schema = Bytes32::from([0xaa; 32]),
            |p| p.token.issuer = "ssi:other".parse().unwrap(),
            |p| p.token.spec.ticker = "NAMES".into(),
            |p| p.token.spec.ticker = "name".into(),
            |p| p.token.spec.name = "RGB Name".into(),
            |p| p.token.spec.details = Some("alice".into()),
            |p| p.token.spec.precision = Precision::Deci,
            |p| p.token.terms.text = "terms".parse().unwrap(),
            |p| p.token.terms.media = Some(StrictDumb::strict_dumb()),
            |p| p.token.token.index = 1.into(),
            |p| p.token.token.ticker = Some("NAME".into()),
            |p| p.token.token.name = Some("RGB name".into()),
            |p| p.token.token.details = Some("alice".into()),
            |p| p.token.token.preview = Some(StrictDumb::strict_dumb()),
            |p| p.token.token.media = Some(StrictDumb::strict_dumb()),
            |p| {
                p.token.token = TokenData {
                    attachments: Confined::try_from_iter([(0, StrictDumb::strict_dumb())]).unwrap(),
                    ..Default::default()
                }
            },
            |p| p.token.token.reserves = Some(StrictDumb::strict_dumb()),
            |p| p.token.blinding = 1,
        ],
    },
    Bound {
        case: "",
        reason: "a price is above 21,000,000 BTC",
        good: |p| p.numbers.prices[0] = 2_100_000_000_000_000,
        faults: &[|p| p.numbers.prices[0] += 1, |p| p.numbers.prices[4] = u64::MAX],
    },
    Bound {
        case: "",
        reason: "the premium is above 21,000,000 BTC",
        good: |p| p.numbers.premium = 2_100_000_000_000_000,
        faults: &[|p| p.numbers.premium += 1, |p| p.numbers.premium = u64::MAX],
    },
    Bound { case: "", reason: "the script tree", good: SAME, faults: &[|p| p.tree[0].depth = 129] },
    Bound {
        case: "",
        reason: "the script tree has a leaf with a wrong version",
        good: |p| p.tree[0].version = 0xc2,
        faults: &[|p| p.tree[0].version = 0xc1, |p| p.tree[0].version = 0x50],
    },
];

#[test]
fn the_issue_command_and_the_verifier_refuse_each_broken_bound() {
    let folder = TempDir::new().unwrap();
    let base = issue(&folder, &parameters()).unwrap();
    let on_regtest = ["--network", "regtest"];
    for bound in BOUNDS {
        let mut good = parameters();
        (bound.good)(&mut good);
        let mut wrong = Vec::new();
        match (issue(&folder, &good), unchecked_root(&base, &good)) {
            (Ok(issued), unchecked) if issued == unchecked => {
                wrong.extend(show(&folder, &unchecked, &on_regtest).err().map(|e| format!("good root: {e}")));
            }
            (Ok(_), _) => wrong.push("the issue command and the test write two contracts".into()),
            (Err(e), _) => wrong.push(format!("good root: {e}")),
        }
        let mut reason = String::new();
        for (number, fault) in bound.faults.iter().enumerate() {
            let mut broken = good.clone();
            fault(&mut broken);
            let file = unchecked_root(&base, &broken);
            assert_ne!(file, unchecked_root(&base, &good), "a fault that changes nothing");
            let verifier = show(&folder, &file, &on_regtest);
            for (who, result) in
                [("issue command", issue(&folder, &broken).map(drop)), ("verifier", verifier.map(drop))]
            {
                match result {
                    Err(e) if e.contains(bound.reason) => reason = e,
                    Err(e) => wrong.push(format!("{who}, fault {number}: {e}")),
                    Ok(()) => wrong.push(format!("{who} accepts fault {number}")),
                }
            }
        }
        let fact = format!("{} faults, issue command and verifier: {reason}", bound.faults.len());
        let fact = if wrong.is_empty() { fact } else { wrong.join("; ") };
        match bound.case {
            "" => assert!(wrong.is_empty(), "{fact}"),
            case => holds("REQ-05", case, wrong.is_empty(), fact),
        }
    }
}

#[test]
fn a_template_with_another_timestamp_than_the_root_is_refused() {
    let folder = TempDir::new().unwrap();
    let mut broken = parameters();
    let base = issue(&folder, &broken).unwrap();
    broken.token.timestamp += 1;
    let refusal = PaidRoot::issue(&broken, NETWORK).unwrap_err();
    assert_eq!(refusal, RootError::Template("timestamp"));
    let refusal = show(&folder, &unchecked_root(&base, &broken), &[]).unwrap_err();
    assert!(refusal.contains("in this field: timestamp"), "{refusal}");
    let mut json = json_of(&broken);
    json["tokenTemplate"]["timestamp"] = 1.into();
    assert!(serde_json::from_value::<layout::TokenTemplate>(json["tokenTemplate"].clone()).is_err());
}

#[test]
fn the_program_prints_every_field_from_the_file() {
    let folder = TempDir::new().unwrap();
    let mut p = parameters();
    p.timestamp = 1_799_123_456;
    p.token = layout::TokenTemplate::of_rule_set(p.timestamp);
    p.tree = vec![leaf(1), leaf(2), leaf(2)];
    p.tree[1].script = ScriptBuf::from_hex("51").unwrap();
    p.tree[2].version = 0xc2;
    p.reserved = vec!["-0-".into(), "bank".into(), "wallet".into()];
    p.numbers = Numbers {
        min_label: 3,
        max_label: 20,
        prices: vec![5_001, 4_002, 3_003],
        term_unit: 2_016,
        grace: 144,
        max_ahead: 4_033,
        commit_min: 7,
        commit_max: 99,
        premium: 12_345,
        premium_half: 36,
        premium_window: 720,
        confirmations: 5,
        start_height: 1_234,
    };
    let file = issue(&folder, &p).unwrap();
    let schema = "ffaae3ca67f719313ce3495be49a179b6685c04f1e5829379828ce7fe994ced1";
    let token = r#"{"index":0,"ticker":null,"name":null,"details":null,"preview":null,"media":null,"attachments":{},"reserves":null}"#;
    let mut expected = [
        "root: paid".into(),
        format!("contract ID: {}", id_of(&file)),
        "network: regtest".into(),
        "timestamp: 1799123456 (2027-01-05 04:30:56 UTC)".into(),
        "issuer: ssi:anonymous".into(),
        format!("rule-set hash: {}", RULE_SET.as_hex()),
        format!("root key: {KEY}"),
        "leaves of the script tree: 3".into(),
        format!("leaf: depth 1, version c0, script 20{LEAF_KEY}ac"),
        "leaf: depth 2, version c0, script 51".into(),
        format!("leaf: depth 2, version c2, script 20{LEAF_KEY}ac"),
        "label length: 3 to 20 bytes".into(),
        "price of a term unit, length 3: 5001 sat".into(),
        "price of a term unit, length 4: 4002 sat".into(),
        "price of a term unit, length 5: 3003 sat".into(),
        "price of a term unit, length 6 to 20: 3003 sat".into(),
        "term unit: 2016 blocks".into(),
        "grace period: 144 blocks".into(),
        "maximum term ahead: 4033 blocks".into(),
        "minimum commit age: 7 blocks".into(),
        "maximum commit age: 99 blocks".into(),
        "premium: 12345 sat".into(),
        "halving interval of the premium: 36 blocks".into(),
        "premium window: 720 blocks".into(),
        "confirmation depth: 5 blocks".into(),
        "start height: 1234".into(),
        format!("token template, schema: {schema}"),
        "token template, timestamp: 1799123456 (2027-01-05 04:30:56 UTC)".into(),
        "token template, issuer: ssi:anonymous".into(),
        "token template, ticker: NAME".into(),
        "token template, name: RGB name".into(),
        "token template, details: none".into(),
        "token template, precision: 0".into(),
        r#"token template, terms: {"text":"","media":null}"#.into(),
        format!("token template, token data: {token}"),
        "token template, seal blinding: 0".into(),
        "reserved labels: 3".into(),
        "reserved label: -0-".into(),
        "reserved label: bank".into(),
        "reserved label: wallet".into(),
    ];
    let lines = |file: &[u8]| show(&folder, file, &[]).unwrap().lines().map(str::to_owned).collect::<Vec<_>>();
    let printed = lines(&file);
    let fact = format!("{} lines for the root {}", printed.len(), id_of(&file));
    equal("REQ-02", "fields-printed", printed, expected.to_vec(), fact);
    p.network = ChainNet::BitcoinSignet;
    let signet = unchecked_root(&file, &p);
    (expected[1], expected[2]) = (format!("contract ID: {}", id_of(&signet)), "network: signet".into());
    let printed = lines(&signet);
    let fact = format!("{} lines for the root {}, {}", printed.len(), id_of(&signet), printed[2]);
    equal("REQ-02", "fields-printed", printed, expected.to_vec(), fact);

    let other = show(&folder, &unchecked(&file, |genesis| genesis.issuer = "ssi:other".into()), &[]).unwrap();
    assert!(other.contains("\nissuer: ssi:other\n"), "{other}");
}

#[test]
fn a_changed_genesis_is_another_contract() {
    let folder = TempDir::new().unwrap();
    let file = issue(&folder, &parameters()).unwrap();
    let mut cheaper = parameters();
    cheaper.numbers.prices[4] -= 1;
    let changed = unchecked_root(&file, &cheaper);
    let (id, changed_id) = (id_of(&file), id_of(&changed));
    assert!(show(&folder, &file, &["--root-id", &id]).is_ok());
    assert!(show(&folder, &changed, &["--root-id", &changed_id]).is_ok());
    let result = show(&folder, &changed, &["--root-id", &id]);
    let reason = format!("the contract ID of the genesis is {changed_id}, not the expected {id}");
    refused("REQ-03", "changed-genesis-refused", result, &reason);
}

#[test]
fn a_root_of_another_rule_set_is_refused() {
    let folder = TempDir::new().unwrap();
    let file = issue(&folder, &parameters()).unwrap();
    let with_rules =
        |hash: [u8; 32]| unchecked(&file, |g| set(g, layout::RULE_SET, &RuleSet::from(Bytes32::from(hash))));
    assert_eq!(with_rules(RULE_SET), file);
    assert!(show(&folder, &file, &[]).is_ok());
    let mut other = RULE_SET;
    other[31] ^= 1;
    let result = show(&folder, &with_rules(other), &[]);
    let reason = format!("names the rule set {}, and this software implements {}", other.as_hex(), RULE_SET.as_hex());
    refused("REQ-04", "other-rule-set-refused", result, &reason);
}

#[test]
fn the_parameter_files_have_the_numbers_of_the_test_networks() {
    let folder = TempDir::new().unwrap();
    let spec = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let run = |network: &str, out: &str, more: &[&str]| {
        let (parameters, out) = (spec.join(format!("{network}.json")), folder.path().join(out));
        let mut args = vec!["root", "issue", "--parameters", parameters.to_str().unwrap(), "--network", network];
        args.extend(["--root-key", KEY, "--timestamp", "1798000000", "--out", out.to_str().unwrap()]);
        args.extend(more);
        let answer = answer(rgb_names(&args))?;
        let id = FromHex::from_hex(answer.trim().trim_start_matches("contract ID: ")).unwrap();
        let network = rgb_names::root::network(network).unwrap();
        Ok::<_, String>(PaidRoot::read(&fs::read(&out).unwrap(), &id, network).unwrap())
    };
    let regtest = run("regtest", "a", &[]).unwrap();
    assert_eq!(regtest.numbers(), &Numbers::regtest());
    let signet = run("signet", "b", &["--start-height", "200000"]).unwrap();
    assert_eq!(signet.numbers(), &Numbers::signet(200_000));
    assert_eq!(regtest.reserved(), signet.reserved());
    assert!(regtest.check_label("admin").is_err() && regtest.check_label("alice").is_ok());

    assert!(run("signet", "c", &[]).unwrap_err().contains("add --start-height"));
    assert!(run("regtest", "d", &["--start-height", "150"]).unwrap_err().contains("leave out --start-height"));
    assert!(run("regtest", "a", &[]).unwrap_err().contains("File exists"), "a contract file is never replaced");
}

#[test]
fn the_program_shows_the_free_root() {
    let folder = TempDir::new().unwrap();
    let (root, file) = FreeRoot::issue(NETWORK).unwrap();
    let id = root.contract_id().to_lower_hex_string();
    let rules = RULE_SET.as_hex();
    let time = "1798000000 (2026-12-23 04:26:40 UTC)";
    let expected =
        format!("root: free\ncontract ID: {id}\nnetwork: regtest\ntimestamp: {time}\nrule-set hash: {rules}\n");
    for args in [&[][..], &["--root-id", &id]] {
        assert_eq!(show(&folder, &file, args).unwrap(), expected);
    }
    let other = FreeRoot::issue(ChainNet::BitcoinSignet).unwrap().0.contract_id().to_lower_hex_string();
    let reason = format!("the contract ID of the genesis is {id}, not the expected {other}");
    refused("REQ-03", "changed-genesis-refused", show(&folder, &file, &["--root-id", &other]), &reason);
}

#[test]
fn a_file_above_the_limit_of_the_rgb_reader_is_refused() {
    let folder = TempDir::new().unwrap();
    let path = folder.path().join("padded.rgb");
    fs::write(&path, issue(&folder, &parameters()).unwrap()).unwrap();
    let owner = format!("{}:1", "4b".repeat(32));
    let refusals = || {
        let file = path.to_str().unwrap();
        let token = ["token", "id", "--root", file, "--label", "alice", "--owner", &owner];
        [&["root", "show", file][..], &token].map(|args| answer(rgb_names(args)).err())
    };
    assert_eq!(refusals(), [None, None]);
    let too_long = format!("the contract file has more than {MAX_FILE} bytes");
    for (length, reason) in [(MAX_FILE, "bytes after the contract"), (MAX_FILE + 1, &too_long)] {
        fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(length).unwrap();
        for refusal in refusals() {
            assert!(refusal.as_ref().is_some_and(|e| e.contains(reason)), "{length} bytes: {refusal:?}");
        }
    }
}
