//! The command `rgb-names root show`: what it prints of a file, and which files it refuses.
use std::fs;
use std::process::{Command, Output};

use bitcoin::hex::DisplayHex;
use rgb_names::audit_log::schema::FORMAT;
use rgb_names::audit_log::{Limits, Rules, file};
use rgb_names::root::{ChainNet, FreeRoot, MAX_FILE};
use rgb_names::spec::{FREE_RULE_SET, RULE_SET};
use rgb_names_check::{equal, refused as case};
use rgb_names_testkit::forge::put_state;
use rgb_names_testkit::{NETWORK, OwnLog, TestKeys, hash, public_key, recommended_rules};
use rgbstd::{ContractId, Genesis, Operation};
use tempfile::TempDir;

/// The standard output of the program, or its error.
fn answer(output: Output) -> Result<String, String> {
    let text = |bytes| String::from_utf8(bytes).unwrap();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

fn show(folder: &TempDir, file: &[u8], args: &[&str]) -> Result<String, String> {
    let path = folder.path().join("shown.rgb");
    fs::write(&path, file).unwrap();
    let words = [&["root", "show", path.to_str().unwrap()], args].concat();
    answer(Command::new(env!("CARGO_BIN_EXE_rgb-names")).args(words).output().unwrap())
}

fn refused(result: Result<String, String>, reason: &str) {
    let refusal = result.unwrap_err();
    assert!(refusal.contains(reason), "{refusal}");
}

fn rules() -> Rules {
    Rules {
        rule_set: RULE_SET,
        smallest_label: 3,
        largest_label: 20,
        term: Limits { first: 30, smallest: 20, largest: 40 },
        grace: Limits { first: 6, smallest: 5, largest: 7 },
        ..recommended_rules(9)
    }
}

fn genesis(rules: &Rules) -> Genesis {
    genesis_behind(None, rules)
}

fn genesis_behind(before: Option<ContractId>, rules: &Rules) -> Genesis {
    use bitcoin::hashes::Hash;
    let coin = |n: u64, vout| bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array(hash(n)), vout };
    OwnLog::new(rules, before, TestKeys::new([1, 2, 3], [4, 5, 6]), coin(1, 4), coin(2, 5), 1_700_000_000).genesis
}

fn log_file(genesis: &Genesis) -> Vec<u8> {
    file::save(&file::assemble(genesis, vec![]).unwrap()).unwrap()
}

fn id_of(genesis: &Genesis) -> String {
    genesis.contract_id().to_byte_array().to_lower_hex_string()
}

#[test]
fn the_program_prints_every_field_of_a_root_from_its_file() {
    let folder = TempDir::new().unwrap();
    let genesis = genesis(&rules());
    let address = TestKeys::new([1, 2, 3], [4, 5, 6]).public().log_address();
    let on_regtest = bitcoin::Address::from_script(&address, bitcoin::Network::Regtest).unwrap();
    let coin = |n: u64, vout: u32| {
        let mut bytes = hash(n);
        bytes.reverse();
        format!("{}:{vout}", bytes.as_hex())
    };
    let expected = [
        "root: names of a registrar".into(),
        format!("contract ID: {}", id_of(&genesis)),
        "network: regtest".into(),
        "created: 1700000000 (2023-11-14 22:13:20 UTC)".into(),
        "name: names".into(),
        "format: rgb-names/1".into(),
        format!("log address: {on_regtest}"),
        format!("script of the log address: {address:x}"),
        format!("first log coin: {}", coin(1, 4)),
        format!("link coin: {}", coin(2, 5)),
        format!("rule-set hash: {}", RULE_SET.as_hex()),
        "smallest confirmation depth: 9 blocks".into(),
        "label length: 3 to 20 bytes".into(),
        "maximum term: 30 blocks at first, 20 to 40 later".into(),
        "grace period: 6 blocks at first, 5 to 7 later".into(),
        format!("first offer key: {}", public_key(7)),
    ];
    let text = show(&folder, &log_file(&genesis), &[]).unwrap();
    let lines: Vec<_> = text.lines().map(str::to_owned).collect();
    equal("REQ-03", "fields-printed", lines, expected.to_vec(), expected[1..].join(", "));
}

#[test]
fn a_file_of_another_root_is_refused() {
    let folder = TempDir::new().unwrap();
    let mut genesis = genesis(&rules());
    let (file, id) = (log_file(&genesis), id_of(&genesis));
    assert!(show(&folder, &file, &["--root-id", &id, "--network", "regtest"]).is_ok());
    refused(show(&folder, &file, &["--network", "signet"]), "and not for BitcoinSignet");
    genesis.chain_net = ChainNet::BitcoinSignet;
    let other = id_of(&genesis);
    let reason = format!("the contract ID of the genesis is {other}, not the expected {id}");
    refused(show(&folder, &log_file(&genesis), &["--root-id", &id]), &reason);
    genesis.chain_net = NETWORK;
    put_state(&mut genesis.globals, FORMAT, 1, b"rgb-names/2");
    refused(show(&folder, &log_file(&genesis), &[]), "the format of the log is not rgb-names/1");
}

#[test]
fn a_next_log_is_no_root() {
    let folder = TempDir::new().unwrap();
    let first = genesis(&rules()).contract_id();
    let next = genesis_behind(Some(first), &rules());
    let shown = show(&folder, &log_file(&next), &["--root-id", &id_of(&next), "--network", "regtest"]);
    let reason = "so it follows another log and is no root";
    case("REQ-04", "next-log-not-shown-as-root", shown, reason);
}

#[test]
fn a_root_of_another_rule_set_is_refused() {
    let folder = TempDir::new().unwrap();
    let mut other = rules();
    other.rule_set[31] ^= 1;
    refused(show(&folder, &log_file(&genesis(&other)), &[]), "names another rule set");
}

#[test]
fn the_program_shows_the_free_root() {
    let folder = TempDir::new().unwrap();
    let (root, file) = FreeRoot::issue(NETWORK).unwrap();
    let id = root.contract_id().to_lower_hex_string();
    let rules = FREE_RULE_SET.as_hex();
    let time = "1798000000 (2026-12-23 04:26:40 UTC)";
    let expected =
        format!("root: free names\ncontract ID: {id}\nnetwork: regtest\ntimestamp: {time}\nrule-set hash: {rules}\n");
    for args in [&[][..], &["--root-id", &id]] {
        assert_eq!(show(&folder, &file, args).unwrap(), expected);
    }
    let other = FreeRoot::issue(ChainNet::BitcoinSignet).unwrap().0.contract_id().to_lower_hex_string();
    let reason = format!("the contract ID of the genesis is {id}, not the expected {other}");
    refused(show(&folder, &file, &["--root-id", &other]), &reason);
}

#[test]
fn a_file_with_more_bytes_is_refused() {
    let folder = TempDir::new().unwrap();
    let file = log_file(&genesis(&rules()));
    let long = usize::try_from(MAX_FILE).unwrap();
    for (length, reason) in [
        (file.len() + 1, "1 bytes follow the transfer".to_owned()),
        (long + 1, format!("the file has more than {MAX_FILE} bytes")),
    ] {
        let mut bytes = file.clone();
        bytes.resize(length, 0);
        refused(show(&folder, &bytes, &[]), &reason);
    }
    refused(show(&folder, b"no file", &[]), "the file");
}
