//! The commands that make a log, with a node whose answers the check chooses.
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::constants::genesis_block;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Amount, BlockHash, Network, OutPoint, ScriptBuf, Txid};
use rgb_names::audit_log::Log;
use rgb_names::audit_log::{Limits, LogError, LogKeys, Rules, file};
use rgb_names::spec::RULE_SET;
use rgb_names_check::{equal, refused};
use rgb_names_testkit::server;
use rgb_names_testkit::{NETWORK, TestKeys, hash, public_key, recommended_rules, regtest_rules};
use serde_json::json;
use tempfile::TempDir;

const TIP: u64 = 200;
const OFFER_KEY: u8 = 7;
const PAID_AT: u32 = 1_790_000_000;

/// The standard output of the program, or its error.
fn answer(output: Output) -> Result<String, String> {
    let text = |bytes| String::from_utf8(bytes).unwrap();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

fn run(args: &[String]) -> Result<String, String> {
    answer(Command::new(env!("CARGO_BIN_EXE_rgb-names-registrar")).args(args).output().unwrap())
}

fn words(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_owned).collect()
}

fn keys() -> LogKeys {
    TestKeys::new([1, 2, 3], [4, 5, 6]).public()
}

/// The arguments with the public keys of `keys`.
fn key_words(network: &str) -> Vec<String> {
    let text = |bytes: [u8; 3]| bytes.map(|byte| public_key(byte).to_string()).join(" ");
    words(&format!("--network {network} --daily {} --offline {}", text([1, 2, 3]), text([4, 5, 6])))
}

fn spec(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec").join(name)
}

/// The rules field that the program makes from a file with numbers.
fn rules_of(numbers: &Path) -> Result<String, String> {
    let numbers = numbers.to_str().unwrap();
    let field = run(&words(&format!("rules --offer-key {} --numbers {numbers}", public_key(OFFER_KEY))))?;
    Ok(field.trim_end().to_owned())
}

/// An output of the payment: its script, its satoshis and its height.
type Paid = (ScriptBuf, u64, u64);

/// A payment with these outputs, and a folder for the files.
struct Payment {
    folder: TempDir,
    node: String,
    chain: &'static str,
}

fn txid() -> Txid {
    use bitcoin::hashes::Hash;
    Txid::from_byte_array(hash(1))
}

/// The block of the payment.
fn header(_height: u64) -> Header {
    Header { time: PAID_AT, ..genesis_block(Network::Regtest).header }
}

impl Payment {
    fn new(outputs: Vec<Paid>) -> Self {
        Self::on("regtest", outputs)
    }

    fn on(chain: &'static str, outputs: Vec<Paid>) -> Self {
        let tip = BlockHash::from_raw_hash(*txid().as_raw_hash());
        let node = server::node(move |method, params| match method {
            "getblockchaininfo" => Ok(json!({
                "chain": chain, "bestblockhash": tip, "blocks": TIP, "headers": TIP,
                "time": 1_800_000_000, "initialblockdownload": false,
            })),
            "gettxout" => {
                let output = outputs.get(params[1].as_u64().unwrap() as usize).filter(|_| params[0] == json!(txid()));
                Ok(output.map_or(json!(null), |(script, value, height)| {
                    json!({
                        "bestblock": tip, "confirmations": TIP + 1 - height,
                        "value": Amount::from_sat(*value).to_btc(), "scriptPubKey": { "hex": script.to_hex_string() },
                    })
                }))
            }
            "getblockhash" => Ok(json!(header(params[0].as_u64().unwrap()).block_hash())),
            "getblockheader" => Ok(json!(serialize_hex(&header(0)))),
            // a node without an index of transactions
            _ => Err(json!({ "code": -5, "message": "No such mempool transaction. Use -txindex" })),
        });
        let folder = TempDir::new().unwrap();
        let login = folder.path().join("login");
        fs::write(&login, "user:password\n").unwrap();
        fs::set_permissions(login, Permissions::from_mode(0o600)).unwrap();
        Payment { folder, node, chain }
    }

    /// A log address and a link address with these satoshis, both paid at one height, and a change output.
    fn of(log: u64, link: u64, height: u64) -> Self {
        let change = ScriptBuf::from(vec![0x51]);
        let (first, second) = ((keys().link_address(), link, height), (keys().log_address(), log, height));
        Self::new(vec![(change, 7, height), first, second])
    }

    fn path(&self, name: &str) -> String {
        self.folder.path().join(name).to_str().unwrap().to_owned()
    }

    /// Runs the command and gives its output and the file.
    fn log(&self, rules: &str, out: &str) -> Result<(String, Vec<u8>), String> {
        self.command(rules, out, &[])
    }

    fn command(&self, rules: &str, out: &str, more: &[&str]) -> Result<(String, Vec<u8>), String> {
        let out = self.path(out);
        let mut args = words(&format!("new-log --rules {rules} --payment {} --node {}", txid(), self.node));
        args.extend(words(&format!("--node-login {} --out {out}", self.path("login"))));
        args.extend(key_words("regtest"));
        args.extend(more.iter().map(|word| word.to_string()));
        let answer = run(&args);
        assert_eq!(answer.is_ok(), Path::new(&out).exists(), "{}: a refused log leaves no file", self.chain);
        answer.map(|text| (text, fs::read(out).unwrap()))
    }
}

/// The rules of the program with the numbers of the test kit.
fn own(rules: Rules) -> Rules {
    Rules { rule_set: RULE_SET, ..rules }
}

#[test]
fn a_log_has_the_rules_and_the_coins_of_its_payment() {
    for (case, numbers, rules) in [
        ("regtest-numbers-ok", "regtest.json", own(regtest_rules(2))),
        ("recommended-numbers-ok", "recommended.json", own(recommended_rules(1))),
    ] {
        let field = rules_of(&spec(numbers)).unwrap();
        assert_eq!(Vec::from_hex(&field).unwrap(), rules.write());
        let payment = Payment::of(100_000, 100_000, TIP + 1 - u64::from(rules.smallest_depth));
        let (text, bytes) = payment.log(&field, "log").unwrap();
        let log = file::load(&bytes, file::MAX_FILE).unwrap();
        assert!(log.bundles.is_empty());
        let fact = "the time of the block with both coins, and not the time of the computer";
        equal("REQ-63", "creation-time-of-the-block", log.genesis.timestamp, PAID_AT.into(), fact);
        let log = Log::new(NETWORK, &RULE_SET, &log.genesis).unwrap();
        let id = log.id().to_byte_array().to_lower_hex_string();
        assert!(log.is_first());
        let coins = [2, 1].map(|vout| OutPoint { txid: txid(), vout });
        assert_eq!((log.last(0).1, log.link_coin()), (Some(coins[0]), Some(coins[1])));
        assert_eq!(*log.address(), keys().log_address());
        let [first, second] = coins.map(|coin| format!("{coin} with 100000 sat"));
        assert_eq!(text, format!("contract ID: {id}\nlog coin: {first}\nlink coin: {second}\n"));
        equal("REQ-06", case, *log.rules(), rules, format!("the program made the root {id}"));

        // the same payment for a next log gives another log, with the ID of the log before it
        let next = payment.command(&field, "next", &["--after", &id]).unwrap().1;
        let next = file::load(&next, file::MAX_FILE).unwrap().genesis;
        let next = Log::new(NETWORK, &RULE_SET, &next).unwrap();
        assert_ne!(next.id(), log.id());
        let found = (next.follows(log.id()), next.is_first());
        equal("REQ-63", "next-log-names-the-log-before", found, (true, false), format!("a next log behind {id}"));
        let bad = payment.command(&field, "bad", &["--after", &id[1..]]);
        assert!(bad.unwrap_err().contains("--after is no contract ID"));

        // the same input again, and never over an old file
        assert_eq!(payment.log(&field, "again").unwrap(), (text, bytes.clone()));
        assert!(fs::write(payment.path("log"), b"old").is_ok());
        assert_eq!(fs::read(payment.path("again")).unwrap(), bytes);
        let mut args = words(&format!("new-log --rules {field} --payment {} --node {}", txid(), payment.node));
        args.extend(words(&format!("--node-login {} --out {}", payment.path("login"), payment.path("log"))));
        args.extend(key_words("regtest"));
        assert!(run(&args).unwrap_err().contains("File exists"));
        assert_eq!(fs::read(payment.path("log")).unwrap(), b"old");
    }
}

#[test]
fn the_program_refuses_each_broken_bound_before_it_asks_the_node() {
    let payment = Payment { node: "http://127.0.0.1:1".into(), ..Payment::new(vec![]) };
    let good = own(regtest_rules(2));
    let (term, grace) = (good.term, good.grace);
    let field = |rules: Rules| rules.write();
    let long = [field(good), vec![0]].concat();
    let mut bad_key = field(good);
    bad_key[59..].fill(0xff);
    let cases = [
        ("field-of-90-bytes-refused", field(good)[..90].to_vec(), "the rules field has 90 bytes and not 91"),
        ("field-of-92-bytes-refused", long, "the rules field has 92 bytes and not 91"),
        ("depth-0-refused", field(Rules { smallest_depth: 0, ..good }), "the smallest confirmation depth is 0"),
        ("label-length-0-refused", field(Rules { smallest_label: 0, ..good }), "the smallest length of a label is 0"),
        (
            "label-length-64-refused",
            field(Rules { largest_label: 64, ..good }),
            "the largest length of a label is 64, above 63",
        ),
        (
            "label-range-refused",
            field(Rules { smallest_label: 9, largest_label: 8, ..good }),
            "the smallest length of a label, 9, is above the largest one, 8",
        ),
        (
            "term-below-its-smallest-refused",
            field(Rules { term: Limits { first: 10, ..term }, ..good }),
            "the first maximum term, 10, is below the smallest one, 11",
        ),
        (
            "term-above-its-largest-refused",
            field(Rules { term: Limits { first: 111, ..term }, ..good }),
            "the first maximum term, 111, is above the largest one, 110",
        ),
        (
            "smallest-term-0-refused",
            field(Rules { term: Limits { smallest: 0, ..term }, ..good }),
            "the smallest maximum term is 0",
        ),
        (
            "largest-term-above-525600-refused",
            field(Rules { term: Limits { largest: 525_601, ..term }, ..good }),
            "the largest maximum term is 525601 blocks, above 525600",
        ),
        (
            "grace-below-its-smallest-refused",
            field(Rules { grace: Limits { first: 3, ..grace }, ..good }),
            "the first grace period, 3, is below the smallest one, 4",
        ),
        (
            "grace-above-its-largest-refused",
            field(Rules { grace: Limits { first: 27, ..grace }, ..good }),
            "the first grace period, 27, is above the largest one, 26",
        ),
        (
            "smallest-grace-0-refused",
            field(Rules { grace: Limits { smallest: 0, ..grace }, ..good }),
            "the smallest grace period is 0",
        ),
        (
            "largest-grace-above-52560-refused",
            field(Rules { grace: Limits { largest: 52_561, ..grace }, ..good }),
            "the largest grace period is 52561 blocks, above 52560",
        ),
        ("bad-offer-key-refused", bad_key, "the first offer key is no valid x-only key"),
    ];
    for (case, bytes, reason) in cases {
        refused("REQ-06", case, payment.log(&bytes.to_lower_hex_string(), "log"), reason);
    }
    let made_up = payment.log(&regtest_rules(2).write().to_lower_hex_string(), "log");
    assert!(made_up.unwrap_err().contains("names another rule set"));
    // the good field gets as far as the node
    let silent = payment.log(&field(good).to_lower_hex_string(), "log").unwrap_err();
    assert!(silent.contains("no connection") || silent.contains("connect"), "{silent}");
}

#[test]
fn a_node_of_another_network_makes_no_log() {
    let (link, log) = ((keys().link_address(), 5_000, 100), (keys().log_address(), 5_000, 100));
    let field = own(regtest_rules(2)).write().to_lower_hex_string();
    let made = Payment::on("signet", vec![link, log]).log(&field, "log");
    refused("REQ-06", "wrong-network-refused", made, "another network");
    let genesis = Payment::of(5_000, 5_000, 100).log(&field, "log").unwrap().1;
    let genesis = file::load(&genesis, file::MAX_FILE).unwrap().genesis;
    let signet = rgb_names::root::ChainNet::BitcoinSignet;
    let expected = LogError::Network { found: NETWORK, expected: signet };
    assert_eq!(Log::new(signet, &RULE_SET, &genesis).unwrap_err(), expected);
}

#[test]
fn a_payment_has_to_have_both_coins_in_a_block() {
    let field = own(regtest_rules(3)).write().to_lower_hex_string();
    let fails = |payment: Payment, reason: &str| {
        let refusal = payment.log(&field, "log").unwrap_err();
        assert!(refusal.contains(reason), "{refusal}");
    };
    let (log, link) = (keys().log_address(), keys().link_address());
    let coin = |script: &ScriptBuf, value, height| (script.clone(), value, height);
    fails(Payment::new(vec![]), "no unspent output at the log address");
    fails(Payment::new(vec![coin(&log, 900, 100)]), "no unspent output at the link address");
    fails(Payment::new(vec![coin(&link, 900, 100)]), "no unspent output at the log address");
    let twice = vec![coin(&log, 900, 100), coin(&link, 900, 100), coin(&log, 900, 100)];
    fails(Payment::new(twice), "more than one output at the log address");
    fails(Payment::of(901, 900, 100), "holds 0.00000900 BTC, less than the log coin with 0.00000901 BTC");
    fails(Payment::of(900, 900, TIP - 1), "the log coin has 2 confirmations, and the rules field asks for 3");
    assert!(Payment::of(900, 900, TIP - 2).log(&field, "log").is_ok());
    assert!(Payment::of(900, 901, TIP - 2).log(&field, "log").is_ok());
    let open = Payment::of(900, 900, 100);
    fs::set_permissions(open.path("login"), Permissions::from_mode(0o644)).unwrap();
    fails(open, "it needs the mode 0600");
}

#[test]
fn a_new_key_stands_in_a_file_that_only_its_owner_reads() {
    let folder = TempDir::new().unwrap();
    let file = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
    let key = |name: &str, more: &[&str]| {
        let mut words = vec!["key".to_owned(), file(name)];
        words.extend(more.iter().map(|word| word.to_string()));
        run(&words)
    };
    let public = key("one", &["--new"]).unwrap();
    assert_eq!(fs::metadata(file("one")).unwrap().permissions().mode() & 0o777, 0o600);
    let secret = <[u8; 32]>::from_hex(fs::read_to_string(file("one")).unwrap().trim_end()).unwrap();
    let pair = Keypair::from_seckey_slice(&Secp256k1::new(), &secret).unwrap();
    assert_eq!(public, format!("{}\n", pair.x_only_public_key().0));
    assert_eq!(key("one", &[]), Ok(public.clone()));
    // no key takes the place of another one
    assert!(key("one", &["--new"]).unwrap_err().contains("File exists"));
    assert_eq!(key("one", &[]), Ok(public.clone()));
    assert_ne!(key("two", &["--new"]), Ok(public));
    fs::set_permissions(file("two"), Permissions::from_mode(0o640)).unwrap();
    assert!(key("two", &[]).unwrap_err().contains("it needs the mode 0600"));
    assert!(key("three", &[]).is_err());
}

#[test]
fn the_addresses_belong_to_the_network_and_need_six_keys() {
    let print = |network: &str| run(&[vec!["addresses".to_owned()], key_words(network)].concat());
    for (network, prefix) in [("regtest", "bcrt1p"), ("signet", "tb1p"), ("mainnet", "bc1p")] {
        let text = print(network).unwrap();
        let lines: Vec<_> = text.lines().map(|line| line.split_once(": ").unwrap()).collect();
        assert!(matches!(lines[..], [("log address", a), ("link address", b)] if a != b), "{text}");
        for (address, script) in lines.iter().zip([keys().log_address(), keys().link_address()]) {
            let address: bitcoin::Address<_> = address.1.parse().unwrap();
            assert!(
                address.assume_checked_ref().script_pubkey() == script
                    && address.assume_checked_ref().to_string().starts_with(prefix)
            );
        }
    }
    let mut same = key_words("regtest");
    let first = same[3].clone();
    *same.last_mut().unwrap() = first;
    assert!(run(&[vec!["addresses".to_owned()], same].concat()).unwrap_err().contains("one key stands twice"));
    let mut two = key_words("regtest");
    two.pop();
    assert!(run(&[vec!["addresses".to_owned()], two].concat()).is_err());
}

#[test]
fn numbers_outside_of_a_bound_give_no_rules_field() {
    let folder = TempDir::new().unwrap();
    let path = folder.path().join("numbers.json");
    let good = fs::read_to_string(spec("regtest.json")).unwrap();
    for (from, to, reason) in [
        ("\"smallestDepth\": 2", "\"smallestDepth\": 0", "the smallest confirmation depth is 0"),
        ("\"smallestDepth\": 2", "\"smallestDepth\": 256", "expected u8"),
        ("\"smallestLabel\": 1", "\"smallestLabel\": 1, \"price\": 5", "unknown field `price`"),
        ("\"first\": 55", "\"first\": 111", "the first maximum term, 111, is above the largest one, 110"),
    ] {
        assert!(good.contains(from));
        fs::write(&path, good.replace(from, to)).unwrap();
        let refusal = rules_of(&path).unwrap_err();
        assert!(refusal.contains(reason), "{refusal}");
    }
}
