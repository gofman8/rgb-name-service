//! The commands `rgb-names resolve` and `rgb-names pay` with a signed DNS zone, a publisher and a node of the test.
use std::fs;
use std::process::Command;

use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{BlockHash, OutPoint};
use rgb_names::audit_log::Rules;
use rgb_names::clock::now;
use rgb_names::spec::RULE_SET;
use rgb_names::text::Body;
use rgb_names_chain::{OutputState, Source};
use rgb_names_check::equal;
use rgb_names_resolver::ResolveError;
use rgb_names_testkit::free_name::marked_uri;
use rgb_names_testkit::server::{Answer, node, unknown_transaction};
use rgb_names_testkit::{
    FreeName, Operator, Owner, SoldName, Takes, TestChain, TestPublisher, TestSource, TestZone, regtest_rules,
};
use rgb_names_verify::Proof;
use serde_json::{Value, json};

const HOUR: u64 = 60 * 60;
const MAX_PART: usize = 1_000;
const ALIAS: &str = "k1k9jf2xmkdvrs9fm6v77ha4t0qzf8k0zsjdmwpck45fqf4q6rx2msrk7teu";

/// The output of the program, or its error.
fn run(arguments: &[&str]) -> Result<String, String> {
    let output = Command::new(env!("CARGO_BIN_EXE_rgb-names")).args(arguments).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

fn resolve(zone: &TestZone, name: &str, more: &[&str]) -> Result<String, String> {
    let server = zone.address.to_string();
    let first = ["resolve", name, "--server", &server, "--anchor", &zone.anchor, "--network", "regtest"];
    run(&[&first, more].concat())
}

/// The program gets a wallet folder that does not exist.
fn pay(zone: &TestZone, name: &str, more: &[&str]) -> Result<String, String> {
    let server = zone.address.to_string();
    let first = ["pay", name, "--server", &server, "--wallet", "/nowhere/wallet", "--asset", "a", "--amount", "1"];
    run(&[&first, more].concat())
}

/// The value of a line.
fn field<'a>(output: &'a str, name: &str) -> &'a str {
    let line = output.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": "));
    line.unwrap_or_else(|| panic!("no {name} in {output}"))
}

/// The RPC interface of a node with this chain.
fn node_with(chain: &TestChain) -> String {
    let source = TestSource::new(chain);
    let tip = source.tip(0).unwrap();
    let headers: Vec<Header> = (0..=tip.height).map(|height| source.header(height, &tip).unwrap().unwrap()).collect();
    let hashes: Vec<BlockHash> = headers.iter().map(Header::block_hash).collect();
    node(move |method, parameters| {
        let answer = || -> Option<Value> {
            Some(match method {
                "getblockchaininfo" => json!({
                    "chain": "regtest", "blocks": tip.height, "headers": tip.height, "bestblockhash": tip.hash,
                    "time": tip.time, "initialblockdownload": false,
                }),
                "getblockhash" => json!(hashes.get(parameters[0].as_u64()? as usize)?),
                "getblockheader" => {
                    let hash: BlockHash = parameters[0].as_str()?.parse().ok()?;
                    json!(serialize_hex(&headers[hashes.iter().position(|found| *found == hash)?]))
                }
                "gettxout" => {
                    let coin = OutPoint::new(parameters[0].as_str()?.parse().ok()?, parameters[1].as_u64()? as u32);
                    if !source.is_unspent(&coin, parameters[2].as_bool()?, &tip).ok()? {
                        return Some(Value::Null);
                    }
                    // a coin that no transaction of the chain made has no height and no value
                    let mut found = json!({ "bestblock": tip.hash });
                    if let OutputState::Unspent(unspent) = source.output(&coin, &tip).ok()? {
                        found["confirmations"] = json!(tip.height + 1 - unspent.height);
                        found["value"] = json!(unspent.output.value.to_btc());
                        found["scriptPubKey"] = json!({ "hex": unspent.output.script_pubkey });
                    }
                    found
                }
                _ => return None,
            })
        };
        answer().map_or_else(unknown_transaction, Answer::Ok)
    })
}

#[test]
fn a_name_that_is_nearly_an_alias() {
    let (zone, uri) = (TestZone::new(now()), marked_uri("a", None));
    let long = |more: &str| format!("{ALIAS}{more}");
    let mut names = vec![ALIAS[..57].to_owned(), ALIAS[..59].into(), long("q"), long("qqq")];
    names.extend([57, 59, 60, 61, 63].map(|length| "a".repeat(length)));
    let (mut before, mut after) = (vec![], vec![]);
    for name in &names {
        let at = format!("{name}@names.example");
        zone.set(&at, &uri);
        let asks = format!("error: {}\n", ResolveError::AskFirst);
        assert_eq!([resolve(&zone, &at, &[]), pay(&zone, &at, &[])], [Err(asks.clone()), Err(asks)], "{name}");
        before.extend(zone.queries());
        // the same name with the confirmation of the user
        let output = resolve(&zone, &at, &["--confirmed"]).unwrap();
        assert_eq!(field(&output, "URI"), uri);
        let first = zone.queries().swap_remove(0);
        after.push(first.split_once('.').unwrap().0.to_owned());
        let next = pay(&zone, &at, &["--confirmed"]).unwrap_err();
        assert!(next.contains("/nowhere/wallet"), "the next step is the wallet: {next}");
    }
    // a wrong text with the length of an alias has no confirmation, and a shorter name needs none
    let wrong = format!("{}@names.example", ALIAS.replace("teu", "teq"));
    for result in [resolve(&zone, &wrong, &["--confirmed"]), pay(&zone, &wrong, &["--confirmed"])] {
        assert!(result.unwrap_err().contains("checksum"));
    }
    assert_eq!(zone.queries(), Vec::<String>::new());
    let short = format!("{}@names.example", "a".repeat(56));
    zone.set(&short, &uri);
    assert_eq!(field(&resolve(&zone, &short, &[]).unwrap(), "URI"), uri);

    let fact = format!(
        "{} queries for {} names of 57 to 63 characters without the confirmation, and with it a query for each",
        before.len(),
        names.len()
    );
    equal("REQ-127", "near-alias-asks-first", (before, after), (vec![], names), fact);
}

#[test]
fn the_output_says_what_was_checked_and_whom_it_trusts() {
    let rules = Rules { rule_set: RULE_SET, ..regtest_rules(2) };
    let mut name = SoldName::new(Operator::new(rules, 1_000), "alice", Owner::new(21), 1_050);
    let (uri, expires) = (marked_uri("a", None), now() + HOUR);
    let mut statement = name.statement(1, Body::Record { uri: uri.clone() });
    statement.expires = expires;
    let texts = vec![name.owner.sign(statement).encode()];
    let publisher = TestPublisher::new(name.operator.log_files(), MAX_PART);
    publisher.set_proof(&Proof { texts, ..name.proof() });
    let free = FreeName::new(7);
    publisher.set_proof(&free.proof(&[free.record(1, expires, &uri)]));
    let (zone, at) = (TestZone::new(now()), format!("{}@names.example", free.alias));
    ["alice@names.example", &at].iter().for_each(|name| zone.set(name, &uri));

    let folder = tempfile::tempdir().unwrap();
    let login = folder.path().join("login").to_str().unwrap().to_owned();
    fs::write(&login, "user:password").unwrap();
    let says = |output: &str| ["URI", "checked", "trust", "end of the name"].map(|name| field(output, name).to_owned());
    let dns = "the signatures of the DNS";

    let light = resolve(&zone, "alice@names.example", &[]).unwrap();
    let expected = [
        &uri,
        &format!("{dns} from its root key down to this record"),
        "the operator of names.example, who can put any invoice here; nothing shows who holds the name",
        "not checked, only the full mode shows it",
    ];
    assert_eq!(says(&light), expected);
    assert!(publisher.requests().is_empty());

    let root = name.operator.root().to_byte_array().map(|byte| format!("{byte:02x}")).concat();
    let file = folder.path().join("domains.json").to_str().unwrap().to_owned();
    let entry = json!({ "root": root, "publishers": [publisher.address] });
    fs::write(&file, json!({ "domains": { "names.example": entry } }).to_string()).unwrap();
    let full = |name: &SoldName, more: &[&str]| {
        let node = node_with(&name.operator.chain);
        resolve(&zone, "alice@names.example", &[&["--core", &node, "--core-login", &login], more].concat())
    };
    let by_arguments = ["--root-id", &root, "--publisher", &publisher.address];
    let whole = format!(
        "{dns}, the log of the root, the token of the name and the record; the holder of the name signed \
         this invoice"
    );
    let young = "only your own node; and the operator of the root, who can still take back the newest sale or renewal \
                 of the name";
    for more in [&["--full", &file][..], &by_arguments] {
        let height = name.operator.chain.height();
        let end = format!("block 1050; the newest block is {height}");
        assert_eq!(says(&full(&name, more).unwrap()), [&uri, &whole, young, &end]);
    }
    // behind a link of the operator nobody can take the sale back
    name.operator.link(Takes::Right);
    name.settle();
    *publisher.files() = name.operator.log_files();
    assert_eq!(field(&full(&name, &by_arguments).unwrap(), "trust"), "only your own node");

    let silent = "http://127.0.0.1:1";
    let logs = folder.path().join("logs");
    let more = ["--publisher", silent, "--logs", logs.to_str().unwrap()];
    let output = full(&name, &[&by_arguments[..], &more].concat()).unwrap();
    assert!(logs.join(&root).join(format!("{root}.rgb")).is_file());
    assert!(field(&output, "publisher without a good answer").starts_with(silent), "{output}");

    let output = resolve(&zone, &at, &["--publisher", &publisher.address]).unwrap();
    let by_key = format!("{dns} and the record; the key in the alias signed this invoice");
    assert_eq!(says(&output), [&uri, &by_key, "nobody else", "none"]);

    // another root, no source, and a source without the full mode
    let error = full(&name, &["--root-id", &"ab".repeat(32), "--publisher", &publisher.address]).unwrap_err();
    assert!(error.contains("the domain names.example serves another root than abab"), "{error}");
    let error = resolve(&zone, "alice@names.example", &by_arguments).unwrap_err();
    assert_eq!(error, "error: a readable name needs a source of Bitcoin data\n");
    assert!(full(&name, &[]).unwrap_err().contains("required"));
}
