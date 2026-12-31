//! The commands `rgb-names resolve` and `rgb-names pay` with a signed DNS zone, a nameserver and a node of the test.
use std::fs;
use std::process::Command;

use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{BlockHash, OutPoint};
use rgb_names::audit_log::Rules;
use rgb_names::clock::now;
use rgb_names::spec::RULE_SET;
use rgb_names::text::Body;
use rgb_names_chain::{OutputState, Source};
use rgb_names_check::{equal, refused};
use rgb_names_resolver::ResolveError;
use rgb_names_testkit::free_name::marked_uri;
use rgb_names_testkit::server::{Answer, node, unknown_transaction};
use rgb_names_testkit::{
    FreeName, Owner, Registrar, SoldName, Takes, TestChain, TestNameserver, TestSource, TestZone, regtest_rules,
};
use rgb_names_verify::Proof;
use serde_json::{Value, json};

const HOUR: u64 = 60 * 60;
const MAX_PART: usize = 1_000;
const ALIAS: &str = "k1k9jf2xmkdvrs9fm6v77ha4t0qzf8k0zsjdmwpck45fqf4q6rx2msrk7teu";

/// The output of the program, and its error if it failed.
fn outputs(arguments: &[&str]) -> (String, Option<String>) {
    let output = Command::new(env!("CARGO_BIN_EXE_rgb-names")).args(arguments).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (text(output.stdout), (!output.status.success()).then(|| text(output.stderr)))
}

/// The output of the program, or its error.
fn run(arguments: &[&str]) -> Result<String, String> {
    let (output, error) = outputs(arguments);
    error.map_or(Ok(output), Err)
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
    let mut name = SoldName::new(Registrar::new(rules, 1_000), "alice", Owner::new(21), 1_050);
    let (uri, expires) = (marked_uri("a", None), now() + HOUR);
    let mut statement = name.statement(1, Body::Record { uri: uri.clone() });
    statement.expires = expires;
    let texts = vec![name.owner.sign(statement).encode()];
    let nameserver = TestNameserver::new(name.registrar.log_files(), MAX_PART);
    nameserver.set_proof(&Proof { texts, ..name.proof() });
    let free = FreeName::new(7);
    nameserver.set_proof(&free.proof(&[free.record(1, expires, &uri)]));
    let (zone, at) = (TestZone::new(now()), format!("{}@names.example", free.alias));
    ["alice@names.example", &at].iter().for_each(|name| zone.set(name, &uri));

    let folder = tempfile::tempdir().unwrap();
    let login = folder.path().join("login").to_str().unwrap().to_owned();
    fs::write(&login, "user:password").unwrap();
    let says = |output: &str| ["URI", "checked", "trust", "end of the name"].map(|name| field(output, name).to_owned());
    let mode = |output: &str| field(output, "mode").to_owned();
    let dns = "the signatures of the DNS";

    let light = resolve(&zone, "alice@names.example", &[]).unwrap();
    let expected = [
        &uri,
        &format!("{dns} from its root key down to this record"),
        "the owner of names.example, who can put any invoice here; nothing shows who holds the name",
        "not checked, only the full mode shows it",
    ];
    assert_eq!((says(&light), &*mode(&light)), (expected.map(str::to_owned), "light"));
    assert!(nameserver.requests().is_empty());

    let root = name.registrar.root().to_byte_array().map(|byte| format!("{byte:02x}")).concat();
    let file = folder.path().join("domains.json").to_str().unwrap().to_owned();
    let entry = json!({ "root": root, "nameservers": [nameserver.address] });
    fs::write(&file, json!({ "domains": { "names.example": entry } }).to_string()).unwrap();
    let full = |name: &SoldName, more: &[&str]| {
        let node = node_with(&name.registrar.chain);
        resolve(&zone, "alice@names.example", &[&["--core", &node, "--core-login", &login], more].concat())
    };
    let by_arguments = ["--root-id", &root, "--nameserver", &nameserver.address];
    let whole = format!(
        "{dns}, the log of the root, the token of the name and the record; the holder of the name signed \
         this invoice"
    );
    let young = "only your own node; and the registrar of the root, who can still take back the newest sale or renewal \
                 of the name";
    for more in [&["--full", &file][..], &by_arguments] {
        let height = name.registrar.chain.height();
        let end = format!("block 1050; the newest block is {height}");
        let output = full(&name, more).unwrap();
        assert_eq!((says(&output), &*mode(&output)), ([&uri, &whole, young, &end].map(str::to_owned), "full"));
    }
    // the DNS leads to the log
    let by_root = ["--root-id", &root];
    let error = full(&name, &by_root).unwrap_err();
    assert!(error.contains("the DNS does not say where the log of names.example is"), "{error}");
    zone.set_address("names.example", &nameserver.address);
    let output = full(&name, &by_root).unwrap();
    let found = (says(&output), field(&output, "mode"), field(&output, "proof from"));
    let expected = [&uri, &whole, young, &format!("block 1050; the newest block is {}", name.registrar.chain.height())];
    equal(
        "REQ-144",
        "address-from-the-dns",
        found,
        (expected.map(|text| text.to_owned()), "full", nameserver.address.as_str()),
        format!("proof from: {}", field(&output, "proof from")),
    );
    // behind a link of the registrar nobody can take the sale back
    name.registrar.link(Takes::Right);
    name.settle();
    *nameserver.files() = name.registrar.log_files();
    assert_eq!(field(&full(&name, &by_arguments).unwrap(), "trust"), "only your own node");

    let silent = "http://127.0.0.1:1";
    let logs = folder.path().join("logs");
    let more = ["--nameserver", silent, "--logs", logs.to_str().unwrap()];
    let output = full(&name, &[&by_arguments[..], &more].concat()).unwrap();
    assert!(logs.join(&root).join(format!("{root}.rgb")).is_file());
    assert!(field(&output, "nameserver without a good answer").starts_with(silent), "{output}");

    let output = resolve(&zone, &at, &["--nameserver", &nameserver.address]).unwrap();
    let by_key = format!("{dns}, the record; the key in the alias signed this invoice");
    assert_eq!(says(&output), [&uri, &by_key, "nobody else", "none"]);

    // the same checks without a DNS server
    zone.queries();
    let node = node_with(&name.registrar.chain);
    let alone = |name: &str, more: &[&str]| run(&[&["resolve", name, "--network", "regtest"], more].concat());
    let source = ["--core", &node, "--core-login", &login];
    let of_name = alone("alice@names.example", &[&by_arguments[..], &source].concat()).unwrap();
    let of_key = alone(&at, &["--nameserver", &nameserver.address]).unwrap();
    for (output, checked) in [(&of_name, &whole), (&of_key, &by_key)] {
        let expected = [&*uri, checked.strip_prefix(&format!("{dns}, ")).unwrap()];
        assert_eq!([field(output, "URI"), field(output, "checked")], expected);
        let found = [field(output, "mode"), field(output, "DNSSEC proof")];
        assert_eq!(found, ["full without the DNS", "none, nobody asked the DNS"]);
    }
    let error = alone("alice@names.example", &[]).unwrap_err();
    assert!(error.contains("--root-id or --full") && error.contains("--server"), "{error}");
    for (name, more) in [("alice@names.example", &[&by_root[..], &source].concat()[..]), (&at, &[])] {
        let error = alone(name, more).unwrap_err();
        assert!(error.contains("nobody says where the log of names.example is"), "{error}");
    }
    for more in [&["--show-proof"][..], &["--anchor", &zone.anchor]] {
        let error = alone("alice@names.example", &[&by_arguments[..], more].concat()).unwrap_err();
        assert!(error.contains("--server <IP:PORT>"), "{error}");
    }
    assert_eq!(zone.queries(), Vec::<String>::new());

    // another root, no source, and a source without the full mode
    let error = full(&name, &["--root-id", &"ab".repeat(32), "--nameserver", &nameserver.address]).unwrap_err();
    assert!(error.contains("the domain names.example serves another root than abab"), "{error}");
    let error = resolve(&zone, "alice@names.example", &by_arguments).unwrap_err();
    assert_eq!(error, "error: a readable name needs a source of Bitcoin data\n");
    assert!(full(&name, &[]).unwrap_err().contains("required"));
}

/// The holder of a sold name publishes a payment instruction, as a nameserver gives it.
fn nameserver_of(name: &SoldName, uri: &str) -> TestNameserver {
    let mut statement = name.statement(1, Body::Record { uri: uri.into() });
    statement.expires = now() + HOUR;
    let nameserver = TestNameserver::new(name.registrar.log_files(), MAX_PART);
    nameserver.set_proof(&Proof { texts: vec![name.owner.sign(statement).encode()], ..name.proof() });
    nameserver
}

#[test]
fn the_full_mode_against_a_false_zone_a_false_root_and_an_old_log() {
    let sold = |registrar, owner| SoldName::new(registrar, "alice", Owner::new(owner), 1_050);
    let rules = |depth| Rules { rule_set: RULE_SET, ..regtest_rules(depth) };
    let mut name = sold(Registrar::new(rules(2), 1_000), 21);
    let [first, wrong, next] = ["first", "wrong", "next"].map(|text| marked_uri(text, None));
    let (zone, old) = (TestZone::new(now()), nameserver_of(&name, &first));
    let set = |uri: &str| {
        ["names.example", "other.example"].iter().for_each(|domain| {
            zone.set(&format!("alice@{domain}"), uri);
        })
    };
    set(&first);
    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
    fs::write(path("login"), "user:password").unwrap();
    let root = name.registrar.root().to_byte_array().to_lower_hex_string();
    let ask = |chain: &TestChain, at: &str, more: &[&str]| {
        let (node, login) = (node_with(chain), path("login"));
        resolve(&zone, at, &[&["--core", &node, "--core-login", &login], more].concat())
    };
    let by_root = |chain: &TestChain, root: &str, from: &TestNameserver| {
        ask(chain, "alice@names.example", &["--root-id", root, "--nameserver", &from.address])
    };
    let answer = |output: &str| ["URI", "holder", "root"].map(|name| field(output, name).to_owned());
    let holder = |name: &SoldName| format!("utxo:{}", name.token.coin);

    let output = by_root(&name.registrar.chain, &root, &old).unwrap();
    let expected = [first.clone(), holder(&name), root.clone()];
    equal("REQ-126", "full-check-ok", answer(&output), expected.clone(), field(&output, "holder"));
    set(&wrong);
    let detected = by_root(&name.registrar.chain, &root, &old);
    refused("REQ-126", "wrong-dns-record-detected", detected, &format!("gives {first}; pay to neither"));
    set(&first);

    // the file names the root of one domain, and nothing says which root the other one serves
    let entry = json!({ "root": root, "nameservers": [old.address] });
    fs::write(path("domains.json"), json!({ "domains": { "names.example": entry } }).to_string()).unwrap();
    let by_file = |at| ask(&name.registrar.chain, at, &["--full", &path("domains.json")]);
    let output = by_file("alice@names.example").unwrap();
    let error = by_file("alice@other.example").unwrap_err();
    assert!(error.contains("other.example"), "{error}");
    let fact = format!("root {}, and for another domain: {}", field(&output, "root"), error.trim_end());
    equal("REQ-126", "root-from-local-file", answer(&output), expected.clone(), fact);

    // the domain serves the root of another registrar, who sold the name too
    let other = sold(Registrar::new(rules(3), 1_000), 31);
    let served = nameserver_of(&other, &first);
    let other_root = other.registrar.root().to_byte_array().to_lower_hex_string();
    let output = by_root(&other.registrar.chain, &other_root, &served).unwrap();
    assert_eq!(answer(&output), [first.clone(), holder(&other), other_root]);
    let refusal = by_root(&other.registrar.chain, &root, &served);
    let reason = format!("the domain names.example serves another root than {root}, which the user names");
    refused("REQ-126", "other-root-of-domain-refused", refusal, &reason);

    // the holder sells the name on, and one nameserver does not say so
    name.move_to(Owner::new(22));
    name.settle();
    let new = nameserver_of(&name, &next);
    let of_old = by_root(&name.registrar.chain, &root, &old).unwrap_err();
    set(&next);
    let output = by_root(&name.registrar.chain, &root, &new).unwrap();
    let fact = format!("the old log gives: {}; the new one {}", of_old.trim_end(), field(&output, "holder"));
    let found = (of_old.contains("not proven"), answer(&output));
    equal("REQ-126", "old-log-of-a-nameserver-names-no-other-holder", found, (true, [next, holder(&name), root]), fact);
}

#[test]
fn a_payer_takes_the_root_and_the_source_from_the_wallet() {
    let rules = Rules { rule_set: RULE_SET, ..regtest_rules(2) };
    let name = SoldName::new(Registrar::new(rules, 1_000), "alice", Owner::new(21), 1_050);
    let (uri, expires) = (marked_uri("a", None), now() + HOUR);
    let mut statement = name.statement(1, Body::Record { uri: uri.clone() });
    statement.expires = expires;
    let texts = vec![name.owner.sign(statement).encode()];
    let nameserver = TestNameserver::new(name.registrar.log_files(), MAX_PART);
    nameserver.set_proof(&Proof { texts, ..name.proof() });
    let (zone, free) = (TestZone::new(now()), FreeName::new(7));
    nameserver.set_proof(&free.proof(&[free.record(1, expires, &uri)]));
    let free = format!("{}@names.example", free.alias);
    ["alice@names.example", "bob@names.example", &free].iter().for_each(|name| zone.set(name, &uri));

    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
    let (login, wallet, node) = (path("login"), path("wallet"), node_with(&name.registrar.chain));
    fs::write(&login, "user:password").unwrap();
    let hex = |id: [u8; 32]| id.map(|byte| format!("{byte:02x}")).concat();
    let (root, other) = (hex(name.registrar.root().to_byte_array()), hex([0xab; 32]));
    let servers = ["--electrum", "127.0.0.1:1", "--core", &node, "--core-login", &login];
    let settings = ["--network", "regtest", "--root-id", &root, "--nameserver", &nameserver.address];
    let create = |wallet: &str, more: &[&str]| {
        run(&[&["wallet", "create", "--wallet", wallet], &settings[..], &servers, more].concat())
    };
    create(&wallet, &["--domain", "Names.Example"]).unwrap();
    let pay = |name: &str, more: &[&str]| {
        let server = zone.address.to_string();
        let first = ["pay", name, "--server", &server, "--anchor", &zone.anchor, "--wallet", &wallet];
        let (output, error) = outputs(&[&first[..], &["--asset", "a", "--amount", "1"], more].concat());
        (output, error.unwrap(), nameserver.requests().len())
    };

    // the wallet knows no asset, so each payment ends behind the check
    let (output, _, requests) = pay("alice@names.example", &[]);
    assert!(field(&output, "mode").starts_with("full, with the root of the wallet"), "{output}");
    assert_eq!(field(&output, "root"), root);
    assert!(field(&output, "trust").starts_with("only your own node"), "{output}");
    assert!(output.contains("asset: a") && requests > 0);
    let kept = folder.path().join("wallet/logs-of-payments").join(&root).join(format!("{root}.rgb"));
    assert!(kept.is_file());
    // nobody bought this name from the registrar, and the DNS alone does not show it
    let (output, error, _) = pay("bob@names.example", &[]);
    assert!(output.starts_with("mode: full, ") && output.lines().count() == 1, "{output}");
    assert!(error.contains("is \"free\": nobody holds the name"), "{error}");
    for (name, more) in [("bob@names.example", &["--light"][..]), (&free, &[])] {
        let (output, _, requests) = pay(name, more);
        assert_eq!((field(&output, "mode"), requests), ("light", 0), "{name}");
        assert!(output.contains("asset: a"));
    }
    // an argument of the user counts more than the wallet
    let (output, error, _) = pay("alice@names.example", &["--root-id", &other, "--nameserver", &nameserver.address]);
    assert_eq!(output, "mode: full\n");
    assert!(error.contains("serves another root than abab"), "{error}");
    let error = pay("alice@names.example", &["--light", "--root-id", &root]).1;
    assert!(error.contains("cannot be used with"), "{error}");

    // without a DNS server the root of the wallet counts only for the domain that its user named
    zone.set("alice@names.example", &marked_uri("other", None));
    zone.set("alice@other.example", &uri);
    let (without, error) = (path("wallet-without-domain"), create(&path("wrong"), &["--domain", "a..b"]).unwrap_err());
    assert!(error.contains("the domain is not valid"), "{error}");
    create(&without, &[]).unwrap();
    assert!(pay("alice@names.example", &[]).1.contains("pay to neither"));
    zone.queries();
    nameserver.requests();
    let alone = |wallet: &str, name: &str, more: &[&str]| {
        let first = ["pay", name, "--wallet", wallet, "--asset", "a", "--amount", "1"];
        let (output, error) = outputs(&[&first, more].concat());
        (output, error.unwrap(), nameserver.requests().len())
    };
    let (output, _, requests) = alone(&wallet, "alice@names.example", &[]);
    assert!(field(&output, "mode").starts_with("full without the DNS, with the root of the wallet"), "{output}");
    assert!(output.contains("asset: a") && requests > 0);
    assert_eq!(field(&output, "URI"), uri);
    let answers = [(&wallet, "alice@other.example"), (&without, "alice@names.example")]
        .map(|(wallet, name)| alone(wallet, name, &[]));
    let is_refused = |(output, error, requests): &(String, String, usize)| {
        output.is_empty() && error.contains("another registrar can have sold the same name") && *requests == 0
    };
    let fact = format!("for a domain that the wallet does not know: {}", answers[0].1.trim_end());
    equal("REQ-140", "root-of-the-wallet-only-for-its-domain", answers.each_ref().map(is_refused), [true; 2], fact);
    // the user names the root of the other domain, and a free name needs only the nameservers of the wallet
    let by_root = ["--root-id", &root, "--nameserver", &nameserver.address];
    for (name, more) in [("alice@other.example", &by_root[..]), (&free, &[])] {
        let (output, ..) = alone(&wallet, name, more);
        assert_eq!([field(&output, "mode"), field(&output, "asset")], ["full without the DNS", "a"], "{name}");
    }
    let error = alone(&wallet, "alice@names.example", &["--light"]).1;
    assert!(error.contains("--server <IP:PORT>"), "{error}");
    assert_eq!(zone.queries(), Vec::<String>::new());
}
