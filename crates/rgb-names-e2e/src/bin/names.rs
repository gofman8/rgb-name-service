//! The full mode of the program for readable names and for free names, on domains whose publishers can be wrong.
use std::env;
use std::net::TcpStream;

use rgb_names::label::LabelError;
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names::root::RootError;
use rgb_names::select::{NoAnswer, Refused};
use rgb_names::text::{SignatureError, Signed};
use rgb_names::{spec, uri};
use rgb_names_chain::{SourceError, Unknown};
use rgb_names_check::equal;
use rgb_names_e2e::program::field;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_dns::{invoice, invoice_uri};
use rgb_names_e2e::test_names::{NETWORK, Name, delegation_to, encoded, key_pair, record_by};
use rgb_names_e2e::test_publisher::{core_source, distance, hex};
use rgb_names_e2e::test_user::electrum;
use rgb_names_e2e::{
    DnsProxy, FreeName, HttpServer, Proxy, Reply, Stack, Tap, TestDns, TestNames, TestPublisher, TestUser,
};
use rgb_names_publisher::dns::MAX_TTL;
use rgb_names_verify::{NoRecord, Proof, Reason, TokenFault, check};
use serde_json::{Value, json};

const DAY: u64 = 24 * 3_600;
const FIRST: &str = "names.example";
const SECOND: &str = "other.example";

/// Both roots have this name, each with an own holder record.
const ALICE: &str = "alice";
const SPENT: &str = "spent";
/// The second root allows no label of this length.
const LONG: &str = "a-long-label";
const LONGEST: u8 = 10;

/// The first publisher takes so many free names, and so many texts of one signer for each day.
const ALIASES: u64 = 2;
const TEXTS: u64 = 4;

type Shown = Result<String, String>;

struct Scenario {
    stack: Stack,
    /// Two roots with different contract IDs.
    roots: [TestNames; 2],
    /// One publisher with one zone for each root.
    publishers: [TestPublisher; 2],
    /// Gives the proofs and the document that the scenario chooses.
    liar: HttpServer,
    user: TestUser,
    /// The end of every record.
    late: u64,
}

fn main() {
    let stack = Stack::from_env();
    let dns = TestDns::from_env();
    let second = Numbers { grace: Numbers::regtest().grace + 1, max_label: LONGEST, ..Numbers::regtest() };
    let mut roots = [TestNames::new(&stack, Numbers::regtest(), 0x41, 2), TestNames::new(&stack, second, 0x43, 1)];
    stack.mine_until(roots[0].open());
    let names = roots[0].register(&stack, &[ALICE, SPENT]);
    let other = roots[1].register(&stack, &[ALICE]);
    let node = stack.core_url().strip_prefix("http://").expect("the address of the node").to_owned();
    let new = |domain, root: &TestNames, more: Value| {
        TestPublisher::new((&stack, &dns), domain, &root.test, &root.file, core_source(&node), more)
    };
    let limits = json!({
        "writesPerMinute": 1_000, "readsPerMinute": 10_000, "textSeconds": 0, "aliases": ALIASES, "textsPerDay": TEXTS
    });
    let mut publishers = [new(FIRST, &roots[0], json!({ "limits": limits })), new(SECOND, &roots[1], json!({}))];
    // the limits for one day count from midnight, which must not come during the scenario
    let noon = now() / DAY * DAY + DAY / 2;
    publishers.iter().for_each(|publisher| publisher.move_clock(distance(noon)));
    publishers.iter_mut().for_each(TestPublisher::start);
    let recursive = DnsProxy::recursive(stack.port(), dns.server);
    let user = TestUser::new(recursive.address(), &dns.anchor);
    let liar = HttpServer::new(stack.port());
    let s = Scenario { stack, roots, publishers, liar, user, late: now() + 30 * DAY };

    let (alice, other) = (&names[0], &other[0]);
    let good = s.publish(0, alice, &s.uri(20));
    let foreign = s.publish(1, other, &s.uri(21));
    full_check(&s, &node, alice, &names[1], &good);
    let core = s.user.core(&node);
    wrong_record(&s, &core);
    local_file(&s, &core);
    other_root(&s, &core, &good, &foreign);
    let free = free_names(&s, &node);
    limits_of_free_names(&s, &core, &free);
    let Scenario { mut publishers, .. } = s;
    publishers.iter_mut().for_each(TestPublisher::stop);
}

impl Scenario {
    /// The URI of an invoice that ends after every record, with a proxy name of this length.
    fn uri(&self, proxy: usize) -> String {
        invoice_uri(self.late + DAY, proxy)
    }

    /// Uploads the first record of the name to the publisher of its root and waits for it. Gives the proof.
    fn publish(&self, publisher: usize, name: &Name, uri: &str) -> Proof {
        let proof = name.proof(&[&name.record(1, self.late, uri)]);
        let publisher = &self.publishers[publisher];
        assert_eq!(publisher.add_proof(&proof).0, 200);
        publisher.wait_uri(name.label, uri);
        proof
    }

    /// The entry of a domain in the local file: a root of the scenario and the address that gives the proofs.
    fn entry(&self, root: usize, publisher: &str) -> Value {
        let root = &self.roots[root];
        json!({ "paidRoot": self.user.root(&root.root, &root.file), "publisher": publisher })
    }

    /// The document of a publisher, which the liar gives with this proof.
    fn lie(&self, publisher: usize, name: &str, proof: &Proof) {
        const DOCUMENT: &str = "/.well-known/rgb-names.json";
        self.liar.answer(DOCUMENT, self.publishers[publisher].get(DOCUMENT).1.to_string());
        self.liar.answer(&format!("/v1/names/{name}"), proof.to_json().expect("the JSON form"));
    }

    fn id(&self, root: usize) -> String {
        hex(&self.roots[root].root.contract_id())
    }
}

/// The values of these fields, or the error of the program.
fn fields(shown: &Shown, names: &[&str]) -> Result<Vec<String>, String> {
    let value = |output: &String, name| field(output, name).unwrap_or("nothing").to_owned();
    shown.as_ref().map(|output| names.iter().map(|name| value(output, name)).collect()).map_err(String::clone)
}

/// The error for two different URIs without its last part, the time to ask again. That time must be at most one TTL from
/// now.
fn without_time(shown: Shown) -> Shown {
    shown.map_err(|error| match error.rsplit_once(" at the Unix time ") {
        Some((start, time)) => {
            let time = time.split(' ').next().and_then(|time| time.parse().ok());
            let is_soon = time.is_some_and(|time| (now()..=now() + u64::from(MAX_TTL)).contains(&time));
            if is_soon { start.to_owned() } else { error }
        }
        None => error,
    })
}

/// That error, as `without_time` gives it.
fn differ(dns: &str, signed: &str) -> Shown {
    Err(format!(
        "the DNS gives {dns} and the record that the holder signed gives {signed}; pay to neither: the DNS can be up to \
         one TTL behind, so ask again"
    ))
}

fn uri_of(shown: Shown) -> Shown {
    fields(&shown, &["URI"]).map(|mut values| values.remove(0))
}

fn refusal(check: u8, reason: impl Into<Reason>) -> Shown {
    let reason = reason.into();
    Err(format!(
        "check {check} ({}): {reason}",
        ["root", "label", "payments", "replay", "token", "record"][usize::from(check) - 1]
    ))
}

/// The program checks a good proof with the node and with the Electrum server, and it refuses one wrong proof for each
/// check. The publisher that gives them does not refuse them.
fn full_check(s: &Scenario, node: &str, alice: &Name, spent: &Name, good: &Proof) {
    let sources = [Proxy::core(s.stack.port(), node), Proxy::electrum(s.stack.port(), s.stack.electrs())];
    let options = [s.user.core(&sources[0].address()), electrum(&sources[1].address())];
    let name = format!("{ALICE}@{FIRST}");
    s.user.domains(json!({ FIRST: s.entry(0, &s.publishers[0].url("")) }));
    let shown = options
        .each_ref()
        .map(|options| fields(&s.user.full(&name, options), &["URI", "root", "holder", "expiry height", "signed by"]));
    let calls = sources.each_ref().map(|source| source.calls().len());
    let expiry = alice.claimed.height + s.roots[0].test.numbers.term_unit;
    let holder = format!("utxo:{}", alice.claimed.owner.outpoint);
    let expected = vec![s.uri(20), s.id(0), holder, expiry.to_string(), "the holder".into()];

    // the same proof from the liar passes, and then each wrong one is refused
    s.user.domains(json!({ FIRST: s.entry(0, &s.liar.url()), SECOND: s.entry(1, &s.liar.url()) }));
    let ask = |publisher: usize, name: &str, proof: &Proof| {
        s.lie(publisher, name, proof);
        uri_of(s.user.full(&format!("{name}@{}", s.publishers[publisher].domain), &options[0]))
    };
    let with = |change: &dyn Fn(&mut Proof)| {
        let mut proof = good.clone();
        change(&mut proof);
        proof
    };
    assert_eq!(ask(0, ALICE, good), Ok(s.uri(20)));
    let mut found = vec![];
    found.push(ask(0, ALICE, &with(&|proof| proof.root = [0x55; 32])));
    let root = RootError::ContractId { found: [0x55; 32], expected: alice.root };
    let mut wrong = vec![refusal(check::ROOT, root)];

    // the zones of the liar also have records of names that nobody can hold or that nobody holds
    let zones = s.publishers.each_ref().map(|publisher| &publisher.zone);
    zones[1].set(LONG, &s.uri(20), MAX_TTL).expect("a change of the zone");
    found.push(ask(1, LONG, &with(&|proof| (proof.root, proof.name) = (s.roots[1].root.contract_id(), LONG.into()))));
    wrong.push(refusal(check::LABEL, LabelError::AboveMaximum));

    sources[0].change(|method, _, answer| match method {
        "scanblocks" => Reply::Error(-1, "no scan".into()),
        _ => answer.into(),
    });
    found.push(ask(0, ALICE, good));
    let reason = SourceError::Refused { code: -1, message: "no scan".into() };
    wrong.push(refusal(check::PAYMENTS, Unknown::from(reason)));
    sources[0].honest();

    zones[0].set("nobody", &s.uri(20), MAX_TTL).expect("a change of the zone");
    found.push(ask(0, "nobody", &with(&|proof| proof.name = "nobody".into())));
    wrong.push(refusal(check::REPLAY, Reason::NotHeld(NameState::Free)));

    // a proof that was good until the token moved
    let old = s.publish(0, spent, &s.uri(20));
    assert_eq!(ask(0, SPENT, &old), Ok(s.uri(20)));
    s.roots[0].spend(&s.stack, spent);
    assert!(s.publishers[0].loses(SPENT));
    zones[0].set(SPENT, &s.uri(20), MAX_TTL).expect("a change of the zone");
    found.push(ask(0, SPENT, &old));
    wrong.push(refusal(check::TOKEN, TokenFault::Spent(spent.claimed.owner.outpoint)));

    // the text of the holder with the signature of another key
    let statement = alice.record(1, s.late, &s.uri(20)).statement().clone();
    let foreign = statement.sign_bip322(&spent.claimed.owner.output.script_pubkey, &spent.key).expect("a signature");
    found.push(ask(0, ALICE, &with(&|proof| proof.texts = encoded(&[&foreign]))));
    wrong.push(refusal(check::RECORD, no_record(&[foreign_signature()])));

    for name in ["nobody", SPENT] {
        zones[0].remove(name).expect("a change of the zone");
    }
    zones[1].remove(LONG).expect("a change of the zone");
    let reasons: Vec<_> = found.iter().map(|found| found.as_ref().err().map_or("accepted", String::as_str)).collect();
    let fact = format!(
        "the root {}, {} calls to the node and {} to the Electrum server; wrong proofs: {}",
        s.id(0),
        calls[0],
        calls[1],
        reasons.join(" | ")
    );
    let asked = calls.map(|calls| calls > 0);
    let good = (shown, asked, found);
    equal("REQ-57", "full-check-ok", good, ([Ok(expected.clone()), Ok(expected)], [true; 2], wrong), fact);
}

fn foreign_signature() -> Refused {
    Refused::Signature(rgb_names::bip322::Bip322Error::Signature.into())
}

/// The reason if every text is refused, each with its own reason.
fn no_record(faults: &[Refused]) -> NoRecord {
    let texts = faults.iter().enumerate().map(|(index, fault)| (index, (*fault).into())).collect();
    NoRecord { why: NoAnswer::NoRecord, texts }
}

/// The operator of the zone changes the record of the name. The DNS signs what the zone has.
fn wrong_record(s: &Scenario, source: &[String]) {
    s.user.domains(json!({ FIRST: s.entry(0, &s.publishers[0].url("")) }));
    let (name, right, wrong) = (format!("{ALICE}@{FIRST}"), s.uri(20), s.uri(33));
    let zone = &s.publishers[0].zone;
    let ask = || [uri_of(s.user.light(&name)), without_time(uri_of(s.user.full(&name, source)))];
    let before = ask();
    zone.set(ALICE, &wrong, MAX_TTL).expect("a change of the zone");
    let changed = ask();
    zone.set(ALICE, &right, MAX_TTL).expect("a change of the zone");
    let after = ask();
    let error = differ(&wrong, &right);
    let good = [Ok(right.clone()), Ok(right)];
    let fact = format!("the light mode takes the wrong record, the full mode says: {}", why(&changed[1]));
    let expected = (good.clone(), [Ok(wrong), error], good);
    equal("REQ-57", "wrong-dns-record-detected", (before, changed, after), expected, fact);
}

/// Only the local file decides which root counts for a domain, and it brings the genesis.
fn local_file(s: &Scenario, source: &[String]) {
    let name = format!("{ALICE}@{FIRST}");
    let ask = |entry: Value| {
        s.user.domains(entry);
        uri_of(s.user.full(&name, source))
    };
    let publisher = s.publishers[0].url("");
    let without = [json!({}), json!({ FIRST: { "publisher": publisher } }), json!({ SECOND: s.entry(0, &publisher) })];
    let without = without.map(&ask);
    let mut mixed = s.entry(0, &publisher);
    mixed["paidRoot"]["file"] = s.entry(1, &publisher)["paidRoot"]["file"].clone();
    let mixed = ask(json!({ FIRST: mixed }));
    // the whole conversation with a publisher holds no genesis of the root
    let proof = s.publishers[0].get(&format!("/v1/names/{ALICE}")).1.to_string();
    s.lie(0, ALICE, &Proof::from_json(proof.as_bytes()).expect("a proof"));
    s.liar.requests();
    let with = ask(json!({ FIRST: s.entry(0, &s.liar.url()) }));
    let requests = s.liar.requests();

    let none: Shown = Err(format!("the local file has no paid root for the domain {FIRST}"));
    let ids = [1, 0].map(|root| s.roots[root].root.contract_id());
    let other = RootError::ContractId { found: ids[0], expected: ids[1] };
    let other: Shown = Err(format!("the file of the paid root: {other}"));
    let paths = ["/.well-known/rgb-names.json".to_owned(), format!("/v1/names/{ALICE}")];
    let fact = format!(
        "without an entry: {}; with the file of another root: {}; with the entry the name passes after {requests:?}",
        none.as_ref().unwrap_err(),
        other.as_ref().unwrap_err()
    );
    let expected = ([none.clone(), none.clone(), none], other, Ok(s.uri(20)), paths.to_vec());
    equal("REQ-57", "root-from-local-file", (without, mixed, with, requests), expected, fact);
}

/// The second domain serves a complete proof of the same label under its own root.
fn other_root(s: &Scenario, source: &[String], first: &Proof, second: &Proof) {
    let (name, publisher) = (format!("{ALICE}@{SECOND}"), s.publishers[1].url(""));
    let ask = |root: usize, publisher: &str| {
        s.user.domains(json!({ SECOND: s.entry(root, publisher) }));
        uri_of(s.user.full(&name, source))
    };
    let found = [ask(0, &publisher), ask(1, &publisher)];
    // the domain claims to serve the first root, and its proof belongs to the second one
    s.lie(0, ALICE, second);
    let claimed = ask(0, &s.liar.url());
    // the proof of the first root is good, and the zone has the record of the other holder
    s.lie(0, ALICE, first);
    let mixed = without_time(ask(0, &s.liar.url()));
    let refused = format!("the domain {SECOND} serves the root {}, and the root that counts is {}", s.id(1), s.id(0));
    let [expected, other] = [0, 1].map(|root| s.roots[root].root.contract_id());
    let claimed_reason = refusal(check::ROOT, RootError::ContractId { found: other, expected });
    let fact = format!("{refused}; with the root of the domain in the local file the same name passes");
    let expected = ([Err(refused), Ok(s.uri(21))], claimed_reason, differ(&s.uri(21), &s.uri(20)));
    equal("REQ-57", "other-root-of-domain-refused", (found, claimed, mixed), expected, fact);
}

/// Two free names on the first domain: one with a record of its key, one with a record key.
struct FreeNames {
    by_name_key: FreeName,
    by_record_key: FreeName,
    delegation: Signed,
    /// The URI of both records.
    uri: String,
}

/// The program gets a node, an Electrum server and an invoice with an RGB proxy, and it asks none of them.
fn free_names(s: &Scenario, node: &str) -> FreeNames {
    let proxy = env::var("RNS_PROXY_PORT").expect("RNS_PROXY_PORT is not set: use scripts/e2e.sh");
    let taps = [node, s.stack.electrs(), &format!("127.0.0.1:{proxy}")].map(|server| Tap::new(s.stack.port(), server));
    let seen = || taps.each_ref().map(|tap| tap.seen().len());
    let [core, electrs, rgb] = taps.each_ref().map(Tap::address);
    let with_proxy = invoice(s.late + DAY, 1).replace("rpcs://p.example/", &format!("rpc://{rgb}/"));
    assert!(with_proxy.contains(&rgb));
    let uri = uri::from_invoice(&with_proxy).expect("a URI");
    let sources = [vec![], s.user.core(&core), electrum(&electrs)];
    let publisher = &s.publishers[0];
    let root = hex(&spec::free_root_id(NETWORK).expect("the free root"));

    // the local file has no root for the domain
    let ask = |address: &str, free: &FreeName| {
        s.user.domains(json!({ FIRST: { "publisher": address } }));
        let name = format!("{}@{FIRST}", free.alias);
        let shown = sources.each_ref().map(|source| s.user.full(&name, source));
        shown.map(|shown| fields(&shown, &["URI", "root", "holder", "signed by"]))
    };
    let expected = |signer: &str| {
        let fields = [&uri, &root, "the key of the alias", signer].map(str::to_owned).to_vec();
        [(); 3].map(|()| Ok::<_, String>(fields.clone()))
    };
    let wrong = |fault| {
        let Err(why) = refusal(check::RECORD, no_record(&[fault])) else { unreachable!("a refusal") };
        [(); 3].map(|()| Err::<Vec<String>, _>(why.clone()))
    };

    let by_name_key = FreeName::new(0x61);
    let record = by_name_key.record(1, s.late, &uri);
    assert_eq!(publisher.add_texts(&by_name_key.alias, &encoded(&[&record])).0, 200);
    publisher.wait_uri(&by_name_key.alias, &uri);
    let good = ask(&publisher.url(""), &by_name_key);
    let foreign = record.statement().clone().sign_bip340(&key_pair(0x64)).expect("a signature");
    s.lie(0, &by_name_key.alias, &by_name_key.proof(&[&foreign]));
    let bad = ask(&s.liar.url(), &by_name_key);
    let fault = wrong(Refused::Signature(SignatureError::Key));
    let fact =
        format!("{} gives {} bytes; with a record of another key: {}", by_name_key.alias, uri.len(), why(&bad[0]));
    equal("REQ-67", "name-key-record-ok", (good, bad), (expected("the holder"), fault), fact);

    let by_record_key = FreeName::new(0x62);
    let key = key_pair(0x63);
    let delegation = by_record_key.sign(1, s.late, delegation_to(&key));
    let texts = [&delegation, &record_by(&key, &delegation, 1, s.late, &uri)];
    assert_eq!(publisher.add_texts(&by_record_key.alias, &encoded(&texts)).0, 200);
    publisher.wait_uri(&by_record_key.alias, &uri);
    let good = ask(&publisher.url(""), &by_record_key);
    // without the delegation the same record counts for nothing
    s.lie(0, &by_record_key.alias, &by_record_key.proof(&texts[1..]));
    let bad = ask(&s.liar.url(), &by_record_key);
    let signer = format!("a record key under {}", hex(&delegation.statement().digest()));
    let fact = format!("signed by {signer}; without the delegation: {}", why(&bad[0]));
    equal("REQ-67", "record-key-record-ok", (good, bad), (expected(&signer), wrong(Refused::NotInForce)), fact);

    // the same options reach the servers for a readable name
    let free = seen();
    s.user.domains(json!({ FIRST: s.entry(0, &publisher.url("")) }));
    let paid = [&sources[1], &sources[2]].map(|source| uri_of(s.user.full(&format!("{ALICE}@{FIRST}"), source)));
    assert_eq!(paid, [(); 2].map(|()| Ok(s.uri(20))));
    TcpStream::connect(&rgb).expect("the capture before the RGB proxy");
    rgb_names_e2e::stack::wait("the capture sees the connection", || seen()[2] > free[2]);
    let paid = seen();
    let fact = format!(
        "12 checks of free names open {free:?} connections to the node, the Electrum server and the RGB proxy, and the \
         check of a readable name opens {} and {}",
        paid[0], paid[1]
    );
    let captures = [paid[0] > 0, paid[1] > 0, paid[2] == 1];
    equal("REQ-67", "no-bitcoin-or-rgb-request", (free, captures), ([0; 3], [true; 3]), fact);
    FreeNames { by_name_key, by_record_key, delegation, uri }
}

fn why<T>(result: &Result<T, String>) -> &str {
    result.as_ref().err().map_or("accepted", String::as_str)
}

/// The limits of the first publisher, which has as many free names as it takes.
fn limits_of_free_names(s: &Scenario, source: &[String], free: &FreeNames) {
    let [first, second] = &s.publishers;
    let FreeNames { by_name_key, by_record_key, delegation, uri } = free;
    s.user.domains(json!({ FIRST: s.entry(0, &first.url("")) }));
    let ask = |name: &str| fields(&s.user.full(&format!("{name}@{FIRST}"), source), &["URI", "root"]);
    let found = (ask(ALICE), ask(&by_name_key.alias), first.names());
    let free_root = hex(&spec::free_root_id(NETWORK).expect("the free root"));
    let mut names = vec![ALICE.to_owned(), by_name_key.alias.clone(), by_record_key.alias.clone()];
    names.sort();
    let fact = format!("{ALICE} of the root {} and {} of the root {free_root}", s.id(0), by_name_key.alias);
    let expected = (Ok(vec![s.uri(20), s.id(0)]), Ok(vec![uri.clone(), free_root]), names);
    equal("REQ-69", "both-kinds-on-one-domain", found, expected, fact);

    let new = FreeName::new(0x65);
    let add = |publisher: &TestPublisher, name: &FreeName, text: &Signed| {
        let (status, answer) = publisher.add_texts(&name.alias, &encoded(&[text]));
        (status, answer["error"].as_str().unwrap_or("none").to_owned())
    };
    let record = new.record(1, s.late, uri);
    let refused = add(first, &new, &record);
    let known = add(first, by_name_key, &by_name_key.record(2, s.late, uri));
    let elsewhere = add(second, &new, &record);
    let state = first.get(&format!("/v1/names/{}/status", new.alias)).0;
    let fact = format!(
        "after {ALIASES} free names a new one gets {} {}, a known one {}, and a publisher with a higher limit gives {}",
        refused.0, refused.1, known.0, elsewhere.0
    );
    let ok = || (200, "none".to_owned());
    let expected = ((403, "alias-limit".to_owned()), ok(), ok(), 404);
    equal("REQ-69", "alias-limit-refuses", (refused, known, elsewhere, state), expected, fact);

    // the record key has sent one record, and the holder none of its own
    let key = key_pair(0x63);
    let by_key: Vec<_> = (2..=TEXTS + 1)
        .map(|seq| add(first, by_record_key, &record_by(&key, delegation, seq, s.late, &s.uri(40))))
        .collect();
    let by_holder: Vec<_> = (1..=TEXTS + 1)
        .map(|seq| add(first, by_record_key, &by_record_key.record(100 + seq, s.late, &s.uri(41))))
        .collect();
    first.wait_uri(&by_record_key.alias, &s.uri(41));
    let limit = || (429, "too-many-texts".to_owned());
    let accepted = |count| (0..count).map(|_| ok()).chain([limit()]).collect::<Vec<_>>();
    let fact = format!(
        "the limit is {TEXTS}: the record key has 1 record and gets {:?}, then the holder gets {:?}",
        by_key.iter().map(|(status, _)| status).collect::<Vec<_>>(),
        by_holder.iter().map(|(status, _)| status).collect::<Vec<_>>()
    );
    let expected = (accepted(TEXTS - 1), accepted(TEXTS));
    equal("REQ-69", "record-limit-counts-by-signer", (by_key, by_holder), expected, fact);
}
