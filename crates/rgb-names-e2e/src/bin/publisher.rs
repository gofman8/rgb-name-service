//! Two publishers as programs: one with the node and one with the Electrum server, each with its zone in Knot DNS.
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::Transaction;
use rgb_names::bip322::Bip322Error;
use rgb_names::label::LabelError;
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names::root::RootError;
use rgb_names::select::{NoAnswer, Refused};
use rgb_names::spec;
use rgb_names::text::{Body, Signed, Signer, Statement};
use rgb_names_chain::{Source, SourceError, Unknown};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::stack::{now, reaches, wait};
use rgb_names_e2e::test_dns::invoice_uri;
use rgb_names_e2e::test_names::{Claimed, FreeName, NETWORK, Name, TestNames, delegation_to, key_pair, record_by};
use rgb_names_e2e::test_publisher::{TestPublisher, Text, core_source, distance, electrum_source, hex};
use rgb_names_e2e::test_rgb::{RgbWallet, mine};
use rgb_names_e2e::{Coin, DnsProxy, Proxy, Reply, Stack, TestDns};
use rgb_names_publisher::dns::{MAX_TTL, PAYER_TIME, REMOVAL_TIME};
use rgb_names_resolver::{Anchor, ProofError, ResolveError, Resolver};
use rgb_names_verify::{NoRecord, Proof, Reason, TokenFault, check, verify_paid};
use serde_json::{Value, json};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// The most bytes of one string in a text record.
const PART: usize = 255;

/// This name gets a renewal and keeps its record until the end of the scenario.
const ALICE: &str = "alice";
const INVOICE: &str = "invoice-ends";
const RECORD: &str = "record-ends";
const DELEGATION: &str = "delegation-ends";
const WHILE_STOPPED: &str = "ends-while-stopped";
const SPENT: &str = "spent";
const SPENT_WITHOUT_SCAN: &str = "spent-without-scan";
const SPENT_WHILE_STOPPED: &str = "spent-while-stopped";
const SPENT_DURING_SCAN: [&str; 2] = ["spent-during-scan", "spent-later-in-scan"];
const NOT_RENEWED: &str = "not-renewed";
const UNDONE: &str = "undone";
const SOLD: &str = "sold";
const SOLD_TWICE: &str = "sold-twice";
const NAMES: [&str; 11] = [
    ALICE,
    INVOICE,
    RECORD,
    DELEGATION,
    WHILE_STOPPED,
    SPENT,
    SPENT_WITHOUT_SCAN,
    SPENT_WHILE_STOPPED,
    SPENT_DURING_SCAN[0],
    SPENT_DURING_SCAN[1],
    NOT_RENEWED,
];

struct Scenario {
    stack: Stack,
    dns: TestDns,
    names: TestNames,
    /// The servers between the publishers and their sources.
    sources: [Proxy; 2],
    /// A time soon after the start, for the ends of the records.
    start: u64,
}

/// The transfers of two tokens. The second token moves on to an output that is older than its transfer.
struct Sales {
    first: [Transaction; 2],
    second: Transaction,
    /// The height of the first transfer.
    height: u64,
}

/// An invoice that ends long after the scenario.
fn lasting_uri(s: &Scenario) -> String {
    invoice_uri(s.start + 30 * DAY, 20)
}

fn main() {
    let mut s = Scenario::new();
    s.stack.mine_until(s.names.open());
    let names = s.names.register(&s.stack, &NAMES);
    let name = |label: &str| names.iter().find(|name| name.label == label).expect("a name of the scenario");
    let [core, electrs] = &s.sources;
    let new = |domain, source| {
        TestPublisher::new((&s.stack, &s.dns), domain, &s.names.test, &s.names.file, source, json!({}))
    };
    let mut publishers =
        [new("names.example", core_source(&core.address())), new("other.example", electrum_source(&electrs.address()))];
    for publisher in &mut publishers {
        publisher.start();
        publisher.follow(&s.stack);
    }

    six_checks(&s, &publishers, name(ALICE), name(SPENT));
    let alice = records(&s, &publishers, name(ALICE));
    let free = free_name(&s, &publishers);
    let stays = [(ALICE, alice.as_str()), (free.0.as_str(), free.1.as_str())];
    let uri = lasting_uri(&s);
    let [first, second] = SPENT_DURING_SCAN;
    for label in [SPENT, SPENT_WITHOUT_SCAN, SPENT_WHILE_STOPPED, first, second, NOT_RENEWED] {
        publish(&publishers, name(label), &[&name(label).record(1, s.start + 30 * DAY, &uri)], &uri);
    }
    ends(&s, &publishers, [INVOICE, RECORD, DELEGATION].map(name));
    unknown_state(&s, &publishers, name(SPENT), name(ALICE));
    failed_scan(&s, &publishers, name(SPENT_WITHOUT_SCAN));
    while_stopped(&s, &mut publishers, name(WHILE_STOPPED), name(SPENT_WHILE_STOPPED), &stays);
    fewer_roots(&s, &mut publishers, name(ALICE), &stays);
    slow_scan(&mut s, &mut publishers, SPENT_DURING_SCAN.map(name));
    reorganization(&mut s, &publishers);
    end_of_term(&s, &publishers, name(NOT_RENEWED), &stays);
    let sales = sales(&mut s, &publishers);
    transfers_undone(&s, &mut publishers, &sales);
    quiet_block(&s, &publishers);
    later_claims(&mut s, &mut publishers, name(NOT_RENEWED));
    publishers.iter_mut().for_each(TestPublisher::stop);
}

impl Scenario {
    fn new() -> Self {
        let (stack, dns) = (Stack::from_env(), TestDns::from_env());
        let names = TestNames::new(&stack, Numbers::regtest(), 0x41, NAMES.len() + 7);
        let node = stack.core_url().strip_prefix("http://").expect("the address of the node");
        let sources = [Proxy::core(stack.port(), node), Proxy::electrum(stack.port(), stack.electrs())];
        Scenario { stack, dns, names, sources, start: now() }
    }
}

/// Uploads the proof to every publisher and waits for its record.
fn publish(publishers: &[TestPublisher], name: &Name, texts: &[&Signed], uri: &str) {
    for publisher in publishers {
        let (status, answer) = publisher.add_proof(&name.proof(texts));
        assert_eq!(status, 200, "{}: {answer}", name.label);
        publisher.wait_uri(name.label, uri);
    }
}

/// The status, the number of the check and the reason of a refused proof.
type Answer = (u16, Value, String);

fn answer((status, answer): (u16, Value)) -> Answer {
    // a refused text has its own reason
    let reason = answer["texts"][0]["reason"].as_str().or(answer["reason"].as_str());
    (status, answer["check"].clone(), reason.unwrap_or_default().to_owned())
}

/// One proof with one fault for each check. The proof without a fault comes last.
fn six_checks(s: &Scenario, publishers: &[TestPublisher; 2], alice: &Name, other: &Name) {
    let uri = lasting_uri(s);
    let record = alice.record(1, s.start + 30 * DAY, &uri);
    let good = alice.proof(&[&record]);
    let with = |change: &dyn Fn(&mut Proof)| {
        let mut proof = good.clone();
        change(&mut proof);
        proof
    };
    let other_root = [0x55; 32];
    let expected = alice.root;
    // the text of the holder with the signature of another key
    let foreign = record.statement().clone().sign_bip322(&other.claimed.owner.output.script_pubkey, &other.key);
    let foreign = foreign.expect("a signature");
    let faults: [(&str, u8, Proof, [Reason; 2]); 6] = [
        ("check-1-refused", check::ROOT, with(&|proof| proof.root = other_root), {
            let reason = || RootError::ContractId { found: other_root, expected }.into();
            [reason(), reason()]
        }),
        (
            "check-2-refused",
            check::LABEL,
            with(&|proof| proof.name = "alice!".into()),
            [LabelError::Character.into(), LabelError::Character.into()],
        ),
        ("check-3-refused", check::PAYMENTS, good.clone(), {
            let refused = SourceError::Refused { code: -1, message: "no scan".into() };
            [Unknown::from(refused).into(), Unknown::from(SourceError::HistoryCut).into()]
        }),
        (
            "check-4-refused",
            check::REPLAY,
            with(&|proof| proof.name = "nobody".into()),
            [Reason::NotHeld(NameState::Free), Reason::NotHeld(NameState::Free)],
        ),
        ("check-5-refused", check::TOKEN, with(&|proof| proof.consignment = Some(other.claimed.token.clone())), {
            let reason = || TokenFault::OtherContract { found: other.claimed.id, expected: alice.claimed.id }.into();
            [reason(), reason()]
        }),
        ("check-6-refused", check::RECORD, with(&|proof| proof.texts = vec![foreign.encode()]), {
            let fault = Refused::Signature(Bip322Error::Signature.into());
            let reason = || NoRecord { why: NoAnswer::NoRecord, texts: vec![(0, fault.into())] }.into();
            [reason(), reason()]
        }),
    ];
    let [core, electrs] = &s.sources;
    for (case, number, proof, reasons) in faults {
        if number == check::PAYMENTS {
            core.change(|method, _, answer| match method {
                "scanblocks" => Reply::Error(-1, "no scan".into()),
                _ => answer.into(),
            });
            // the server hides the payments
            electrs.change(|method, _, answer| match method {
                "blockchain.scripthash.get_history" => Reply::Result(json!([])),
                _ => answer.into(),
            });
        }
        let status = if number == check::PAYMENTS { 503 } else { 422 };
        let found = publishers.each_ref().map(|publisher| answer(publisher.add_proof(&proof)));
        let expected = reasons.map(|reason| (status, json!(number), reason.to_string()));
        let mut texts = found.each_ref().map(|(_, _, reason)| reason.as_str()).to_vec();
        texts.dedup();
        let fact = format!("status {status}, check {number}: {}", texts.join(" | "));
        let zones = publishers.each_ref().map(TestPublisher::names);
        equal("REQ-50", case, (found.clone(), zones), (expected, [vec![], vec![]]), fact);
        core.honest();
        electrs.honest();
    }
    for publisher in publishers {
        assert_eq!(publisher.get("/v1/names/alice").0, 404);
        publisher.follow(&s.stack);
    }
    let statuses = publishers.each_ref().map(|publisher| publisher.add_proof(&good).0);
    reaches(|| has(publishers, ALICE) == [true; 2]);
    let found = (statuses, publishers.each_ref().map(TestPublisher::names));
    let fact = format!("status {} and {}, the two zones have the names {:?}", statuses[0], statuses[1], found.1);
    equal("REQ-50", "good-proof-published", found, ([200; 2], [(); 2].map(|()| vec![ALICE.to_owned()])), fact);
}

/// A new record with a long URI and with parameters for other payments. Gives the URI.
fn records(s: &Scenario, publishers: &[TestPublisher; 2], alice: &Name) -> String {
    let other = ["lno=lno1example", "sp=sp1example"];
    let uri = format!("{}&{}", invoice_uri(s.start + 30 * DAY, 60), other.join("&"));
    let record = alice.record(2, s.start + 30 * DAY, &uri);
    let statuses = publishers.each_ref().map(|publisher| publisher.add_texts(ALICE, &[record.encode()]).0);
    let texts = || publishers.each_ref().map(|publisher| publisher.texts(ALICE));
    let whole = |texts: &Vec<Text>| texts.iter().any(|text| text.uri() == uri);
    reaches(|| texts().iter().all(whole));
    let texts = texts();
    let counts = texts.each_ref().map(Vec::len);
    let carries = |texts: &Vec<Text>| {
        let uri = texts.first().map(Text::uri).unwrap_or_default();
        uri.starts_with("bitcoin:") && uri.matches("bitcoin:").count() == 1 && uri.contains("rgb=")
    };
    let one = statuses == [200; 2] && counts == [1; 2] && texts.iter().all(carries);
    let fact = format!("status {} and {}, then {} and {} records", statuses[0], statuses[1], counts[0], counts[1]);
    holds("REQ-51", "one-txt-record", one, fact);
    let lengths = texts.each_ref().map(|texts| texts.iter().flat_map(|text| &text.parts).map(String::len).collect());
    let lengths: [Vec<usize>; 2] = lengths;
    let long = |parts: &Vec<usize>| parts.iter().sum::<usize>() > PART && parts.iter().all(|part| *part <= PART);
    let fact = format!("{} bytes come in strings of {:?} and {:?} bytes", uri.len(), lengths[0], lengths[1]);
    holds("REQ-51", "long-uri-read-whole", texts.iter().all(whole) && lengths.iter().all(long), fact);

    let proxy = DnsProxy::recursive(s.stack.port(), s.dns.server);
    let anchor = s.dns.anchor.to_string();
    let last = if anchor.ends_with('0') { "1" } else { "0" };
    let wrong: Anchor = format!("{}{last}", &anchor[..anchor.len() - 1]).parse().expect("a key");
    let resolve = |publisher: &TestPublisher, anchor: &Anchor| {
        let resolver = Resolver::new(proxy.address()).with_anchors(vec![anchor.clone()]);
        let answer = resolver.resolve(&format!("{ALICE}@{}", publisher.domain), false, NETWORK, now);
        answer.map(|answer| answer.uri).map_err(|e| e.to_string())
    };
    let signed = publishers.each_ref().map(|publisher| resolve(publisher, &s.dns.anchor));
    let refused = publishers.each_ref().map(|publisher| resolve(publisher, &wrong));
    let expected = (
        [Ok(uri.clone()), Ok(uri.clone())],
        [(); 2].map(|()| Err::<String, _>(ResolveError::from(ProofError::Signature).to_string())),
    );
    let fact = format!("the resolver follows the signatures from the root key; with another key: {:?}", refused[0]);
    equal("REQ-51", "signed-by-dnssec", (signed.clone(), refused), expected, fact);
    let kept = |uri: &Result<String, String>| {
        uri.as_ref().is_ok_and(|uri| other.iter().all(|parameter| uri.split(['?', '&']).any(|part| part == *parameter)))
    };
    let last = |uri: &Result<String, String>| {
        uri.as_ref()
            .map(|uri| uri.split_at(uri.len().saturating_sub(other.join("&").len())).1.to_owned())
            .map_err(String::clone)
    };
    let fact = format!("the URIs of the resolver end with {:?}", signed.each_ref().map(last));
    holds("REQ-51", "other-parameters-kept", signed.iter().all(kept), fact);
    fetched_proof(s, publishers, &uri);
    uri
}

/// A wallet that knows only the address of a publisher checks the proof with its own node.
fn fetched_proof(s: &Scenario, publishers: &[TestPublisher; 2], uri: &str) {
    let verify = |json: &str| {
        let proof = Proof::from_json(json.as_bytes()).map_err(|e| e.to_string())?;
        let verified = verify_paid(&s.stack.core(), &s.names.file, &s.names.root.contract_id(), NETWORK, &proof, now());
        verified.map(|verified| verified.selected.uri).map_err(|refusal| refusal.to_string())
    };
    let found = publishers.each_ref().map(|publisher| {
        let (_, known) = publisher.get("/.well-known/rgb-names.json");
        assert_eq!(known["paidRoot"], hex(&s.names.root.contract_id()));
        let url = format!("{}/v1/names/{ALICE}", known["interface"].as_str().unwrap_or_default());
        let response = ureq::get(&url).call().map_err(|e| e.to_string())?;
        let tag = response.header("etag").unwrap_or_default().to_owned();
        let json = response.into_string().map_err(|e| e.to_string())?;
        let changed = verify(&json.replace("lno1example", "lno1changed"));
        assert!(changed.is_err_and(|why| why.starts_with("check 6")));
        let again = ureq::get(&url).set("if-none-match", &tag).call().map_err(|e| e.to_string())?;
        assert_eq!(again.status(), 304);
        verify(&json).map(|uri| (uri, json.len()))
    });
    let sizes = found.each_ref().map(|found| found.as_ref().map_or(0, |(_, size)| *size));
    let found = found.map(|found| found.map(|(uri, _)| uri));
    let fact = format!("proofs of {} and {} bytes pass the six checks with the node", sizes[0], sizes[1]);
    equal("REQ-55", "proof-fetched", found, [(); 2].map(|()| Ok(uri.to_owned())), fact);
}

/// A free name with one record, which needs no Bitcoin data. Gives the alias and the URI.
fn free_name(s: &Scenario, publishers: &[TestPublisher; 2]) -> (String, String) {
    let (free, uri) = (FreeName::new(0x61), lasting_uri(s));
    let record = free.record(1, s.start + 30 * DAY, &uri).encode();
    for publisher in publishers {
        let (status, answer) = publisher.add_texts(&free.alias, std::slice::from_ref(&record));
        assert_eq!(status, 200, "{answer}");
        publisher.wait_uri(&free.alias, &uri);
    }
    (free.alias, uri)
}

/// Three names whose records end at the same time, each for another reason.
fn ends(s: &Scenario, publishers: &[TestPublisher; 2], [invoice, record, delegation]: [&Name; 3]) {
    let (end, late, uri) = (now() + HOUR, s.start + 30 * DAY, lasting_uri(s));
    let short = invoice_uri(end + PAYER_TIME, 20);
    publish(publishers, invoice, &[&invoice.record(1, late, &short)], &short);
    publish(publishers, record, &[&record.record(1, end, &uri)], &uri);
    let key = key_pair(0x42);
    let by_holder = delegation.sign(1, end, delegation_to(&key));
    publish(publishers, delegation, &[&by_holder, &record_by(&key, &by_holder, 1, late, &uri)], &uri);

    let cases =
        [(INVOICE, "ends-before-invoice"), (RECORD, "ends-before-record"), (DELEGATION, "ends-before-delegation")];
    // shortly before the first removal, so that only a record that stays too long stays behind
    let mut offset = 0;
    for publisher in publishers {
        let until = cases.map(|(label, _)| {
            assert_eq!(publisher.texts(label)[0].ttl, MAX_TTL);
            publisher.get(&format!("/v1/names/{label}/status")).1["zone"]["until"].as_u64()
        });
        offset = distance(until.into_iter().min().flatten().expect("the time of the removal") - 3);
        publisher.move_clock(offset);
    }
    // the last time at which each server gave the record, on the clock of the publishers
    let mut last = [[None; 2]; 3];
    let mut served = [[true; 2]; 3];
    reaches(|| {
        for ((last, served), (label, _)) in last.iter_mut().zip(&mut served).zip(cases) {
            for ((last, served), publisher) in last.iter_mut().zip(served).zip(publishers) {
                *served = publisher.uri(label).is_some();
                if *served {
                    *last = Some(now().saturating_add_signed(offset));
                }
            }
        }
        !served.as_flattened().contains(&true)
    });
    for ((last, served), (_, case)) in last.into_iter().zip(served).zip(cases) {
        let before = last.map(|last| last.map_or(0, |last| end.saturating_sub(last)));
        let good = served == [false; 2] && before.iter().all(|before| *before >= MAX_TTL.into());
        let fact = format!("TTL {MAX_TTL} s, the last answers came {} s and {} s before the end", before[0], before[1]);
        holds("REQ-52", case, good, fact);
    }
    assert!(publishers.iter().all(|publisher| publisher.uri(ALICE).is_some()));
}

/// The sources fail while the token of a name moves. The records stay until the publishers know more.
fn unknown_state(s: &Scenario, publishers: &[TestPublisher; 2], spent: &Name, alice: &Name) {
    let uri = lasting_uri(s);
    s.sources.iter().for_each(|source| source.change(|_, _, _| Reply::Error(-1, "down".into())));
    s.names.spend(&s.stack, spent);
    let later = alice.record(3, s.start + 30 * DAY, &uri).encode();
    for publisher in publishers {
        wait("the state is unknown", || publisher.get("/v1/status").1["chain"] == "unknown");
        assert_eq!(publisher.uri(SPENT).as_ref(), Some(&uri));
        let (status, answer) = publisher.add_texts(ALICE, std::slice::from_ref(&later));
        assert_eq!((status, &answer["error"]), (503, &json!("unknown")));
    }
    let before = has(publishers, SPENT);
    s.sources.iter().for_each(Proxy::honest);
    let gone = publishers.each_ref().map(|publisher| publisher.loses(SPENT));
    left("gone-after-spend", publishers, SPENT, before, gone);
}

/// Which zones have a record of the name.
fn has(publishers: &[TestPublisher; 2], label: &str) -> [bool; 2] {
    publishers.each_ref().map(|publisher| publisher.uri(label).is_some())
}

/// Waits until both zones have a record of the name.
fn back(publishers: &[TestPublisher; 2], label: &str) -> [bool; 2] {
    reaches(|| has(publishers, label) == [true; 2]);
    has(publishers, label)
}

/// Reports a record that was in both zones before an event and in none after it.
fn left(case: &str, publishers: &[TestPublisher; 2], label: &str, before: [bool; 2], gone: [bool; 2]) {
    let states = publishers.each_ref().map(|publisher| publisher.state(label));
    let good = before == [true; 2] && gone == [true; 2] && states.iter().all(|(state, _)| state == "not-good");
    let mut texts = states.map(|(state, reason)| format!("{state}: {reason}")).to_vec();
    texts.dedup();
    let fact = format!("served before {before:?}, gone after {gone:?}, {}", texts.join(" | "));
    holds("REQ-53", case, good, fact);
}

/// A record ends, a token moves and a stranger changes the zones while no publisher runs.
fn while_stopped(s: &Scenario, publishers: &mut [TestPublisher; 2], ends: &Name, spent: &Name, stays: &[(&str, &str)]) {
    let (uri, end) = (lasting_uri(s), s.start + 2 * HOUR);
    publish(publishers, ends, &[&ends.record(1, end, &uri)], &uri);
    publishers[0].stop();
    publishers[1].kill();
    s.names.spend(&s.stack, spent);
    for publisher in &*publishers {
        publisher.move_clock(distance(end));
        publisher.zone.set("stranger", &uri, MAX_TTL).expect("a change of the zone");
        publisher.zone.remove(ALICE).expect("a change of the zone");
    }
    let before = [WHILE_STOPPED, SPENT_WHILE_STOPPED].map(|label| has(publishers, label));
    let start = now().saturating_add_signed(distance(end));
    publishers.iter_mut().for_each(TestPublisher::start);
    let gone =
        [WHILE_STOPPED, SPENT_WHILE_STOPPED].map(|label| publishers.each_ref().map(|publisher| publisher.loses(label)));
    let (served, gone_at_start, state) = (before[0], gone[0], publishers[0].state(WHILE_STOPPED).0);
    let fact =
        format!("served without a publisher {served:?}, gone after the start {gone_at_start:?}, the name is {state}");
    let good = served == [true; 2] && gone_at_start == [true; 2] && start >= end && state == "good";
    holds("REQ-53", "gone-after-record-expiry", good, fact);
    left("gone-after-spend-while-stopped", publishers, SPENT_WHILE_STOPPED, before[1], gone[1]);
    for publisher in &*publishers {
        assert!(publisher.loses("stranger"));
        stays.iter().for_each(|(name, uri)| publisher.wait_uri(name, uri));
    }
}

/// One publisher starts without the free root and the other one without the paid root. Later both have both again.
fn fewer_roots(s: &Scenario, publishers: &mut [TestPublisher; 2], alice: &Name, stays: &[(&str, &str); 2]) {
    let less = [json!({ "freeRoot": false }), json!({ "paidRoot": null, "source": null })];
    let (free, late, uri) = (FreeName::new(0x61), s.start + 30 * DAY, invoice_uri(s.start + 30 * DAY, 30));
    let [alice_stays, free_stays] = *stays;
    let record = |paid, seq, uri: &str| {
        if paid { alice.record(seq, late, uri).encode() } else { free.record(seq, late, uri).encode() }
    };
    for (publisher, (less, paid)) in publishers.iter_mut().zip(less.iter().zip([true, false])) {
        let (kept, lost) = if paid { (alice_stays, free_stays) } else { (free_stays, alice_stays) };
        publisher.stop();
        let whole = publisher.configure(less);
        publisher.start();
        let gone = publisher.loses(lost.0);
        let expected = (true, ("not-good".into(), "the publisher does not serve the root of this name".into()));
        assert_eq!((gone, publisher.state(lost.0)), expected, "{} without {less}", publisher.domain);
        // the plan of the other names goes on
        if paid {
            publisher.follow(&s.stack);
        }
        for (seq, uri) in [(4, uri.as_str()), (5, kept.1)] {
            assert_eq!(publisher.add_texts(kept.0, &[record(paid, seq, uri)]).0, 200);
            publisher.wait_uri(kept.0, uri);
        }
        publisher.stop();
        publisher.configure(&whole);
        publisher.start();
        stays.iter().for_each(|(name, uri)| publisher.wait_uri(name, uri));
    }
    // both have the same texts again
    for publisher in publishers {
        publisher.follow(&s.stack);
        for (paid, (name, uri)) in [true, false].into_iter().zip(stays) {
            assert_eq!(publisher.add_texts(name, &[record(paid, 5, uri)]).0, 200);
        }
    }
}

/// The node answers everything but its scan while a token moves. The block with the spend ends the record, and a
/// reorganization without this block brings it back.
fn failed_scan(s: &Scenario, publishers: &[TestPublisher; 2], spent: &Name) {
    publishers.iter().for_each(|publisher| publisher.follow(&s.stack));
    let before = has(publishers, SPENT_WITHOUT_SCAN);
    s.sources[0].change(|method, _, answer| match method {
        "scanblocks" => Reply::Error(-1, "no scan".into()),
        _ => answer.into(),
    });
    s.names.spend(&s.stack, spent);
    let gone = publishers.each_ref().map(|publisher| publisher.loses(SPENT_WITHOUT_SCAN));
    left("gone-after-spend", publishers, SPENT_WITHOUT_SCAN, before, gone);
    // no name waits for the scan
    publishers.iter().for_each(|publisher| publisher.follow(&s.stack));
    s.sources[0].honest();

    s.stack.remove_blocks(s.stack.height());
    (0..2).for_each(|_| _ = s.stack.block(&[]));
    s.stack.wait_electrs();
    let before = back(publishers, SPENT_WITHOUT_SCAN);
    // the block takes the spend from the mempool
    mine(&s.stack, 1);
    let gone = publishers.each_ref().map(|publisher| publisher.loses(SPENT_WITHOUT_SCAN));
    left("gone-after-spend", publishers, SPENT_WITHOUT_SCAN, before, gone);
}

/// Somebody renews a name, and the scan of the node for it does not end. The blocks with the spends of two other names
/// end their records meanwhile.
fn slow_scan(s: &mut Scenario, publishers: &mut [TestPublisher; 2], spent: [&Name; 2]) {
    s.sources[0].change(|method, _, answer| match method {
        "scanblocks" => Reply::Silence,
        _ => answer.into(),
    });
    s.names.renew(&s.stack, ALICE);
    s.stack.wait_electrs();
    wait("the node scans for the name", || s.sources[0].calls().iter().any(|(method, _)| method == "scanblocks"));
    let (scan, mut longest) = (Instant::now(), Duration::ZERO);
    for name in spent {
        let before = has(publishers, name.label);
        let [node, electrs] = &*publishers;
        // the spend also waits for the Electrum server
        let (gone, time) = thread::scope(|scope| {
            let (block, gone) = (Instant::now(), scope.spawn(|| (node.loses(name.label), Instant::now())));
            s.names.spend(&s.stack, name);
            let (gone, end) = gone.join().expect("the question for the record");
            (gone, end - block)
        });
        longest = longest.max(time);
        let gone = [gone, electrs.loses(name.label)];
        left("gone-after-spend", publishers, name.label, before, gone);
    }
    let (state, status) = (publishers[0].state(ALICE).0, publishers[0].get("/v1/status").1);
    let good = longest < Duration::from_secs(REMOVAL_TIME) && state == "unknown" && status["waiting"] == 1;
    let fact = format!(
        "the longest time from a block of the node to the removal is {:.1} s, while its scan for another name runs for {:.1} s",
        longest.as_secs_f64(),
        scan.elapsed().as_secs_f64()
    );
    holds("REQ-53", "gone-after-spend", good && has(publishers, ALICE) == [true; 2], fact);
    // a stop does not wait for the scan
    publishers[0].stop();
    s.sources[0].honest();
    publishers[0].start();
    publishers.iter().for_each(|publisher| publisher.follow(&s.stack));
}

/// Two tokens go to a buyer, who starts with a lower number than the last one of the seller. The second token goes on
/// to an older output of another buyer, which the transaction does not show.
fn sales(s: &mut Scenario, publishers: &[TestPublisher; 2]) -> Sales {
    let [mut seller, mut buyer, mut last] = [(); 3].map(|()| RgbWallet::new(&s.stack));
    let labels = [SOLD, SOLD_TWICE];
    let owners = labels.map(|_| seller.owner());
    let scripts = [(SOLD, owners[0].script.clone()), (SOLD_TWICE, owners[1].script.clone())];
    let claimed = s.names.claim(&s.stack, &scripts);
    owners.iter().for_each(|owner| seller.take(owner));
    let assets = [&claimed[0], &claimed[1]].map(|claimed| seller.import(&claimed.token));
    let (root, expires) = (s.names.root.contract_id(), s.start + 30 * DAY);
    let sign = |wallet: &RgbWallet, name: &str, holder: &Coin, seq: u64, uri: &str| {
        let (signer, body) = (Signer::Output(holder.outpoint), Body::Record { uri: uri.into() });
        let statement = Statement { root, name: name.into(), signer, seq, expires, body };
        wallet.sign(&holder.output.script_pubkey, statement).encode()
    };
    let proof = |name: &str, consignment: Vec<u8>, text: String| Proof {
        root,
        name: name.into(),
        consignment: Some(consignment),
        texts: vec![text],
    };
    let uris = [seller.uri(), buyer.uri(), last.uri()];
    let first = proof(SOLD, claimed[0].token.clone(), sign(&seller, SOLD, &claimed[0].owner, 9, &uris[0]));
    for publisher in publishers {
        assert_eq!(publisher.add_proof(&first).0, 200);
        publisher.wait_uri(SOLD, &uris[0]);
    }

    let height = s.stack.height() + 1;
    let mut sell = |stack: &Stack, place: usize| {
        let invoice = buyer.buy(&claimed[place].token, &assets[place], false);
        let sold = seller.sell(stack, &assets[place], &invoice, &mut buyer);
        mine(stack, 1);
        sold
    };
    let (tx, consignment) = sell(&s.stack, 0);
    assert!(publishers.iter().all(|publisher| publisher.loses(SOLD)));
    let (other_tx, _) = sell(&s.stack, 1);
    mine(&s.stack, s.names.test.numbers.confirmations - 1);
    buyer.refresh();
    let outpoint = buyer.holding(&assets[0]).expect("the buyer has the token");
    let holder = Coin { outpoint, output: tx.output[outpoint.vout as usize].clone() };
    let second = proof(SOLD, consignment, sign(&buyer, SOLD, &holder, 1, &uris[1]));
    for publisher in publishers {
        assert_eq!(answer(publisher.add_proof(&first)).1, json!(check::TOKEN));
        assert_eq!(publisher.add_proof(&second).0, 200);
        publisher.wait_uri(SOLD, &uris[1]);
        let old = publisher.add_texts(SOLD, &[sign(&seller, SOLD, &claimed[0].owner, 10, &uris[0])]);
        let reason = Refused::OtherHolder.to_string();
        assert_eq!(answer(old), (422, json!(check::RECORD), reason));
    }

    let invoice = last.buy(&claimed[1].token, &assets[1], true);
    let (last_tx, _) = buyer.sell(&s.stack, &assets[1], &invoice, &mut last);
    mine(&s.stack, s.names.test.numbers.confirmations);
    last.refresh();
    let outpoint = last.holding(&assets[1]).expect("the last buyer has the token");
    assert_ne!(outpoint.txid, last_tx.compute_txid());
    let (core, now) = (s.stack.core(), now());
    let output =
        core.tip(now).and_then(|tip| core.unspent_output(&outpoint, &tip)).expect("the node").expect("unspent");
    let holder = Coin { outpoint, output: output.output };
    let proof = proof(SOLD_TWICE, last.allocation_proof(&assets[1]), sign(&last, SOLD_TWICE, &holder, 1, &uris[2]));
    for publisher in publishers {
        assert_eq!(publisher.add_proof(&proof).0, 200);
        publisher.wait_uri(SOLD_TWICE, &uris[2]);
    }
    // the names are read again while the depth of the last blocks grows
    mine(&s.stack, s.names.test.numbers.confirmations);
    for publisher in publishers {
        publisher.follow(&s.stack);
        let uris = [(SOLD, &uris[1]), (SOLD_TWICE, &uris[2])];
        uris.iter().for_each(|(name, uri)| assert_eq!(publisher.uri(name).as_ref(), Some(*uri)));
    }
    Sales { first: [tx, other_tx], second: last_tx, height }
}

/// The transfers leave the chain and confirm again: the first ones while the publishers run, the last one while they
/// are stopped.
fn transfers_undone(s: &Scenario, publishers: &mut [TestPublisher; 2], sales: &Sales) {
    let case = "gone-after-reorganization";
    let labels = [SOLD, SOLD_TWICE];
    let (tip, before) = (s.stack.height(), labels.map(|label| has(publishers, label)));
    s.stack.remove_blocks(sales.height);
    (sales.height..=tip + 1).for_each(|_| _ = s.stack.block(&[]));
    s.stack.wait_electrs();
    for (label, before) in labels.into_iter().zip(before) {
        let gone = publishers.each_ref().map(|publisher| publisher.loses(label));
        left(case, publishers, label, before, gone);
    }

    let depth = s.names.test.numbers.confirmations;
    let mut early = vec![];
    for confirmations in 1..=depth {
        let transactions: Vec<_> = sales.first.iter().filter(|_| confirmations == 1).collect();
        s.stack.block(&transactions);
        s.stack.wait_electrs();
        publishers.iter().for_each(|publisher| publisher.follow(&s.stack));
        if confirmations < depth {
            early.extend(publishers.each_ref().map(|publisher| publisher.state(SOLD).0));
        }
    }
    let first = back(publishers, SOLD);
    // the last transfer of the second token is still missing
    let missing = publishers.each_ref().map(|publisher| publisher.state(SOLD_TWICE));
    let id = sales.second.compute_txid().to_string();
    let waits = missing.iter().all(|(state, why)| state == "not-good" && why.contains(&id));
    let good = early.iter().all(|state| state == "not-good") && first == [true; 2] && waits;
    let fact = format!("the transfer has less than {depth} confirmations: {early:?}, then served again {first:?}");
    holds("REQ-53", case, good, fact);

    publishers.iter_mut().for_each(TestPublisher::stop);
    let served = has(publishers, SOLD_TWICE);
    s.stack.block(&[&sales.second]);
    (0..2 * depth).for_each(|_| _ = s.stack.block(&[]));
    s.stack.wait_electrs();
    publishers.iter_mut().for_each(TestPublisher::start);
    let second = back(publishers, SOLD_TWICE);
    let fact = format!("a transfer confirms again without a publisher: served before {served:?}, after {second:?}");
    holds("REQ-53", case, (served, second) == ([false; 2], [true; 2]), fact);

    let roots = [s.names.root.contract_id(), spec::free_root_id(NETWORK).expect("the free root")];
    let directories = || publishers.each_ref().map(|publisher| roots.map(|root| publisher.directory(&root)));
    let equal = reaches(|| {
        let [one, other] = directories();
        one == other
    });
    let [[paid, _], _] = directories();
    let listed = labels.iter().filter(|label| paid.contains(&format!("{label} "))).count();
    let fact = format!("equal directories of both publishers: {equal}, {listed} sold names in them");
    holds("REQ-53", case, equal && listed == labels.len(), fact);
}

/// A block without a transaction of a name makes no publisher read a name.
fn quiet_block(s: &Scenario, publishers: &[TestPublisher; 2]) {
    let next = |blocks| {
        mine(&s.stack, blocks);
        publishers.iter().for_each(|publisher| publisher.follow(&s.stack));
    };
    // the last transactions of the names get their depth
    next(s.names.test.numbers.confirmations);
    s.sources.iter().for_each(Proxy::honest);
    next(1);
    let reads = |(method, _): &(String, Value)| method == "scanblocks" || method == "blockchain.scripthash.get_history";
    let reads = s.sources.each_ref().map(|source| source.calls().iter().filter(|call| reads(call)).count());
    assert_eq!(reads, [0; 2], "the block {}", s.stack.height());
}

/// The block with the claim leaves the chain. Later the claim gets into another block.
fn reorganization(s: &mut Scenario, publishers: &[TestPublisher; 2]) {
    let names = s.names.register(&s.stack, &[UNDONE]);
    let [name] = &names[..] else { panic!("not one name") };
    let uri = lasting_uri(s);
    publish(publishers, name, &[&name.record(1, s.start + 30 * DAY, &uri)], &uri);
    // after these blocks only a reorganization or an event of the name makes the publishers read it again
    mine(&s.stack, s.names.test.numbers.confirmations);
    publishers.iter().for_each(|publisher| publisher.follow(&s.stack));
    let (tip, before) = (s.stack.height(), has(publishers, UNDONE));
    s.stack.remove_blocks(name.claimed.height);
    // blocks without the claim, which waits in the mempool again
    (name.claimed.height..=tip + 1).for_each(|_| _ = s.stack.block(&[]));
    s.stack.wait_electrs();
    let gone = publishers.each_ref().map(|publisher| publisher.loses(UNDONE));
    left("gone-after-reorganization", publishers, UNDONE, before, gone);
    mine(&s.stack, s.names.test.numbers.confirmations);
    publishers.iter().for_each(|publisher| publisher.wait_uri(UNDONE, &uri));
}

/// The term of a name without a renewal ends with a block.
fn end_of_term(s: &Scenario, publishers: &[TestPublisher; 2], name: &Name, stays: &[(&str, &str)]) {
    let expiry = name.claimed.height + s.names.test.numbers.term_unit;
    s.stack.mine_until(expiry);
    s.stack.wait_electrs();
    publishers.iter().for_each(|publisher| publisher.follow(&s.stack));
    let before = has(publishers, NOT_RENEWED);
    mine(&s.stack, 1);
    let gone = publishers.each_ref().map(|publisher| publisher.loses(NOT_RENEWED));
    left("gone-after-name-expiry", publishers, NOT_RENEWED, before, gone);
    for publisher in publishers {
        let refused = answer(publisher.add_proof(&name.proof(&[&name.record(2, s.start + 30 * DAY, &lasting_uri(s))])));
        assert_eq!(refused, (422, json!(check::REPLAY), Reason::NotHeld(NameState::Grace).to_string()));
        stays.iter().for_each(|(name, uri)| assert_eq!(publisher.uri(name).as_deref(), Some(*uri)));
    }
}

/// Another key claims the name after the grace time: first while the publishers run, then while they are stopped and
/// their zones still have the record.
fn later_claims(s: &mut Scenario, publishers: &mut [TestPublisher; 2], name: &Name) {
    let numbers = s.names.test.numbers.clone();
    let open = |claimed: &Claimed| claimed.height + numbers.term_unit + numbers.grace + numbers.premium_window + 1;
    let gone = [(); 2].map(|()| ("not-good".to_owned(), "a later claim holds the name".to_owned()));
    s.stack.mine_until(open(&name.claimed).max(s.stack.height()));
    let later = s.names.register(&s.stack, &[NOT_RENEWED]).remove(0);
    s.stack.wait_electrs();
    publishers.iter().for_each(|publisher| publisher.follow(&s.stack));
    assert_ne!(later.key, name.key);
    let states = publishers.each_ref().map(|publisher| publisher.state(NOT_RENEWED));
    let served = has(publishers, NOT_RENEWED);
    let fact = format!("another key claims the name: served {served:?}, {states:?}");
    holds("REQ-53", "gone-after-name-expiry", served == [false; 2] && states == gone, fact);

    let uri = lasting_uri(s);
    publish(publishers, &later, &[&later.record(1, s.start + 30 * DAY, &uri)], &uri);
    publishers.iter_mut().for_each(TestPublisher::stop);
    s.stack.mine_until(open(&later.claimed));
    let last = s.names.register(&s.stack, &["other", NOT_RENEWED]).remove(1);
    s.stack.wait_electrs();
    assert_ne!(last.key, later.key);
    let before = has(publishers, NOT_RENEWED);
    publishers.iter_mut().for_each(TestPublisher::start);
    let lost = publishers.each_ref().map(|publisher| publisher.loses(NOT_RENEWED));
    left("gone-after-name-expiry", publishers, NOT_RENEWED, before, lost);
    let states = publishers.each_ref().map(|publisher| publisher.state(NOT_RENEWED));
    let fact = format!("another key claims the name without a publisher: {states:?}");
    holds("REQ-53", "gone-after-name-expiry", states == gone, fact);
}
