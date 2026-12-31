//! The zones of two nameservers in Knot DNS, and the resolver that trusts only the root key of the test.
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rgb_names::alias::AliasError;
use rgb_names::input::{self, InputError};
use rgb_names::root::ChainNet;
use rgb_names::uri::{self, UriError};
use rgb_names_check::equal;
use rgb_names_e2e::dns_proxy::{ask, exchange};
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_dns::{DOMAINS, invoice_uri, key};
use rgb_names_e2e::{DnsProxy, DnsReply, Stack, TestDns, program};
use rgb_names_nameserver::dns::{Change, DnsError, MAX_TTL, MIN_TTL, Refusal, Served, Zone, stay};
use rgb_names_resolver::{Anchor, Answer, ProofError, ResolveError, Resolver, proof};
use serde_json::Value;

const REGTEST: ChainNet = ChainNet::BitcoinRegtest;
const DAY: u64 = 86_400;
/// The lowest TTL of the zones above a name.
const ZONE_TTL: u64 = 60;
/// A free name.
const ALIAS: &str = "k1k9jf2xmkdvrs9fm6v77ha4t0qzf8k0zsjdmwpck45fqf4q6rx2msrk7teu";
/// The threads that change and check a proof.
const THREADS: usize = 4;

/// The URI of a name, or the text of the refusal.
type Found = Result<String, String>;

fn refusal(why: impl Into<ResolveError>) -> Found {
    Err(why.into().to_string())
}

/// The library and the program give the same result, or the text shows both.
fn agree(library: Found, program: Found) -> Found {
    if library == program { library } else { Ok(format!("library: {library:?}, program: {program:?}")) }
}

/// Prints the case for a table with a description, the found and the expected result in each row.
fn table<const N: usize>(id: &str, case: &str, rows: [(&str, Found, Found); N]) {
    let fact = rows.each_ref().map(|(what, found, _)| match found {
        Ok(uri) => format!("{what}: accepted, {} bytes", uri.len()),
        Err(why) => format!("{what}: {why}"),
    });
    let found = rows.each_ref().map(|(what, found, _)| (*what, found));
    let expected = rows.each_ref().map(|(what, _, expected)| (*what, expected));
    equal(id, case, found, expected, fact.join("; "));
}

struct Test {
    stack: Stack,
    dns: TestDns,
    proxy: DnsProxy,
    resolver: Resolver,
}

impl Test {
    fn resolve(&self, name: &str) -> Result<Answer, ResolveError> {
        self.resolver.resolve(name, false, REGTEST, now)
    }

    /// The URI, or the reason of the refusal.
    fn uri(&self, name: &str) -> Result<String, ResolveError> {
        self.resolve(name).map(|answer| answer.uri)
    }

    /// The program `rgb-names resolve` with the same server and network.
    fn program(&self, name: &str, anchor: Option<&Anchor>, more: &[&str]) -> Found {
        let (server, anchor) = (self.proxy.address().to_string(), anchor.map(Anchor::to_string));
        let mut arguments = vec!["resolve", name, "--server", &server, "--network", "regtest"];
        arguments.extend(anchor.iter().flat_map(|anchor| ["--anchor", anchor]));
        arguments.extend(more);
        let output = program::run(&arguments).map_err(|e| e.trim_start_matches("error: ").to_owned())?;
        Ok(program::field(&output, "URI").unwrap_or_default().to_owned())
    }

    /// What the library and the program say about the name.
    fn both(&self, name: &str) -> Found {
        agree(self.uri(name).map_err(|e| e.to_string()), self.program(name, Some(&self.dns.anchor), &[]))
    }

    /// Where the library and the program ask for the names of the domain. At this address nobody answers.
    fn address(&self, domain: &str) -> Found {
        let library = self.resolver.address(domain, now).map(|address| address.to_string()).map_err(|e| e.to_string());
        let (name, root) = (format!("{ALIAS}@{domain}"), "00".repeat(32));
        let says = self.program(&name, Some(&self.dns.anchor), &["--root-id", &root]).unwrap_err();
        let nowhere = format!("the DNS does not say where the log of {domain} is: ");
        let program = match (says.strip_prefix(&nowhere), &library) {
            (Some(why), _) => Err(why.to_owned()),
            (None, Ok(address)) if says.contains(&format!("{address}: ")) => Ok(address.clone()),
            (None, _) => Ok(says),
        };
        agree(library, program)
    }

    /// Changes the answers for text records and leaves the keys of the zones as they are.
    fn change_texts(&self, mut change: impl FnMut(Vec<u8>) -> Vec<u8> + Send + 'static) {
        self.proxy.change(move |query, answer| {
            DnsReply::Message(if query.query_type() == RecordType::TXT { change(answer) } else { answer })
        });
    }
}

fn main() {
    let (stack, dns) = (Stack::from_env(), TestDns::from_env());
    let proxy = DnsProxy::recursive(stack.port(), dns.server);
    let resolver = Resolver::new(proxy.address()).with_anchors(vec![dns.anchor.clone()]);
    let test = Test { stack, dns, proxy, resolver };

    updates(&test);
    refused_updates(&test);
    let [alice, other] = [("names.example", "alice"), ("other.example", "other")].map(|(domain, offer)| {
        let uri = format!("{}&lno={offer}&sp=sp1example", invoice_uri(now() + DAY, 20));
        test.dns.zone(domain).set("alice", &uri, MAX_TTL).unwrap();
        uri
    });
    secure_answers(&test, &alice, &other);
    cache_times(&test);
    unsigned_answers(&test, &alice);
    changed_answers(&test, &alice);
    several_records(&test);
    other_anchors(&test, &alice);
    other_names(&test, &alice);
    records_that_are_no_instruction(&test);
    aliases(&test);
    near_aliases(&test);
    log_address(&test);
}

/// The names of a zone with their URIs. Each name occurs once.
fn content(zone: &Zone) -> BTreeMap<String, (String, u32)> {
    let served = zone.read().unwrap();
    let names = served.len();
    let content: BTreeMap<_, _> = served.into_iter().map(|Served { name, uri, ttl }| (name, (uri, ttl))).collect();
    assert_eq!(content.len(), names, "a name has two records");
    content
}

fn updates(test: &Test) {
    let [names, other] = DOMAINS.map(|(domain, _)| test.dns.zone(domain));
    assert_eq!((content(&names).len(), content(&other).len()), (0, 0));

    let uris = [20, 60].map(|proxy| invoice_uri(now() + DAY, proxy));
    names.set("Alice", &uris[0], MAX_TTL).unwrap();
    assert_eq!(names.read().unwrap(), [Served { name: "alice".into(), uri: uris[0].clone(), ttl: MAX_TTL }]);
    names.set("alice", &uris[1], MIN_TTL).unwrap();
    names.set("bob", &uris[0], MAX_TTL).unwrap();
    let expected = [("alice", &uris[1], MIN_TTL), ("bob", &uris[0], MAX_TTL)];
    let expected = expected.map(|(name, uri, ttl)| (name.to_owned(), (uri.clone(), ttl)));
    assert_eq!(content(&names), expected.clone().into());

    let answer = Message::from_vec(&ask(test.dns.server, "alice.user._bitcoin-payment.names.example", RecordType::TXT));
    let texts: Vec<_> = answer.unwrap().answers.into_iter().filter(|r| r.record_type() == RecordType::TXT).collect();
    let [Record { data: RData::TXT(text), .. }] = &texts[..] else { panic!("not one text record: {texts:?}") };
    let lengths: Vec<usize> = text.txt_data.iter().map(|string| string.len()).collect();
    assert_eq!(lengths, [255, uris[1].len() - 255]);

    names.remove("bob").unwrap();
    names.remove("nobody").unwrap();
    assert_eq!((content(&names), content(&other).len()), (expected[..1].iter().cloned().collect(), 0));

    // the content of the zone is longer than one message
    let long = format!("{}&lno={}", uris[0], "x".repeat(900 - uris[0].len() - "&lno=".len()));
    let many: Vec<String> = (0..100).map(|index| format!("name-{index:03}")).collect();
    names.change(&many.iter().map(|name| Change::Set { name, uri: &long, ttl: MAX_TTL }).collect::<Vec<_>>()).unwrap();
    let found = content(&names);
    assert!(many.iter().all(|name| found[name] == (long.clone(), MAX_TTL)) && found.len() == many.len() + 1);
    let mut all: Vec<_> = many.iter().map(|name| Change::Remove { name }).collect();
    all.push(Change::Remove { name: "alice" });
    names.change(&all).unwrap();
    assert_eq!(content(&names).len(), 0);
}

fn refused_updates(test: &Test) {
    let uri = invoice_uri(now() + DAY, 20);
    let zone = |server: SocketAddr, domain: &str, key| Zone::new(server, domain, &key).unwrap();
    let [(names, own_key), (other, other_key)] = DOMAINS;
    let (unknown, wrong) = (own_key.replace(":names:", ":nobody:"), other_key.replace(":other:", ":names:"));
    let server = test.dns.server;
    for (zone, why) in [
        (zone(server, names, unknown.parse().unwrap()), Refusal::Zone),
        (zone(server, names, wrong.parse().unwrap()), Refusal::Signature),
        (zone(server, names, key(other)), Refusal::Zone),
        (zone(server, other, key(names)), Refusal::Zone),
        (zone(server, "none.example", key(names)), Refusal::Zone),
        (zone(server, "below.names.example", key(names)), Refusal::Zone),
    ] {
        assert_eq!(zone.set("bob", &uri, MAX_TTL), Err(why.into()));
        assert_eq!(zone.remove("bob"), Err(why.into()));
        assert_eq!(zone.read(), Err(why.into()));
    }

    // an update and a transfer without a signature
    let origin = Name::from_ascii("names.example.").unwrap();
    for (op_code, kind) in [(OpCode::Update, RecordType::SOA), (OpCode::Query, RecordType::AXFR)] {
        let mut message = Message::query();
        message.metadata.op_code = op_code;
        message.add_query(Query::query(origin.clone(), kind));
        if op_code == OpCode::Update {
            let owner = Name::from_ascii("bob.user._bitcoin-payment.names.example.").unwrap();
            message.add_authority(Record::from_rdata(
                owner,
                300,
                RData::TXT(TXT::try_new([*b"x"].into_iter()).unwrap()),
            ));
        }
        let answer = Message::from_vec(&exchange(server, &message.to_vec().unwrap()).unwrap()).unwrap();
        assert_eq!((answer.metadata.response_code, answer.answers.len()), (ResponseCode::NotAuth, 0));
    }
    assert_eq!((content(&test.dns.zone(names)).len(), content(&test.dns.zone(other)).len()), (0, 0));

    let proxy = DnsProxy::plain(test.stack.port(), server);
    let through = zone(proxy.address(), names, key(names));
    through.set("bob", &uri, MAX_TTL).unwrap();
    assert_eq!((through.read().unwrap().len(), proxy.count()), (1, (2, 2)));
    // the last byte before the identity of the message belongs to the signature
    proxy.change(|_, mut answer| {
        let place = answer.len() - 7;
        answer[place] ^= 1;
        DnsReply::Message(answer)
    });
    assert_eq!((through.read(), through.remove("carol")), (Err(DnsError::NotSigned), Err(DnsError::NotSigned)));
    proxy.change(|_, answer| {
        let mut answer = Message::from_vec(&answer).unwrap();
        answer.take_signature();
        DnsReply::Message(answer.to_vec().unwrap())
    });
    assert_eq!((through.read(), through.remove("carol")), (Err(DnsError::NotSigned), Err(DnsError::NotSigned)));
    // the answer to an earlier message
    let mut first = None;
    proxy.change(move |_, answer| DnsReply::Message(first.get_or_insert(answer).clone()));
    assert_eq!((through.remove("carol"), through.remove("carol")), (Ok(()), Err(DnsError::NotSigned)));
    proxy.change(|_, answer| DnsReply::Cut(answer));
    assert_eq!(through.read(), Err(DnsError::Connection(ErrorKind::UnexpectedEof)));
    proxy.change(|_, _| DnsReply::Silence);
    assert_eq!(through.with_limit(Duration::from_millis(300)).read(), Err(DnsError::TimeLimit));
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap();
    assert_eq!(zone(closed, names, key(names)).read(), Err(DnsError::Connection(ErrorKind::ConnectionRefused)));
    test.dns.zone(names).remove("bob").unwrap();
}

/// The URI of a record in the zone file for `cases.example`, which has the value of `lno` as its mark.
fn marked(mark: &str) -> Found {
    let invoice = "rgb:~/~/~/bcrt:wvout:BfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg?expiry=4102444800";
    Ok(uri::from_invoice(invoice).unwrap().replacen('?', &format!("?lno={mark}&"), 1))
}

fn secure_answers(test: &Test, alice: &str, other: &str) {
    let (alice, other) = (Ok(alice.to_owned()), Ok(other.to_owned()));
    let rows = [
        ("alice@names.example", alice.clone()),
        ("₿ALICE@Names.Example", alice.clone()),
        ("alice@other.example", other),
        // one more text record that is no payment instruction
        ("mixed@cases.example", marked("mixed")),
        // CNAME to the same zone, and to the zone of another nameserver
        ("near@cases.example", marked("mixed")),
        ("far@cases.example", alice),
        // DNAME
        ("mixed@moved.cases.example", marked("mixed")),
        // a wildcard record, and a record that stands beside it
        ("any@wild.cases.example", marked("wildcard")),
        ("own@wild.cases.example", marked("own")),
    ];
    let names = rows.each_ref().map(|(name, _)| *name);
    table("REQ-125", "secure-answer-ok", rows.map(|(name, expected)| (name, test.both(name), expected)));
    for name in names {
        // the proof shows the same without a server
        let answer = test.resolve(name).unwrap();
        let anchors = [test.dns.anchor.clone()];
        let again = proof::check(signed(&answer), &answer.input, &anchors, REGTEST, now()).unwrap();
        assert_eq!((again.uri, again.invoice), (answer.uri, answer.invoice));
    }
}

fn cache_times(test: &Test) {
    let name = "alice@names.example";
    let has_ttl = |ttl: u64| {
        let start = now();
        let until = test.resolve(name).unwrap().cache_until;
        assert!((start + ttl..=now() + ttl).contains(&until), "{until} is not {ttl} s after {start}");
    };
    has_ttl(ZONE_TTL);
    // the server has kept the record for a while
    test.change_texts(|answer| {
        let mut answer = Message::from_vec(&answer).unwrap();
        answer.answers.iter_mut().for_each(|record| record.ttl = 7);
        answer.to_vec().unwrap()
    });
    has_ttl(7);
    // the server gives a higher TTL than the signed one in every answer that the proof uses
    test.proxy.change(|_, answer| {
        let mut answer = Message::from_vec(&answer).unwrap();
        answer.answers.iter_mut().chain(&mut answer.authorities).for_each(|record| record.ttl = 1_000_000);
        DnsReply::Message(answer.to_vec().unwrap())
    });
    has_ttl(ZONE_TTL);
    test.proxy.honest();

    // the invoice ends before the TTL
    let (zone, start) = (test.dns.zone("names.example"), now());
    let ttl = stay(start + DAY, start).unwrap().ttl;
    zone.set("soon", &invoice_uri(start + 40, 20), ttl).unwrap();
    let soon = "soon@names.example";
    let at = |now| test.resolver.resolve(soon, false, REGTEST, || now).map(|answer| answer.cache_until);
    assert_eq!([at(start), at(start + 39)], [Ok(start + 40), Ok(start + 40)]);
    assert_eq!(at(start + 40), Err(ProofError::InvoiceExpired.into()));
    slow_answers(test, soon, start);
    zone.remove("soon").unwrap();
    signature_ends(test);

    let network = test.resolver.resolve(name, false, ChainNet::BitcoinSignet, now);
    assert_eq!(network, Err(ProofError::OtherNetwork.into()));
}

/// Queries that take so long that the invoice of the name, which ends 40 s after `start`, ends meanwhile.
fn slow_answers(test: &Test, name: &str, start: u64) {
    let end = start + 40;
    let at_the_last_answer = |time: u64| {
        let clock = Arc::new(AtomicU64::new(end - 1));
        let in_proxy = clock.clone();
        test.proxy.change(move |_, answer| {
            in_proxy.store(time, Ordering::SeqCst);
            DnsReply::Message(answer)
        });
        let answer = test.resolver.resolve(name, false, REGTEST, || clock.load(Ordering::SeqCst));
        answer.map(|answer| answer.cache_until)
    };
    assert_eq!(at_the_last_answer(end - 1), Ok(end));
    assert_eq!(at_the_last_answer(end), Err(ProofError::InvoiceExpired.into()));

    // the program has the clock of the computer
    let (zone, end) = (test.dns.zone("names.example"), now() + 4);
    zone.set("late", &invoice_uri(end, 20), MIN_TTL).unwrap();
    let asked = Arc::new(AtomicU64::new(u64::MAX));
    let in_proxy = asked.clone();
    test.proxy.change(move |_, answer| {
        in_proxy.fetch_min(now(), Ordering::SeqCst);
        while now() < end {
            thread::sleep(Duration::from_millis(20));
        }
        DnsReply::Message(answer)
    });
    let found = test.program("late@names.example", Some(&test.dns.anchor), &[]);
    assert_eq!((found, asked.load(Ordering::SeqCst) < end), (refusal(ProofError::InvoiceExpired), true));
    test.proxy.honest();
    zone.remove("late").unwrap();
}

/// A record whose invoice ends after its signatures: the TTL ends with the first signature.
fn signature_ends(test: &Test) {
    let name = "mixed@cases.example";
    let until = signed_time(test, name).1;
    let at = |now| test.resolver.resolve(name, false, REGTEST, || now).map(|answer| answer.cache_until);
    assert_eq!([at(until - ZONE_TTL - 1), at(until - 5), at(until)], [Ok(until - 1), Ok(until), Ok(until)]);
}

/// The signed records of an answer.
fn signed(answer: &Answer) -> &[u8] {
    answer.proof.as_deref().unwrap()
}

/// The first and the last second in which every signature for the name is valid.
fn signed_time(test: &Test, name: &str) -> (u64, u64) {
    let answer = test.resolve(name).unwrap();
    let proved =
        proof::check(signed(&answer), &answer.input, std::slice::from_ref(&test.dns.anchor), REGTEST, now()).unwrap();
    (proved.valid_from, proved.valid_until)
}

/// Leaves out the records of one type in the answer and in the section behind it.
fn without(answer: &[u8], kind: RecordType) -> Vec<u8> {
    let mut answer = Message::from_vec(answer).unwrap();
    answer.answers.retain(|record| record.record_type() != kind);
    answer.authorities.retain(|record| record.record_type() != kind);
    answer.to_vec().unwrap()
}

fn unsigned_answers(test: &Test, alice: &str) {
    let (name, wildcard) = ("alice@names.example", "any@wild.cases.example");
    let invalid = || refusal(ProofError::Signature);
    let whole = || Ok(alice.to_owned());
    let at = |name, now| {
        let answer = test.resolver.resolve(name, false, REGTEST, || now);
        answer.map(|answer| answer.uri).map_err(|e| e.to_string())
    };
    test.proxy.honest();
    let zone = test.both("mixed@unsigned.example");
    let accepted = [test.both(name), test.both(wildcard)];
    test.change_texts(|answer| without(&answer, RecordType::RRSIG));
    let signature = test.both(name);
    test.proxy.change(|query, answer| {
        DnsReply::Message(if query.query_type() == RecordType::DS { without(&answer, RecordType::DS) } else { answer })
    });
    let parent = test.both(name);
    test.change_texts(|answer| without(&answer, RecordType::NSEC3));
    let other_name = test.both(wildcard);
    test.proxy.change(|_, mut answer| {
        // the bit of an answer that the server has checked
        answer[3] &= !0x20;
        DnsReply::Message(answer)
    });
    let mark = test.both(name);
    test.proxy.honest();
    let [accepted_name, accepted_wildcard] = accepted;
    // the invoice of this record ends later than the signatures
    let long = "mixed@cases.example";
    let (from, until) = signed_time(test, long);
    assert!(from < now() && now() < until, "{from} to {until}");
    table(
        "REQ-125",
        "unsigned-refused",
        [
            ("a zone without signatures", zone, invalid()),
            ("a record without its signature", signature, invalid()),
            ("no key in the parent zone", parent, invalid()),
            ("a wildcard without the proof that no other name matches", other_name, invalid()),
            ("an answer that the server does not mark", mark, refusal(ResolveError::NotSigned)),
            ("one second before the time of the signatures", at(long, from - 1), refusal(ProofError::NotYetValid)),
            ("the first second of the signatures", at(long, from), marked("mixed")),
            ("the last second of the signatures", at(long, until), marked("mixed")),
            ("one second after the time of the signatures", at(long, until + 1), refusal(ProofError::Expired)),
            ("the whole answer", accepted_name, whole()),
            ("the whole answer with the wildcard", accepted_wildcard, marked("wildcard")),
        ],
    );
}

/// What came out of many changed inputs.
#[derive(Default)]
struct Outcomes {
    refused: usize,
    same: usize,
    other: usize,
    panics: usize,
}

impl Outcomes {
    /// Runs the resolver or the check of a proof, which gives a URI or refuses the input.
    fn count(&mut self, uri: &str, run: impl FnOnce() -> Option<String>) {
        match catch_unwind(AssertUnwindSafe(run)) {
            Err(_) => self.panics += 1,
            Ok(None) => self.refused += 1,
            Ok(Some(found)) if found == uri => self.same += 1,
            Ok(Some(_)) => self.other += 1,
        }
    }

    fn text(&self) -> String {
        let Outcomes { refused, same, other, panics } = self;
        format!("{refused} refused, {same} with the same URI, {other} with another URI, {panics} panics")
    }
}

fn changed_answers(test: &Test, alice: &str) {
    let name = "alice@names.example";
    let answer = test.resolve(name).unwrap();
    // one bit of the signature of each kind of record
    let kinds = [RecordType::TXT, RecordType::DNSKEY, RecordType::DS];
    let mut found = kinds.map(|kind| {
        test.proxy.change(move |query, mut answer| {
            if query.query_type() == kind {
                // the signature is the last record before the empty OPT record
                let place = answer.len() - 11 - 1;
                answer[place] ^= 1;
            }
            DnsReply::Message(answer)
        });
        (kind.to_string(), test.both(name))
    });
    let signatures =
        found.each_ref().map(|(kind, result)| format!("{kind}: {}", result.as_ref().unwrap_or_else(|e| e)));
    found.sort();
    test.proxy.honest();
    let whole = test.both(name);

    let seed = rand::random::<u64>();
    println!("seed of the changes: {seed}");
    let (bytes, messages) = (changed_bytes(test, &answer, seed), changed_messages(test, name, alice, seed));
    let fact = format!(
        "changed signature of {}; proofs with one changed byte: {}; one changed message of the server: {}",
        signatures.join(", "),
        bytes.text(),
        messages.text()
    );
    let expected = ["DNSKEY", "DS", "TXT"].map(|kind| (kind.to_owned(), refusal(ProofError::Signature)));
    let wrong = [bytes.other, bytes.panics, messages.other, messages.panics];
    // most changes hit a byte that counts
    let sharp = bytes.refused > bytes.same && messages.refused > messages.same;
    let found = (found, whole, wrong, sharp);
    equal("REQ-125", "changed-signature-refused", found, (expected, Ok(alice.to_owned()), [0; 4], true), fact);
}

/// Changes single bytes of the proof.
fn changed_bytes(test: &Test, answer: &Answer, seed: u64) -> Outcomes {
    const SAMPLES: usize = 400;
    let anchors = [test.dns.anchor.clone()];
    let time = now();
    let sample = |thread: usize| {
        let mut random = StdRng::seed_from_u64(seed.wrapping_add(thread as u64));
        let mut outcomes = Outcomes::default();
        for _ in 0..SAMPLES / THREADS {
            let mut proof = signed(answer).to_vec();
            let place = random.random_range(0..proof.len());
            proof[place] ^= random.random_range(1..=u8::MAX);
            outcomes.count(&answer.uri, || {
                proof::check(&proof, &answer.input, &anchors, REGTEST, time).ok().map(|proved| proved.uri)
            });
        }
        outcomes
    };
    let mut all = Outcomes::default();
    thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS).map(|thread| scope.spawn(move || sample(thread))).collect();
        for part in threads.into_iter().map(|thread| thread.join().unwrap()) {
            all.refused += part.refused;
            all.same += part.same;
            all.other += part.other;
            all.panics += part.panics;
        }
    });
    all
}

/// Changes one of the answers for each query of the name: a byte, the length or the whole content.
fn changed_messages(test: &Test, name: &str, uri: &str, seed: u64) -> Outcomes {
    const ROUNDS: u64 = 200;
    let resolver = test.resolver.clone().with_limit(Duration::from_secs(5));
    test.proxy.honest();
    resolver.resolve(name, false, REGTEST, now).unwrap();
    let (_, answers) = test.proxy.count();
    let mut outcomes = Outcomes::default();
    for round in 0..ROUNDS {
        let mut random = StdRng::seed_from_u64(seed.wrapping_add(round));
        let (mut index, changed) = (0, random.random_range(1..=answers));
        test.proxy.change(move |_, mut answer| {
            index += 1;
            if index != changed {
                return DnsReply::Message(answer);
            }
            let place = random.random_range(0..answer.len());
            match random.random_range(0..10) {
                0 => answer.truncate(place),
                1 => answer.extend((0..random.random_range(1..40_000)).map(|_| random.random::<u8>())),
                2 => random.fill(&mut answer[12..]),
                3 => return DnsReply::Cut(answer),
                _ => answer[place] ^= random.random_range(1..=u8::MAX),
            }
            DnsReply::Message(answer)
        });
        outcomes.count(uri, || resolver.resolve(name, false, REGTEST, now).ok().map(|answer| answer.uri));
    }
    test.proxy.honest();
    outcomes
}

fn several_records(test: &Test) {
    let several = || refusal(ProofError::SeveralUris);
    table(
        "REQ-125",
        "two-bitcoin-records-refused",
        [
            ("two records with bitcoin:", test.both("two@cases.example"), several()),
            ("one with bitcoin: and one with BITCOIN:", test.both("two-cases@cases.example"), several()),
            ("one beside another text", test.both("mixed@cases.example"), marked("mixed")),
        ],
    );
}

fn other_anchors(test: &Test, alice: &str) {
    let name = "alice@names.example";
    let own = &test.dns.anchor;
    let text = own.to_string();
    let last = if text.ends_with('0') { "1" } else { "0" };
    let changed: Anchor = format!("{}{last}", &text[..text.len() - 1]).parse().unwrap();
    let library = |resolver: Resolver| {
        resolver.resolve(name, false, REGTEST, now).map(|answer| answer.uri).map_err(|e| e.to_string())
    };
    let with =
        |anchors: &[&Anchor]| library(test.resolver.clone().with_anchors(anchors.iter().copied().cloned().collect()));
    let public = agree(library(Resolver::new(test.proxy.address())), test.program(name, None, &[]));
    let digest = agree(with(&[&changed]), test.program(name, Some(&changed), &[]));
    let invalid = || refusal(ProofError::Signature);
    table(
        "REQ-125",
        "other-trust-anchor-refused",
        [
            ("the keys of the public root", public, invalid()),
            ("a digest with one changed digit", digest, invalid()),
            ("no key", with(&[]), invalid()),
            ("the key of the root", test.both(name), Ok(alice.to_owned())),
            ("both keys", with(&[&changed, own]), Ok(alice.to_owned())),
        ],
    );
}

fn other_names(test: &Test, alice: &str) {
    let bob = invoice_uri(now() + DAY, 30);
    let zone = test.dns.zone("names.example");
    zone.set("bob", &bob, MAX_TTL).unwrap();
    // the server gives the valid answer for another name
    let instead = |other: &str| {
        let answer = ask(test.dns.server, &format!("{other}.example"), RecordType::TXT);
        test.change_texts(move |_| answer.clone());
        let found = test.both("alice@names.example");
        test.proxy.honest();
        found
    };
    let name = instead("bob.user._bitcoin-payment.names");
    let domain = instead("alice.user._bitcoin-payment.other");
    let (of_bob, anchors) = (test.resolve("bob@names.example").unwrap(), [test.dns.anchor.clone()]);
    let check = |name| {
        let proved = proof::check(signed(&of_bob), &input::read(name).unwrap(), &anchors, REGTEST, now());
        proved.map(|proved| proved.uri).map_err(|e| e.to_string())
    };
    let other = || refusal(ProofError::OtherName);
    table(
        "REQ-125",
        "proof-for-other-name-refused",
        [
            ("the answer for bob instead of alice", name, other()),
            ("the answer for alice of another domain", domain, other()),
            ("the proof for bob, read for alice", check("alice@names.example"), other()),
            ("the proof for bob, read for bob", check("bob@names.example"), Ok(bob.clone())),
            ("bob", test.both("bob@names.example"), Ok(bob)),
            ("alice", test.both("alice@names.example"), Ok(alice.to_owned())),
        ],
    );
    zone.remove("bob").unwrap();
}

fn records_that_are_no_instruction(test: &Test) {
    for (name, why) in [
        ("address@cases.example", UriError::Scheme.into()),
        ("text-only@cases.example", ProofError::NoUri),
        ("loop@cases.example", ProofError::OtherName),
    ] {
        assert_eq!(test.both(name), refusal(why), "{name}");
    }
    // the nameserver has removed the record of bob
    for name in ["bob@names.example", "nobody@names.example", "alice@nowhere.example", "wild@cases.example"] {
        assert_eq!(test.both(name), refusal(ResolveError::NoRecord), "{name}");
    }
    // an RSA key of 512 bits for the root, which signs nothing
    let answer = test.resolve("alice@names.example").unwrap();
    let mut key = vec![1, 0, 3, 8, 1, 3];
    key.extend([0xff; 64]);
    let head = [&[0, 0, 48, 0, 1, 0, 0, 0, 60, 0][..], &[key.len() as u8]].concat();
    let anchors = [test.dns.anchor.clone()];
    let weak = proof::check(&[signed(&answer), &head, &key].concat(), &answer.input, &anchors, REGTEST, now());
    assert_eq!(weak, Err(ProofError::WeakKey));

    let silent = test.resolver.clone().with_limit(Duration::from_millis(300));
    test.proxy.change(|_, _| DnsReply::Silence);
    assert_eq!(silent.resolve("alice@names.example", false, REGTEST, now), Err(ResolveError::TimeLimit));
    test.proxy.honest();
}

/// The texts of the test vectors with 60 characters that start with k1 and are no alias.
fn aliases(test: &Test) {
    let vectors: Value = serde_json::from_str(include_str!("../../../../spec/free-v1/aliases.json")).unwrap();
    let right = vectors["aliases"][0]["alias"].as_str().unwrap();
    let uri = invoice_uri(now() + DAY, 20);
    let zone = test.dns.zone("names.example");
    zone.set(right, &uri, MAX_TTL).unwrap();
    assert_eq!(content(&zone).get(right), Some(&(uri.clone(), MAX_TTL)));
    let right = format!("{right}@names.example");
    for (case, text, why) in [
        ("bad-checksum-refused", "bad checksum", AliasError::Checksum),
        ("bech32-checksum-refused", "checksum of Bech32", AliasError::Checksum),
        ("not-a-key-refused", "no BIP 340 key: 5 is no x coordinate", AliasError::Key),
        ("mixed-case-refused", "mixed case", AliasError::MixedCase),
    ] {
        let wrong = vectors["refused"][text].as_str().unwrap();
        assert!(wrong.len() == right.find('@').unwrap() && wrong.starts_with("k1"), "{wrong}");
        test.proxy.honest();
        let wrong = format!("{wrong}@names.example");
        // the confirmation of the user changes nothing
        let confirmed = test.resolver.resolve(&wrong, true, REGTEST, now).map(|answer| answer.uri);
        let (found, confirmed) = (test.both(&wrong), confirmed.map_err(|e| e.to_string()));
        let (connections, queries) = test.proxy.count();
        test.proxy.honest();
        let accepted = [test.both(&right), test.both(&right.to_uppercase())];
        let (_, sent) = test.proxy.count();
        let fact = format!(
            "{wrong}: {}, {queries} queries; the right alias: {sent} queries",
            found.as_ref().unwrap_or_else(|e| e)
        );
        let why = || refusal(InputError::from(why));
        let expected = ([why(), why()], (0, 0), [Ok(uri.clone()), Ok(uri.clone())], true);
        equal("REQ-127", case, ([found, confirmed], (connections, queries), accepted, sent > 0), expected, fact);
    }
    zone.remove(right.split('@').next().unwrap()).unwrap();
}

/// The resolver sends no query for a name that is nearly an alias before the user confirms it.
fn near_aliases(test: &Test) {
    let uri = invoice_uri(now() + DAY, 20);
    let zone = test.dns.zone("names.example");
    for name in [&ALIAS[..57], &ALIAS[..59], &format!("{ALIAS}q"), &"a".repeat(57), &"a".repeat(63)] {
        zone.set(name, &uri, MAX_TTL).unwrap();
        let text = format!("{name}@names.example");
        test.proxy.honest();
        assert_eq!((test.both(&text), test.proxy.count()), (refusal(ResolveError::AskFirst), (0, 0)), "{name}");
        let answer = test.resolver.resolve(&text, true, REGTEST, now);
        assert_eq!(answer.map(|answer| answer.uri).as_ref(), Ok(&uri), "{name}");
        assert_eq!(test.program(&text, Some(&test.dns.anchor), &["--confirmed"]).as_ref(), Ok(&uri), "{name}");
        let queries = test.proxy.queries();
        assert_eq!(queries[0].name().to_ascii(), format!("{name}.user._bitcoin-payment.names.example."));
        zone.remove(name).unwrap();
    }
    test.proxy.honest();
    let short = "a".repeat(56);
    assert_eq!(test.uri(&format!("{short}@names.example")), Err(ResolveError::NoRecord));
    assert_eq!(test.proxy.count(), (1, 1));
}

/// The record with the address of the log of a domain.
fn log_address(test: &Test) {
    let domain = "names.example";
    let (zone, no_record) = (test.dns.zone(domain), || refusal(ResolveError::NoRecord));
    let names = content(&zone);
    assert_eq!(test.address(domain), no_record());
    let set = |zone: &Zone, address: &str| zone.change(&[Change::Address { address }]);
    let [first, second] = ["http://127.0.0.1:1".to_owned(), format!("http://127.0.0.1:1/{}", "a".repeat(300))];
    // the key of another domain
    let other = Zone::new(test.dns.server, domain, &key("other.example")).unwrap();
    assert_eq!(set(&other, &first), Err(Refusal::Zone.into()));
    assert_eq!(test.address(domain), no_record());

    let [found_first, found_second, again] = [&first, &second, &second].map(|address| {
        set(&zone, address).unwrap();
        test.address(domain)
    });
    // the address is no name of the zone
    assert_eq!(content(&zone), names);
    let near = test.address("near.cases.example");
    table(
        "REQ-144",
        "address-with-dnssec",
        [
            ("the address that the nameserver writes", found_first, Ok(first.clone())),
            ("a longer one instead of it", found_second, Ok(second.clone())),
            ("the same one again", again, Ok(second.clone())),
            ("another domain with a CNAME to it", near, Ok(second.clone())),
        ],
    );
    let several = || refusal(ProofError::SeveralAddresses);
    let form = || refusal(ProofError::Address);
    table(
        "REQ-144",
        "one-address-only",
        [
            ("two addresses", test.address("two.cases.example"), several()),
            ("one beside another text", test.address("mixed.cases.example"), several()),
            ("one without encryption", test.address("open.cases.example"), form()),
            ("one with more than the address", test.address("id.cases.example"), form()),
        ],
    );

    let zone = test.address("unsigned.example");
    test.change_texts(|answer| without(&answer, RecordType::RRSIG));
    let signature = test.address(domain);
    test.change_texts(|mut answer| {
        // the first byte of the address, behind its length
        let start = answer.windows(5).position(|part| part == b"http:").unwrap();
        answer[start + 7] ^= 1;
        answer
    });
    let changed = test.address(domain);
    let answer = ask(test.dns.server, "_rgb-names.two.cases.example", RecordType::TXT);
    test.change_texts(move |_| answer.clone());
    let other = test.address(domain);
    test.proxy.honest();
    let invalid = || refusal(ProofError::Signature);
    table(
        "REQ-144",
        "unsigned-address-refused",
        [
            ("a zone without signatures", zone, invalid()),
            ("the record without its signature", signature, invalid()),
            ("a changed address", changed, invalid()),
            ("the address of another domain", other, refusal(ProofError::OtherName)),
            ("the whole answer", test.address(domain), Ok(second)),
        ],
    );
}
