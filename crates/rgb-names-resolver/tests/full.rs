//! The full mode against a signed DNS zone and nameservers on this computer. Some of them lie, are late or are silent.
use std::cell::Cell;
use std::fs;
use std::net::TcpListener;
use std::time::Duration;

use rgb_names::audit_log::Rules;
use rgb_names::root::ChainNet;
use rgb_names::select::NoAnswer;
use rgb_names::spec::RULE_SET;
use rgb_names::text::Body;
use rgb_names_chain::SourceError;
use rgb_names_check::{equal, holds, refused};
use rgb_names_resolver::http::{Address, Client};
use rgb_names_resolver::logs::{MAX_PART, id_text};
use rgb_names_resolver::{Checked, Domains, Entry, Full, FullAnswer, FullError, ProofError, ResolveError, Resolver};
use rgb_names_testkit::free_name::marked_uri;
use rgb_names_testkit::nameserver::{problem, root as root_json};
use rgb_names_testkit::token::NOW;
use rgb_names_testkit::{
    FreeName, NETWORK, Owner, Registrar, SoldName, TestChain, TestNameserver, TestSource, TestZone, entry,
    regtest_rules, sale,
};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::{MAX_CONSIGNMENT, Proof, Reason, check};
use serde_json::json;

const START: u32 = 1_000;
const END: u32 = START + 50;
const ALICE: &str = "alice@names.example";

fn registrar() -> Registrar {
    Registrar::new(Rules { rule_set: RULE_SET, ..regtest_rules(2) }, START)
}

/// A registrar that sold `alice` to the owner with this test key.
fn alice(owner: u8) -> SoldName {
    SoldName::new(registrar(), "alice", Owner::new(owner), END)
}

/// A nameserver with everything that there is about the name now.
fn nameserver(name: &SoldName) -> TestNameserver {
    let nameserver = TestNameserver::new(name.registrar.log_files(), MAX_PART);
    nameserver.set_proof(&name.proof());
    nameserver
}

/// A nameserver that has only texts of free names.
fn without_logs() -> TestNameserver {
    TestNameserver::new(LogFiles::new(NETWORK, RULE_SET, registrar().root(), 1), MAX_PART)
}

fn root_of(name: &SoldName) -> [u8; 32] {
    name.registrar.root().to_byte_array()
}

/// The URI in the record of the holder.
fn uri_of(name: &SoldName) -> String {
    match &name.record(1).statement().body {
        Body::Record { uri } => uri.clone(),
        Body::Delegation { .. } => unreachable!("a record"),
    }
}

/// The payer trusts only the key of the zone, and has a source at the chain of the test.
struct Payer {
    zone: TestZone,
    /// So often the payer opened the source.
    opened: Cell<usize>,
}

impl Payer {
    /// The zone gives this URI for the name.
    fn new(name: &str, uri: &str) -> Self {
        let zone = TestZone::new(NOW);
        zone.set(name, uri);
        Payer { zone, opened: Cell::new(0) }
    }

    fn resolver(&self) -> Resolver {
        Resolver::new(self.zone.address).with_anchors(vec![self.zone.anchor.parse().unwrap()])
    }

    fn full(&self, root: [u8; 32], nameservers: &[&TestNameserver]) -> Full {
        without_dns(root, nameservers).with_dns(self.resolver())
    }

    fn ask(&self, full: &Full, name: &str, chain: &TestChain) -> Result<FullAnswer, FullError> {
        self.ask_at(full, name, chain, || NOW)
    }

    fn ask_at(
        &self,
        full: &Full,
        name: &str,
        chain: &TestChain,
        clock: impl Fn() -> u64,
    ) -> Result<FullAnswer, FullError> {
        let open = || {
            self.opened.set(self.opened.get() + 1);
            Ok(Box::new(TestSource::new(chain)) as _)
        };
        full.resolve(name, false, NETWORK, Some(&open), clock)
    }
}

/// The full mode of a payer who names no DNS server.
fn without_dns(root: [u8; 32], nameservers: &[&TestNameserver]) -> Full {
    let nameservers = nameservers.iter().map(|nameserver| nameserver.address.parse().unwrap()).collect();
    Full::new(Domains::One(Entry { root: Some(root), nameservers })).with_client(Client::new(Duration::from_secs(5)))
}

/// The holder of a readable name, as `transaction:output`.
fn holder(answer: &FullAnswer) -> String {
    match &answer.checked {
        Checked::Readable(verified) => verified.holder.output.outpoint.to_string(),
        Checked::Free(_) => "the key of the alias".into(),
    }
}

/// The word for the payer.
fn word(error: &FullError) -> String {
    match error {
        FullError::NotHeld { says, .. } => says.to_string(),
        other => panic!("{other}"),
    }
}

#[test]
fn a_right_answer_and_a_wrong_record_in_the_zone() {
    let mut name = alice(21);
    name.move_to(Owner::new(22));
    let (nameserver, right) = (nameserver(&name), uri_of(&name));
    let payer = Payer::new(ALICE, &right);
    let full = payer.full(root_of(&name), &[&nameserver]);
    let ask = || payer.ask(&full, ALICE, &name.registrar.chain);

    let found = ask().unwrap();
    let Checked::Readable(verified) = &found.checked else { panic!("a readable name") };
    let end = verified.holder.held.end;
    let fact = format!("root {}, holder {}, end at height {end}", id_text(name.registrar.root()), holder(&found));
    equal(
        "REQ-126",
        "full-check-ok",
        (&found.answer.uri, holder(&found), found.root, end, found.faults.0.len()),
        (&right, name.token.coin.to_string(), root_of(&name), END, 0),
        fact,
    );

    // the owner of the zone signs another invoice
    let wrong = marked_uri("other", None);
    payer.zone.set(ALICE, &wrong);
    let light = payer.resolver().resolve(ALICE, false, NETWORK, || NOW).unwrap();
    assert_eq!(light.uri, wrong, "the light mode trusts the zone");
    let detected = ask();
    refused("REQ-126", "wrong-dns-record-detected", detected.as_ref(), &format!("gives {right}; pay to neither"));
    assert!(matches!(detected, Err(FullError::OtherUri { dns, signed, .. }) if (&dns, &signed) == (&wrong, &right)));

    payer.zone.set(ALICE, &right);
    assert_eq!(ask().unwrap().answer.uri, right);
    // without a record the check of the holder still comes furthest, also beside a history that is none
    nameserver.set_proof(&Proof { texts: vec![], ..name.proof() });
    let liar = TestNameserver::new(name.registrar.log_files(), MAX_PART);
    liar.set_proof(&Proof { consignment: Some(vec![0xff; 9]), texts: vec![], ..name.proof() });
    let error = payer.ask(&payer.full(root_of(&name), &[&liar, &nameserver]), ALICE, &name.registrar.chain);
    assert_eq!(no_record(error), NoAnswer::NoRecord);
    nameserver.set_proof(&name.proof());
    // a record that the nameserver does not put into the zone
    payer.zone.remove(ALICE);
    assert!(matches!(ask(), Err(FullError::Light(ResolveError::NoRecord))));
}

#[test]
fn a_payer_who_asks_no_dns() {
    let mut name = alice(21);
    let before = nameserver(&name);
    name.move_to(Owner::new(22));
    let (good, stranger) = (nameserver(&name), TestNameserver::new(name.registrar.log_files(), MAX_PART));
    let own_invoice = name.statement(9, Body::Record { uri: marked_uri("stranger", None) });
    stranger.set_proof(&Proof { texts: vec![Owner::new(31).sign(own_invoice).encode()], ..name.proof() });
    let (root, uri, chain) = (root_of(&name), uri_of(&name), &name.registrar.chain);
    let payer = Payer::new(ALICE, &marked_uri("other", None));
    let ask = |nameserver| payer.ask(&without_dns(root, &[nameserver]), ALICE, chain);

    // the zone has another invoice or none, which only a payer who asks the DNS sees
    assert!(matches!(payer.ask(&payer.full(root, &[&good]), ALICE, chain), Err(FullError::OtherUri { .. })));
    payer.zone.queries();
    let beside_false = ask(&good).unwrap();
    payer.zone.remove(ALICE);
    let beside_none = ask(&good).unwrap();
    let (answers, asked) = ([&beside_false, &beside_none].map(|found| found.answer.uri.clone()), payer.zone.queries());
    let fact = format!("twice the URI that {} signed, and {} questions to the DNS", holder(&beside_none), asked.len());
    equal("REQ-140", "full-check-without-the-dns", (answers, asked), ([uri.clone(), uri], vec![]), fact);
    assert_eq!((beside_none.answer.proof, holder(&beside_false)), (None, name.token.coin.to_string()));

    // the nameserver has an invoice that somebody else signed, or the log and the proof of the former holder
    let refusal = ask(&stranger);
    assert!(matches!(&refusal, Err(FullError::Refused { refusal, .. }) if refusal.check == check::RECORD));
    refused("REQ-140", "false-nameserver-refused-without-the-dns", refusal, "no record");
    assert_eq!(word(&ask(&before).unwrap_err()), "not proven");
}

#[test]
fn the_local_file_says_which_root_counts() {
    let name = alice(21);
    let (nameserver, uri) = (nameserver(&name), uri_of(&name));
    let payer = Payer::new(ALICE, &uri);
    payer.zone.set("alice@other.example", &uri);
    let (folder, root) = (tempfile::tempdir().unwrap(), id_text(name.registrar.root()));
    let file = folder.path().join("domains.json");
    let entry = json!({ "root": root, "nameservers": [nameserver.address] });
    let without_root = json!({ "nameservers": [nameserver.address] });
    let domains = json!({ "domains": { "names.example": entry, "free.example": without_root } });
    fs::write(&file, domains.to_string()).unwrap();
    let full = Full::new(Domains::read(&file).unwrap()).with_dns(payer.resolver());
    let ask = |name: &str, chain| payer.ask(&full, name, chain);

    let found = ask(ALICE, &name.registrar.chain).unwrap();
    payer.zone.queries();
    nameserver.requests();
    for domain in ["other.example", "free.example", "below.names.example"] {
        let error = ask(&format!("alice@{domain}"), &name.registrar.chain).unwrap_err();
        assert!(matches!(&error, FullError::NoEntry(found) if found == domain), "{error}");
    }
    let asked = payer.zone.queries().len() + nameserver.requests().len();
    let fact = format!("root {root} for names.example, and 0 questions about 3 domains without a root");
    equal("REQ-126", "root-from-local-file", (id_text(found.root.into()), asked), (root, 0), fact);

    let error = full.resolve(ALICE, false, NETWORK, None, || NOW).unwrap_err();
    assert!(matches!(error, FullError::NoSource));
}

#[test]
fn the_dns_says_where_the_log_is() {
    let name = alice(21);
    let (nameserver, uri, chain) = (nameserver(&name), uri_of(&name), &name.registrar.chain);
    let payer = Payer::new(ALICE, &uri);
    let full = payer.full(root_of(&name), &[]);
    let ask = || payer.ask(&full, ALICE, chain);
    let nowhere = "the DNS does not say where the log of names.example is";

    refused("REQ-144", "no-address-no-answer", ask(), &format!("{nowhere}: the DNS server says that the name has no"));
    for wrong in ["http://names.example", "https://names.example/", "names.example", ""] {
        payer.zone.set_address("names.example", wrong);
        let error = ask().unwrap_err();
        let is_form = matches!(&error, FullError::Address { why: ResolveError::Proof(ProofError::Address), .. });
        assert!(is_form && error.to_string().starts_with(nowhere), "{wrong}: {error}");
    }

    payer.zone.set_address("names.example", &nameserver.address);
    payer.zone.queries();
    let found = ask().unwrap();
    let first = payer.zone.queries().swap_remove(0);
    let from = |found: &FullAnswer| found.nameservers.iter().map(Address::to_string).collect::<Vec<_>>();
    equal(
        "REQ-144",
        "address-from-the-dns",
        (first.as_str(), from(&found), &found.answer.uri, holder(&found)),
        ("_rgb-names.names.example.", vec![nameserver.address.clone()], &uri, name.token.coin.to_string()),
        format!("the record at {first} gives {}, and its log and proof are good", nameserver.address),
    );

    // outside of regtest no domain leads to a program on the computer of the payer
    nameserver.requests();
    let open = || Ok(Box::new(TestSource::new(chain)) as _);
    let networks = [ChainNet::BitcoinMainnet, ChainNet::BitcoinSignet, ChainNet::BitcoinTestnet4];
    let asked = networks.map(|network| full.resolve(ALICE, false, network, Some(&open), || NOW));
    let is_refused = |asked: &Result<_, _>| matches!(asked, Err(FullError::OwnComputer(at)) if at == "names.example");
    let found = (asked.each_ref().map(is_refused), nameserver.requests().len());
    let address = &nameserver.address;
    let fact = format!("{address} refused on mainnet, signet and testnet4: {:?}, {} questions to it", found.0, found.1);
    equal("REQ-144", "own-computer-refused", found, ([true; 3], 0), fact);

    // the zone leads to the log of another registrar, who sold the name too
    let second = Registrar::new(Rules { rule_set: RULE_SET, ..regtest_rules(3) }, START);
    let other = SoldName::new(second, "alice", Owner::new(31), END);
    let served = self::nameserver(&other);
    payer.zone.set_address("names.example", &served.address);
    let reason = "the domain names.example serves another root than";
    refused("REQ-144", "address-of-another-log-refused", ask(), reason);

    // the nameserver that the user names comes first
    served.requests();
    payer.zone.queries();
    let found = payer.ask(&payer.full(root_of(&name), &[&nameserver]), ALICE, chain);
    let found = found.map(|found| from(&found)).map_err(|e| e.to_string());
    let asked = payer.zone.queries().iter().filter(|name| name.starts_with("_rgb-names")).count();
    let fact = format!("{asked} questions about the address, {} to its server", served.requests().len());
    equal("REQ-144", "named-nameserver-comes-first", (found, asked), (Ok(vec![nameserver.address.clone()]), 0), fact);

    // a free name has its proof there too
    let free = FreeName::new(7);
    let at = format!("{}@names.example", free.alias);
    let of_key = marked_uri("a", None);
    served.set_proof(&free.proof(&[free.record(1, NOW + 1_000, &of_key)]));
    payer.zone.set(&at, &of_key);
    let found = payer.ask(&full, &at, chain).unwrap();
    assert_eq!((found.answer.uri.as_str(), from(&found)), (of_key.as_str(), vec![served.address.clone()]));
    // without a DNS server nobody says where to ask
    for name in [ALICE, &at] {
        let error = payer.ask(&without_dns(root_of(&other), &[]), name, chain).unwrap_err();
        assert!(matches!(&error, FullError::NoNameserver(domain) if domain == "names.example"), "{error}");
    }
}

#[test]
fn another_root_of_the_domain() {
    // both registrars sold the name, and the domain serves only the second one
    let second = Registrar::new(Rules { rule_set: RULE_SET, ..regtest_rules(3) }, START);
    let (own, other) = (alice(21), SoldName::new(second, "alice", Owner::new(31), END));
    assert_ne!(root_of(&own), root_of(&other));
    let (served, uri) = (nameserver(&other), uri_of(&other));
    let payer = Payer::new(ALICE, &uri);
    let ask = |root| payer.ask(&payer.full(root, &[&served]), ALICE, &other.registrar.chain);

    let expected = id_text(own.registrar.root());
    let reason = format!("the domain names.example serves another root than {expected}, which the user names");
    let refusal = ask(root_of(&own));
    assert!(matches!(refusal, Err(FullError::OtherRoot { .. })));
    refused("REQ-126", "other-root-of-domain-refused", refusal, &reason);
    assert_eq!(holder(&ask(root_of(&other)).unwrap()), other.token.coin.to_string());

    // the nameserver puts the expected root ID over the logs and the proof of the other root
    let mut lie = root_json(&served.files());
    lie["root"] = json!(expected);
    served.set("/v1/root", (200, lie.to_string().into_bytes()));
    served.set_proof(&Proof { root: root_of(&own), ..other.proof() });
    assert!(matches!(ask(root_of(&own)), Err(FullError::OtherRoot { .. })));

    // a new nameserver has the right root and no log yet
    let error = payer.ask(&payer.full(root_of(&own), &[&without_logs()]), ALICE, &own.registrar.chain).unwrap_err();
    assert!(word(&error) == "not proven" && error.to_string().contains("does not have the log of its root yet"));
}

#[test]
fn an_old_log_and_a_nameserver_that_lies() {
    // the first holder sells the name on, and one nameserver does not say so
    let mut name = alice(21);
    let (old, before, root) = (nameserver(&name), name.token.coin, root_of(&name));
    let old_uri = marked_uri("old", None);
    let old_record = name.owner.sign(name.statement(9, Body::Record { uri: old_uri.clone() })).encode();
    old.set_proof(&Proof { texts: vec![old_record.clone()], ..name.proof() });
    let payer = Payer::new(ALICE, &old_uri);
    let chain = name.registrar.chain.clone();
    assert_eq!(holder(&payer.ask(&payer.full(root, &[&old]), ALICE, &chain).unwrap()), before.to_string());

    name.move_to(Owner::new(22));
    name.registrar.append(&[entry(&[sale("bob", 1, END)])]);
    name.settle();
    let (new, uri) = (nameserver(&name), uri_of(&name));
    // this one gives the new log with the old record, and this one ends each connection
    let liar = TestNameserver::new(name.registrar.log_files(), MAX_PART);
    liar.set_proof(&Proof { root, name: "alice".into(), consignment: None, texts: vec![old_record] });
    let silent = TestNameserver::false_one(name.registrar.root(), |_| problem(503, "busy"));
    let ask = |nameservers: &[&TestNameserver]| payer.ask(&payer.full(root, nameservers), ALICE, &name.registrar.chain);
    let mut words = vec![];
    for nameservers in [&[&old][..], &[&liar], &[&old, &liar, &silent]] {
        words.push(word(&ask(nameservers).unwrap_err()));
    }
    // with a good nameserver the wrong record of the zone shows
    assert!(matches!(ask(&[&old, &liar, &silent, &new]), Err(FullError::OtherUri { signed, .. }) if signed == uri));
    payer.zone.set(ALICE, &uri);
    let mut holders = vec![];
    for nameservers in [[&old, &liar, &silent, &new], [&new, &silent, &liar, &old]] {
        let found = ask(nameservers.as_slice()).unwrap();
        assert_eq!(found.faults.0.len(), 1);
        assert!(found.faults.to_string().contains(&silent.address), "{}", found.faults);
        holders.push(holder(&found));
    }
    let expected = (vec!["not proven".to_owned(); 3], vec![name.token.coin.to_string(); 2]);
    let fact = format!("3 times \"not proven\" without a good nameserver, and with one the holder {}", holders[0]);
    equal("REQ-126", "old-log-of-a-nameserver-names-no-other-holder", (words, holders), expected, fact);
}

#[test]
fn a_payer_that_keeps_the_logs_gets_only_what_is_new() {
    let mut name = alice(21);
    name.registrar.append(&[entry(&[sale("bob", 1, END)])]);
    name.settle();
    let (served, payer) = (nameserver(&name), Payer::new(ALICE, &uri_of(&name)));
    let folder = tempfile::tempdir().unwrap();
    let full = payer.full(root_of(&name), &[&served]).with_logs(folder.path().join("logs"));
    let log = format!("GET /v1/logs/{}", id_text(name.registrar.root()));
    let ask = |chain: &TestChain| {
        assert_eq!(holder(&payer.ask(&full, ALICE, chain).unwrap()), name.token.coin.to_string());
        served.requests().swap_remove(1)
    };
    assert_eq!(ask(&name.registrar.chain), log);
    // the nameserver shows its last append again
    let before = served.files().log(name.registrar.root()).unwrap().appends().iter().rev().nth(1).unwrap().tx;
    assert_eq!(ask(&name.registrar.chain), format!("{log}?after={before}"));

    // the kept logs show that the ones of the nameserver are old
    name.registrar.append(&[entry(&[sale("dave", 2, END)])]);
    name.settle();
    let old = std::mem::replace(&mut *served.files(), name.registrar.log_files());
    payer.ask(&full, ALICE, &name.registrar.chain).unwrap();
    *served.files() = old;
    let carol = |full: &Full| word(&payer.ask(full, "carol@names.example", &name.registrar.chain).unwrap_err());
    assert_eq!(carol(&full), "free");
    assert_eq!(carol(&payer.full(root_of(&name), &[&served])), "not proven");

    // a file that is no log
    let file = folder.path().join("logs").join(id_text(name.registrar.root())).join("other.rgb");
    fs::write(file, "no log").unwrap();
    assert!(matches!(payer.ask(&full, ALICE, &name.registrar.chain), Err(FullError::Logs(_))));
}

#[test]
fn a_name_that_the_registrar_sold_again() {
    let first = alice(21);
    let (old, root) = (nameserver(&first), root_of(&first));
    let mut registrar = first.registrar.clone();
    registrar.chain.mine_to(END + 30);
    let second = SoldName::new(registrar, "alice", Owner::new(22), END + 90);
    let (new, chain) = (nameserver(&second), &second.registrar.chain);
    let payer = Payer::new(ALICE, &uri_of(&second));
    let ask = |nameservers: &[&TestNameserver]| payer.ask(&payer.full(root, nameservers), ALICE, chain);
    assert_eq!(word(&ask(&[&old]).unwrap_err()), "not proven");
    assert_eq!(holder(&ask(&[&old, &new]).unwrap()), second.token.coin.to_string());
    assert_ne!(first.token.coin, second.token.coin);
}

#[test]
fn each_answer_without_a_holder_has_its_word_and_a_sentence() {
    let mut name = alice(21);
    name.registrar.append(&[entry(&[sale("young", 1, END)])]);
    let payer = Payer::new(ALICE, &uri_of(&name));
    let ask = |label: &str, chain: &TestChain| {
        let served = nameserver(&name);
        payer.ask(&payer.full(root_of(&name), &[&served]), &format!("{label}@names.example"), chain)
    };
    let chain = &name.registrar.chain;
    assert_eq!(holder(&ask("alice", chain).unwrap()), name.token.coin.to_string());
    payer.zone.queries();
    let (mut late, mut old, mut hidden) = (chain.clone(), chain.clone(), name.registrar.clone());
    late.mine_to(END + 1);
    old.is_old = true;
    // the chain has an append that no nameserver shows
    hidden.append(&[entry(&[sale("carol", 2, END)])]);
    hidden.chain.mine();
    for (label, chain, says, sentence) in [
        ("young", chain, "pending", "a sale or a renewal waits for its confirmations, ask again in some blocks"),
        ("nobody", chain, "free", "nobody holds the name"),
        ("alice", &late, "ended", "the term of the name has ended and nobody has renewed it"),
        ("carol", &hidden.chain, "not proven", "nothing proves who holds the name now, ask another nameserver too"),
        ("alice", &old, "unknown", "the source of Bitcoin data gives no sure answer, ask again later"),
    ] {
        let error = ask(label, chain).unwrap_err();
        assert_eq!(word(&error), says);
        let start = format!("the answer for {label} is \"{says}\": {sentence}, so nobody is paid (");
        assert!(error.to_string().starts_with(&start), "{error}");
    }
    // the source fails while the program reads the log
    let fails = |fault| word(&ask("alice", &chain.failing(fault)).unwrap_err());
    let faults = [SourceError::Cut, SourceError::InitialDownload, SourceError::MissingBlocks { blocks: 5, headers: 6 }];
    let fact = "with a cut answer and with a node that still loads";
    equal("REQ-34", "error-is-unknown", faults.map(fails), [(); 3].map(|()| "unknown".to_owned()), fact);
    equal("REQ-34", "time-out-is-unknown", fails(SourceError::TimeOut), "unknown".to_owned(), "with a late answer");
    assert_eq!(payer.zone.queries(), Vec::<String>::new(), "the DNS cannot name a holder");

    // a source that does not open, and a server that the user does not trust
    let served = nameserver(&name);
    let full = payer.full(root_of(&name), &[&served]);
    let closed = || Err(SourceError::TimeOut);
    let error = full.resolve(ALICE, false, NETWORK, Some(&closed), || NOW).unwrap_err();
    assert_eq!(word(&error), "unknown");
    let stranger = || {
        let mut source = TestSource::new(chain);
        (source.server, source.no_trust) = (Some("server:50002".into()), true);
        Ok(Box::new(source) as _)
    };
    let error = full.resolve(ALICE, false, NETWORK, Some(&stranger), || NOW).unwrap_err();
    assert_eq!(word(&error), "unknown");
}

#[test]
fn nameservers_without_an_answer() {
    let name = alice(21);
    let (good, chain) = (nameserver(&name), &name.registrar.chain);
    let payer = Payer::new(ALICE, &uri_of(&name));
    // one takes connections and says nothing, and nobody listens at the other address
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let nobody = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let addresses = [silent.local_addr().unwrap(), nobody].map(|address| format!("http://{address}"));
    let ask = |addresses: &[&str]| {
        let nameservers = addresses.iter().map(|address| address.parse::<Address>().unwrap()).collect();
        let entry = Entry { root: Some(root_of(&name)), nameservers };
        let full = Full::new(Domains::One(entry)).with_dns(payer.resolver());
        payer.ask(&full.with_client(Client::new(Duration::from_millis(300))), ALICE, chain)
    };
    let error = ask(&[&addresses[0], &addresses[1]]).unwrap_err();
    assert_eq!(word(&error), "not proven");
    assert!(addresses.iter().all(|address| error.to_string().contains(address)), "{error}");
    let found = ask(&[&addresses[0], &addresses[1], &good.address]).unwrap();
    assert_eq!((holder(&found), found.faults.0.len()), (name.token.coin.to_string(), 2));

    // bytes that are no answer
    for junk in [&b"{}"[..], b"", b"\xff\x00", b"[1,2]"] {
        let bytes = junk.to_vec();
        let liar = TestNameserver::false_one(name.registrar.root(), move |_| (200, bytes.clone()));
        assert_eq!(word(&ask(&[&liar.address]).unwrap_err()), "not proven");
        assert_eq!(ask(&[&liar.address, &good.address]).unwrap().faults.0.len(), 1);
        // the logs are good, and the proof is none
        let half = nameserver(&name);
        half.set("/v1/names/alice", (200, junk.to_vec()));
        let error = ask(&[&half.address]).unwrap_err();
        assert!(matches!(&error, FullError::Refused { refusal, .. } if refusal.check == check::RECORD), "{error}");
        assert_eq!(ask(&[&half.address, &good.address]).unwrap().faults.0.len(), 1);
    }
}

/// The payer of a free name, whose nameserver has these texts.
fn ask_free(payer: &Payer, name: &FreeName, texts: &[String]) -> Result<FullAnswer, FullError> {
    let nameserver = without_logs();
    nameserver.set_proof(&name.proof(texts));
    let full = payer.full([1; 32], &[&nameserver]);
    payer.ask(&full, &format!("{}@names.example", name.alias), &TestChain::new(START))
}

/// Why no record counts.
fn no_record(result: Result<FullAnswer, FullError>) -> NoAnswer {
    match result {
        Err(FullError::Refused { refusal, .. }) => match refusal.reason {
            Reason::Record(no) => no.why,
            other => panic!("{other}"),
        },
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_record_of_a_free_name() {
    let (name, uri) = (FreeName::new(7), marked_uri("a", None));
    let payer = Payer::new(&format!("{}@names.example", name.alias), &uri);
    let ask = |texts: &[String]| ask_free(&payer, &name, texts);

    let found = ask(&[name.record(1, NOW + 1_000, &uri)]).unwrap();
    let selected = found.checked.selected();
    let is_free = matches!(found.checked, Checked::Free(_)) && found.root == name.root;
    // the same text by another key does not count
    let foreign =
        Proof { name: name.alias.clone(), ..FreeName::new(8).proof(&[FreeName::new(8).record(1, NOW + 1_000, &uri)]) };
    assert_eq!(no_record(ask(&foreign.texts)), NoAnswer::NoRecord);
    let fact = format!("the record of {} with the URI {}", name.alias, found.answer.uri);
    holds(
        "REQ-128",
        "name-key-record-ok",
        is_free && selected.delegation.is_none() && found.answer.uri == uri && selected.uri == uri,
        fact,
    );

    let [delegation, record] = name.delegated(NOW + 500, NOW + 1_000, &uri);
    let found = ask(&[delegation.clone(), record.clone()]).unwrap();
    let selected = found.checked.selected();
    let by = selected.delegation.as_ref().map(|text| text.encode());
    // without the delegation the record key has no right
    assert_eq!(no_record(ask(std::slice::from_ref(&record))), NoAnswer::NoRecord);
    let fact = format!("the record of a record key counts until {}", found.answer.cache_until);
    equal("REQ-128", "record-key-record-ok", (by, selected.record.encode()), (Some(delegation), record), fact);
}

#[test]
fn a_free_name_asks_nobody_for_bitcoin_or_rgb_data() {
    let (free, sold, uri) = (FreeName::new(7), alice(21), marked_uri("a", None));
    let free_at = format!("{}@names.example", free.alias);
    let payer = Payer::new(&free_at, &uri);
    payer.zone.set(ALICE, &uri_of(&sold));
    let served = nameserver(&sold);
    served.set_proof(&free.proof(&[free.record(1, NOW + 1_000, &uri)]));
    let full = payer.full(root_of(&sold), &[&served]);
    let ask = |name: &str| {
        payer.ask(&full, name, &sold.registrar.chain).unwrap();
        (payer.opened.replace(0), served.requests())
    };
    let (opened, requests) = ask(&free_at);
    // the same payer asks both for a readable name
    let log = format!("GET /v1/logs/{}", id_text(sold.registrar.root()));
    assert_eq!(ask(ALICE), (1, vec!["GET /v1/root".into(), log, "GET /v1/names/alice".into()]));
    let fact = format!("the source was opened {opened} times, and the only request is {}", requests.join(", "));
    let expected = (0, vec![format!("GET /v1/names/{}", free.alias)]);
    equal("REQ-128", "no-bitcoin-or-rgb-request", (opened, requests), expected, fact);
    // it also needs neither of them
    let without_root = Domains::One(Entry { root: None, nameservers: vec![served.address.parse().unwrap()] });
    let alone = Full::new(without_root);
    let ask = |full: &Full| full.resolve(&free_at, false, NETWORK, None, || NOW).unwrap().answer.uri;
    assert_eq!(ask(&alone.clone().with_dns(payer.resolver())), uri);
    payer.zone.queries();
    let fact = "without a DNS server and a root the nameserver gives the URI that the name key signed";
    equal("REQ-140", "free-name-without-the-dns", (ask(&alone), payer.zone.queries()), (uri, vec![]), fact);
}

#[test]
fn wrong_answers_for_a_free_name() {
    let (name, dns) = (FreeName::new(7), marked_uri("a", None));
    let at = format!("{}@names.example", name.alias);
    let payer = Payer::new(&at, &dns);
    let served = without_logs();
    let full = payer.full([1; 32], &[&served]);
    let chain = TestChain::new(START);
    let run = |proof: Vec<u8>, now| {
        served.set(&format!("/v1/names/{}", name.alias), (200, proof));
        payer.ask_at(&full, &at, &chain, || now)
    };
    let good = name.proof(&[name.record(1, NOW + 1_000, &dns)]);
    let json = |proof: &Proof| proof.to_json().unwrap().into_bytes();
    assert_eq!(run(json(&good), NOW).unwrap().answer.cache_until, NOW + 300);
    // without the DNS the record alone says how long the answer counts
    let alone = payer.ask(&without_dns([1; 32], &[&served]), &at, &chain).unwrap();
    assert_eq!(alone.answer.cache_until, NOW + 1_000);
    // a proof with another root or another name counts as no proof
    let other = FreeName::new(8);
    for wrong in [Proof { root: [1; 32], ..good.clone() }, other.proof(&[other.record(1, NOW + 1_000, &dns)])] {
        let error = run(json(&wrong), NOW).unwrap_err();
        assert!(error.to_string().contains("the proof is for another root or another name"), "{error}");
        assert_eq!(no_record(Err(error)), NoAnswer::NoRecord);
    }
    assert!(run(json(&good), NOW + 999).is_ok());
    assert_eq!(no_record(run(json(&good), NOW + 1_000)), NoAnswer::Expired);
    let long = run(vec![b' '; MAX_CONSIGNMENT], NOW).unwrap_err();
    assert!(long.to_string().contains("the answer of the nameserver has more than"), "{long}");
}

#[test]
fn a_record_that_ends_during_the_check() {
    let name = FreeName::new(7);
    let at = format!("{}@names.example", name.alias);
    let (endless, ends) = (marked_uri("a", None), marked_uri("a", Some(NOW + 10)));
    // the first one to end is the invoice, the record or its delegation
    for (dns, texts) in [
        (&ends, vec![name.record(1, NOW + 1_000, &ends)]),
        (&endless, vec![name.record(1, NOW + 10, &endless)]),
        (&endless, name.delegated(NOW + 10, NOW + 1_000, &endless).to_vec()),
    ] {
        let payer = Payer::new(&at, dns);
        let served = without_logs();
        served.set_proof(&name.proof(&texts));
        // the first look at the clock is for the record, and the next one for the DNS if somebody asks it
        for (full, before) in [(payer.full([1; 32], &[&served]), 2), (without_dns([1; 32], &[&served]), 1)] {
            let run = |last: u64| {
                let looks = Cell::new(0);
                let clock = || if looks.replace(looks.get() + 1) < before { NOW + 9 } else { last };
                payer.ask_at(&full, &at, &TestChain::new(START), clock)
            };
            assert_eq!(run(NOW + 9).unwrap().answer.cache_until, NOW + 10, "{texts:?}");
            assert!(matches!(run(NOW + 10), Err(FullError::Ended)), "{texts:?}");
        }
    }
}
