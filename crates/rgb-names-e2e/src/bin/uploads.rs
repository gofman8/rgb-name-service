//! Wallets that send their records to publishers over HTTP: a publisher that is down, slow, cut off, of another root or
//! gone for ever, and the first record of the buyer of a name.
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use rgb_names::numbers::Numbers;
use rgb_names::select::Holder;
use rgb_names::text::{Body, MAX_NUMBER, Statement};
use rgb_names_check::equal;
use rgb_names_e2e::program::field;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_dns::{DOMAINS, invoice_uri};
use rgb_names_e2e::test_publisher::core_source;
use rgb_names_e2e::trade::{last_uri, record};
use rgb_names_e2e::{
    AssetWallet, Checked, DnsProxy, Home, IssuedRoot, Proxy, Reply, Servers, Stack, TestDns, TestPublisher, TestUser,
};
use rgb_names_resolver::http::Client;
use rgb_names_wallet::{Deed, HttpPublisher, News, Proof, PublishRequest, Publisher, PublisherError, Report, Wait};
use serde_json::{Value, json};

const FUNDS: u64 = 40_000;
const DAY: u64 = 24 * 60 * 60;
/// The wallet looks again at a publisher that does not keep its texts after less than this time, in seconds.
const LATER: u64 = 2 * 60;
/// The name that one wallet sells to another one.
const SOLD: &str = "sold";
/// The longest time that one publisher closes the wallet for other programs, which is less than their patience.
const CLOSED: Duration = Duration::from_secs(40);

struct Scenario {
    stack: Stack,
    dns: TestDns,
    root: IssuedRoot,
    servers: Servers,
    publisher: TestPublisher,
    /// The way of the wallets to the publisher.
    web: Proxy,
}

fn main() {
    let (stack, dns) = (Stack::from_env(), TestDns::from_env());
    let numbers = Numbers { start_height: 100, term_unit: 400, max_ahead: 900, ..Numbers::regtest() };
    let (root, servers) = (IssuedRoot::new(numbers), Servers::of(&stack));
    let [(domain, _), _] = DOMAINS;
    let source = core_source(servers.core.as_ref().expect("a node"));
    let publisher = TestPublisher::new((&stack, &dns), domain, &root.test, &root.contract, source, json!({}));
    let web = Proxy::web(stack.port(), publisher.url("").trim_start_matches("http://"));
    let mut s = Scenario { stack, dns, root, servers, publisher, web };
    let seller = s.home();
    down_at_the_first_record(&mut s, &seller);
    cut_answers(&s, &seller);
    slow_answers(&s, &seller);
    silent_publisher(&s, &seller);
    many_slow_names(&s);
    seller.register(&s.stack, SOLD);
    another_list(&s, &seller);
    another_copy(&s);
    sale(&s, &seller);
    s.publisher.stop();
}

impl Scenario {
    /// The address of the publisher for the wallets.
    fn address(&self) -> String {
        format!("http://{}", self.web.address())
    }

    fn home(&self) -> Home {
        let home = Home::created(&self.root, &self.servers, &[self.address()]);
        home.fund(&self.stack, 3, FUNDS);
        home
    }

    /// The program publishes a record. Gives what it printed.
    fn publish(&self, home: &Home, name: &str) -> String {
        home.call("record publish", &[name]).expect("an order")
    }

    /// The proof that the publisher gives, or None if it does not know the name.
    fn proof(&self, name: &str) -> Option<Proof> {
        match self.publisher.get(&format!("/v1/names/{name}")) {
            (200, json) => Some(Proof::from_json(json.to_string().as_bytes()).expect("a proof")),
            (404, _) => None,
            other => panic!("{other:?}"),
        }
    }

    /// The publisher has exactly the delegation and the last record of the wallet, and the zone has the URI.
    fn is_published(&self, home: &Home, name: &str) {
        let record = record(home, name);
        let [delegation, .., last] = &record.texts[..] else { panic!("{:?}", record.texts) };
        assert_eq!(self.proof(name).expect("a proof").texts, [delegation, last].map(String::clone));
        assert!(record.kept_by.contains(&self.address()));
        self.publisher.wait_uri(name, &last_uri(&record));
    }

    fn start(&mut self) {
        self.publisher.start();
        self.publisher.follow(&self.stack);
    }
}

/// The line of the program for a record that the publishers take.
fn published(name: &str, number: u64) -> String {
    format!("{name}: published the record {number}, ")
}

/// Advances the wallet after its pause.
fn later(home: &Home) -> Vec<News> {
    let reports = home.open().advance(now() + LATER).expect("a state on the disk");
    reports.iter().for_each(|report| println!("  later {report}"));
    reports.into_iter().map(|Report { news, .. }| news).collect()
}

/// The next look sends the texts that the wallet has already, or finds them, and signs nothing.
fn same_texts(s: &Scenario, home: &Home, name: &str) {
    let before = record(home, name);
    assert_eq!((before.texts.len(), before.kept_by.len()), (2, 0));
    let status = home.call("status", &[]).expect("the state");
    assert!(status.contains(&format!("{name}: not yet at {}", s.address())), "{status}");
    s.web.honest();
    let news = later(home);
    assert!(!news.iter().any(|news| matches!(news, News::Did(Deed::Published { .. }))), "{news:?}");
    assert_eq!(record(home, name).texts, before.texts);
    s.is_published(home, name);
}

fn is_upload(call: &str) -> bool {
    !call.starts_with("GET ")
}

/// The first bytes of a true answer.
fn half(answer: Result<Value, Value>) -> Reply {
    let answer = answer.expect("an answer of the publisher");
    let bytes = answer.as_str().expect("a text").as_bytes();
    Reply::Raw(bytes[..bytes.len() / 2].to_vec())
}

fn down_at_the_first_record(s: &mut Scenario, home: &Home) {
    println!("a publisher that is down at the first record");
    let [first, second] = [0, 1].map(|index| home.open().alias(index).expect("a name"));
    let printed = s.publish(home, &first);
    let waits = format!("waits: the publisher {}: it gives no usable answer: ", s.address());
    assert!(printed.contains(&waits) && record(home, &first).texts.is_empty(), "{printed}");
    s.start();
    let printed = home.call("advance", &[]).expect("a record");
    assert!(printed.contains(&published(&first, 1)), "{printed}");
    s.is_published(home, &first);

    println!("a publisher that goes down between the question for the texts and the upload");
    s.publisher.stop();
    s.web.change(|call, _, answer| match answer {
        Err(_) if !is_upload(call) => {
            let body = json!({ "error": "no-name", "reason": "the publisher does not have this name" }).to_string();
            let head = format!("HTTP/1.1 404 Not Found\r\ncontent-length: {}\r\n\r\n", body.len());
            Reply::Result((head + &body).into())
        }
        answer => answer.into(),
    });
    let printed = s.publish(home, &second);
    assert!(printed.contains(&waits) && !printed.contains("published the record"), "{printed}");
    s.start();
    assert_eq!(s.proof(&second), None);
    same_texts(s, home, &second);
}

fn cut_answers(s: &Scenario, home: &Home) {
    println!("a publisher whose answers are cut off");
    let [upload, question] = [2, 3].map(|index| home.open().alias(index).expect("a name"));
    s.web.change(|call, _, answer| if is_upload(call) { half(answer) } else { answer.into() });
    let printed = s.publish(home, &upload);
    assert!(printed.contains("it gives no usable answer") && !printed.contains("published the record"), "{printed}");
    assert_eq!(s.proof(&upload).expect("a proof").texts, record(home, &upload).texts);
    same_texts(s, home, &upload);
    // the publisher has the texts, so the wallet sends them no second time
    assert!(!s.web.calls().iter().any(|(call, _)| is_upload(call)), "{:?}", s.web.calls());

    s.web.change(|_, _, answer| half(answer));
    let printed = s.publish(home, &question);
    assert!(printed.contains("it gives no usable answer"), "{printed}");
    // half of an answer is no empty list
    assert!(record(home, &question).texts.is_empty() && !s.web.calls().iter().any(|(call, _)| is_upload(call)));
    s.web.honest();
    let printed = home.call("advance", &[]).expect("a record");
    assert!(printed.contains(&published(&question, 1)), "{printed}");
    s.is_published(home, &question);
}

fn slow_answers(s: &Scenario, home: &Home) {
    println!("a publisher that answers slowly, and one that does not answer in time");
    let [slow, silent] = [4, 5].map(|index| home.open().alias(index).expect("a name"));
    s.web.change(|_, _, answer| {
        thread::sleep(Duration::from_secs(1));
        answer.into()
    });
    let printed = s.publish(home, &slow);
    assert!(printed.contains(&published(&slow, 1)), "{printed}");
    s.is_published(home, &slow);

    s.web.change(|call, _, answer| if is_upload(call) { Reply::Silence } else { answer.into() });
    let (mut wallet, limit) = (home.open(), Duration::from_secs(2));
    let address = s.address().parse().expect("an address");
    wallet.use_publishers(vec![Box::new(HttpPublisher::new(&address, Client::new(limit)))]);
    let request = PublishRequest { name: &silent, asset_id: None, valid: 10 * DAY, accept_jump: false };
    wallet.publish(&request, now()).expect("an order");
    let start = Instant::now();
    let reports = wallet.advance(now()).expect("a state on the disk");
    assert!((limit..10 * limit).contains(&start.elapsed()), "{:?}", start.elapsed());
    let waits = |report: &Report| {
        let is_silent = matches!(&report.news, News::Waits(Wait::Publisher { why: PublisherError::NoAnswer(_), .. }));
        is_silent && report.label.as_deref() == Some(&silent)
    };
    assert!(reports.iter().any(waits), "{reports:?}");
    drop(wallet);
    same_texts(s, home, &silent);
}

/// A publisher that takes each connection and never answers closes the wallet for a short time, and then rests.
fn silent_publisher(s: &Scenario, home: &Home) {
    println!("a publisher that never answers");
    let name = home.open().alias(6).expect("a name");
    s.web.change(|_, _, _| Reply::Silence);
    let start = Instant::now();
    let printed = s.publish(home, &name);
    assert!(printed.contains("it gives no usable answer") && start.elapsed() < CLOSED, "{:?}", start.elapsed());
    // the next start of the program knows it too
    let calls = s.web.calls().len();
    let printed = home.call("advance", &[]).expect("a state on the disk");
    assert!(printed.contains("it was slow, so the wallet asks it again after the Unix time "), "{printed}");
    assert_eq!(s.web.calls().len(), calls);
    // the user does not wait for the end of the rest
    s.web.honest();
    let printed = s.publish(home, &name);
    assert!(printed.contains(&published(&name, 1)), "{printed}");
}

/// A publisher that gives each answer just before it would rest.
struct Slow;

impl Slow {
    const PAUSE: Duration = Duration::from_secs(9);
}

impl Publisher for Slow {
    fn address(&self) -> &str {
        "slow"
    }

    fn texts(&self, _: &str) -> Result<Vec<String>, PublisherError> {
        thread::sleep(Slow::PAUSE);
        Err(PublisherError::NoAnswer("later".into()))
    }

    fn send(&self, _: &Proof) -> Result<(), PublisherError> {
        unreachable!("it gives no texts")
    }
}

/// The time for the publishers in one round is limited, whatever the number of names is.
fn many_slow_names(s: &Scenario) {
    println!("a slow publisher and many names");
    let home = Home::created::<&str>(&s.root, &s.servers, &[]);
    let mut wallet = home.open();
    wallet.use_publishers(vec![Box::new(Slow)]);
    for index in 0..6 {
        let name = wallet.alias(index).expect("a name");
        let request = PublishRequest { name: &name, asset_id: None, valid: 10 * DAY, accept_jump: false };
        wallet.publish(&request, now()).expect("an order");
    }
    let start = Instant::now();
    let reports = wallet.advance(now()).expect("a state on the disk");
    let waiting = reports.iter().filter(|report| report.news == News::Waits(Wait::Round)).count();
    assert!(waiting == 2 && start.elapsed() < 5 * Slow::PAUSE, "{:?}: {reports:?}", start.elapsed());
}

/// The user adds publishers and takes one away that is gone for ever.
fn another_list(s: &Scenario, home: &Home) {
    println!("publishers that the user adds and removes");
    let numbers = Numbers { grace: Numbers::regtest().grace + 1, ..Numbers::regtest() };
    let root = IssuedRoot::new(numbers);
    let [_, (domain, _)] = DOMAINS;
    let new = |more: Value| {
        let source = core_source(s.servers.core.as_ref().expect("a node"));
        let mut publisher = TestPublisher::new((&s.stack, &s.dns), domain, &root.test, &root.contract, source, more);
        publisher.start();
        publisher
    };
    let free = home.open().alias(0).expect("a name");
    let show = || home.call("publishers show", &[]).expect("the publishers");
    let own = format!("{}: it takes the readable names and the free names of this wallet\n", s.address());
    assert_eq!(show(), own);

    let mut other = new(json!({}));
    let address = other.url("");
    let printed = home.call("publishers add", &[&address]).expect("another publisher");
    let line = format!("{address}: it takes only free names, because it serves another paid root\n");
    assert!(printed.starts_with(&line), "{printed}");
    assert_eq!(show(), own.clone() + &line);
    other.wait_uri(&free, &last_uri(&record(home, &free)));
    let again = home.call("publishers add", &[&address]).expect_err("a known publisher");
    assert!(again.contains("already"), "{again}");
    // the publisher of another root holds no record back
    let printed = s.publish(home, SOLD);
    let refusal = format!("{SOLD}: waits: the publisher {address}: {}\n", PublisherError::OtherRoot);
    assert!(printed.contains(&published(SOLD, 1)) && printed.contains(&refusal), "{printed}");
    s.is_published(home, SOLD);
    assert_eq!(other.uri(SOLD), None);

    other.kill();
    let printed = s.publish(home, &free);
    assert!(printed.contains(&format!("the publisher {address}: it gives no usable answer")), "{printed}");
    assert!(!printed.contains(&published(&free, 2)), "{printed}");
    let printed = home.call("publishers remove", &[&address]).expect("the publisher leaves");
    assert!(printed.contains(&published(&free, 2)), "{printed}");
    s.is_published(home, &free);
    assert_eq!(show(), own);
    let unknown = home.call("publishers remove", &[&address]).expect_err("an unknown publisher");
    assert!(unknown.contains("do not have the publisher"), "{unknown}");

    let refused = |address: &str| home.call("publishers add", &[address]).expect_err("a refused publisher");
    let silent = refused(&address);
    assert!(silent.contains("it gives no usable answer"), "{silent}");
    let plain = refused("http://publisher.example");
    assert!(plain.contains("starts with https://"), "{plain}");
    let mut other = new(json!({ "freeRoot": false }));
    let foreign = refused(&other.url(""));
    assert!(foreign.contains("serves another root"), "{foreign}");
    other.stop();
    assert_eq!(show(), own);

    let folder = home.files().join("folder");
    fs::create_dir(&folder).expect("a folder");
    let folder = folder.canonicalize().expect("a folder").to_str().expect("a path in UTF-8").to_owned();
    home.call("publishers add", &[&folder]).expect("a folder");
    let json = fs::read(format!("{folder}/{SOLD}.json")).expect("the proof of the name");
    assert_eq!(Some(Proof::from_json(&json).expect("a proof")), s.proof(SOLD));
    fs::remove_dir_all(&folder).expect("the folder");
    home.call("publishers remove", &[&folder]).expect("the folder leaves");
    assert_eq!(show(), own);
}

/// A wallet withdrew a name, and a copy from its seed publishes it again. The old wallet leaves the name to the copy,
/// also with a publisher of another root and one that is gone.
fn another_copy(s: &Scenario) {
    println!("a withdrawn name that a copy of the wallet publishes");
    let label = "copied";
    let root = IssuedRoot::new(Numbers { grace: Numbers::regtest().grace + 2, ..Numbers::regtest() });
    let [_, (domain, _)] = DOMAINS;
    let source = core_source(s.servers.core.as_ref().expect("a node"));
    let mut other = TestPublisher::new((&s.stack, &s.dns), domain, &root.test, &root.contract, source, json!({}));
    other.start();
    let web = Proxy::web(s.stack.port(), other.url("").trim_start_matches("http://"));
    let home = s.home();
    let folder = home.files().join("folder");
    fs::create_dir(&folder).expect("a folder");
    for address in [format!("http://{}", web.address()), folder.to_str().expect("a path in UTF-8").into()] {
        home.call("publishers add", &[&address]).expect("a publisher");
    }
    home.register(&s.stack, label);
    s.publish(&home, label);
    fs::remove_dir_all(&folder).expect("the folder");
    let printed = home.call("record withdraw", &[label]).expect("a withdrawal");
    assert!(printed.contains("withdrew all records with the record "), "{printed}");
    assert!(!home.call("status", &[]).expect("the state").contains(&web.address()));

    let (copy, printed) = home.restore(&s.root, &s.servers, &[label], None);
    printed.expect("a restored wallet");
    s.publish(&copy, label);
    s.is_published(&copy, label);
    web.honest();
    for _ in 0..2 {
        later(&home);
    }
    s.is_published(&copy, label);
    assert_eq!(web.calls(), []);
    other.stop();
}

/// The seller signs a record with the last number, and the buyer starts with the first one.
fn sale(s: &Scenario, seller: &Home) {
    println!("the record of the buyer of a name");
    let domain = s.publisher.domain;
    let recursive = DnsProxy::recursive(s.stack.port(), s.dns.server);
    let user = TestUser::new(recursive.address(), &s.dns.anchor);
    let entry = json!({ "paidRoot": user.root(&s.root.root, &s.root.contract), "publisher": s.publisher.url("") });
    user.domains(json!({ domain: entry }));
    let node = user.core(s.servers.core.as_ref().expect("a node"));
    let resolved = || {
        let name = format!("{SOLD}@{domain}");
        [user.light(&name), user.full(&name, &node)].map(|printed| {
            let printed = printed.expect("a payment instruction");
            field(&printed, "URI").expect("a URI").to_owned()
        })
    };
    // the record that counts for the present holder by the texts of the publisher
    let present = || {
        let Checked { proof, context, output } = s.root.check_proof(&s.stack, s.proof(SOLD).expect("a proof"));
        let selected = context.select(&proof.texts, now()).expect("a record");
        (selected, context, output)
    };

    let (selected, context, claim) = present();
    let last = Statement {
        signer: context.signer(),
        seq: MAX_NUMBER,
        expires: now() + 10 * DAY,
        body: Body::Record { uri: invoice_uri(now() + 20 * DAY, 20) },
        ..selected.record.statement().clone()
    };
    let Holder::Output { script, .. } = context.holder() else { panic!("a paid name") };
    let last = AssetWallet::of(seller, &s.servers).sign(script, last);
    assert_eq!(s.publisher.add_texts(SOLD, &[last.encode()]).0, 200);
    let of_seller = invoice_of(last.statement());
    s.publisher.wait_uri(SOLD, &of_seller);
    let (before, number_before) = (resolved(), present().0.record.statement().seq);

    let buyer = s.home();
    let invoice = buyer.ask_for(SOLD, &[]).expect("an invoice");
    let txid = seller.sell_to(&s.stack, &buyer, SOLD, &invoice);
    assert!(s.publisher.loses(SOLD));
    let printed = s.publish(&buyer, SOLD);
    assert!(printed.contains(&published(SOLD, 1)), "{printed}");
    s.is_published(&buyer, SOLD);

    let (of_buyer, after) = (last_uri(&record(&buyer, SOLD)), resolved());
    let (selected, _, output) = present();
    let receiver = |uri: &str| {
        let invoice = rgb_names::uri::invoice(uri).expect("an invoice").text;
        invoice.split('?').next().unwrap_or_default().to_owned()
    };
    let fact = format!(
        "before the sale {txid} the name gives {}, after it {} in the light mode and {} in the full mode",
        receiver(&before[0]),
        receiver(&after[0]),
        receiver(&after[1])
    );
    let expected = ([of_seller.clone(), of_seller], [of_buyer.clone(), of_buyer]);
    equal("REQ-64", "resolves-to-buyer", (before, after), expected, fact);

    let number = selected.record.statement().seq;
    let digest = |statement: &Statement| rgb_names_e2e::test_publisher::hex(&statement.digest());
    let kept = s.publisher.get(&format!("/v1/names/{SOLD}/status")).1["record"].clone();
    let fact = format!(
        "the publisher had the record {number_before} of {claim}, and has the record {number} of {output} now: {kept}"
    );
    let found = (number_before, number, kept, claim != output);
    let expected = (MAX_NUMBER, 1, json!(digest(selected.record.statement())), true);
    equal("REQ-64", "buyer-record-with-sequence-1-ok", found, expected, fact);
    // the record of the former holder does not come back
    assert_eq!(s.publisher.add_texts(SOLD, &[last.encode()]).0, 422);
    assert_eq!(present().0, selected);
}

fn invoice_of(statement: &Statement) -> String {
    let Body::Record { uri } = &statement.body else { panic!("a record") };
    uri.clone()
}
