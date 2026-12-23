//! Two publishers with two domains and two zones for one root, and a mirror without a zone.
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rgb_names::numbers::Numbers;
use rgb_names::spec;
use rgb_names::text::Signed;
use rgb_names_check::equal;
use rgb_names_e2e::program::{self, field};
use rgb_names_e2e::stack::{now, reaches, wait};
use rgb_names_e2e::test_dns::invoice_uri;
use rgb_names_e2e::test_names::{NETWORK, Name, delegation_to, encoded, key_pair, record_by};
use rgb_names_e2e::test_publisher::{core_source, electrum_source, hex};
use rgb_names_e2e::test_user::electrum;
use rgb_names_e2e::{DnsProxy, FreeName, Stack, TestDns, TestNames, TestPublisher, TestUser};
use rgb_names_verify::Proof;
use serde_json::{Value, json};
use tempfile::TempDir;

const DAY: u64 = 24 * 3_600;
const ALICE: &str = "alice";
/// A record key signs the record of this name.
const BOB: &str = "bob";
/// This name moves while the mirror runs alone.
const CAROL: &str = "carol";
/// The longest time for the end of a program whose node does not answer.
const STOP: Duration = Duration::from_secs(15);
/// More uploads at one time than a publisher checks and lets wait.
const SILENT: usize = 104;

struct Scenario {
    stack: Stack,
    names: TestNames,
    publishers: [TestPublisher; 2],
    user: TestUser,
    /// The end of every record.
    late: u64,
}

fn main() {
    let (stack, dns) = (Stack::from_env(), TestDns::from_env());
    let mut names = TestNames::new(&stack, Numbers::regtest(), 0x41, 3);
    stack.mine_until(names.open());
    let paid = names.register(&stack, &[ALICE, BOB, CAROL]);
    let node = stack.core_url().strip_prefix("http://").expect("the address of the node");
    let new = |domain, source, more| TestPublisher::new((&stack, &dns), domain, &names.test, &names.file, source, more);
    let mut publishers = [
        new("names.example", core_source(node), json!({})),
        new("other.example", electrum_source(stack.electrs()), json!({})),
    ];
    // it reads the chain from another kind of source than the publisher whose proofs it copies
    let source = json!({ "url": publishers[0].url(""), "pollSeconds": 1 });
    let mirror = json!({ "domain": null, "dns": null, "mirrorOf": source });
    let mut mirror = new("names.example", electrum_source(stack.electrs()), mirror);
    publishers.iter_mut().for_each(TestPublisher::start);
    let recursive = DnsProxy::recursive(stack.port(), dns.server);
    let user = TestUser::new(recursive.address(), &dns.anchor);
    let mut s = Scenario { stack, names, publishers, user, late: now() + 30 * DAY };

    let free = [FreeName::new(0x61), FreeName::new(0x62)];
    let proofs = equal_directories(&s, &paid, &free);
    same_alias(&s, &free[0], &proofs[3]);
    mirror.start();
    served_by_mirror(&mut s, &mirror, &paid);
    mirror.stop();
    stop_without_answers(&s, &mut mirror, &proofs[0]);
    behind_a_proxy(&s, &proofs[3]);
    s.publishers[1].stop();
}

impl Scenario {
    /// The URI of an invoice that ends after every record, with a proxy name of this length.
    fn uri(&self, proxy: usize) -> String {
        invoice_uri(self.late + DAY, proxy)
    }

    /// The local file has the root for each of the two domains, and these addresses give the proofs.
    fn domains(&self, addresses: [&str; 2]) {
        let entry =
            |address| json!({ "paidRoot": self.user.root(&self.names.root, &self.names.file), "publisher": address });
        let [first, second] = addresses.map(entry);
        self.user.domains(json!({ self.publishers[0].domain: first, self.publishers[1].domain: second }));
    }

    /// The full mode with the Electrum server.
    fn full(&self, name: &str, publisher: usize) -> Result<String, String> {
        let name = format!("{name}@{}", self.publishers[publisher].domain);
        self.user.full(&name, &electrum(self.stack.electrs()))
    }
}

/// The bytes of the directories of the paid and of the free root.
fn directories(s: &Scenario, publisher: &TestPublisher) -> [String; 2] {
    let roots = [s.names.root.contract_id(), spec::free_root_id(NETWORK).expect("the free root")];
    roots.map(|root| publisher.directory(&root))
}

/// The publishers get the same proofs in different orders. One of them also gets an older record before.
/// Gives the proofs: three of readable names and two of free names.
fn equal_directories(s: &Scenario, paid: &[Name], free: &[FreeName; 2]) -> Vec<Proof> {
    let key = key_pair(0x42);
    let [alice, bob, carol] = paid else { panic!("not three names") };
    let by_holder = bob.sign(1, s.late, delegation_to(&key));
    let delegation = free[1].sign(1, s.late, delegation_to(&key));
    let records = [
        alice.record(2, s.late, &s.uri(20)),
        record_by(&key, &by_holder, 1, s.late, &s.uri(21)),
        carol.record(1, s.late, &s.uri(22)),
        free[0].record(1, s.late, &s.uri(23)),
        record_by(&key, &delegation, 1, s.late, &s.uri(24)),
    ];
    let proofs = vec![
        alice.proof(&[&records[0]]),
        bob.proof(&[&by_holder, &records[1]]),
        carol.proof(&[&records[2]]),
        free[0].proof(&[&records[3]]),
        free[1].proof(&[&delegation, &records[4]]),
    ];
    let [first, second] = &s.publishers;
    let add = |publisher: &TestPublisher, proof: &Proof| {
        let (status, answer) = publisher.add_proof(proof);
        assert_eq!(status, 200, "{}: {answer}", proof.name);
    };
    add(first, &alice.proof(&[&alice.record(1, s.late, &s.uri(30))]));
    proofs.iter().for_each(|proof| add(first, proof));
    proofs.iter().skip(1).rev().for_each(|proof| add(second, proof));
    let whole = directories(s, first);
    assert_ne!(directories(s, second), whole);
    add(second, &proofs[0]);
    let found = s.publishers.each_ref().map(|publisher| directories(s, publisher));

    // the lines in the order of the names, from the data of the scenario
    let line = |name: &str, expiry: &str, delegation: Option<&Signed>, holder: &Signed, record: &Signed| {
        let digest = |text: &Signed| hex(&text.statement().digest());
        let delegation = delegation.map_or("-".to_owned(), digest);
        format!("{name} {} {expiry} {delegation} {}\n", holder.statement().signer, digest(record))
    };
    let expiry = |name: &Name| (name.claimed.height + s.names.test.numbers.term_unit).to_string();
    let lines = [
        line(ALICE, &expiry(alice), None, &records[0], &records[0]),
        line(BOB, &expiry(bob), Some(&by_holder), &by_holder, &records[1]),
        line(CAROL, &expiry(carol), None, &records[2], &records[2]),
    ];
    let mut aliases = [
        line(&free[0].alias, "-", None, &records[3], &records[3]),
        line(&free[1].alias, "-", Some(&delegation), &delegation, &records[4]),
    ];
    aliases.sort();
    let expected = [lines.concat(), aliases.concat()];
    // both zones serve what the directories name
    let zones = s.publishers.each_ref().map(|publisher| {
        reaches(|| publisher.names().len() == proofs.len());
        publisher.names()
    });
    let mut names: Vec<_> = proofs.iter().map(|proof| proof.name.clone()).collect();
    names.sort();
    let [paid, free] = &found[0];
    let fact = format!(
        "5 proofs in two orders give {} lines with {} bytes for the paid root and {} lines with {} bytes for the free \
         root at both publishers, and both zones have the same names",
        paid.lines().count(),
        paid.len(),
        free.lines().count(),
        free.len()
    );
    let expected = ([expected.clone(), expected], [names.clone(), names]);
    equal("REQ-54", "equal-directories", (found, zones), expected, fact);
    proofs
}

/// The two domains serve one alias from one record.
fn same_alias(s: &Scenario, free: &FreeName, proof: &Proof) {
    let addresses = s.publishers.each_ref().map(|publisher| publisher.url(""));
    s.domains(addresses.each_ref().map(String::as_str));
    let texts = s.publishers.each_ref().map(|publisher| {
        let (_, served) = publisher.get(&format!("/v1/names/{}", free.alias));
        Proof::from_json(served.to_string().as_bytes()).map(|proof| proof.texts).map_err(|e| e.to_string())
    });
    let found = [0, 1].map(|publisher| {
        let shown = s.full(&free.alias, publisher)?;
        let value = |name| field(&shown, name).unwrap_or("nothing").to_owned();
        Ok::<_, String>([value("name"), value("URI"), value("record")])
    });
    let record = hex(&free.record(1, s.late, &s.uri(23)).statement().digest());
    let expected = s
        .publishers
        .each_ref()
        .map(|publisher| Ok([format!("{}@{}", free.alias, publisher.domain), s.uri(23), record.clone()]));
    let fact =
        format!("{} at {} and {} from the record {record}", free.alias, s.publishers[0].domain, s.publishers[1].domain);
    let expected = (expected, [(); 2].map(|()| Ok(proof.texts.clone())));
    equal("REQ-69", "same-alias-at-second-publisher", (found, texts), expected, fact);
}

/// The mirror follows the first publisher and goes on alone when that one is gone.
fn served_by_mirror(s: &mut Scenario, mirror: &TestPublisher, paid: &[Name]) {
    let [alice, _, carol] = paid else { panic!("not three names") };
    let same = |s: &Scenario| directories(s, mirror) == directories(s, &s.publishers[0]);
    let copied = reaches(|| same(s));
    // a record that comes later
    let (uri, record) = (s.uri(25), alice.record(3, s.late, &s.uri(25)));
    assert_eq!(s.publishers[0].add_texts(ALICE, &encoded(&[&record])).0, 200);
    s.publishers[0].wait_uri(ALICE, &uri);
    let followed = reaches(|| same(s));

    let addresses = [s.publishers[0].url(""), mirror.url("")];
    let ask = |s: &Scenario, address: &str| {
        s.domains([address; 2]);
        s.full(ALICE, 0).map(|shown| field(&shown, "URI").unwrap_or("nothing").to_owned())
    };
    let served = |publisher: &TestPublisher| publisher.get(&format!("/v1/names/{ALICE}")).1;
    let proofs = [served(&s.publishers[0]), served(mirror)];
    let both = addresses.each_ref().map(|address| ask(s, address));
    s.publishers[0].stop();
    let alone = addresses.each_ref().map(|address| ask(s, address));
    let stopped = alone[0].as_ref().err().cloned().unwrap_or_default();
    let fact = format!(
        "the proof from {} and from the mirror passes; after the stop of the publisher only the mirror gives it, and the \
         publisher gives: {stopped}",
        s.publishers[0].domain
    );
    let found = (both, alone[0].is_err(), alone[1].clone(), [copied, followed, proofs[0] == proofs[1]]);
    equal("REQ-55", "mirror-serves-proof", found, ([Ok(uri.clone()), Ok(uri.clone())], true, Ok(uri), [true; 3]), fact);

    // it watches the chain itself, and it has no zone
    let status = |label: &str| mirror.get(&format!("/v1/names/{label}/status")).1;
    assert_eq!((&status(CAROL)["state"], &status(CAROL)["zone"]), (&json!("good"), &Value::Null));
    s.names.spend(&s.stack, carol);
    wait("the mirror sees the spend", || mirror.state(CAROL).0 == "not-good");
    assert_eq!(mirror.get(&format!("/v1/names/{CAROL}")).0, 404);
    assert_eq!(status(ALICE)["state"], "good");
}

/// A stop waits neither for a node that never answers nor for a check that asks it.
fn stop_without_answers(s: &Scenario, mirror: &mut TestPublisher, proof: &Proof) {
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, s.stack.port())).expect("a free port");
    let address = silent.local_addr().expect("the address of a listener").to_string();
    mirror.configure(&json!({ "source": core_source(&address) }));
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    thread::spawn(move || {
        let mut open = vec![];
        for stream in silent.incoming().flatten() {
            open.push(stream);
            counted.store(open.len(), Ordering::SeqCst);
        }
    });
    mirror.start();
    let upload = ureq::post(&mirror.url("/v1/proofs"));
    let json = proof.to_json().expect("the JSON form");
    let upload = thread::spawn(move || upload.send_string(&json).is_ok());
    wait("the watch and the check ask", || connections.load(Ordering::SeqCst) == 2);
    let start = Instant::now();
    mirror.stop();
    assert!(start.elapsed() < STOP, "the stop takes {:?}", start.elapsed());
    assert!(!upload.join().expect("the thread of the upload"));
}

/// A running program that ends with this value.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.kill().and_then(|()| self.0.wait()).ok();
    }
}

/// The operator learns what is wrong when the publisher does not see the addresses of its clients, and many silent
/// clients stop nobody else.
fn behind_a_proxy(s: &Scenario, proof: &Proof) {
    let folder = TempDir::new().expect("a folder");
    let file = |name: &str| folder.path().join(name);
    let address = format!("127.0.0.1:{}", s.stack.port());
    let configure = |more: Value| {
        let mut config = json!({
            "network": "regtest", "url": "https://publisher.example", "listen": address, "database": "names.sqlite",
            "clientHeader": "X-Client", "limits": { "checkSeconds": 5, "writesPerMinute": 1_000 },
        });
        config.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
        fs::write(file("publisher.json"), config.to_string()).expect("the configuration");
    };
    let command = |word: &str| {
        let mut command = Command::new(program::path());
        command.args(["publisher", word, "--config", "publisher.json"]).current_dir(folder.path());
        command
    };
    let check = |more: Value| {
        configure(more);
        let output = command("check").output().expect("the program: use scripts/e2e.sh");
        [output.stdout, output.stderr].map(|text| String::from_utf8(text).expect("text").trim_end().to_owned())
    };
    let good = || "the configuration is good".to_owned();
    assert_eq!(check(json!({})), [good(), String::new()]);
    let [found, warning] = check(json!({ "clientHeader": null }));
    assert!(found == good() && warning.contains("the field clientHeader is missing"), "{found} {warning}");
    let paid = json!({
        "paidRoot": { "file": "root.rgb", "id": hex(&s.names.root.contract_id()) }, "source": core_source("127.0.0.1:1"),
    });
    fs::write(file("root.rgb"), &s.names.file).expect("the root");
    for (more, why) in [
        (json!({ "clientHeader": "X-Client:" }), "clientHeader is not the name of a header"),
        (json!({ "database": "." }), "unable to open database file"),
        (paid.clone(), "login: No such file"),
    ] {
        let [found, error] = check(more);
        assert!(found.is_empty() && error.contains(why), "{found} {error}");
    }
    fs::write(file("login"), "user:password").expect("the login file");
    assert_eq!(check(paid), [good(), String::new()]);
    assert!(!file("names.sqlite").exists());

    // the messages of a run while `work` runs
    let messages = |more: Value, work: &dyn Fn()| {
        configure(more);
        let errors = File::create(file("messages")).expect("a file");
        let program = command("run").stdout(Stdio::null()).stderr(errors).spawn();
        let program = Running(program.expect("the program: use scripts/e2e.sh"));
        wait("the program listens", || TcpStream::connect(&address).is_ok());
        work();
        drop(program);
        fs::read_to_string(file("messages")).expect("text")
    };
    assert!(messages(json!({ "clientHeader": null }), &|| {}).starts_with(&warning));
    let messages = messages(json!({}), &|| {
        silent_uploads(&address, proof);
        for _ in 0..3 {
            ureq::get(&format!("http://{address}/v1/status")).call().expect("an answer");
        }
    });
    assert_eq!(messages.matches("the header X-Client of a request gives no address").count(), 1, "{messages}");
}

/// Uploads that never end come from other clients, and until the publisher ends them it takes the proof each time.
fn silent_uploads(address: &str, proof: &Proof) {
    let start = Instant::now();
    let mut silent: Vec<_> = (0..SILENT)
        .map(|number| {
            let mut stream = TcpStream::connect(address).expect("a connection");
            let client = number / 2;
            let head = format!("POST /v1/proofs HTTP/1.1\r\nHost: a\r\nX-Client: 192.0.2.{client}\r\n");
            write!(stream, "{head}Content-Length: 1000000\r\n\r\n{{").expect("the start of an upload");
            stream
        })
        .collect();
    let json = proof.to_json().expect("the JSON form");
    let mut longest = vec![];
    let last = silent.last_mut().expect("a connection");
    last.set_read_timeout(Some(Duration::from_millis(200))).expect("a time limit");
    let mut answer = [0; 12];
    while last.read_exact(&mut answer).is_err_and(|e| e.kind() == ErrorKind::WouldBlock) {
        let start = Instant::now();
        let upload = ureq::post(&format!("http://{address}/v1/proofs")).set("X-Client", "198.51.100.1");
        assert_eq!(upload.send_string(&json).map(|answer| answer.status()).map_err(|e| e.to_string()), Ok(200));
        longest.push(start.elapsed());
    }
    let (count, longest) = (longest.len(), longest.into_iter().max().expect("an upload"));
    assert_eq!(&answer, b"HTTP/1.1 408");
    println!(
        "{SILENT} silent uploads end after {:?}, {count} others pass, each in {longest:?} at most",
        start.elapsed()
    );
    assert!(start.elapsed() < Duration::from_secs(20) && longest < Duration::from_secs(5));
}
