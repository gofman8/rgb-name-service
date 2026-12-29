//! Two nameservers with two domains and two zones for one log and for free names, and a mirror without a zone.
use bitcoin::hex::DisplayHex;
use rgb_names::audit_log::{Log, Rules, Tx};
use rgb_names::spec::{RULE_SET, free_root_id};
use rgb_names::text::{Body, Signed, Signer, Statement};
use rgb_names_chain::{SourceError, at_newest_block};
use rgb_names_check::equal;
use rgb_names_e2e::program::field;
use rgb_names_e2e::stack::{now, reaches, wait};
use rgb_names_e2e::test_dns::{DOMAINS, invoice_uri};
use rgb_names_e2e::test_registrar::test_keys;
use rgb_names_e2e::{AssetWallet, NameserverProgram, Servers, Stack, TestDns, TestName, TestPayer, TestRegistrar};
use rgb_names_testkit::registrar::key_pair;
use rgb_names_testkit::{FreeName, NETWORK, entry, recommended_rules};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::{Known, read};
use rgb_names_verify::{Proof, check, readable};
use serde_json::{Value, json};

const DAY: u64 = 86_400;
const DEPTH: u8 = 2;
/// The blocks of a term, which is longer than the scenario.
const TERM: u32 = 60_000;
const ALICE: &str = "alice";
/// The token of this name moves before the first proof, and its history has no block proof.
const BOB: &str = "bob";
/// This name moves while the mirror runs alone.
const CAROL: &str = "carol";
/// The first nameserver takes so many free names.
const ALIASES: u64 = 2;
/// Each nameserver takes so many records of one signer in a day.
const RECORDS: u64 = 4;
/// The record key of `FreeName::delegated` repeats this byte.
const RECORD_KEY: u8 = 99;

struct Test {
    stack: Stack,
    wallet: AssetWallet,
    /// It holds the token of bob.
    buyer: AssetWallet,
    registrar: TestRegistrar,
    names: [TestName; 3],
    free: [FreeName; 2],
    nameservers: [NameserverProgram; 2],
    payer: TestPayer,
    /// The last height of each term.
    end: u32,
    /// The end of each record.
    late: u64,
}

fn main() {
    let (mut test, mut mirror) = Test::new();
    let free = equal_directories(&test);
    both_kinds(&test);
    same_alias(&test, &free);
    limits_of_free_names(&test);
    mirror.start();
    fetched(&test);
    served_by_the_mirror(&mut test, &mirror);
    mirror.stop();
    test.nameservers[1].stop();
}

impl Test {
    /// The second value is the mirror of the first nameserver.
    fn new() -> (Self, NameserverProgram) {
        let (stack, dns, late) = (Stack::from_env(), TestDns::from_env(), now() + 30 * DAY);
        let servers = Servers::of(&stack);
        let [mut wallet, mut buyer] = [(); 2].map(|()| AssetWallet::new(&stack, &servers));
        let rules = Rules { rule_set: RULE_SET, ..recommended_rules(DEPTH) };
        let mut registrar = TestRegistrar::new(&stack, rules, test_keys(0));
        let mut names = [ALICE, BOB, CAROL].map(|name| TestName::new(&stack, &wallet, registrar.root(), name));
        stack.mine(DEPTH.into());
        let height = stack.height() as u32;
        let end = height + TERM;
        for name in &names {
            stack.send(&registrar.append(&[entry(&[name.sale(end)])], height));
        }
        stack.mine(DEPTH.into());
        stack.wait_electrs();
        names[1] = names[1].give(&stack, &mut wallet, &mut buyer).0;
        stack.mine(DEPTH.into());
        registrar.prove(&stack);

        let new = |at: usize, aliases: u64| {
            let limits = json!({
                "writesPerMinute": 1_000, "readsPerMinute": 10_000, "textSeconds": 0, "textsPerDay": RECORDS,
                "aliases": aliases,
            });
            let zone = Some((&dns, DOMAINS[at].0));
            let mut nameserver =
                NameserverProgram::new(&stack, &stack, registrar.root(), zone, &json!({ "limits": limits }));
            nameserver.start();
            nameserver.follow(&stack);
            nameserver.add_logs(&registrar.files);
            nameserver
        };
        let nameservers = [new(0, ALIASES), new(1, 10 * ALIASES)];
        let source = json!({ "url": nameservers[0].address().to_string(), "pollSeconds": 1 });
        let mirror = NameserverProgram::new(&stack, &stack, registrar.root(), None, &json!({ "mirrorOf": source }));
        let payer = TestPayer::new(&stack, &dns, registrar.root());
        let free = [FreeName::new(0x61), FreeName::new(0x62)];
        (Test { stack, wallet, buyer, registrar, names, free, nameservers, payer, end, late }, mirror)
    }

    /// The URI of an invoice that ends after every record, with a proxy name of this length.
    fn uri(&self, proxy: usize) -> String {
        invoice_uri(self.late + DAY, proxy)
    }

    /// The directories of the log and of the free root.
    fn directories(&self, nameserver: &NameserverProgram) -> [String; 2] {
        let roots = [self.registrar.root().to_byte_array(), free_root()];
        roots.map(|root| nameserver.directory(&root.to_lower_hex_string()))
    }

    /// The URI and the root that a payer with an own node finds. Another nameserver can give the logs and the proof.
    fn pay(&self, name: &str, from: &NameserverProgram) -> Result<(String, [u8; 32]), String> {
        self.payer.full(name, &self.nameservers[0], from).map(|found| (found.answer.uri, found.root))
    }
}

fn free_root() -> [u8; 32] {
    free_root_id(NETWORK).expect("the free root")
}

fn add(nameserver: &NameserverProgram, proof: &Proof) {
    let (status, answer) = nameserver.add_proof(proof);
    assert_eq!(status, 200, "{}: {answer}", proof.name);
}

fn digest(text: &str) -> String {
    Signed::parse(text).expect("a signed text").statement().digest().to_lower_hex_string()
}

/// The nameservers get the same proofs in different orders. One of them also gets an older record before. Gives the
/// texts of the first free name.
fn equal_directories(test: &Test) -> Vec<String> {
    let ([alice, bob, carol], [by_name_key, by_record_key], late) = (&test.names, &test.free, test.late);
    let records = [
        alice.record(&test.wallet, 2, late, &test.uri(20)),
        bob.record(&test.buyer, 1, late, &test.uri(21)),
        carol.record(&test.wallet, 1, late, &test.uri(22)),
    ];
    let own = by_name_key.record(1, late, &test.uri(23));
    let [delegation, record] = by_record_key.delegated(late, late, &test.uri(24));
    let texts = vec![own.clone()];
    let proofs = [
        alice.proof(&[&records[0]]),
        bob.proof(&[&records[1]]),
        carol.proof(&[&records[2]]),
        by_name_key.proof(&texts),
        by_record_key.proof(&[delegation.clone(), record.clone()]),
    ];
    let [first, second] = &test.nameservers;
    add(first, &alice.proof(&[&alice.record(&test.wallet, 1, late, &test.uri(30))]));
    proofs.iter().for_each(|proof| add(first, proof));
    proofs.iter().skip(1).rev().for_each(|proof| add(second, proof));
    assert_ne!(test.directories(first), test.directories(second));
    add(second, &proofs[0]);
    let found = [first, second].map(|nameserver| test.directories(nameserver));

    // the lines in the order of the names, from the data of the scenario
    let line = |name: &str, signer: Signer, end: &str, delegation: &str, record: &str| {
        format!("{name} {signer} {end} {delegation} {}\n", digest(record))
    };
    let sold = |name: &TestName, record: &str| {
        line(&name.label, Signer::Output(name.coin), &test.end.to_string(), "-", record)
    };
    let signer = |byte| Signer::NameKey(key_pair(byte).x_only_public_key().0);
    let mut aliases = [
        line(&by_name_key.alias, signer(0x61), "-", "-", &own),
        line(&by_record_key.alias, signer(0x62), "-", &digest(&delegation), &record),
    ];
    aliases.sort();
    let lines = [sold(alice, &records[0]), sold(bob, &records[1]), sold(carol, &records[2])];
    let expected = [lines.concat(), aliases.concat()];
    // both zones serve what the directories name
    let mut names: Vec<_> = proofs.iter().map(|proof| proof.name.clone()).collect();
    names.sort();
    let zones = [first, second].map(|nameserver| {
        reaches(|| nameserver.names() == names);
        nameserver.names()
    });
    let fact = format!(
        "5 proofs in two orders give {} lines with {} bytes for the root and {} lines with {} bytes for the free root \
         at both nameservers, and both zones have the same names",
        found[0][0].lines().count(),
        found[0][0].len(),
        found[0][1].lines().count(),
        found[0][1].len()
    );
    equal("REQ-123", "equal-directories", (found, zones), ([expected.clone(), expected], [names.clone(), names]), fact);
    texts
}

/// One domain serves names of the log and free names.
fn both_kinds(test: &Test) {
    let [first, _] = &test.nameservers;
    let (alias, root) = (&test.free[0].alias, test.registrar.root().to_byte_array());
    let found = (test.pay(ALICE, first), test.pay(alias, first));
    let expected = (Ok((test.uri(20), root)), Ok((test.uri(23), free_root())));
    let fact = format!(
        "{} serves {ALICE} of the root {} and {alias} of the root {}",
        first.domain(),
        root.as_hex(),
        free_root().as_hex()
    );
    equal("REQ-129", "both-kinds-on-one-domain", found, expected, fact);
}

/// The two domains serve one alias from one record.
fn same_alias(test: &Test, texts: &[String]) {
    let alias = &test.free[0].alias;
    let found = test.nameservers.each_ref().map(|nameserver| {
        let (_, served) = nameserver.get(&format!("/v1/names/{alias}"));
        let proof = Proof::from_json(served.to_string().as_bytes()).map_err(|e| e.to_string())?;
        let paid = test.payer.full(alias, nameserver, nameserver)?;
        let record = paid.checked.selected().record.encode();
        Ok::<_, String>((paid.answer.uri, record, proof.texts))
    });
    let expected = [(); 2].map(|()| Ok((test.uri(23), texts[0].clone(), texts.to_vec())));
    let domains = test.nameservers.each_ref().map(NameserverProgram::domain);
    let fact = format!("{alias} at {} and {} from the record {}", domains[0], domains[1], digest(&texts[0]));
    equal("REQ-129", "same-alias-at-second-nameserver", found, expected, fact);
}

/// The limits of the first nameserver, which has as many free names as it takes.
fn limits_of_free_names(test: &Test) {
    let ([first, second], [by_name_key, by_record_key], late) = (&test.nameservers, &test.free, test.late);
    let add = |nameserver: &NameserverProgram, name: &FreeName, text: String| {
        let (status, answer) = nameserver.add_texts(&name.alias, &[text]);
        (status, answer["error"].as_str().unwrap_or("none").to_owned())
    };
    let ok = || (200, "none".to_owned());
    let new = FreeName::new(0x65);
    let record = new.record(1, late, &test.uri(23));
    let refused = add(first, &new, record.clone());
    let known = add(first, by_name_key, by_name_key.record(2, late, &test.uri(23)));
    let elsewhere = add(second, &new, record);
    let state = first.get(&format!("/v1/names/{}/status", new.alias)).0;
    let fact = format!(
        "after {ALIASES} free names a new one gets {} {}, a known one {}, and a nameserver with a higher limit gives {}",
        refused.0, refused.1, known.0, elsewhere.0
    );
    let expected = ((403, "alias-limit".to_owned()), ok(), ok(), 404);
    equal("REQ-129", "alias-limit-refuses", (refused, known, elsewhere, state), expected, fact);

    // the record key has sent one record, and the holder none of its own
    let [delegation, _] = by_record_key.delegated(late, late, &test.uri(24));
    let delegation = Signed::parse(&delegation).expect("a delegation").statement().digest();
    let by_record_key_of = |seq| {
        let (signer, body) = (Signer::Delegation(delegation), Body::Record { uri: test.uri(40) });
        let (root, name) = (free_root(), by_record_key.alias.clone());
        let statement = Statement { root, name, signer, seq, expires: late, body };
        statement.sign_bip340(&key_pair(RECORD_KEY)).expect("the record key").encode()
    };
    let by_key: Vec<_> = (2..=RECORDS + 1).map(|seq| add(first, by_record_key, by_record_key_of(seq))).collect();
    let by_holder: Vec<_> = (1..=RECORDS + 1)
        .map(|seq| add(first, by_record_key, by_record_key.record(100 + seq, late, &test.uri(41))))
        .collect();
    first.wait_uri(&by_record_key.alias, &test.uri(41));
    let accepted = |count| {
        let limit = (429, "too-many-texts".to_owned());
        (0..count).map(|_| ok()).chain([limit]).collect::<Vec<_>>()
    };
    let statuses = |answers: &[(u16, String)]| answers.iter().map(|(status, _)| *status).collect::<Vec<_>>();
    let fact = format!(
        "the limit is {RECORDS}: the record key has 1 record and gets {:?}, then the holder gets {:?}",
        statuses(&by_key),
        statuses(&by_holder)
    );
    let expected = (accepted(RECORDS - 1), accepted(RECORDS));
    equal("REQ-129", "record-limit-counts-by-signer", (by_key, by_holder), expected, fact);
}

/// The operations of the first log, and the answer about a name, from a file that a client without a log fetched.
fn log_of(test: &Test, files: &LogFiles, name: &str) -> (Vec<bitcoin::Txid>, String) {
    let ids = files.log(files.root()).into_iter().flat_map(Log::txs).map(Tx::id).collect();
    let read = at_newest_block(&test.stack.core(), now(), |chain| {
        Ok::<_, SourceError>(read(NETWORK, files.root(), &RULE_SET, files.copy(), None, &Known::default(), chain))
    });
    (ids, read.unwrap().unwrap().says(name.as_bytes()).to_string())
}

/// The end of a name and its URI, which the program of the wallet finds with the log and the proof of this nameserver.
fn wallet(test: &Test, name: &str, from: &NameserverProgram) -> (String, String) {
    let output = test.payer.program(name, &test.nameservers[0], from).expect("an answer");
    let field = |name| field(&output, name).unwrap_or_else(|| panic!("no {name}: {output}")).to_owned();
    assert_eq!(field("mode"), "full");
    let end = field("end of the name");
    (end.split([' ', ';']).nth(1).expect("a block").to_owned(), field("URI"))
}

/// The answer of a nameserver without a proof, and with a record that somebody changed.
fn proof_of(test: &Test, nameserver: &NameserverProgram, name: &str) -> (Result<String, String>, Option<u8>) {
    let files = nameserver.logs(&LogFiles::new(NETWORK, RULE_SET, test.registrar.root(), 1));
    let (_, served) = nameserver.get(&format!("/v1/names/{name}"));
    let mut proof = Proof::from_json(served.to_string().as_bytes()).expect("a proof");
    let logs = readable::Logs {
        network: NETWORK,
        root: files.root(),
        rule_set: &RULE_SET,
        copy: files.copy(),
        known: &Known::default(),
    };
    let verify = |proof: &Proof| readable::verify(&test.stack.core(), &logs, proof, now());
    let good = verify(&proof).map(|verified| verified.selected.uri).map_err(|refusal| refusal.to_string());
    let last = proof.texts.last_mut().expect("a text");
    *last = last.replace("seq:", "seq:1");
    (good, verify(&proof).err().map(|refusal| refusal.check))
}

/// A client that knows the root ID and has an own node gets everything else from the nameserver.
fn fetched(test: &Test) {
    let first = &test.nameservers[0];
    let empty = LogFiles::new(NETWORK, RULE_SET, test.registrar.root(), 1);
    let of_wallet = wallet(test, ALICE, first);
    let found = (empty.file(empty.root()).is_none(), log_of(test, &first.logs(&empty), ALICE), of_wallet.0);
    let expected = (true, log_of(test, &test.registrar.files, ALICE), test.end.to_string());
    let fact = format!("{} operations, and the wallet says that {ALICE} is held until {}", found.1.0.len(), found.2);
    equal("REQ-124", "log-fetched", found, expected, fact);

    let of_bob = wallet(test, BOB, first).1;
    let found = (proof_of(test, first, ALICE), proof_of(test, first, BOB), [of_wallet.1, of_bob]);
    let good = |uri: String| (Ok(uri), Some(check::RECORD));
    let expected = (good(test.uri(20)), good(test.uri(21)), [20, 21].map(|n| test.uri(n)));
    let fact =
        format!("the wallet gets {:?}, and changed records fail the checks {:?}", found.2, [found.0.1, found.1.1]);
    equal("REQ-124", "proof-fetched", found, expected, fact);
}

/// The mirror follows the first nameserver and goes on alone when that one is gone.
fn served_by_the_mirror(test: &mut Test, mirror: &NameserverProgram) {
    let same = |test: &Test| test.directories(mirror) == test.directories(&test.nameservers[0]);
    wait("the mirror has the names", || same(test));
    // a record and an append that come later
    let record = test.names[0].record(&test.wallet, 3, test.late, &test.uri(25));
    assert_eq!(test.nameservers[0].add_texts(ALICE, &[record]).0, 200);
    test.nameservers[0].wait_uri(ALICE, &test.uri(25));
    let height = test.stack.height() as u32;
    let renewed = test.end + TERM;
    let tx = test.registrar.append(&[entry(&[test.names[0].renewal(renewed)])], height);
    test.nameservers[0].add_logs(&test.registrar.files);
    test.stack.send(&tx);
    test.stack.mine(DEPTH.into());
    wait("the mirror has the renewal", || mirror.state(ALICE).2 == Some(renewed.into()));
    wait("the mirror has the same names again", || same(test));
    let both = [&test.nameservers[0], mirror].map(|from| test.pay(ALICE, from));
    test.nameservers[0].stop();

    test.registrar.prove(&test.stack);
    let empty = LogFiles::new(NETWORK, RULE_SET, test.registrar.root(), 1);
    let of_wallet = wallet(test, ALICE, mirror);
    let found = (log_of(test, &mirror.logs(&empty), ALICE), of_wallet.0);
    let fact = format!("{} operations without the nameserver, and {ALICE} is held until {}", found.0.0.len(), found.1);
    let expected = (log_of(test, &test.registrar.files, ALICE), renewed.to_string());
    equal("REQ-124", "mirror-serves-log", found, expected, fact);

    let alone = [&test.nameservers[0], mirror].map(|from| test.pay(ALICE, from));
    let good = || Ok((test.uri(25), test.registrar.root().to_byte_array()));
    let stopped = alone[0].as_ref().err().cloned().unwrap_or_default();
    let found = (both, alone[0].is_err(), alone[1].clone(), of_wallet.1, proof_of(test, mirror, BOB));
    let expected = ([good(), good()], true, good(), test.uri(25), (Ok(test.uri(21)), Some(check::RECORD)));
    let fact = format!("the nameserver and the mirror give the proof; after its stop the nameserver gives: {stopped}");
    equal("REQ-124", "mirror-serves-proof", found, expected, fact);

    // it reads the chain itself, and it has no zone
    let status = |name: &str| mirror.get(&format!("/v1/names/{name}/status")).1;
    assert_eq!((&status(CAROL)["state"], &status(CAROL)["zone"]), (&json!("good"), &Value::Null));
    test.stack.wait_electrs();
    test.names[2].clone().give(&test.stack, &mut test.wallet, &mut test.buyer);
    test.stack.mine(1);
    wait("the mirror sees the spend", || mirror.state(CAROL).0 == "not-good");
    assert_eq!(mirror.get(&format!("/v1/names/{CAROL}")).0, 404);
    assert_eq!(status(ALICE)["state"], "good");
}
