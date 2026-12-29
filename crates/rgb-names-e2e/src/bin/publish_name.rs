//! Readable names from their proofs to the DNS at two nameservers. One has a node with everything, and the other one
//! has a pruned node that deleted every block with a transaction of the log and of the tokens.
use bitcoin::Transaction;
use rgb_names::audit_log::Rules;
use rgb_names::bip322::Bip322Error;
use rgb_names::label::LabelError;
use rgb_names::select::Refused;
use rgb_names::spec::RULE_SET;
use rgb_names::text::{Body, Signed};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::nameserver_program::Text;
use rgb_names_e2e::stack::{Node, now, reaches, wait};
use rgb_names_e2e::test_dns::{DOMAINS, invoice_uri};
use rgb_names_e2e::test_registrar::test_keys;
use rgb_names_e2e::{
    AssetWallet, NameserverProgram, Proxy, Reply, Servers, Stack, TestDns, TestName, TestPayer, TestRegistrar,
};
use rgb_names_resolver::{Anchor, ProofError, ResolveError};
use rgb_names_testkit::{NETWORK, entry, recommended_rules};
use rgb_names_verify::{Proof, check};
use serde_json::{Value, json};

const DAY: u64 = 86_400;
const DEPTH: u8 = 2;
/// The blocks of a term, which is longer than the scenario.
const TERM: u32 = 60_000;
/// Bitcoin Core keeps so many of the newest blocks.
const KEPT: u64 = 288;
/// The most bytes of one string in a text record.
const PART: usize = 255;
const ALICE: &str = "alice";
/// The token of this name moves before the first proof.
const BOB: &str = "bob";
const CAROL: &str = "carol";

struct Test {
    stack: Stack,
    dns: TestDns,
    /// It holds the tokens of alice and carol.
    wallet: AssetWallet,
    /// It holds the token of bob.
    buyer: AssetWallet,
    registrar: TestRegistrar,
    names: [TestName; 3],
    nameservers: [NameserverProgram; 2],
    /// The server between the first nameserver and its node.
    node: Proxy,
    payer: TestPayer,
    /// The end of each record.
    late: u64,
}

fn main() {
    let mut test = Test::new();
    six_checks(&test);
    let uri = records(&test);
    pruned_node(&mut test, &uri);
    test.nameservers.iter_mut().for_each(NameserverProgram::stop);
}

impl Test {
    fn new() -> Self {
        let (stack, dns, late) = (Stack::from_env(), TestDns::from_env(), now() + 30 * DAY);
        stack.prune_second();
        let servers = Servers::of(&stack);
        let [mut wallet, mut buyer] = [(); 2].map(|()| AssetWallet::new(&stack, &servers));
        let rules = Rules { rule_set: RULE_SET, ..recommended_rules(DEPTH) };
        let mut registrar = TestRegistrar::new(&stack, rules, test_keys(0));
        let mut names = [ALICE, BOB, CAROL].map(|name| TestName::new(&stack, &wallet, registrar.root(), name));
        stack.mine(DEPTH.into());

        let height = stack.height() as u32;
        let sales = names.each_ref().map(|name| name.sale(height + TERM));
        stack.send(&registrar.append(&[entry(&sales)], height));
        stack.mine(DEPTH.into());
        stack.wait_electrs();
        names[1] = names[1].give(&stack, &mut wallet, &mut buyer).0;
        stack.mine(DEPTH.into());
        registrar.prove(&stack);
        let last = stack.height();

        stack.mine(2 * KEPT);
        stack.wait_same_tip();
        stack.second().rpc("pruneblockchain", json!([stack.height() - KEPT]));
        assert!(block(stack.second(), last).is_err_and(|e| e.contains("pruned data")));

        let node = Proxy::core(stack.port(), stack.core_url().trim_start_matches("http://"));
        let url = format!("http://{}", node.address());
        let source = json!({ "source": { "core": { "url": url, "loginFile": "login" } } });
        let new = |node: &Node, at: usize, more: &Value| {
            let zone = Some((&dns, DOMAINS[at].0));
            let mut nameserver = NameserverProgram::new(&stack, node, registrar.root(), zone, more);
            nameserver.start();
            nameserver
        };
        let nameservers = [new(&stack, 0, &source), new(stack.second(), 1, &json!({}))];
        let payer = TestPayer::new(&stack, &dns, registrar.root());
        Test { stack, dns, wallet, buyer, registrar, names, nameservers, node, payer, late }
    }

    /// The URI of an invoice that ends after every record, with a proxy name of this length.
    fn uri(&self, proxy: usize) -> String {
        invoice_uri(self.late + DAY, proxy)
    }

    /// Mines blocks and lets the nameservers read them.
    fn mine(&self, blocks: u64) {
        self.stack.mine(blocks);
        self.stack.wait_same_tip();
        let [first, second] = &self.nameservers;
        first.follow(&self.stack);
        second.follow(self.stack.second());
    }

    /// The same question to each nameserver.
    fn both<T>(&self, ask: impl Fn(&NameserverProgram) -> T) -> [T; 2] {
        self.nameservers.each_ref().map(ask)
    }
}

/// The block at this height, or the error of the node.
fn block(node: &Node, height: u64) -> Result<Value, String> {
    node.try_rpc("getblock", json!([node.core().block_hash(height).expect("a block")]))
}

/// The status, the number of the check and the reason of a refused proof.
type Answer = (u16, Value, String);

fn answer((status, answer): (u16, Value)) -> Answer {
    // a refused text has its own reason
    let reason = answer["texts"][0]["reason"].as_str().or(answer["reason"].as_str());
    (status, answer["check"].clone(), reason.unwrap_or_default().to_owned())
}

/// One proof with one fault for each check. The proof without a fault comes last.
fn six_checks(test: &Test) {
    let [alice, bob, _] = &test.names;
    let uri = test.uri(20);
    let record = alice.record(&test.wallet, 1, test.late, &uri);
    let good = alice.proof(&[&record]);
    let with = |change: &dyn Fn(&mut Proof)| {
        let mut proof = good.clone();
        change(&mut proof);
        proof
    };
    // the text of the holder with the signature of another output
    let text = Signed::parse(&record).expect("a record");
    let foreign = bob.sign(&test.buyer, 1, test.late, Body::Record { uri: uri.clone() });
    let foreign = Signed::new(text.statement().clone(), foreign.signature().to_owned()).expect("a text").encode();
    let refused = |case: &str, number: u8, status: u16, proof: &Proof, reason: &str| {
        let found = test.both(|nameserver| answer(nameserver.add_proof(proof)));
        let expected = (status, json!(number), reason.to_owned());
        let zones = test.both(NameserverProgram::names);
        let fact = format!("status {status}, check {number}: {reason}");
        equal("REQ-117", case, (found, zones), ([expected.clone(), expected], [vec![], vec![]]), fact);
    };

    // the nameservers have no log yet, and later the node of one of them does not say which blocks count
    wait("the nameservers read the chain", || {
        test.both(|nameserver| nameserver.get("/v1/status").1["block"].is_u64()) == [true; 2]
    });
    refused("check-3-refused", 3, 503, &good, "the nameserver does not have the log of its root yet");
    for nameserver in &test.nameservers {
        assert_eq!(nameserver.add_logs(&test.registrar.files), 1);
    }
    test.mine(1);
    test.node.change(|method, _, answer| match method {
        "getblockheader" => Reply::Error(-1, "no header".into()),
        _ => answer.into(),
    });
    let silent = answer(test.nameservers[0].add_proof(&good));
    assert_eq!((silent.0, &silent.1), (503, &json!(check::LOG)), "{silent:?}");
    test.node.honest();
    test.mine(1);

    let other_root = with(&|proof| proof.root = [0x55; 32]);
    refused("check-1-refused", 1, 422, &other_root, "the nameserver does not serve this root");
    let label = with(&|proof| proof.name = "alice!".into());
    refused("check-2-refused", 2, 422, &label, &LabelError::Character.to_string());
    let nobody = with(&|proof| proof.name = "nobody".into());
    refused("check-4-refused", 4, 422, &nobody, "the name is not held: the log says free");
    let other_token = with(&|proof| proof.consignment = bob.consignment.clone());
    let reason = answer(test.nameservers[0].add_proof(&other_token)).2;
    assert!(reason.contains("contract"), "{reason}");
    refused("check-5-refused", 5, 422, &other_token, &reason);
    let other_signature = with(&|proof| proof.texts = vec![foreign.clone()]);
    let reason = Refused::Signature(Bip322Error::Signature.into());
    let reason = format!("no record verifies for this root, name and holder; text 0: {reason}");
    refused("check-6-refused", 6, 422, &other_signature, &reason);

    assert_eq!(test.both(|nameserver| nameserver.get("/v1/names/alice").0), [404; 2]);
    let statuses = test.both(|nameserver| nameserver.add_proof(&good).0);
    reaches(|| test.both(|nameserver| nameserver.uri(ALICE).as_ref() == Some(&uri)) == [true; 2]);
    let found = (statuses, test.both(NameserverProgram::names));
    let fact = format!("status {statuses:?}, then the two zones have the names {:?}", found.1);
    equal("REQ-117", "good-proof-published", found, ([200; 2], [(); 2].map(|()| vec![ALICE.to_owned()])), fact);
}

/// A new record with a long URI and with parameters for other payments. Gives the URI.
fn records(test: &Test) -> String {
    let other = ["lno=lno1example", "sp=sp1example"];
    let uri = format!("{}&{}", test.uri(60), other.join("&"));
    let record = test.names[0].record(&test.wallet, 2, test.late, &uri);
    let statuses = test.both(|nameserver| nameserver.add_texts(ALICE, std::slice::from_ref(&record)).0);
    let whole = |texts: &Vec<Text>| texts.iter().any(|text| text.uri() == uri);
    let texts = || test.both(|nameserver| nameserver.texts(ALICE));
    reaches(|| texts().iter().all(whole));
    let texts = texts();
    let counts = texts.each_ref().map(Vec::len);
    let carries = |texts: &Vec<Text>| {
        let uri = texts.first().map(Text::uri).unwrap_or_default();
        uri.starts_with("bitcoin:") && uri.matches("bitcoin:").count() == 1 && uri.contains("rgb=")
    };
    let one = statuses == [200; 2] && counts == [1; 2] && texts.iter().all(carries);
    holds("REQ-118", "one-txt-record", one, format!("the second record replaces the first one: {counts:?} records"));

    let lengths = texts.each_ref().map(|texts| {
        let parts = texts.iter().flat_map(|text| &text.parts);
        parts.map(String::len).collect::<Vec<_>>()
    });
    let long = |parts: &Vec<usize>| parts.iter().sum::<usize>() > PART && parts.iter().all(|part| *part <= PART);
    let fact = format!("{} bytes come in strings of {:?} and {:?} bytes", uri.len(), lengths[0], lengths[1]);
    holds("REQ-118", "long-uri-read-whole", texts.iter().all(whole) && lengths.iter().all(long), fact);

    let anchor = test.dns.anchor.to_string();
    let last = if anchor.ends_with('0') { "1" } else { "0" };
    let wrong: Anchor = format!("{}{last}", &anchor[..anchor.len() - 1]).parse().expect("a key");
    let wrong = test.payer.new_resolver().with_anchors(vec![wrong]);
    let resolve = |resolver: &rgb_names_resolver::Resolver| {
        test.both(|nameserver| {
            let answer = resolver.resolve(&format!("{ALICE}@{}", nameserver.domain()), false, NETWORK, now);
            answer.map(|answer| answer.uri).map_err(|e| e.to_string())
        })
    };
    let (signed, refused) = (resolve(&test.payer.resolver), resolve(&wrong));
    let expected = (
        [Ok(uri.clone()), Ok(uri.clone())],
        [(); 2].map(|()| Err::<String, _>(ResolveError::from(ProofError::Signature).to_string())),
    );
    let fact = format!("the resolver follows the signatures from the root key; with another key: {:?}", refused[0]);
    equal("REQ-118", "signed-by-dnssec", (signed.clone(), refused), expected, fact);
    let kept = |uri: &Result<String, String>| {
        uri.as_ref().is_ok_and(|uri| other.iter().all(|parameter| uri.split(['?', '&']).any(|part| part == *parameter)))
    };
    let fact = format!("the URIs of the resolver have {}", other.join(" and "));
    holds("REQ-118", "other-parameters-kept", signed.iter().all(kept), fact);
    uri
}

/// The second nameserver takes the proof of a token that moved, gives proofs, and follows the blocks.
fn pruned_node(test: &mut Test, uri: &str) {
    let info = test.stack.second().rpc("getblockchaininfo", json!([]));
    let [with, without] = [&*test.stack, test.stack.second()].map(|node| node.rpc("getindexinfo", json!([])));
    assert!(with["txindex"]["synced"] == true && without == json!({}) && info["pruned"] == true);

    // only the block proofs of the history show the transactions of a token that moved
    let (bob, late) = (&test.names[1], test.late);
    let record = bob.record(&test.buyer, 1, late, &test.uri(21));
    let mut proven = bob.clone();
    proven.prove(&test.stack);
    let bare = answer(test.nameservers[1].add_proof(&bob.proof(&[&record])));
    assert_eq!((bare.0, &bare.1), (503, &json!(check::TOKEN)), "{bare:?}");
    let good = proven.proof(&[&record]);
    let statuses = test.both(|nameserver| nameserver.add_proof(&good).0);
    let nameserver = &test.nameservers[1];
    nameserver.wait_uri(BOB, &test.uri(21));
    let paid = [ALICE, BOB].map(|name| test.payer.full(name, nameserver, nameserver).map(|found| found.answer.uri));

    // a sale and a spend in new blocks
    let carol = &test.names[2];
    assert_eq!(nameserver.add_proof(&carol.proof(&[&carol.record(&test.wallet, 1, late, &test.uri(22))])).0, 200);
    nameserver.wait_uri(CAROL, &test.uri(22));
    let spent = carol.clone().give(&test.stack, &mut test.wallet, &mut test.buyer).1;
    let nameserver = &test.nameservers[1];
    mined(test, &spent);
    let gone = nameserver.loses(CAROL);
    let found = (statuses, paid, gone, nameserver.names());
    let expected = ([200; 2], [Ok(uri.to_owned()), Ok(test.uri(21))], true, vec![ALICE.to_owned(), BOB.to_owned()]);
    let fact = format!(
        "the node is pruned up to the block {}, has no index and no filters: the log and the proofs of a token at its \
         first coin and of one that moved verify, and a spend takes a record away",
        info["pruneheight"]
    );
    equal("REQ-122", "nameserver-with-a-pruned-node", found, expected, fact);
}

/// The next block has the transaction.
fn mined(test: &Test, tx: &Transaction) {
    test.stack.block(&[tx]);
    test.stack.wait_same_tip();
}
