//! What takes the record of a readable name out of the DNS, and what brings it back: the ends of the texts, the blocks
//! and the log.
use bitcoin::Transaction;
use rgb_names::audit_log::{Line, Rules};
use rgb_names::spec::RULE_SET;
use rgb_names::text::{Body, RecordKey, Signed, Signer, Statement};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::publisher_program::distance;
use rgb_names_e2e::stack::{now, reaches};
use rgb_names_e2e::test_dns::{DOMAINS, invoice_uri};
use rgb_names_e2e::test_operator::test_keys;
use rgb_names_e2e::{AssetWallet, PublisherProgram, Servers, Stack, TestDns, TestName, TestOperator};
use rgb_names_publisher::dns::{MAX_TTL, PAYER_TIME};
use rgb_names_testkit::operator::key_pair;
use rgb_names_testkit::{entry, regtest_rules};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const DEPTH: u8 = 2;
/// The blocks of a long term, which is longer than the scenario, and of a short one.
const TERM: u32 = 52;
const SHORT_TERM: u32 = 16;
const RECORD_KEY: u8 = 0x42;

/// The first sales. The first two names have a short term, and only the first one gets a renewal.
const RENEWED: &str = "renewed";
const NOT_RENEWED: &str = "not-renewed";
const INVOICE: &str = "invoice-ends";
const RECORD: &str = "record-ends";
const DELEGATION: &str = "delegation-ends";
const SPENT: &str = "spent";
const SPENT_WHILE_STOPPED: &str = "spent-while-stopped";
const EXPIRES: &str = "expires";
const FIRST: [&str; 8] = [RENEWED, NOT_RENEWED, INVOICE, RECORD, DELEGATION, SPENT, SPENT_WHILE_STOPPED, EXPIRES];
/// The sale of this name leaves the chain, and the one of the other name is the newest one before a wrong payment.
const UNDONE: &str = "undone";
const NEWEST: &str = "newest";

struct Test {
    stack: Stack,
    dns: TestDns,
    wallet: AssetWallet,
    buyer: AssetWallet,
    operator: TestOperator,
    names: Vec<TestName>,
    publisher: PublisherProgram,
    /// The last height of a long term.
    end: u32,
    /// The end of each lasting record.
    late: u64,
}

fn main() {
    let mut test = Test::new();
    let uri = test.uri();
    for label in [RENEWED, NOT_RENEWED, SPENT, SPENT_WHILE_STOPPED] {
        test.publish(label, &[&test.record(label, test.late, &uri)], &uri);
    }
    ends(&test);
    spent(&mut test);
    while_stopped(&mut test);
    end_of_term(&mut test);
    reorganization(&mut test);
    wrong_payment(&mut test);
    test.publisher.stop();
}

impl Test {
    fn new() -> Self {
        let (stack, dns, late) = (Stack::from_env(), TestDns::from_env(), now() + 30 * DAY);
        let servers = Servers::of(&stack);
        let [wallet, buyer] = [(); 2].map(|()| AssetWallet::new(&stack, &servers));
        let rules = Rules { rule_set: RULE_SET, ..regtest_rules(DEPTH) };
        let mut operator = TestOperator::new(&stack, rules, test_keys(0));
        let labels = FIRST.into_iter().chain([UNDONE, NEWEST]);
        let names: Vec<_> = labels.map(|label| TestName::new(&stack, &wallet, operator.root(), label)).collect();
        stack.mine(DEPTH.into());

        let height = stack.height() as u32;
        let end = |label: &str| height + if [RENEWED, NOT_RENEWED].contains(&label) { SHORT_TERM } else { TERM };
        let sales: Vec<_> = names[..FIRST.len()].iter().map(|name| name.sale(end(&name.label))).collect();
        stack.send(&operator.append(&[entry(&sales)], height));
        stack.mine(DEPTH.into());
        stack.wait_same_tip();
        operator.prove(&stack);

        let zone = Some((&dns, DOMAINS[0].0));
        let mut publisher = PublisherProgram::new(&stack, &stack, operator.root(), zone, &serde_json::json!({}));
        publisher.start();
        publisher.follow(&stack);
        assert_eq!(publisher.add_logs(&operator.files), 1);
        Test { stack, dns, wallet, buyer, operator, names, publisher, end: height + TERM, late }
    }

    /// The URI of an invoice that ends long after the scenario.
    fn uri(&self) -> String {
        invoice_uri(self.late + DAY, 20)
    }

    fn name(&self, label: &str) -> &TestName {
        self.names.iter().find(|name| name.label == label).expect("a name of the scenario")
    }

    fn record(&self, label: &str, expires: u64, uri: &str) -> String {
        self.name(label).record(&self.wallet, 1, expires, uri)
    }

    /// Uploads the proof and waits for the record.
    fn publish(&self, label: &str, texts: &[&str], uri: &str) {
        let (status, answer) = self.publisher.add_proof(&self.name(label).proof(texts));
        assert_eq!(status, 200, "{label}: {answer}");
        self.publisher.wait_uri(label, uri);
    }

    fn has(&self, label: &str) -> bool {
        self.publisher.uri(label).is_some()
    }

    /// The next append, which the publisher has. It waits for a block.
    fn append(&mut self, line: Line) -> Transaction {
        let tx = self.operator.append(&[entry(&[line])], self.stack.height() as u32);
        assert_eq!(self.publisher.add_logs(&self.operator.files), 1);
        self.stack.send(&tx);
        tx
    }

    /// The append of the sale gets its depth, and the record gets into the DNS. Gives the height of the sale.
    fn sell(&mut self, label: &str) -> u64 {
        let line = self.name(label).sale(self.end);
        self.append(line);
        self.mine(DEPTH.into());
        let (height, uri) = (self.stack.height() + 1 - u64::from(DEPTH), self.uri());
        self.publish(label, &[&self.record(label, self.late, &uri)], &uri);
        height
    }

    /// Mines blocks with everything that waits, and lets the publisher read them.
    fn mine(&self, blocks: u64) {
        self.stack.mine(blocks);
        self.stack.wait_same_tip();
        self.publisher.follow(&self.stack);
    }

    /// The token goes to a buyer. The transaction waits for a block.
    fn spend(&mut self, label: &str) {
        self.stack.wait_electrs();
        self.name(label).clone().give(&self.stack, &mut self.wallet, &mut self.buyer);
    }

    /// Reports a record that was in the DNS before an event and is not there after it, for this reason.
    fn left(&self, id: &str, case: &str, label: &str, before: bool, reason: &str) {
        let gone = self.publisher.loses(label);
        reaches(|| self.publisher.state(label).1.contains(reason));
        let (state, why, _) = self.publisher.state(label);
        let good = before && gone && state == "not-good" && why.contains(reason);
        // the other names stay
        let stays = self.has(RENEWED);
        holds(id, case, good && stays, format!("served before {before}, gone after {gone}, {state}: {why}"));
    }
}

/// Three names whose records end at the same time, each for another reason.
fn ends(test: &Test) {
    let (end, late, uri) = (now() + HOUR, test.late, test.uri());
    let short = invoice_uri(end + PAYER_TIME, 20);
    test.publish(INVOICE, &[&test.record(INVOICE, late, &short)], &short);
    test.publish(RECORD, &[&test.record(RECORD, end, &uri)], &uri);
    let (name, key) = (test.name(DELEGATION), key_pair(RECORD_KEY));
    let body = Body::Delegation { record_key: RecordKey::Bip340(key.x_only_public_key().0) };
    let delegation = name.sign(&test.wallet, 1, end, body);
    let by_key = Statement {
        signer: Signer::Delegation(delegation.statement().digest()),
        expires: late,
        body: Body::Record { uri: uri.clone() },
        ..delegation.statement().clone()
    };
    let by_key: Signed = by_key.sign_bip340(&key).expect("the record key");
    test.publish(DELEGATION, &[&delegation.encode(), &by_key.encode()], &uri);

    let cases =
        [(INVOICE, "ends-before-invoice"), (RECORD, "ends-before-record"), (DELEGATION, "ends-before-delegation")];
    // shortly before the first removal, so that only a record that stays too long stays behind
    let until = cases.map(|(label, _)| {
        assert_eq!(test.publisher.texts(label)[0].ttl, MAX_TTL);
        test.publisher.get(&format!("/v1/names/{label}/status")).1["zone"]["until"].as_u64()
    });
    let offset = distance(until.into_iter().min().flatten().expect("the time of the removal") - 3);
    test.publisher.move_clock(offset);
    // the last time at which the server gave the record, on the clock of the publisher
    let (mut last, mut served) = ([None; 3], [true; 3]);
    reaches(|| {
        for ((last, served), (label, _)) in last.iter_mut().zip(&mut served).zip(cases) {
            *served = test.has(label);
            if *served {
                *last = Some(now().saturating_add_signed(offset));
            }
        }
        !served.contains(&true)
    });
    for ((last, served), (_, case)) in last.into_iter().zip(served).zip(cases) {
        let before = last.map_or(0, |last| end.saturating_sub(last));
        let fact = format!("TTL {MAX_TTL} s, the last answer came {before} s before the end");
        holds("REQ-119", case, !served && before >= MAX_TTL.into(), fact);
    }
    assert!(test.has(RENEWED));
}

fn spent(test: &mut Test) {
    let before = test.has(SPENT);
    test.spend(SPENT);
    test.mine(1);
    test.left("REQ-120", "gone-after-spend", SPENT, before, "the output that holds the token is spent");
}

/// A record ends, a token moves and a stranger changes the zone while no publisher runs.
fn while_stopped(test: &mut Test) {
    let (uri, end) = (test.uri(), now() + 2 * HOUR);
    test.publish(EXPIRES, &[&test.record(EXPIRES, end, &uri)], &uri);
    test.publisher.stop();
    test.spend(SPENT_WHILE_STOPPED);
    test.stack.mine(1);
    test.stack.wait_same_tip();
    test.publisher.move_clock(distance(end));
    let zone = test.dns.zone(test.publisher.domain());
    zone.set("stranger", &uri, MAX_TTL).expect("a change of the zone");
    zone.remove(RENEWED).expect("a change of the zone");
    let before = [EXPIRES, SPENT_WHILE_STOPPED].map(|label| test.has(label));
    test.publisher.start();
    let gone = test.publisher.loses(EXPIRES);
    test.publisher.wait_uri(RENEWED, &uri);
    let state = test.publisher.state(EXPIRES).0;
    let fact = format!(
        "served without a publisher {}, gone after the start {gone}, and the log still says that the name is {state}",
        before[0]
    );
    holds("REQ-120", "gone-after-record-expiry", before[0] && gone && state == "good", fact);
    let reason = "the output that holds the token is spent";
    test.left("REQ-120", "gone-after-spend-while-stopped", SPENT_WHILE_STOPPED, before[1], reason);
    assert!(test.publisher.loses("stranger"));
}

/// Two names have the same end, and only one gets a renewal.
fn end_of_term(test: &mut Test) {
    let old = test.publisher.state(RENEWED).2.expect("the end of the term");
    assert_eq!(test.publisher.state(NOT_RENEWED).2, Some(old));
    let renewal = test.name(RENEWED).renewal(test.end);
    test.append(renewal);
    test.mine(old - test.stack.height());
    let before = [RENEWED, NOT_RENEWED].map(|label| test.has(label));
    test.mine(1);
    test.left("REQ-120", "gone-after-name-end", NOT_RENEWED, before[1], "ended");
    let (state, _, end) = test.publisher.state(RENEWED);
    let found = (before, test.publisher.uri(RENEWED), state.as_str(), end);
    let fact = format!("the end was {old}, and at the block {} it is {end:?}", test.stack.height());
    let expected = ([true; 2], Some(test.uri()), "good", Some(test.end.into()));
    equal("REQ-120", "stays-after-a-renewal", found, expected, fact);
}

/// The block with the append of a sale leaves the chain. Later the append gets into another block.
fn reorganization(test: &mut Test) {
    let height = test.sell(UNDONE);
    let before = test.has(UNDONE);
    test.stack.replace_blocks(height, &[]);
    test.publisher.follow(&test.stack);
    test.left("REQ-120", "gone-after-reorganization", UNDONE, before, "pending");
    test.mine(DEPTH.into());
    test.publisher.wait_uri(UNDONE, &test.uri());
}

/// A wrong payment ends the log, and a link leads to the next one.
fn wrong_payment(test: &mut Test) {
    test.sell(NEWEST);
    let before = test.has(NEWEST);
    let wrong = test.operator.pay(&test.operator.keys().public().link_address());
    test.stack.send(&wrong);
    test.mine(DEPTH.into());
    test.left("REQ-121", "newest-sale-gone-after-a-wrong-payment", NEWEST, before, "not proven");

    let next = test.operator.next_log(&test.stack, test_keys(1));
    let link = test.operator.link(next, false, &[]);
    assert_eq!(test.publisher.add_logs(&test.operator.files), 1);
    test.stack.send(&link);
    let early = test.has(NEWEST);
    test.mine(DEPTH.into());
    let back = reaches(|| test.publisher.uri(NEWEST) == Some(test.uri()));
    let logs = test.publisher.get("/v1/root").1["logs"].as_array().map_or(0, Vec::len);
    let fact = format!("the link {} brings the record back without an upload of the proof", link.compute_txid());
    equal("REQ-121", "back-with-the-link", (early, back, logs), (false, true, 2), fact);
}
