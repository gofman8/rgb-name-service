use bitcoin::{ScriptBuf, Transaction};
use rgb_names::audit_log::{FirstCoin, Line, file};
use rgb_names::text::{Body, Signer, Statement};
use rgb_names_chain::SourceError;
use rgb_names_check::equal;
use rgb_names_resolver::logs::id_text;
use rgb_names_testkit::node::TestNode;
use rgb_names_testkit::registrar::Form;
use rgb_names_testkit::token::pay;
use rgb_names_testkit::{Owner, Registrar, Takes, Token, entry, regtest_rules};
use rgb_names_verify::check;
use rgbstd::Operation;
use rgbstd::containers::Transfer;
use tempfile::TempDir;

use super::*;
use crate::config::{Config, LogRoot, SourceConfig};
use crate::store::{NotStored, hash_of};
use crate::test_parts::{Bench, DAY, FIRST, Holder, NOW, Running, digest, outpoint, rules, spend, store, uri};

const LATER: u64 = NOW + 10 * DAY;
const NAMES: [(&str, u8); 3] = [("alice", 2), ("bob", 3), ("carol", 4)];

fn holders() -> [Holder; 3] {
    NAMES.map(|(name, byte)| Holder::sold(name, byte))
}

fn whole() -> [&'static str; 3] {
    NAMES.map(|(name, _)| name)
}

/// Three names in the zone.
fn bench() -> Bench {
    let bench = Bench::new(store());
    bench.step(NOW);
    for holder in holders() {
        bench.add(&holder, &[&holder.record(1, LATER, &uri(&holder.name, None))]);
    }
    bench.step(NOW);
    assert_eq!(bench.shown(), whole());
    bench
}

fn row(bench: &Bench, name: &str) -> crate::store::Name {
    bench.shared.lock().name(name).unwrap().unwrap()
}

#[test]
fn a_spend_ends_the_record_whatever_the_next_look_gives() {
    let bench = bench();
    let last = bench.chain.last();
    // the block alone ends it, also if no look follows
    let height = u32::try_from(last.0).unwrap() + 1;
    let spent = tx_rows(&bench, height, outpoint(2));
    bench.shared.lock().save_logs(&spent, NOW).unwrap();
    let plan = bench.shared.lock().zone("alice").unwrap().unwrap();
    assert_eq!((plan.0.wanted, plan.0.shown, plan.1), (None, false, false));
    let why = format!("at the block {height} the output that holds the token is spent");
    assert_eq!((row(&bench, "alice").held, row(&bench, "alice").why), (false, Some(why)));
    assert_eq!(bench.shared.lock().proof("alice").unwrap(), None);

    // the spend stands in the chain, and later blocks change nothing
    bench.chain.add(vec![spend(outpoint(2))]);
    for _ in 0..3 {
        bench.step(NOW);
        assert_eq!((bench.shown(), bench.directory(false, NOW)), (vec!["bob".into(), "carol".into()], bench.shown()));
        bench.chain.add(vec![]);
    }
    // the block leaves the chain
    bench.chain.cut(4);
    bench.chain.add(vec![spend(outpoint(80))]);
    bench.step(NOW);
    assert_eq!(bench.shown(), whole());
    // the spend gets a block again and has given the token to a buyer
    bench.chain.add(vec![spend(outpoint(2))]);
    bench.step(NOW);
    assert_eq!(bench.shown(), ["bob", "carol"]);
    let buyer = Holder::sold("alice", 5);
    bench.add(&buyer, &[&buyer.record(1, LATER, &uri("buyer", None))]);
    bench.step(NOW);
    assert_eq!(
        (bench.shown(), bench.zone.uri("alice")),
        (whole().map(String::from).to_vec(), Some(uri("buyer", None)))
    );
}

/// The rows of a block at this height that spends one output.
fn tx_rows(bench: &Bench, height: u32, output: OutPoint) -> crate::logs::Rows {
    let blocks = Some((height, vec![(height, bench.chain.last().1)]));
    crate::logs::Rows { blocks, spent: vec![(height, output)], ..Default::default() }
}

#[test]
fn nothing_comes_back_before_a_look() {
    let bench = bench();
    bench.chain.add(vec![spend(outpoint(2))]);
    bench.step(NOW);
    // the block of the spend leaves the chain, and no look has followed yet
    let height = u32::try_from(bench.chain.last().0).unwrap();
    bench.shared.lock().save_logs(&tx_rows(&bench, height, outpoint(80)), NOW).unwrap();
    bench.update(NOW);
    assert_eq!(bench.shown(), ["bob", "carol"]);
    assert!(bench.shared.lock().watched().unwrap()[0].due);
    // the look can say that the output is still spent
    let watched = bench.shared.lock().watched().unwrap().remove(0);
    bench.shared.lock().add_looks(&[(watched, Look::Spent)], height.into(), NOW).unwrap();
    assert_eq!(bench.shared.lock().watched().unwrap().len(), 2);
}

#[test]
fn a_look_changes_what_differs() {
    let bench = bench();
    let places = || bench.shared.lock().changes(0, 10).unwrap();
    let last = places().last().unwrap().0;
    bench.step(NOW);
    assert_eq!(places().last().unwrap().0, last);
    // a record that comes back gets a new place in the feed, and a longer term is no change of the record
    for (look, shown, places_before) in
        [(Look::Gone("ended".into()), 2, 0), (Look::Held(FIRST + 100), 3, 1), (Look::Held(FIRST + 200), 3, 2)]
    {
        bench.chain.set("alice", look.clone());
        bench.step(NOW);
        assert_eq!(bench.shown().len(), shown, "{look:?}");
        let place = places().last().cloned().unwrap();
        assert_eq!((place.0, place.1.as_str()), (last + 2.min(places_before + 1), "alice"));
    }
    assert_eq!((row(&bench, "alice").expiry, row(&bench, "bob").expiry), (Some(FIRST + 200), Some(FIRST + 100)));

    // a look at the output that the token has left does not count
    let old = bench.shared.lock().watched().unwrap().remove(0);
    let buyer = Holder::sold("alice", 5);
    bench.add(&buyer, &[&buyer.record(1, LATER, &uri("buyer", None))]);
    let mut store = bench.shared.lock();
    assert!(!store.add_looks(&[(old, Look::Gone("ended".into()))], FIRST, NOW).unwrap());
    assert!(store.name("alice").unwrap().unwrap().held);
}

#[test]
fn a_block_that_leaves_with_a_transaction_of_the_token_asks_for_a_new_proof() {
    let bench = bench();
    bench.chain.add(vec![]);
    bench.step(NOW);
    let buyer = Holder::sold("alice", 5);
    let proof = |end: &str| {
        let mut proof = buyer.proof(&[&buyer.record(1, LATER, &uri("buyer", None))]);
        proof.consignment.as_mut().unwrap().extend(end.bytes());
        proof
    };
    let put = |proof: &Proof| {
        let proved = Proved { made: bench.chain.last().0, ..buyer.proved(FIRST + 100, bench.chain.last()) };
        bench.shared.lock().put_proof(proof, &proved, NOW).unwrap();
    };
    put(&proof("old"));
    // a further proof of the same output brings only its texts
    put(&proof("other"));
    let stored = || bench.shared.lock().consignment("alice").unwrap().unwrap();
    assert_eq!(stored(), b"aliceold");
    bench.step(NOW);
    assert_eq!(bench.shown(), whole());

    bench.chain.cut(1);
    bench.chain.add(vec![spend(outpoint(80))]);
    bench.step(NOW);
    assert_eq!((bench.shown(), bench.shared.lock().watched().unwrap().len()), (vec!["bob".into(), "carol".into()], 2));
    assert!(row(&bench, "alice").why.unwrap().contains("needs a new proof"));
    put(&proof("new"));
    bench.step(NOW);
    assert_eq!((stored(), bench.shown()), (b"alicenew".to_vec(), whole().map(String::from).to_vec()));
}

#[test]
fn blocks_of_a_stop_count_at_the_next_start() {
    let folder = tempfile::tempdir().unwrap();
    let open = || Store::open(&folder.path().join("store"), rules(), NOW).unwrap();
    let first = Bench::new(open());
    first.step(NOW);
    let [alice, bob, _] = holders();
    first.add(&alice, &[&alice.record(1, LATER, &uri("a", None))]);
    first.add(&bob, &[&bob.record(1, LATER, &uri("b", None))]);
    first.update(NOW);
    assert_eq!(first.shown(), ["alice", "bob"]);
    first.chain.add(vec![]);
    first.chain.add(vec![spend(outpoint(2))]);
    first.chain.add(vec![]);

    let second = first.restart(open());
    // nothing leaves the zone before the chain is read, also after a long stop
    second.update(NOW + 2 * DAY);
    assert_eq!(second.shown(), ["alice", "bob"]);
    second.step(NOW + 2 * DAY);
    assert_eq!(second.shown(), ["bob"]);
}

#[test]
fn a_node_that_fails_removes_nothing_for_a_day() {
    let bench = bench();
    let free = Holder::free(7);
    let record = free.record(1, LATER, &uri("free", None));
    bench.shared.lock().put_texts(&free.name, &[record], NOW).unwrap();
    let has_proof = || bench.shared.lock().has_proof("alice", &hash_of(b"alice")).unwrap();
    assert!(has_proof() && !bench.shared.lock().has_proof("alice", &hash_of(b"other")).unwrap());
    bench.chain.made().fault = Some(SourceError::TimeOut);
    for time in [NOW, NOW + 1, NOW + DAY - 1] {
        assert_eq!(bench.follow(time), ChainState::Unknown);
        bench.update(time);
        assert_eq!(bench.shown().len(), 4, "{time}");
        // nobody knows if the proof is still good
        assert!(!has_proof());
    }
    bench.step(NOW + DAY);
    assert_eq!(bench.shown(), [free.name]);
    bench.chain.made().fault = None;
    bench.step(NOW + DAY + 1);
    assert_eq!(bench.shown().len(), 4);
}

#[test]
fn a_proof_from_another_block_is_checked_again() {
    let bench = Bench::new(store());
    let holder = Holder::sold("alice", 2);
    let proof = holder.proof(&[&holder.record(1, LATER, &uri("a", None))]);
    let add = |tip| bench.shared.lock().put_proof(&proof, &holder.proved(FIRST + 100, tip), NOW);
    let old = bench.chain.last();
    bench.chain.add(vec![spend(outpoint(2))]);
    bench.follow(NOW);
    let last = bench.chain.last();
    // the check began before the last block, at another block of this height, or ahead of the nameserver
    for tip in [old, (last.0, old.1), (last.0 + 1, last.1)] {
        assert!(matches!(add(tip), Err(NotStored::Moved)), "{tip:?}");
    }
    assert!(bench.shared.lock().name("alice").unwrap().is_none());
    assert!(add(last).is_ok());
}

/// The name of a sale as its holder has it.
struct Sold {
    label: &'static str,
    owner: Owner,
    token: Token,
}

/// A running nameserver of the log of a registrar, with the node of both.
struct Test {
    running: Running,
    registrar: Registrar,
    node: TestNode,
    _folder: TempDir,
}

const DEPTH: u8 = 2;

impl Test {
    fn new() -> Self {
        Self::with_depth(None)
    }

    /// The nameserver has this confirmation depth in its configuration.
    fn with_depth(own: Option<u8>) -> Self {
        let (registrar, node) = (Registrar::new(regtest_rules(DEPTH), 100), TestNode::new(100));
        node.fund(&[registrar.log().log_coin, registrar.log().link_coin]);
        let folder = tempfile::tempdir().unwrap();
        let (login_file, log) = (folder.path().join("login"), folder.path().join("log.rgb"));
        std::fs::write(&login_file, "user:password").unwrap();
        std::fs::write(&log, file::save(&registrar.log().file(&registrar.chain)).unwrap()).unwrap();
        let running = Running::new(|config: &mut Config| {
            config.log_root = Some(LogRoot { id: id_text(registrar.root()), file: Some(log) });
            config.source = Some(SourceConfig::Core { url: node.url.clone(), login_file });
            config.confirmation_depth = own;
            // each step of the test asks for a reading
            config.poll_seconds = 60 * 60;
        });
        Test { running, registrar, node, _folder: folder }
    }

    /// Mines, and lets the nameserver read the block. Gives its height.
    fn mine(&self, txs: &[&Transaction]) -> u32 {
        let height = self.node.mine(txs);
        self.follow();
        height
    }

    fn mine_to(&self, height: u32) {
        self.node.mine_empty(height - self.node.height());
        self.follow();
    }

    fn follow(&self) {
        let nameserver = &self.running.nameserver;
        nameserver.log.as_ref().unwrap().follow(&nameserver.shared).unwrap();
        nameserver.shared.wake();
    }

    /// The nameserver takes the last operation of this log.
    fn offer(&self, log: usize) {
        let log = &self.registrar.logs[log];
        let part = file::assemble(&log.genesis, vec![log.bundles.last().unwrap().clone()]).unwrap();
        let nameserver = &self.running.nameserver;
        nameserver.log.as_ref().unwrap().add(&nameserver.shared, log.id(), &part).unwrap();
    }

    /// The next append, which the nameserver has and which waits at the node.
    fn append(&mut self, lines: &[Line]) -> Transaction {
        self.registrar.chain.mine_to(self.node.height().max(self.registrar.chain.height()));
        let tx = self.registrar.write(&[entry(lines)], &Form::default());
        self.offer(self.registrar.logs.len() - 1);
        self.node.send(&tx);
        tx
    }

    /// Sells the name up to the height `end`. The second value is the append, which waits for its block.
    fn sell(&mut self, label: &'static str, byte: u8, end: u32) -> (Sold, Transaction) {
        let owner = Owner::new(byte);
        let coin = self.registrar.coin(owner.script.clone());
        self.node.fund(&[coin]);
        let tx = pay(coin, &owner.script);
        self.node.mine(&[&tx]);
        let first_coin = OutPoint::new(tx.compute_txid(), 1);
        let first = FirstCoin { first_coin, time: NOW as i64, random_number: byte.into() };
        let sale = self.append(&[Line::Sale { label: label.into(), first, end }]);
        let sold = Sold { label, owner, token: Token::new(self.registrar.root(), label, &first) };
        (sold, sale)
    }

    /// The last blocks give each transaction the confirmation depth.
    fn settle(&self) {
        self.node.mine_empty(u32::from(DEPTH) - 1);
        self.follow();
    }

    fn record(&self, name: &Sold, seq: u64) -> String {
        let (signer, root) = (Signer::Output(name.token.coin), self.registrar.root().to_byte_array());
        let (expires, body) = (self.running.now + 10 * DAY, Body::Record { uri: uri(name.label, None) });
        name.owner.sign(Statement { root, name: name.label.into(), signer, seq, expires, body }).encode()
    }

    fn proof(&self, name: &Sold) -> Proof {
        let mut bundles = name.token.bundles.clone();
        bundles.iter_mut().for_each(|witness| witness.spv_proof = self.node.proof(&witness.tx.compute_txid()));
        let consignment = (!bundles.is_empty()).then(|| {
            let file: Transfer = file::assemble(&name.token.genesis, bundles).unwrap();
            file::save(&file).unwrap()
        });
        let root = self.registrar.root().to_byte_array();
        Proof { root, name: name.label.into(), consignment, texts: vec![self.record(name, 1)] }
    }

    fn post(&self, proof: &Proof) -> Result<(), (u16, u64)> {
        let (status, answer) = self.running.post(proof);
        if status == 200 { Ok(()) } else { Err((status, answer["check"].as_u64().unwrap_or(0))) }
    }

    /// The zone gets exactly these names.
    #[track_caller]
    fn shows(&self, names: &[&str]) {
        self.running.until(&format!("the zone has {names:?}"), |running| {
            running.zone.shown().records.keys().map(String::as_str).eq(names.iter().copied())
        });
    }

    /// The nameserver shows the name now, or this reason.
    #[track_caller]
    fn is(&self, name: &str, expected: Result<u32, &str>) {
        let row = self.running.nameserver.shared.lock().name(name).unwrap().unwrap();
        assert_eq!(row.held, expected.is_ok(), "{row:?}");
        self.running.until(&format!("{row:?}"), |running| running.zone.uri(name).is_some() == expected.is_ok());
        match expected {
            Ok(end) => assert_eq!(row.expiry, Some(end.into())),
            Err(why) => assert!(row.why.as_deref().unwrap_or_default().contains(why), "{row:?}"),
        }
    }
}

#[test]
fn a_proof_passes_the_six_checks() {
    let mut test = Test::new();
    let (mut alice, sale) = test.sell("alice", 2, 150);
    let genesis = test.proof(&alice);
    assert_eq!(genesis.consignment, None);
    // the sale waits, and then it needs its depth
    assert_eq!(test.post(&genesis), Err((422, check::HELD.into())));
    test.mine(&[&sale]);
    assert_eq!(test.post(&genesis), Err((422, check::HELD.into())));
    test.settle();
    let wrong = |change: fn(&mut Proof)| {
        let mut proof = genesis.clone();
        change(&mut proof);
        proof
    };
    for (proof, number) in [
        (wrong(|proof| proof.root = [7; 32]), check::ROOT),
        (wrong(|proof| proof.name = "Alice".into()), check::LABEL),
        (wrong(|proof| proof.name = "bob".into()), check::HELD),
        (wrong(|proof| proof.consignment = Some(vec![0; 100])), check::TOKEN),
        (wrong(|proof| proof.texts = vec![proof.texts[0].replace("seq:1", "seq:2")]), check::RECORD),
    ] {
        assert_eq!(test.post(&proof), Err((422, number.into())));
        assert_eq!(test.running.get(&format!("/v1/names/{}", proof.name)).0, 404);
    }
    assert_eq!(test.post(&genesis), Ok(()));
    test.is("alice", Ok(150));
    let (_, answer) = test.running.get("/v1/names/alice");
    assert_eq!(answer, serde_json::from_str::<serde_json::Value>(&genesis.to_json().unwrap()).unwrap());
    assert!(answer["consignment"].is_null());

    // the token moves, and the new holder has the name
    let old = test.proof(&alice);
    let buyer = Owner::new(3);
    let tx = alice.token.move_to(&buyer.script);
    alice.owner = buyer;
    test.mine(&[&tx]);
    test.is("alice", Err("the output that holds the token is spent"));
    assert_eq!(test.post(&test.proof(&alice)), Err((422, check::TOKEN.into())));
    test.settle();
    assert_eq!(test.post(&old), Err((422, check::TOKEN.into())));
    let new = test.proof(&alice);
    assert_eq!(test.post(&new), Ok(()));
    test.is("alice", Ok(150));
    assert_eq!(test.running.nameserver.proof("alice").unwrap(), Some(new.clone()));
    let holder = test.running.nameserver.published("alice").unwrap().unwrap();
    assert_eq!((holder.holder, holder.record), (format!("utxo:{}", alice.token.coin), Some(digest(&new.texts[0]))));
    // a text of the old holder comes too late
    assert_eq!(test.running.put(&Holder::sold("alice", 2), &[&old.texts[0]]).0, 422);

    // without its node the nameserver knows nothing new
    test.node.made().fails = true;
    let mut other = new.clone();
    other.consignment.as_mut().unwrap().push(0);
    assert_eq!(test.post(&other), Err((503, check::LOG.into())));
}

#[test]
fn an_own_confirmation_depth() {
    const OWN: u8 = DEPTH + 2;
    let follow = |own: Option<u8>| {
        let mut test = Test::with_depth(own);
        let (alice, sale) = test.sell("alice", 2, 150);
        test.mine(&[&sale]);
        let mut taken = vec![test.post(&test.proof(&alice)).is_ok()];
        while taken.len() < OWN.into() {
            test.mine(&[]);
            taken.push(test.post(&test.proof(&alice)).is_ok());
        }
        (test.running.get("/v1/status").1["confirmations"].clone(), taken)
    };
    let fact = |found: &(serde_json::Value, Vec<bool>)| {
        format!("the status shows {}, and the name counts with 1 to {OWN} confirmations: {:?}", found.0, found.1)
    };
    let own = follow(Some(OWN));
    let text = fact(&own);
    let expected = (OWN.into(), vec![false, false, false, true]);
    equal("REQ-132", "nameserver-waits-for-its-own-depth", own, expected, text);
    // the root decides without an own number, and against one that is too small
    let of_root = [None, Some(1)].map(follow);
    let text = fact(&of_root[1]);
    let expected = (DEPTH.into(), vec![false, true, true, true]);
    equal("REQ-132", "nameserver-takes-no-smaller-depth", of_root, [expected.clone(), expected], text);
}

#[test]
fn a_name_follows_its_log() {
    let mut test = Test::new();
    let (mut alice, first) = test.sell("alice", 2, 120);
    let (bob, second) = test.sell("bob", 3, 120);
    test.mine(&[&first, &second]);
    test.settle();
    [&alice, &bob].iter().for_each(|name| assert_eq!(test.post(&test.proof(name)), Ok(())));
    test.shows(&["alice", "bob"]);

    // a renewal changes the end, without an upload
    let token = alice.token.genesis.contract_id().to_byte_array();
    let tx = test.append(&[Line::Renewal { label: "alice".into(), token, end: 160 }]);
    test.is("alice", Ok(120));
    test.mine(&[&tx]);
    test.settle();
    test.is("alice", Ok(160));

    // the last height of a term belongs to it
    test.mine_to(120);
    test.is("bob", Ok(120));
    test.mine(&[]);
    test.is("bob", Err("the log says ended"));
    test.shows(&["alice"]);
    assert_eq!(test.post(&test.proof(&bob)), Err((422, check::HELD.into())));

    // a wrong payment takes the newest sale away, and the link brings it back
    let (carol, sale) = test.sell("carol", 4, 170);
    test.mine(&[&sale]);
    test.settle();
    assert_eq!(test.post(&test.proof(&carol)), Ok(()));
    let coin = test.registrar.log().log_coin;
    let wrong = test.registrar.pay(&[coin], &ScriptBuf::new());
    test.node.mine(&[&wrong]);
    test.follow();
    test.is("alice", Ok(160));
    test.is("carol", Err("the log says not proven"));
    let next = test.registrar.new_log(&regtest_rules(DEPTH));
    test.node.fund(&[next.log_coin, next.link_coin]);
    let link = test.registrar.write_link(next, Takes::Nothing, &Form::default());
    test.offer(0);
    test.is("carol", Err("the log says not proven"));
    test.mine(&[&link]);
    test.settle();
    test.is("carol", Ok(170));

    // the token of alice moves in a block that then leaves the chain with the spend
    let spend = alice.token.move_to(&Owner::new(5).script);
    test.mine(&[&spend]);
    test.is("alice", Err("is spent"));
    test.node.remove(1);
    test.mine(&[]);
    test.is("alice", Err("a transaction that waits for a block spends"));
    test.node.forget();
    test.follow();
    test.is("alice", Ok(160));

    // the node has deleted the block of the spend before the nameserver reads it
    let height = test.node.mine(&[&spend]);
    test.node.made().deleted = height + 1;
    test.mine(&[]);
    test.is("alice", Err("spent"));
    test.is("carol", Ok(170));
}
