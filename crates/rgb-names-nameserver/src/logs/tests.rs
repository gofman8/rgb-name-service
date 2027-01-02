use amplify::confinement::Confined;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut};
use rgb_names::audit_log::schema::APPEND_RIGHT;
use rgb_names::audit_log::writer::Step;
use rgb_names::audit_log::{Line, Log, Rules, file};
use rgb_names::token::token_genesis;
use rgb_names_chain::chain::ChainAt;
use rgb_names_check::equal;
use rgb_names_resolver::logs::MAX_PART;
use rgb_names_testkit::node::TestNode;
use rgb_names_testkit::registrar::Form;
use rgb_names_testkit::{
    Dice, NETWORK, Next, OwnLog, RULE_SET, Registrar, Takes, TestKeys, TestNameserver, TestPayer, entry, first_coin,
    regtest_rules, sale,
};
use rgb_names_verify::log_files::MOST_OTHERS;
use rgb_names_verify::logs::{Known, Names, Says, read};
use rgbstd::{Assign, BuilderSeal, Genesis, Transition, TypedAssigns};
use tempfile::TempDir;

use super::*;
use crate::config::Roots;
use crate::names::Reader;
use crate::store::Store;
use crate::test_parts::{NOW, roots, rules};

const START: u32 = 100;
const DEPTH: u8 = 2;
/// The random logs of one run.
const HISTORIES: u64 = 20;

/// A registrar with its node, and a nameserver that follows its log.
struct Bench {
    registrar: Registrar,
    node: TestNode,
    shared: Shared,
    follower: Follower,
    folder: TempDir,
}

/// The transactions of each log with the heights of their block proofs, the other ones, and the last block.
type Content = (Vec<Vec<(Txid, Option<u32>)>>, Vec<Txid>, Option<u32>);

fn heights(state: &State, log: ContractId) -> Vec<(Txid, Option<u32>)> {
    let height = |tx: &Tx| tx.proof.as_ref().map(|proof| proof.block_height.get());
    state.files().log(log).unwrap().txs().iter().map(|tx| (tx.id(), height(tx))).collect()
}

fn open(node: &TestNode, folder: &TempDir, store: &Store, root: ContractId) -> Follower {
    let login_file = folder.path().join("login");
    std::fs::write(&login_file, "user:password").unwrap();
    let node = Node { url: node.url.clone(), login_file, network: bitcoin::Network::Regtest };
    Follower::new(node, Clock::default(), store.logs(RULE_SET, root).unwrap())
}

fn store(folder: &TempDir, root: ContractId) -> Store {
    let rules = crate::store::Rules { roots: Roots { log: Some(root), ..roots() }, ..rules() };
    Store::open(&folder.path().join("store"), rules, NOW).unwrap()
}

/// The operations of a log from this place on.
fn part_from(log: &OwnLog, at: usize) -> Transfer {
    file::assemble(&log.genesis, log.bundles[at..].to_vec()).unwrap()
}

/// The last operation of a log.
fn last(log: &OwnLog) -> Transfer {
    part_from(log, log.bundles.len() - 1)
}

fn one(genesis: &Genesis, witness: WitnessBundle) -> Transfer {
    file::assemble(genesis, vec![witness]).unwrap()
}

impl Bench {
    /// The nameserver has the genesis of the first log.
    fn new() -> Self {
        let bench = Self::empty();
        assert_eq!(bench.offer(&part_from(bench.registrar.log(), 0)).unwrap(), 0);
        bench
    }

    fn empty() -> Self {
        let (registrar, node) = (Registrar::new(regtest_rules(DEPTH), START), TestNode::new(START));
        node.fund(&[registrar.log().log_coin, registrar.log().link_coin]);
        Self::with(registrar, node)
    }

    /// A nameserver without a log that has read the last block of the node.
    fn with(registrar: Registrar, node: TestNode) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let store = store(&folder, registrar.root());
        let follower = open(&node, &folder, &store, registrar.root());
        let bench = Bench { registrar, node, shared: Shared::new(store), follower, folder };
        bench.follow();
        bench
    }

    fn restart(&mut self) {
        // the old connection to the database ends first
        self.shared = Shared::new(crate::test_parts::store());
        let store = store(&self.folder, self.registrar.root());
        self.follower = open(&self.node, &self.folder, &store, self.registrar.root());
        self.shared = Shared::new(store);
    }

    fn follow(&self) -> u32 {
        self.follower.follow(&self.shared).unwrap()
    }

    fn offer(&self, part: &Transfer) -> Result<usize, NotTaken> {
        self.follower.add(&self.shared, part.genesis.contract_id(), part)
    }

    /// The transaction of an append with one sale. The nameserver does not know it yet.
    fn write(&mut self, name: &str) -> Transaction {
        let height = self.node.height().max(self.registrar.chain.height());
        self.registrar.chain.mine_to(height);
        let line = sale(name, name.len() as u64, START + 50);
        self.registrar.write(&[entry(&[line])], &Form::default())
    }

    /// An append that the nameserver takes and the next block holds.
    fn append(&mut self, name: &str) -> Transaction {
        let tx = self.write(name);
        assert_eq!(self.offer(&last(self.registrar.log())).unwrap(), 1);
        self.mine(&[&tx]);
        tx
    }

    fn mine(&self, txs: &[&Transaction]) -> u32 {
        self.node.mine(txs);
        self.follow()
    }

    fn new_log(&mut self, rules: &Rules) -> OwnLog {
        let log = self.registrar.new_log(rules);
        self.node.fund(&[log.log_coin, log.link_coin]);
        log
    }

    fn content(&self) -> Content {
        let state = self.follower.state();
        let logs = state.files().chain().into_iter().map(|log| heights(&state, log)).collect();
        (logs, state.files().copy().others.iter().map(Tx::id).collect(), state.last().map(|(height, _)| height))
    }

    /// The content of the first log.
    fn first(&self) -> Vec<(Txid, Option<u32>)> {
        heights(&self.follower.state(), self.registrar.root())
    }

    /// The same after a new start with the same database.
    fn assert_same_after_a_restart(&mut self) {
        let (before, versions) = (self.content(), self.follower.state().versions().clone());
        self.restart();
        assert_eq!(self.content(), before);
        assert_eq!(self.follower.state().versions(), &versions);
    }

    /// What a reader with the copy of the nameserver and the node says.
    fn names(&self) -> Names {
        self.names_of(self.follower.state().files())
    }

    fn names_of(&self, files: &LogFiles) -> Names {
        let (core, known) = (self.follower.node.open().unwrap(), Known::default());
        let names = at_newest_block(&core, NOW, |chain| {
            let names = read(NETWORK, self.registrar.root(), &RULE_SET, files.copy(), None, &known, chain);
            Ok::<_, SourceError>(names.unwrap())
        });
        names.unwrap()
    }

    fn says(&self, name: &str) -> String {
        self.names().says(name.as_bytes()).to_string()
    }
}

#[test]
fn an_append_from_the_upload_to_the_confirmation_depth() {
    let mut bench = Bench::new();
    let tx = bench.write("alice");
    bench.node.calls();
    assert_eq!(bench.offer(&last(bench.registrar.log())).unwrap(), 1);
    assert_eq!(bench.first(), [(tx.compute_txid(), None)]);
    assert!(bench.node.calls().contains(&"testmempoolaccept".to_owned()));
    // the same upload again, before and after the transaction waits at the node
    assert_eq!(bench.offer(&last(bench.registrar.log())).unwrap(), 0);
    bench.node.send(&tx);
    assert_eq!(bench.offer(&last(bench.registrar.log())).unwrap(), 0);
    assert!(!bench.node.calls().contains(&"testmempoolaccept".to_owned()));
    bench.assert_same_after_a_restart();
    bench.follow();

    assert_eq!(bench.mine(&[&tx]), START + 1);
    assert_eq!(bench.first(), [(tx.compute_txid(), Some(START + 1))]);
    assert_eq!(bench.says("alice"), "pending");
    bench.mine(&[]);
    assert!(matches!(bench.names().says(b"alice"), Says::Held(_)));
    bench.assert_same_after_a_restart();
}

#[test]
fn the_first_upload_brings_the_first_log() {
    let mut bench = Bench::empty();
    assert_eq!(bench.follower.root().unwrap().logs, Vec::<String>::new());
    bench.write("alice");
    let other = bench.new_log(&regtest_rules(DEPTH));
    assert!(matches!(bench.offer(&part_from(&other, 0)), Err(NotTaken::NoLog)));
    assert_eq!(bench.offer(&part_from(bench.registrar.log(), 0)).unwrap(), 1);
    assert_eq!(bench.follower.root().unwrap().logs.len(), 1);
    bench.assert_same_after_a_restart();
}

#[test]
fn a_database_belongs_to_one_log() {
    let (bench, other) = (Bench::new(), Registrar::new(regtest_rules(DEPTH + 1), START));
    let rules = crate::store::Rules { roots: Roots { log: Some(other.root()), ..roots() }, ..rules() };
    let opened = Store::open(&bench.folder.path().join("store"), rules, NOW);
    assert!(matches!(opened, Err(StoreError::OtherRoot)));
}

#[test]
fn the_node_and_rgb_can_refuse() {
    let mut bench = Bench::new();
    // the parent waits at the node, and the nameserver has not seen it
    let parent = bench.write("alice");
    bench.node.send(&parent);
    bench.write("bob");
    let both = part_from(bench.registrar.log(), 0);
    let refused = bench.offer(&last(bench.registrar.log())).unwrap_err();
    assert!(matches!(refused, NotTaken::NoPlace(_)), "{refused}");
    assert!(refused.to_string().contains("no accepted operation gives the right"), "{refused}");

    let root = bench.registrar.root();
    let genesis = bench.registrar.log().genesis.clone();
    let witness = &both.bundles[0];
    // another commitment, and an operation of another log
    let mut broken = witness.clone();
    broken.tx.output[0].script_pubkey = ScriptBuf::new_op_return([7; 32]);
    let refused = bench.offer(&one(&genesis, broken)).unwrap_err();
    assert!(matches!(&refused, NotTaken::Refused(_)) && refused.to_string().contains("does not commit"), "{refused}");
    let other = Registrar::new(regtest_rules(DEPTH + 1), START);
    let refused = bench.follower.add(&bench.shared, root, &part_from(other.log(), 0)).unwrap_err();
    assert!(matches!(refused, NotTaken::OtherLog));
    assert!(matches!(bench.offer(&part_from(other.log(), 0)), Err(NotTaken::NoLog)));

    // the node refuses, and what stands before the refused operation stays
    bench.node.made().refuses = Some("mempool-script-verify-flag-failed".into());
    let refused = bench.offer(&both).unwrap_err();
    assert!(matches!(&refused, NotTaken::Node(why) if why == "mempool-script-verify-flag-failed"));
    assert_eq!(bench.first(), [(parent.compute_txid(), None)]);
    bench.node.made().refuses = None;
    assert_eq!(bench.offer(&both).unwrap(), 1);
    assert_eq!(bench.first().len(), 2);
    bench.assert_same_after_a_restart();
}

/// The operation without the outputs of its rights. Its ID stays the same.
fn hide(operation: &Transition) -> Transition {
    let mut operation = operation.clone();
    let right = &operation.assignments.values().next().unwrap().as_declarative()[0];
    let hidden = Assign { seal: BuilderSeal::Concealed(right.to_confidential_seal()), state: right.state };
    let hidden = Confined::<Vec<_>, 1, 65_535>::with(hidden);
    *operation.assignments.get_mut(&APPEND_RIGHT).unwrap() = TypedAssigns::Declarative(hidden.into());
    operation
}

#[test]
fn a_file_that_hides_something_takes_no_place() {
    let mut bench = Bench::new();
    let tx = bench.write("alice");
    let (genesis, whole) = (bench.registrar.log().genesis.clone(), bench.registrar.log().bundles[0].clone());
    let mut hidden = whole.clone();
    let operation = hide(&whole.bundle.known_transitions[0].transition);
    assert_eq!(operation.id(), whole.bundle.known_transitions[0].opid);
    hidden.bundle.known_transitions[0].transition = operation;
    let mut log = Log::new(NETWORK, &RULE_SET, &genesis).unwrap();
    assert!(log.add(&hidden).is_ok() && log.has_ended());
    let refused = bench.offer(&one(&genesis, hidden)).unwrap_err();
    assert!(refused.to_string().contains("hides"), "{refused}");
    assert_eq!(bench.offer(&one(&genesis, whole)).unwrap(), 1);

    // an append that the rules do not count: its next right stands on output 0
    let form = Form { next: Next::Own(0), ..Form::default() };
    bench.mine(&[&tx]);
    let wrong = bench.registrar.write(&[entry(&[sale("bob", 2, START + 50)])], &form);
    let refused = bench.offer(&last(bench.registrar.log())).unwrap_err();
    assert!(matches!(refused, NotTaken::Refused(NotPlaced::Append)), "{refused}");
    // in a block its transaction is kept, because it spends the log coin
    bench.mine(&[&wrong]);
    assert_eq!(bench.content().1, [wrong.compute_txid()]);
}

#[test]
fn the_version_in_the_block_counts() {
    let mut bench = Bench::new();
    bench.append("alice");
    let before = bench.registrar.clone();
    let first = bench.write("bob");
    bench.offer(&last(bench.registrar.log())).unwrap();
    let behind_first = bench.registrar.clone();
    bench.registrar = before;
    let second = bench.write("carol");
    bench.offer(&last(bench.registrar.log())).unwrap();
    assert_eq!(bench.first()[1..], [(second.compute_txid(), None)]);
    bench.assert_same_after_a_restart();
    bench.follow();

    // an append behind the version that has lost its place
    bench.registrar = behind_first;
    bench.node.send(&first);
    let next = bench.write("dave");
    assert_eq!(bench.offer(&last(bench.registrar.log())).unwrap(), 1);
    assert_eq!(bench.first()[1..], [(first.compute_txid(), None), (next.compute_txid(), None)]);

    let height = bench.mine(&[&second]);
    assert_eq!(bench.first()[1..], [(second.compute_txid(), Some(height))]);
    assert_eq!(bench.follower.state().versions().len(), 2);
    // a reorganization brings the other version
    bench.node.remove(1);
    bench.mine(&[&first, &next]);
    assert_eq!(bench.first()[1..], [(first.compute_txid(), Some(height)), (next.compute_txid(), Some(height))]);
    // a version that lost against the confirmation depth is forgotten
    assert_eq!(bench.follower.state().versions().len(), 1);
    bench.mine(&[]);
    assert!(bench.follower.state().versions().is_empty());
    bench.assert_same_after_a_restart();
}

/// A version that has lost its place gets it back when it waits at the node again, and only then.
#[test]
fn a_version_comes_back_to_its_place() {
    let mut bench = Bench::new();
    bench.append("alice");
    let front = bench.registrar.clone();
    let mut write = |name| {
        bench.registrar = front.clone();
        (bench.write(name), last(bench.registrar.log()))
    };
    let [bob, carol] = ["bob", "carol"].map(&mut write);
    for (tx, part) in [&bob, &carol] {
        bench.node.send(tx);
        assert_eq!(bench.offer(part).unwrap(), 1);
    }
    let copy = |bench: &Bench| {
        let core = bench.follower.node.open().unwrap();
        let taken = bench.follower.take(&core, &bob.1, true).unwrap();
        bench.follower.save_and_look(&bench.shared, &core).unwrap();
        taken
    };
    let shows = |bench: &Bench, tx: &Transaction| bench.first()[1..] == [(tx.compute_txid(), None)];
    // carol waits at the node
    assert_eq!((bench.offer(&bob.1).unwrap(), copy(&bench)), (0, 0));
    assert!(shows(&bench, &carol.0));
    // nobody waits there: another nameserver changes nothing, an upload does
    bench.node.forget();
    assert_eq!(copy(&bench), 0);
    assert!(shows(&bench, &carol.0));
    assert_eq!(bench.offer(&bob.1).unwrap(), 1);
    assert!(shows(&bench, &bob.0));
    // what waits at the node comes back from another nameserver too
    assert_eq!(bench.offer(&carol.1).unwrap(), 1);
    bench.node.send(&bob.0);
    assert_eq!(copy(&bench), 1);
    assert!(shows(&bench, &bob.0));
    bench.assert_same_after_a_restart();
}

/// The next append with the renewal of alice and its payment. A payer builds it on the last log coin.
fn paid_renewal(bench: &Bench, end: u32) -> WitnessBundle {
    let (own, payer) = (bench.registrar.log(), TestPayer::new(21));
    let mut log = Log::new(NETWORK, &RULE_SET, &own.genesis).unwrap();
    own.bundles.iter().for_each(|witness| log.add(witness).unwrap());
    let first = first_coin("alice".len() as u64);
    let token = token_genesis(&bench.registrar.root().to_byte_array(), NETWORK, "alice", &first).unwrap();
    let line = Line::Renewal { label: "alice".into(), token: token.contract_id().to_byte_array(), end };
    let pays = |script_pubkey, value| TxOut { value: Amount::from_sat(value), script_pubkey };
    let coin = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
    bench.node.fund(&[coin]);
    let (last, coins) = (pays(own.address(), 1_000), [(coin, pays(payer.script(), 9_000))]);
    payer.append(&log, &entry(&[line]), &last, &coins, &[pays(payer.script(), 8_000)], bench.node.height())
}

/// Another append can spend the same log coin. Until a block has one of them, the nameserver shows the newest one.
#[test]
fn an_append_with_its_payment_and_another_one() {
    let mut bench = Bench::new();
    bench.append("alice");
    let (front, renewed) = (bench.registrar.clone(), START + 55);
    let paid = paid_renewal(&bench, renewed);
    let mut write = |name| {
        bench.registrar = front.clone();
        (bench.write(name), last(bench.registrar.log()))
    };
    let [bob, carol] = ["bob", "carol"].map(&mut write);
    let paid = (paid.tx.clone(), one(&front.log().genesis, paid));
    for (count, (tx, part)) in [&bob, &paid, &carol].into_iter().enumerate() {
        assert_eq!(bench.offer(part).unwrap(), 1);
        assert_eq!(bench.first()[1..], [(tx.compute_txid(), None)]);
        assert_eq!(bench.follower.state().versions().len(), count);
        bench.assert_same_after_a_restart();
        bench.follow();
    }
    let end = |bench: &Bench| match bench.names().says(b"alice") {
        Says::Held(held) => held.end,
        says => panic!("{says}"),
    };
    // the block decides, and a reorganization brings the other one
    let height = bench.mine(&[&carol.0]);
    assert_eq!(bench.first()[1..], [(carol.0.compute_txid(), Some(height))]);
    assert_eq!((end(&bench), bench.says("carol")), (START + 50, "pending".into()));
    bench.node.remove(1);
    bench.mine(&[&paid.0]);
    assert_eq!(bench.first()[1..], [(paid.0.compute_txid(), Some(height))]);
    // another one no longer takes the place of what a block has
    bench.registrar = front;
    bench.write("dave");
    let refused = bench.offer(&last(bench.registrar.log())).unwrap_err();
    assert!(matches!(&refused, NotTaken::Node(why) if why == "missing-inputs"), "{refused}");
    bench.mine(&[]);
    assert_eq!((end(&bench), bench.says("carol")), (renewed, "free".into()));
    assert_eq!(bench.first()[1..], [(paid.0.compute_txid(), Some(height))]);
    assert!(bench.follower.state().versions().is_empty());
    bench.assert_same_after_a_restart();
}

#[test]
fn a_transaction_that_spends_no_coin_of_the_log_moves_nothing() {
    let mut bench = Bench::new();
    let start = bench.registrar.clone();
    bench.append("alice");
    let front = bench.registrar.clone();
    // two versions wait, and the first one has lost its place
    bench.write("bob");
    bench.offer(&last(bench.registrar.log())).unwrap();
    let behind_bob = std::mem::replace(&mut bench.registrar, front.clone());
    bench.write("carol");
    bench.offer(&last(bench.registrar.log())).unwrap();
    let (before, versions) = (bench.content(), bench.follower.state().versions().clone());

    // the operation takes a right of alice, of carol and of bob, and its transaction spends a coin of the stranger
    for mut stranger in [start, front, behind_bob] {
        let coin = stranger.coin(ScriptBuf::new());
        bench.node.fund(&[coin]);
        let operation = stranger.log().operation(&Step::Append(&[entry(&[sale("mallory", 7, START + 50)])]));
        let address = stranger.log().address();
        stranger.commit(vec![operation], &[coin], &address, &Form::default());
        bench.node.calls();
        let refused = bench.offer(&last(stranger.log())).unwrap_err();
        assert!(matches!(refused, NotTaken::Refused(_) | NotTaken::NoPlace(_)), "{refused}");
        assert!(bench.node.calls().contains(&"testmempoolaccept".to_owned()));
        assert_eq!((bench.content(), bench.follower.state().versions()), (before.clone(), &versions));
    }
}

#[test]
fn a_waiting_move_gives_its_place_behind_a_later_append() {
    let mut bench = Bench::new();
    let before = bench.registrar.clone();
    bench.registrar.write_move(None, &Form::default());
    bench.offer(&last(bench.registrar.log())).unwrap();
    let append = bench.append("alice");
    // another version of the move with one more input
    let mut other = before;
    let coin = other.link_coin();
    bench.node.fund(&[coin]);
    let moved = other.write_move(None, &Form { inputs: vec![coin], ..Form::default() });
    assert_eq!(bench.offer(&last(other.log())).unwrap(), 1);
    assert_eq!(bench.first(), [(append.compute_txid(), Some(START + 1)), (moved.compute_txid(), None)]);
    assert!(matches!(bench.names().says(b"alice"), Says::Pending));
    bench.assert_same_after_a_restart();
}

#[test]
fn blocks_leave_the_chain() {
    let mut bench = Bench::new();
    let (alice, bob) = (bench.append("alice"), bench.append("bob"));
    let coin = bench.registrar.log().log_coin;
    let wrong = bench.registrar.pay(&[coin], &ScriptBuf::new());
    bench.mine(&[&wrong]);
    assert_eq!(bench.content().1, [wrong.compute_txid()]);
    bench.node.remove(2);
    bench.node.mine_empty(1);
    assert_eq!(bench.follow(), START + 2);
    let both = [(alice.compute_txid(), Some(START + 1)), (bob.compute_txid(), None)];
    assert_eq!((bench.first(), bench.content().1), (both.to_vec(), vec![]));
    bench.assert_same_after_a_restart();
    bench.mine(&[&bob]);
    assert_eq!(bench.first()[1], (bob.compute_txid(), Some(START + 3)));

    // the nameserver was stopped during a reorganization
    bench.node.remove(2);
    bench.node.mine_empty(4);
    bench.restart();
    assert_eq!(bench.follow(), START + 5);
    assert_eq!(bench.first(), both);
}

#[test]
fn a_wrong_payment_a_link_and_the_next_log() {
    let mut bench = Bench::new();
    bench.append("alice");
    let coin = bench.registrar.log().log_coin;
    // an append waits while the wrong payment comes into the chain
    let lost = bench.write("bob");
    bench.offer(&last(bench.registrar.log())).unwrap();
    let wrong = bench.registrar.pay(&[coin], &ScriptBuf::new());
    bench.mine(&[&wrong]);
    bench.mine(&[]);
    assert_eq!(bench.content().1, [wrong.compute_txid()]);
    assert_eq!(bench.says("alice"), "not proven");
    // the append has lost its coin for good
    assert!(bench.first().iter().all(|(tx, _)| *tx != lost.compute_txid()));
    bench.assert_same_after_a_restart();
    bench.follow();

    let next = bench.new_log(&regtest_rules(DEPTH));
    let refused = bench.offer(&part_from(&next, 0)).unwrap_err();
    assert!(matches!(refused, NotTaken::NoLog), "{refused}");
    bench.registrar.log_mut().bundles.pop();
    let link = bench.registrar.write_link(next.clone(), Takes::Nothing, &Form::default());
    let first = bench.registrar.logs[0].clone();
    assert_eq!(bench.offer(&last(&first)).unwrap(), 1);
    assert_eq!(bench.offer(&part_from(&next, 0)).unwrap(), 0);
    bench.mine(&[&link]);
    bench.append("carol");
    bench.mine(&[]);
    assert!(["alice", "carol"].iter().all(|name| bench.says(name) == "held"));
    assert_eq!(bench.follower.root().unwrap().logs, [&first, &next].map(|log| id_text(log.id())));
    bench.assert_same_after_a_restart();
}

fn id_text(log: ContractId) -> String {
    rgb_names_resolver::logs::id_text(log)
}

/// The first append of a next log is the wrong payment that ended the log before it, and no reader goes on in this next
/// log: it was made as a first one, or a second link of the log before it leads to another one.
#[test]
fn a_log_that_no_reader_follows_hides_no_payment() {
    for has_second_link in [false, true] {
        let mut bench = Bench::new();
        bench.append("alice");
        let (first, old) = (bench.registrar.log().clone(), bench.registrar.clone());
        // the next log has another address, so its append does not look like one of the first log
        bench.registrar.keys = TestKeys::new([11, 12, 13], [14, 15, 16]);
        let next = bench.registrar.new_log_behind(has_second_link.then(|| first.id()), &regtest_rules(DEPTH));
        assert_ne!(first.address(), next.address());
        bench.node.fund(&[next.log_coin, next.link_coin]);
        let mut link = bench.registrar.write_link(next.clone(), Takes::Nothing, &Form::default());
        assert_eq!(bench.offer(&last(&bench.registrar.logs[0].clone())).unwrap(), 1);
        assert_eq!(bench.offer(&part_from(&next, 0)).unwrap(), 0);
        let form = Form { inputs: vec![first.log_coin], ..Form::default() };
        let wrong = bench.registrar.write(&[entry(&[sale("carol", 9, START + 50)])], &form);
        assert_eq!(bench.offer(&last(bench.registrar.log())).unwrap(), 1);
        let mut logs = vec![id_text(first.id())];
        if has_second_link {
            let registrar = std::mem::replace(&mut bench.registrar, old);
            bench.registrar.chain = registrar.chain;
            bench.registrar.keys = TestKeys::new([21, 22, 23], [14, 15, 16]);
            let second = bench.new_log(&regtest_rules(DEPTH));
            link = bench.registrar.write_link(second.clone(), Takes::Nothing, &Form::default());
            assert_eq!(bench.offer(&last(&bench.registrar.logs[0].clone())).unwrap(), 1);
            assert_eq!(bench.offer(&part_from(&second, 0)).unwrap(), 0);
            logs.push(id_text(second.id()));
        }
        for block in [&[&link, &wrong][..], &[], &[]] {
            bench.mine(block);
        }
        let root = bench.follower.root().unwrap();
        // what a client gets
        let mut files = LogFiles::new(NETWORK, RULE_SET, first.id(), DEPTH);
        for log in bench.follower.files().chain() {
            files.add_part(&bench.follower.part(log, None).unwrap()).unwrap();
        }
        root.others.iter().for_each(|other| files.add_other(other.read().unwrap()).unwrap());
        let others: Vec<_> = files.copy().others.iter().map(Tx::id).collect();
        let core = bench.follower.node.open().unwrap();
        let read = |chain: &ChainAt| {
            Ok::<_, SourceError>(
                read(NETWORK, first.id(), &RULE_SET, files.copy(), None, &Known::default(), chain).unwrap(),
            )
        };
        let says = at_newest_block(&core, NOW, read).unwrap().says(b"alice").to_string();
        let expected = (logs, vec![wrong.compute_txid()], "held".to_owned());
        let fact =
            format!("the next log has another log before it: {}, a second link: {has_second_link}", !has_second_link);
        equal("REQ-41", "payment-in-an-unread-log-shown", (root.logs, others, says), expected, fact);
        bench.assert_same_after_a_restart();
    }
}

#[test]
fn an_operation_that_comes_after_its_block() {
    let mut bench = Bench::new();
    let (alice, bob) = (bench.write("alice"), bench.write("bob"));
    bench.mine(&[&alice]);
    bench.mine(&[&bob]);
    // both look like appends, and the nameserver keeps them until it gets their operations
    assert_eq!(bench.content().1, [alice.compute_txid(), bob.compute_txid()]);
    bench.node.calls();
    assert_eq!(bench.offer(&part_from(bench.registrar.log(), 0)).unwrap(), 2);
    assert!(!bench.node.calls().contains(&"testmempoolaccept".to_owned()));
    let expected = [(alice.compute_txid(), Some(START + 1)), (bob.compute_txid(), Some(START + 2))];
    assert_eq!((bench.first(), bench.content().1), (expected.to_vec(), vec![]));
    bench.assert_same_after_a_restart();

    // the memory of the node has no output of the block any more, and the node still knows that nobody spent it
    let new = Bench::with(bench.registrar.clone(), bench.node.clone());
    bench.node.made().forgets = true;
    let mut part = part_from(bench.registrar.log(), 0);
    part.bundles.get_mut(0).unwrap().spv_proof = bench.node.proof(&alice.compute_txid());
    let taken = new.offer(&part).map_err(|why| why.to_string());
    let fact = "the node gives no place of a line in an older block, so the nameserver looks at its unspent output";
    equal("REQ-146", "line-in-a-block-that-the-node-forgot", (taken, new.first()), (Ok(2), expected.to_vec()), fact);
    bench.node.made().forgets = false;

    // a nameserver that began behind these blocks asks the node, or takes the block proofs of the file
    let folder = tempfile::tempdir().unwrap();
    let root = bench.registrar.root();
    let new = |folder: &TempDir| {
        let store = store(folder, root);
        let follower = open(&bench.node, folder, &store, root);
        let shared = Shared::new(store);
        follower.follow(&shared).unwrap();
        (follower, shared)
    };
    let (follower, shared) = new(&folder);
    let refused = follower.add(&shared, root, &part_from(bench.registrar.log(), 0)).unwrap_err();
    // the output of the first append is spent, so nothing shows its place
    assert!(matches!(&refused, NotTaken::Node(why) if why == "missing-inputs"), "{refused}");
    let mut proven = part_from(bench.registrar.log(), 0);
    proven.bundles.get_mut(1).unwrap().spv_proof = bench.node.proof(&bob.compute_txid());
    let mut false_proof = proven.clone();
    false_proof.bundles.get_mut(1).unwrap().spv_proof = bench.node.proof(&alice.compute_txid());
    assert!(follower.add(&shared, root, &false_proof).is_err());
    bench.node.calls();
    assert_eq!(follower.add(&shared, root, &proven).unwrap(), 2);
    assert!(!bench.node.calls().contains(&"testmempoolaccept".to_owned()));
    let expected = [(alice.compute_txid(), None), (bob.compute_txid(), Some(START + 2))];
    assert_eq!(heights(&follower.state(), root), expected);
}

#[test]
fn a_reorganization_below_the_first_block_of_the_nameserver() {
    let mut bench = Bench::empty();
    let alice = bench.write("alice");
    bench.node.mine(&[&alice]);
    bench.node.mine_empty(2);
    // this nameserver starts behind the block and gets the block proof with the file
    bench.shared = Shared::new(store(&tempfile::tempdir().unwrap(), bench.registrar.root()));
    bench.follower = open(&bench.node, &bench.folder, &bench.shared.lock(), bench.registrar.root());
    bench.follow();
    let mut proven = last(bench.registrar.log());
    proven.bundles.get_mut(0).unwrap().spv_proof = bench.node.proof(&alice.compute_txid());
    assert_eq!(bench.offer(&proven).unwrap(), 1);
    assert_eq!(bench.first(), [(alice.compute_txid(), Some(START + 1))]);
    bench.node.remove(3);
    bench.node.mine_empty(4);
    assert_eq!(bench.follow(), START + 4);
    assert_eq!(bench.first(), [(alice.compute_txid(), None)]);
}

#[test]
fn a_block_proof_of_a_block_that_the_nameserver_has_not_read() {
    let mut bench = Bench::new();
    let alice = bench.write("alice");
    let height = bench.node.mine(&[&alice]);
    let mut proven = last(bench.registrar.log());
    let witness = proven.bundles.get_mut(0).unwrap();
    witness.spv_proof = bench.node.proof(&alice.compute_txid());
    bench.follower.state_mut().place(bench.registrar.root(), witness).unwrap();
    assert_eq!(bench.first(), [(alice.compute_txid(), None)]);
    bench.follow();
    assert_eq!(bench.first(), [(alice.compute_txid(), Some(height))]);
}

#[test]
fn a_transaction_with_a_block_that_nobody_proves() {
    let mut bench = Bench::empty();
    let alice = bench.write("alice");
    bench.node.mine(&[&alice]);
    bench.node.mine_empty(1);
    // the nameserver starts behind the block
    let folder = tempfile::tempdir().unwrap();
    let store = store(&folder, bench.registrar.root());
    let follower = open(&bench.node, &folder, &store, bench.registrar.root());
    let shared = Shared::new(store);
    follower.follow(&shared).unwrap();
    assert_eq!(follower.add(&shared, bench.registrar.root(), &last(bench.registrar.log())).unwrap(), 1);
    let expected = [(alice.compute_txid(), Some(START + 1))];
    assert_eq!(heights(&follower.state(), bench.registrar.root()), expected);
}

#[test]
fn a_node_that_has_deleted_a_block() {
    let mut bench = Bench::new();
    bench.append("alice");
    let bob = bench.write("bob");
    bench.offer(&last(bench.registrar.log())).unwrap();
    bench.node.mine(&[&bob]);
    bench.node.mine_empty(3);
    bench.node.made().deleted = START + 3;
    assert_eq!(bench.follow(), START + 5);
    assert_eq!(bench.first()[1], (bob.compute_txid(), None));
    // the proof comes with an upload
    let mut proven = last(bench.registrar.log());
    proven.bundles.get_mut(0).unwrap().spv_proof = bench.node.proof(&bob.compute_txid());
    assert_eq!(bench.offer(&proven).unwrap(), 0);
    assert_eq!(bench.first()[1], (bob.compute_txid(), Some(START + 2)));
    bench.assert_same_after_a_restart();
}

/// The oldest version without a place makes room for the next one. It comes back if a block has it.
#[test]
fn a_log_has_a_limit_for_what_waits() {
    let mut bench = Bench::new();
    bench.registrar.signs = false;
    let before = bench.registrar.clone();
    let mut versions = vec![];
    for n in 0..=MAX_WAITING {
        bench.registrar = before.clone();
        // the first one is the oldest one
        if n == 1 {
            bench.mine(&[]);
        }
        let tx = bench.write(&format!("name-{n}"));
        assert_eq!(bench.offer(&last(bench.registrar.log())).unwrap(), 1, "{n}");
        versions.push((tx, last(bench.registrar.log())));
    }
    let log = bench.registrar.root();
    let knows = |bench: &Bench, n: usize| bench.follower.state().knows((log, versions[n].0.compute_txid()));
    assert_eq!([0, 1, MAX_WAITING].map(|n| knows(&bench, n)), [false, true, true]);
    assert_eq!(bench.follower.state().waiting(log), MAX_WAITING);
    bench.assert_same_after_a_restart();
    bench.follow();

    // the forgotten version comes into the chain, and at the confirmation depth the others are gone
    let (first, part) = &versions[0];
    let height = bench.mine(&[first]);
    assert_eq!(bench.content().1, [first.compute_txid()]);
    assert_eq!(bench.offer(part).unwrap(), 1);
    assert_eq!(bench.first(), [(first.compute_txid(), Some(height))]);
    assert_eq!(bench.follower.state().waiting(log), MAX_WAITING);
    bench.mine(&[]);
    assert!(bench.follower.state().versions().is_empty());
    assert!(matches!(bench.offer(&versions[1].1), Err(NotTaken::Node(why)) if why == "missing-inputs"));
    bench.assert_same_after_a_restart();
}

#[test]
fn a_log_of_appends_that_all_have_a_place_is_full() {
    let mut bench = Bench::new();
    for n in 0..=MAX_WAITING {
        let tx = bench.write(&format!("name-{n}"));
        let offered = bench.offer(&last(bench.registrar.log()));
        assert_eq!(matches!(offered, Err(NotTaken::Full)), n == MAX_WAITING, "{n}: {offered:?}");
        bench.node.send(&tx);
    }
}

#[test]
fn an_answer_has_every_block_proof() {
    let mut bench = Bench::empty();
    let genesis = bench.registrar.log().genesis.clone();
    // the move has the oldest height, and there are more heights than the nameserver looks at in one part
    let mut txs = vec![bench.registrar.write_move(None, &Form::default())];
    txs.extend((0..MAX_HEIGHTS + 5).map(|n| bench.write(&format!("name-{n}"))));
    let mut bundles = bench.registrar.log().bundles.clone();
    let mut expected = vec![];
    for (tx, witness) in txs.iter().zip(&mut bundles) {
        expected.push((tx.compute_txid(), Some(bench.node.mine(&[tx]))));
        witness.spv_proof = bench.node.proof(&tx.compute_txid());
    }
    bench.follow();
    assert_eq!(bench.offer(&file::assemble(&genesis, bundles).unwrap()).unwrap(), expected.len());
    // the newest proofs cover these appends
    expected[1..=5].iter_mut().for_each(|(_, height)| *height = None);
    let waits = bench.write("waits").compute_txid();
    bench.offer(&last(bench.registrar.log())).unwrap();
    expected.push((waits, None));
    assert_eq!(bench.first(), expected);

    let shown = |after| {
        let part = bench.follower.part(bench.registrar.root(), after)?;
        let height = |witness: &WitnessBundle| witness.spv_proof.as_ref().map(|proof| proof.block_height.get());
        Some(part.bundles.iter().map(|witness| (witness.tx.compute_txid(), height(witness))).collect::<Vec<_>>())
    };
    assert_eq!(shown(None).unwrap(), expected[..MAX_PART]);
    assert_eq!(shown(Some(expected[MAX_PART - 1].0)).unwrap(), expected[MAX_PART..]);
    assert_eq!(shown(Some(Txid::from_raw_hash(Hash::all_zeros()))), None);
}

#[test]
fn a_full_list_of_other_transactions_stops_nothing() {
    let mut bench = Bench::new();
    let script = bench.registrar.log().address();
    let mut coin = bench.registrar.log().log_coin;
    let mut wrong = vec![];
    for _ in 0..=MOST_OTHERS {
        let tx = bench.registrar.pay(&[coin], &script);
        coin = OutPoint::new(tx.compute_txid(), 1);
        wrong.push(tx);
    }
    let height = bench.mine(&wrong.iter().collect::<Vec<_>>());
    let expected: Vec<_> = wrong[..MOST_OTHERS].iter().map(Transaction::compute_txid).collect();
    assert_eq!(bench.content(), (vec![vec![]], expected, Some(height)));
    bench.assert_same_after_a_restart();

    // one upload asks the node for no more headers
    bench.follow();
    let proof = bench.node.proof(&wrong[0].compute_txid());
    let mut strange = || {
        let coin = bench.registrar.coin(ScriptBuf::new());
        Tx::new(bench.registrar.pay(&[coin], &ScriptBuf::new()), proof.clone())
    };
    let strange: Vec<_> = (0..MOST_OTHERS + 5).map(|_| strange()).collect();
    bench.node.calls();
    assert_eq!(bench.follower.add_others(&bench.shared, &strange[..1]).unwrap(), 0);
    let headers = || bench.node.calls().iter().filter(|method| *method == "getblockheader").count();
    let one = headers();
    assert_eq!(bench.follower.add_others(&bench.shared, &strange).unwrap(), 0);
    assert_eq!(headers(), one + MOST_OTHERS - 1);
}

#[test]
fn an_answer_waits_for_the_disk() {
    let mut bench = Bench::new();
    bench.write("alice");
    let part = last(bench.registrar.log());
    let writes = |on: bool| bench.shared.lock().db.pragma_update(None, "query_only", !on).unwrap();
    writes(false);
    for _ in 0..2 {
        assert!(matches!(bench.offer(&part), Err(NotTaken::Store(_))));
    }
    writes(true);
    bench.follow();
    assert_eq!(bench.offer(&part).unwrap(), 0);
    bench.assert_same_after_a_restart();
    assert_eq!(bench.first().len(), 1);
}

#[test]
fn a_node_that_fails() {
    let mut bench = Bench::new();
    let alice = bench.write("alice");
    let part = last(bench.registrar.log());
    bench.node.made().fails = true;
    assert!(matches!(bench.offer(&part), Err(NotTaken::Unknown(_))));
    // the next upload does not wait for the node
    bench.node.calls();
    assert!(matches!(bench.offer(&part), Err(NotTaken::NotRead)));
    assert!(bench.node.calls().is_empty());
    bench.node.made().fails = false;
    bench.follow();
    assert_eq!(bench.offer(&part).unwrap(), 1);
    assert_eq!(bench.first(), [(alice.compute_txid(), None)]);
}

#[test]
fn no_byte_of_a_stranger_causes_a_panic() {
    let mut bench = Bench::new();
    bench.append("alice");
    bench.write("bob");
    let mut part = part_from(bench.registrar.log(), 0);
    let alice = part.bundles[0].tx.compute_txid();
    part.bundles.get_mut(0).unwrap().spv_proof = bench.node.proof(&alice);
    let bytes = file::save(&part).unwrap();
    let (mut dice, mut read) = (Dice(1), 0);
    for _ in 0..3_000 {
        let mut bytes = bytes.clone();
        for _ in 0..=dice.below(3) {
            let at = dice.below(bytes.len() as u32) as usize;
            bytes[at] = dice.below(256) as u8;
        }
        if let Ok(part) = file::load(&bytes, bytes.len()) {
            read += 1;
            bench.follower.add(&bench.shared, bench.registrar.root(), &part).ok();
        }
    }
    assert!(read > 100, "{read}");
    assert_eq!(bench.first()[0], (alice, Some(START + 1)));
    bench.assert_same_after_a_restart();
}

#[test]
fn another_nameserver_gives_what_is_missing() {
    let mut source = Bench::new();
    let alice = source.append("alice");
    let coin = source.registrar.log().log_coin;
    let wrong = source.registrar.pay(&[coin], &ScriptBuf::new());
    source.mine(&[&wrong]);
    let next = source.new_log(&regtest_rules(DEPTH));
    let link = source.registrar.write_link(next, Takes::Nothing, &Form::default());
    source.offer(&last(&source.registrar.logs[0])).unwrap();
    source.offer(&part_from(source.registrar.log(), 0)).unwrap();
    source.mine(&[&link]);
    source.append("bob");
    let waits = source.write("carol");
    source.offer(&last(source.registrar.log())).unwrap();

    // the other nameserver adds what a stranger could: a payment of nobody's log, and one without a block
    let mut files = source.follower.state().files().clone();
    let stranger = source.registrar.coin(ScriptBuf::new());
    source.node.fund(&[stranger]);
    let foreign = source.registrar.pay(&[stranger], &ScriptBuf::new());
    source.mine(&[&foreign]);
    files.add_other(Tx::new(foreign.clone(), source.node.proof(&foreign.compute_txid()))).unwrap();
    let last_coin = source.registrar.log().log_coin;
    let unproven = source.registrar.pay(&[last_coin], &ScriptBuf::new());
    files.add_other(Tx::new(unproven, source.node.proof(&foreign.compute_txid()))).unwrap();
    let server = TestNameserver::new(files.clone(), 1_000);
    let other = Other::new(server.address.parse().unwrap());

    let names = |bench: &Bench| ["alice", "bob", "carol", "dave"].map(|name| bench.says(name));
    // a nameserver without the address of another one gets all of it from a client
    let mut filled = Bench::with(source.registrar.clone(), source.node.clone());
    let nothing = LogFiles::new(NETWORK, RULE_SET, files.root(), DEPTH);
    let lacking = files.beyond(&nothing, source.node.height());
    let lines: Vec<_> = lacking.parts.iter().map(|part| filled.offer(part).unwrap()).collect();
    let others = &files.copy().others;
    let taken = [(); 2].map(|()| filled.follower.add_others(&filled.shared, others).unwrap());
    let fact =
        format!("of {} transactions beside the logs the nameserver takes the one that spent a log coin", others.len());
    let found = (lines, others.len(), taken, filled.content().1);
    let expected = (vec![2, 1], 3, [1, 0], vec![wrong.compute_txid()]);
    equal("REQ-146", "strangers-transactions-do-not-count", found, expected, fact);
    // the line that waits for a block did not come
    assert_eq!(names(&filled)[..2], names(&source)[..2]);
    filled.assert_same_after_a_restart();

    // this nameserver starts without a log, behind every block
    let copy = Bench::with(source.registrar.clone(), source.node.clone());
    assert_eq!(copy.follower.copy(&copy.shared, &other).unwrap(), 4);
    assert_eq!(copy.content(), source.content());
    assert_eq!(copy.content().1, [wrong.compute_txid()]);
    assert_eq!(names(&copy), names(&source));
    assert_eq!(copy.first()[0], (alice.compute_txid(), Some(START + 1)));

    // the next question asks the node about nothing that it has
    copy.node.calls();
    assert_eq!(copy.follower.copy(&copy.shared, &other).unwrap(), 0);
    assert!(!copy.node.calls().contains(&"testmempoolaccept".to_owned()));
    // a version that the block does not hold stays out
    server.files().cut(source.registrar.root(), 0);
    copy.mine(&[&waits]);
    assert_eq!(copy.follower.copy(&copy.shared, &other).unwrap(), 0);
    assert_eq!(copy.content().0[1].len(), 2);
}

/// Everything that the registrar wrote, with the present block proofs.
fn copy_of(bench: &Bench) -> LogFiles {
    let mut files = LogFiles::new(NETWORK, RULE_SET, bench.registrar.root(), DEPTH);
    for log in &bench.registrar.logs {
        let mut part = part_from(log, 0);
        part.bundles.iter_mut().for_each(|witness| witness.spv_proof = bench.node.proof(&witness.tx.compute_txid()));
        assert_eq!(files.add_part(&part).unwrap(), log.bundles.len());
    }
    for tx in &bench.registrar.others {
        if let Some(proof) = bench.node.proof(&tx.compute_txid()) {
            files.add_other(Tx::new(tx.clone(), Some(proof))).unwrap();
        }
    }
    files
}

/// What the nameserver lacks of this copy, in uploads and transactions.
fn lacks(server: &Bench, copy: &LogFiles) -> (Vec<Transfer>, Vec<Tx>) {
    let lacking = copy.beyond(server.follower.state().files(), server.node.height());
    (lacking.parts, lacking.others)
}

/// One transaction of a random log. `lost`: no append can come any more, and the next link has to take this.
fn random_step(
    dice: &mut Dice,
    bench: &mut Bench,
    old: Option<&Bench>,
    name: &str,
    lost: &mut Option<Takes>,
) -> Transaction {
    let height = bench.node.height().max(bench.registrar.chain.height());
    bench.registrar.chain.mine_to(height);
    let (line, form) = ([entry(&[sale(name, 1, height + 50)])], Form::default());
    match (dice.below(10), *lost) {
        (0..=2, None) => bench.registrar.write(&line, &form),
        (3..=4, None) => {
            // the old nameserver has the version with the lower fee
            let before = bench.registrar.clone();
            bench.registrar.write(&line, &form);
            old.map(|old| old.offer(&last(bench.registrar.log())).ok());
            bench.registrar = before;
            let coin = bench.registrar.coin(ScriptBuf::new());
            bench.node.fund(&[coin]);
            bench.registrar.write(&line, &Form { inputs: vec![coin], ..form })
        }
        (5..=6, _) => bench.registrar.write_move(None, &form),
        (7, None) => {
            *lost = Some(Takes::Nothing);
            let coin = bench.registrar.log().log_coin;
            bench.registrar.pay(&[coin], &ScriptBuf::new())
        }
        (8, None) => {
            // nobody shows the operation of this append
            *lost = Some(Takes::Coin);
            let tx = bench.registrar.write(&line, &form);
            bench.registrar.lose();
            bench.registrar.others.push(tx.clone());
            tx
        }
        _ => {
            let has_append = bench.registrar.log().bundles.iter().any(has_append);
            let takes = if has_append && dice.one_in(2) { Takes::Coin } else { Takes::Right };
            let rules = bench.registrar.rules;
            let next = bench.new_log(&rules);
            bench.registrar.write_link(next, lost.take().unwrap_or(takes), &form)
        }
    }
}

#[test]
fn wallets_bring_a_random_log_back() {
    let (seed, mut bad) = (Dice::seed(), vec![]);
    println!("RNS_SEED={seed}");
    for history in 0..HISTORIES {
        let mut dice = Dice(seed.wrapping_add(history));
        dice.wide();
        let mut bench = Bench::empty();
        bench.registrar.signs = false;
        let (mut names, mut wallets, mut old, mut lost) = (vec![], vec![], None::<Bench>, None);
        let (mut blocks, mut waiting) = (Vec::<Vec<Transaction>>::new(), vec![]);
        for step in 0..4 + dice.below(12) {
            names.push(format!("name-{step}"));
            waiting.push(random_step(&mut dice, &mut bench, old.as_ref(), &names[step as usize], &mut lost));
            if !dice.one_in(3) {
                bench.node.mine(&waiting.iter().collect::<Vec<_>>());
                blocks.push(std::mem::take(&mut waiting));
            }
            if dice.one_in(3) {
                bench.node.mine_empty(1);
                blocks.push(vec![]);
            }
            if dice.one_in(8) && !blocks.is_empty() {
                // a later block holds the transactions of the last ones
                let gone = blocks.split_off(blocks.len().saturating_sub(2));
                bench.node.remove(gone.len());
                bench.node.mine_empty(1);
                bench.node.mine(&gone.iter().flatten().collect::<Vec<_>>());
                blocks.extend([vec![], gone.concat()]);
            }
            if dice.one_in(4) {
                wallets.push(copy_of(&bench));
            }
            if old.is_none() && dice.one_in(6) {
                let (server, files) = (Bench::with(bench.registrar.clone(), bench.node.clone()), copy_of(&bench));
                files.chain().into_iter().for_each(|log| drop(server.offer(files.file(log).unwrap())));
                server.follower.add_others(&server.shared, &files.copy().others).unwrap();
                old = Some(server);
            }
        }
        bench.node.mine(&waiting.iter().collect::<Vec<_>>());
        let end = bench.node.height();
        bench.node.mine_empty(DEPTH.into());
        if dice.one_in(2) {
            bench.node.made().deleted = end + 1;
        }
        let server = old.unwrap_or_else(|| Bench::with(bench.registrar.clone(), bench.node.clone()));
        server.follow();
        let (first, whole) = (dice.below(wallets.len() as u32 + 1), copy_of(&bench));
        for wallet in wallets.iter().skip(first as usize).chain([&whole; 3]) {
            let (parts, others) = lacks(&server, wallet);
            if parts.iter().all(|part| server.offer(part).is_ok()) {
                server.follower.add_others(&server.shared, &others).unwrap();
            }
        }
        let (found, expected) = (server.names(), server.names_of(&whole));
        let is_same = names.iter().all(|name| found.says(name.as_bytes()) == expected.says(name.as_bytes()));
        let (parts, others) = lacks(&server, &whole);
        if !is_same || !parts.is_empty() || !others.is_empty() {
            bad.push(history);
        }
    }
    let fact = format!("{HISTORIES} random logs of the seed {seed} come back from the wallets");
    equal("REQ-146", "random-log-comes-back", bad, vec![], fact);
}
