//! The public log of a registrar on regtest. A registrar with test keys writes real transactions, and four readers
//! give the same answers: with Bitcoin Core, with a pruned node without an index, and with two connections to an
//! Electrum server.
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::script::Instruction;
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Transaction, Txid, Witness, XOnlyPublicKey};
use rgb_names::audit_log::{FirstCoin, Line, file};
use rgb_names::token::{details, sold_token};
use rgb_names_chain::electrum::script_hash;
use rgb_names_chain::source::MAX_TIP_AGE;
use rgb_names_chain::{Source, SourceError, at_newest_block};
use rgb_names_check::equal;
use rgb_names_e2e::proxy::ElectrumLine;
use rgb_names_e2e::readers::{Answers, TIME, ask};
use rgb_names_e2e::stack::{address, now};
use rgb_names_e2e::test_registrar::{paid, test_keys};
use rgb_names_e2e::{Proxy, Readers, Reply, Stack, TestRegistrar};
use rgb_names_testkit::{Files, NETWORK, RULE_SET, TestKeys, entry, recommended_rules};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::{Copy, Known, ReadError, read};
use rgbstd::containers::Transfer;
use rgbstd::{ContractId, Operation};
use serde_json::{Value, json};

/// The end of most terms. The chain stays below it.
const END: u32 = 5_000;
const DEPTH: u8 = 2;
/// The number of a token is its place in the list and its random number.
const TOKENS: u64 = 24;
/// The appends of the long log, and how many of them stand in one block.
const MANY: usize = 100;
const TOGETHER: usize = 20;
/// Bitcoin Core keeps so many blocks at least.
const KEPT: u64 = 288;
/// Blocks behind the log until the pruned node can delete it, and blocks of one call.
const LATER: u64 = 600;
const BLOCKS: u64 = 200;
/// The time for one answer of a source that fails.
const SHORT: Duration = Duration::from_secs(1);
/// The calls that a reader needs of Bitcoin Core.
const CALLS: [&str; 4] = ["getblockchaininfo", "getblockhash", "getblockheader", "gettxout"];

/// A registrar and the answer for each name that the readers have to give.
#[derive(Clone)]
struct Root {
    registrar: TestRegistrar,
    expected: BTreeMap<&'static str, String>,
    /// The name whose answer changed last. A payer asks for it alone.
    changed: &'static str,
}

impl Root {
    fn new(s: &Scenario, keys: TestKeys) -> Self {
        let registrar = TestRegistrar::new(&s.stack, recommended_rules(DEPTH), keys);
        Root { registrar, expected: BTreeMap::new(), changed: "" }
    }

    fn expect(&mut self, name: &'static str, answer: impl Into<String>) {
        self.expected.insert(name, answer.into());
        self.changed = name;
    }

    fn id(&self) -> ContractId {
        self.registrar.root()
    }

    fn files(&self) -> &LogFiles {
        &self.registrar.files
    }

    fn names(&self) -> Vec<&'static str> {
        self.expected.keys().copied().collect()
    }

    /// The transaction of the next append with one entry.
    fn append(&mut self, s: &Scenario, line: Line) -> Transaction {
        self.registrar.append(&[entry(&[line])], s.height())
    }

    /// Writes an append with one entry into the next block.
    fn mine(&mut self, s: &Scenario, line: Line) {
        s.mine(&self.append(s, line));
    }
}

struct Scenario {
    stack: Stack,
    readers: Readers,
    tokens: Vec<FirstCoin>,
    /// The states in which all readers gave the same answers, and the names in them.
    states: usize,
    names: usize,
}

/// The answer for a name that this token has until `END`.
fn held(token: usize) -> String {
    format!("{token} until {END}")
}

impl Scenario {
    fn new() -> Self {
        let stack = Stack::from_env();
        stack.prune_second();
        let script = ScriptBuf::from(vec![0x51]).to_p2wsh();
        let token = |random_number| {
            let (first_coin, _) = paid(&stack, &script, Amount::from_sat(1_000));
            FirstCoin { first_coin, time: 1_800_000_000, random_number }
        };
        let tokens = (0..TOKENS).map(token).collect();
        stack.mine(1);
        Scenario { readers: Readers::new(&stack), stack, tokens, states: 0, names: 0 }
    }

    fn height(&self) -> u32 {
        self.stack.height() as u32
    }

    fn sale(&self, label: &str, token: usize) -> Line {
        Line::Sale { label: label.into(), first: self.tokens[token], end: END }
    }

    /// The reason of Bitcoin Core if its mempool refuses the transaction.
    fn takes(&self, tx: &Transaction) -> Result<(), String> {
        let found = &self.stack.rpc("testmempoolaccept", json!([[serialize_hex(tx)]]))[0];
        if found["allowed"] == true { Ok(()) } else { Err(found["reject-reason"].as_str().expect("a reason").into()) }
    }

    /// The mempool of Bitcoin Core would take the transaction, and the next block has it.
    fn mine(&self, tx: &Transaction) -> u32 {
        assert_eq!(self.takes(tx), Ok(()));
        self.stack.block(&[tx]) as u32
    }

    /// Every reader gives the expected answers with the block proofs of now.
    fn same(&mut self, what: &str, root: &mut Root) -> Answers {
        self.stack.wait_same_tip();
        root.registrar.prove(&self.stack);
        let found = self.readers.all(root.id(), root.files().copy(), &root.names(), &[root.changed]);
        let words: BTreeMap<_, _> = root.names().into_iter().map(|name| (name, found.word(name))).collect();
        assert_eq!(words, root.expected, "{what}");
        println!("{what}: height {}, {words:?}", found.tip);
        self.states += 1;
        self.names += words.len();
        found
    }
}

fn main() {
    let mut s = Scenario::new();
    let mut root = first_log(&mut s);
    link_by_the_offline_keys(&mut s, &mut root);
    link_behind_two_appends(&mut s, &mut root);
    waiting_append(&mut s, &mut root);
    let mut second = second_root(&mut s, &root);
    missing_appends(&s, &second);
    long_log(&mut s, &mut second);
    failures(&mut s, &mut root);
    append_leaves(&mut s, &mut root);
    link_leaves(&mut s, &mut root);
    deleted_blocks(&mut s, &mut root);
}

/// A log with each kind of transaction: appends, a move, a wrong payment and the link behind it.
fn first_log(s: &mut Scenario) -> Root {
    let mut root = Root::new(s, test_keys(1));
    let soon = s.height() + 4;
    let bob = Line::Sale { label: "bob".into(), first: s.tokens[2], end: soon };
    let lines = [entry(&[s.sale("alice", 1), bob]), entry(&[Line::Key([5; 32])])];
    let tx = root.registrar.append(&lines, s.height());
    s.mine(&tx);
    s.stack.mine(1);
    root.expect("alice", held(1));
    root.expect("bob", format!("2 until {soon}"));
    root.expect("zoe", "free");
    let found = s.same("one append", &mut root);
    let holder = found.names["alice"].holder.expect("alice is held");
    let later = END + 10;
    let settings = Line::Settings { term: 60_000, grace: 2_016, terms: [7; 32] };
    let renewal = Line::Renewal { label: "alice".into(), token: holder.token.to_byte_array(), end: later };
    let tx = root.registrar.append(&[entry(&[settings]), entry(&[renewal])], s.height());
    s.mine(&tx);
    s.mine(&root.registrar.move_link());
    s.mine(&root.registrar.pay(&ScriptBuf::from(vec![0x51]).to_p2wsh()));
    // the last append is in doubt, and only a link decides about it
    root.expect("bob", "not proven");
    root.expect("zoe", "not proven");
    let found = s.same("a wrong payment", &mut root);
    assert_eq!((found.all, found.links, found.coin), (1, 0, None));
    let next = root.registrar.next_log(&s.stack, test_keys(2));
    s.mine(&root.registrar.link(next, false, &[]));
    root.mine(s, s.sale("carol", 3));
    s.stack.mine(1);
    root.expect("alice", format!("1 until {later}"));
    root.expect("bob", "ended");
    root.expect("carol", held(3));
    root.expect("zoe", "free");
    let found = s.same("a link behind the wrong payment", &mut root);
    assert_eq!((found.all, found.links, found.log), (3, 1, Some(next)));
    root
}

/// The keys in the script that a witness shows.
fn signers(witness: &Witness) -> Vec<XOnlyPublicKey> {
    let script = witness.taproot_leaf_script().expect("a script of the address").script;
    let push = |part| if let Ok(Instruction::PushBytes(bytes)) = part { Some(bytes.as_bytes()) } else { None };
    script.instructions().filter_map(push).filter_map(|bytes| XOnlyPublicKey::from_slice(bytes).ok()).collect()
}

fn link_by_the_offline_keys(s: &mut Scenario, root: &mut Root) {
    let next = root.registrar.next_log(&s.stack, test_keys(3));
    let (keys, coin) = (root.registrar.keys().public(), root.registrar.log_coin());
    let link = root.registrar.link(next, true, &[coin]);
    assert!(link.input.iter().any(|input| input.previous_output == coin));
    let height = s.mine(&link);
    root.mine(s, s.sale("dave", 4));
    s.stack.mine(1);
    root.expect("dave", held(4));
    let found = s.same("a link that keeps the last append", root);
    let found = (link.input.iter().map(|input| signers(&input.witness)).collect(), found.log, found.word("carol"));
    let expected = (vec![keys.offline.to_vec(); 2], Some(next), held(3));
    let fact = format!("link {} in block {height}, carol {}", link.compute_txid(), found.2);
    equal("REQ-36", "link-by-the-offline-keys-alone", found, expected, fact);
}

fn link_behind_two_appends(s: &mut Scenario, root: &mut Root) {
    root.mine(s, s.sale("erin", 5));
    let older = root.registrar.log_coin();
    root.mine(s, s.sale("frank", 6));
    let last = root.registrar.log_coin();
    let next = root.registrar.next_log(&s.stack, test_keys(4));
    root.expect("erin", held(5));
    root.expect("frank", held(6));
    let before = s.same("two appends", root);
    let mut other = root.clone();
    let bad = other.registrar.link(next, false, &[older]);
    let good = root.registrar.link(next, false, &[last]);
    // RGB takes the link, but it has no block and changes no answer
    assert_eq!(s.same("a link that Bitcoin refuses", &mut other), before);
    let in_a_block = json!([address(root.registrar.log().address()).to_string(), [serialize_hex(&bad)]]);
    let in_a_block = s.stack.try_rpc("generateblock", in_a_block).expect_err("a block with a spent input");
    let spent = "bad-txns-inputs-missingorspent";
    let found = (s.takes(&good), s.takes(&bad), in_a_block.contains(spent));
    let expected = (Ok(()), Err("missing-inputs".into()), true);
    let fact = format!("{}: missing-inputs in the mempool, {spent} in a block", bad.compute_txid());
    equal("REQ-37", "link-behind-two-appends-refused-by-bitcoin", found, expected, fact);
    // the good link drops the last append alone
    s.mine(&good);
    root.mine(s, s.sale("frank", 7));
    s.stack.mine(1);
    root.expect("frank", held(7));
    s.same("a link that drops the last append", root);
}

fn waiting_append(s: &mut Scenario, root: &mut Root) {
    let tx = root.append(s, s.sale("gina", 8));
    s.stack.send(&tx);
    let mut found = vec![];
    for (what, answer) in [("in no block", "pending"), ("in the newest block", "pending"), ("deep", &held(8))] {
        root.expect("gina", answer);
        let answers = s.same(&format!("an append {what}"), root);
        found.push((answers.all, answers.word("gina")));
        s.stack.mine(1);
    }
    let all = found[0].0;
    let expected = vec![(all, "pending".into()), (all + 1, "pending".into()), (all + 1, held(8))];
    let fact = format!("gina with {}: {found:?}", tx.compute_txid());
    equal("REQ-51", "waiting-append-seen", found, expected, fact);
}

/// The second root sells the same name, and one program reads both from one copy.
fn second_root(s: &mut Scenario, root: &Root) -> Root {
    let mut second = Root::new(s, test_keys(5));
    second.mine(s, s.sale("alice", 11));
    second.mine(s, s.sale("bob", 12));
    // no sale of a held name has an effect
    let again = entry(&[s.sale("bob", 13), s.sale("alice", 14)]);
    let tx = second.registrar.append(&[again], s.height());
    s.mine(&tx);
    second.mine(s, s.sale("carol", 15));
    s.stack.mine(1);
    for (name, token) in [("alice", 11), ("bob", 12), ("carol", 15)] {
        second.expect(name, held(token));
    }
    s.same("the second root", &mut second);

    let mut copy = root.files().copy().clone();
    copy.logs.extend(second.files().copy().logs.clone());
    let (ids, first) = ([root.id(), second.id()], [1, 11].map(|token| s.tokens[token]));
    let holders = ids.map(|id| {
        let answers = s.readers.all(id, &copy, &["alice"], &["alice"]);
        answers.names["alice"].holder.expect("alice is held")
    });
    let expected = first.map(|first| (first.first_coin, true));
    let fact = format!("alice: {} and {}", holders[0].coin, holders[1].coin);
    let found = holders.map(|holder| (holder.coin, holder.is_unspent));
    equal("REQ-54", "same-label-two-holders", found, expected, fact);
    let tokens = holders.map(|holder| holder.token);
    let expected = [token_that_names(ids[0], ids[1], first[0]), token_that_names(ids[1], ids[0], first[1])];
    let hex = |id: ContractId| id.to_byte_array().to_lower_hex_string();
    let [[one, its_root], [other, other_root]] = [0, 1].map(|n| [hex(tokens[n]), hex(ids[n])]);
    let fact = format!("{one} names {its_root}, {other} names {other_root}");
    equal("REQ-54", "each-token-names-its-root", tokens, expected, fact);
    second
}

/// The token of alice as the RGB libraries issue it. Its details name `root` and not the other one.
fn token_that_names(root: ContractId, other: ContractId, first: FirstCoin) -> ContractId {
    let token = sold_token(&root.to_byte_array(), NETWORK, "alice", &first).expect("a token").genesis.clone();
    let states: Vec<_> = token.globals.values().flat_map(|values| values.iter()).collect();
    let has_text = |root: ContractId| {
        let text = details(&root.to_byte_array(), "alice");
        states.iter().any(|state| state.as_unconfined().windows(text.len()).any(|part| part == text.as_bytes()))
    };
    assert_eq!([root, other].map(has_text), [true, false]);
    token.contract_id()
}

/// Copies without some appends, and an Electrum server that lies about the log coins. No answer names another holder.
fn missing_appends(s: &Scenario, root: &Root) {
    let file = root.files().file(root.id()).expect("the log");
    let all = file.bundles.to_vec();
    let mut parts: Vec<_> = (0..=all.len()).map(|count| all[..count].to_vec()).collect();
    parts.extend((0..all.len() - 1).map(|left_out| {
        let mut part = all.clone();
        part.remove(left_out);
        part
    }));
    let copies: Vec<_> =
        parts.into_iter().map(|part| copy_of(root, file::assemble(&file.genesis, part).expect("a file"))).collect();
    // each output of the log looks unspent, or the server knows nothing about the log
    let log = root.registrar.log();
    let coins = log.last(0).1.into_iter().chain(log.appends().iter().map(|append| append.coin()));
    let unspent = |coin: OutPoint| json!({ "tx_hash": coin.txid, "tx_pos": coin.vout, "height": 1, "value": 1 });
    let unspent: Value = coins.map(unspent).collect();
    let mut counts = vec![];
    let mut others = vec![];
    for lie in 0..3 {
        let mut held = 0;
        for copy in &copies {
            s.readers.server.honest();
            let (source, unspent) = (s.readers.electrum(TIME), unspent.clone());
            s.readers.server.change(move |method, _, answer| match (lie, method) {
                (1, "blockchain.scripthash.listunspent") => Reply::Result(unspent.clone()),
                (2, "blockchain.scripthash.listunspent" | "blockchain.scripthash.get_history") => {
                    Reply::Result(json!([]))
                }
                (2, "blockchain.transaction.get") => {
                    Reply::Error(2, "No such mempool or blockchain transaction".into())
                }
                _ => answer.into(),
            });
            let found = ask(&source, now(), root.id(), copy, &root.names(), &root.names()).expect("an answer");
            for (name, holder) in &root.expected {
                match found.word(name) {
                    word if word == *holder => held += 1,
                    word if word.contains("until") => others.push((name, word)),
                    _ => {}
                }
            }
        }
        counts.push(held);
    }
    s.readers.server.honest();
    let fact = format!(
        "{} copies, 3 names, an honest and 2 lying servers: the first buyer {counts:?} times, another holder never",
        copies.len()
    );
    // a sale counts in the copies and with the servers that prove its append
    equal("REQ-51", "missing-append-names-no-other-holder", (counts, others), (vec![7, 11, 6], vec![]), fact);
}

fn copy_of(root: &Root, log: Transfer) -> Copy {
    Files { network: NETWORK, rule_set: RULE_SET, root: root.id(), logs: vec![log], others: vec![], depth: 0 }.copy()
}

/// The transactions that a new connection to the Electrum server loads to read a log.
fn loaded(s: &Scenario, files: &LogFiles) -> Vec<Txid> {
    let source = s.readers.electrum(TIME);
    source.tip(now()).expect("the headers");
    s.readers.server.honest();
    let copy = files.copy();
    at_newest_block(&source, now(), |chain| {
        read(NETWORK, files.root(), &RULE_SET, copy, None, &Known::default(), chain)
    })
    .expect("an answer");
    let calls = s.readers.server.calls().into_iter();
    let calls = calls.filter(|(method, _)| method == "blockchain.transaction.get");
    calls.map(|(_, params)| serde_json::from_value(params[0].clone()).expect("an ID")).collect()
}

/// The transactions at the log address, and how many of them the reader loads: while nothing waits, while an append waits
/// that the copy does not have, and while it waits and the copy has it.
fn loads(s: &Scenario, root: &mut Root) -> (usize, [usize; 3]) {
    s.stack.wait_same_tip();
    root.registrar.prove(&s.stack);
    let nothing = loaded(s, root.files());
    let before = root.files().clone();
    let tx = root.append(s, Line::Key([6; 32]));
    s.stack.send(&tx);
    let waits = [&before, root.files()].map(|files| loaded(s, files));
    let only = vec![tx.compute_txid()];
    assert_eq!((&nothing, &waits), (&vec![], &[only.clone(), only]));
    let script = script_hash(root.registrar.log().address());
    let mut line = ElectrumLine::open(s.stack.electrs()).expect("a connection");
    let history = line.call("blockchain.scripthash.get_history", &json!([script])).expect("a history");
    s.stack.mine(1);
    let [unknown, known] = waits;
    (history.as_array().expect("a list").len(), [nothing, unknown, known].map(|found| found.len()))
}

fn long_log(s: &mut Scenario, root: &mut Root) {
    let few = loads(s, root);
    let mut left = MANY;
    while left > 0 {
        let count = left.min(TOGETHER);
        let height = s.height();
        let block: Vec<_> =
            (0..count).map(|_| root.registrar.append(&[entry(&[Line::Key([6; 32])])], height)).collect();
        s.stack.block(&block.iter().collect::<Vec<_>>());
        left -= count;
    }
    let many = loads(s, root);
    s.stack.mine(1);
    s.same("the long log", root);
    let fact = format!("{:?} transactions with {} at the address and {:?} with {}", few.1, few.0, many.1, many.0);
    let expected = ([0, 1, 1], [0, 1, 1], few.0 + MANY + 1);
    equal("REQ-51", "log-coin-asks-few-transactions", (few.1, many.1, many.0), expected, fact);
}

/// A source that fails gives no answer, and the same question to a good one does. A new block during a read repeats it.
fn failures(s: &mut Scenario, root: &mut Root) {
    let good = s.same("a good source", root);
    let (id, copy, names) = (root.id(), root.files().copy().clone(), root.names());
    let (node, server) = (s.readers.core(Network::Regtest, SHORT), s.readers.electrum(SHORT));
    let sources: [(&dyn Source, &Proxy, &'static str); 3] = [
        (&node, &s.readers.node, "getblockheader"),
        (&node, &s.readers.node, "gettxout"),
        (&server, &s.readers.server, "blockchain.scripthash.listunspent"),
    ];
    for (source, proxy, method) in sources {
        let refused = SourceError::Refused { code: 1, message: "busy".into() };
        for (is_silent, error) in [(false, refused), (true, SourceError::TimeOut)] {
            proxy.change(move |found, _, answer| match (found == method, is_silent) {
                (false, _) => answer.into(),
                (true, false) => Reply::Error(1, "busy".into()),
                (true, true) => Reply::Silence,
            });
            assert_eq!(ask(source, now(), id, &copy, &names, &[]), Err(ReadError::Source(error)), "{method}");
            proxy.honest();
            assert_eq!(ask(source, now(), id, &copy, &names, &[]), Ok(good.clone()), "{method}");
        }
    }

    // on regtest the clock does not count, so the node says that it serves another network
    s.readers.node.change(|method, _, mut answer| {
        if let (Ok(info), "getblockchaininfo") = (&mut answer, method) {
            info["chain"] = json!("main");
        }
        answer.into()
    });
    let node = s.readers.core(Network::Bitcoin, SHORT);
    let time = node.newest(now()).expect("the newest block").0.time;
    assert_eq!(ask(&node, time + MAX_TIP_AGE, id, &copy, &names, &[]), Ok(good));
    let late = ask(&node, time + MAX_TIP_AGE + 1, id, &copy, &names, &[]).expect("an answer");
    let words: Vec<_> = names.iter().map(|name| late.word(name)).collect();
    let fact = format!(
        "{} names with a newest block that is {} s old, and not with {MAX_TIP_AGE} s",
        words.len(),
        MAX_TIP_AGE + 1
    );
    equal("REQ-34", "stale-tip-is-unknown", words, names.iter().map(|_| "unknown".to_owned()).collect(), fact);
    s.readers.node.honest();

    let (node, server) = (s.readers.core(Network::Regtest, SHORT), s.readers.electrum(SHORT));
    for (source, name, token) in [(&node as &dyn Source, "hana", 18), (&server, "ivan", 19)] {
        root.mine(s, s.sale(name, token));
        root.expect(name, "pending");
        s.same("before a new block", root);
        let (height, mut seen) = (s.height(), vec![]);
        let found = at_newest_block(source, now(), |chain| {
            let names = read(NETWORK, id, &RULE_SET, root.files().copy(), None, &Known::default(), chain)?;
            seen.push(names.says(name.as_bytes()).to_string());
            if seen.len() == 1 {
                s.stack.mine(1);
                s.stack.wait_same_tip();
            }
            Ok::<_, ReadError>(names.tip)
        });
        assert_eq!((found, seen), (Ok(height + 1), vec!["pending".to_owned(), "held".into()]));
        root.expect(name, held(token));
    }
}

/// An append moves to another block, leaves the chain, and loses its place to another version.
fn append_leaves(s: &mut Scenario, root: &mut Root) {
    let mut other = root.clone();
    let [tx, instead] = [(&mut *root, 9), (&mut other, 10)].map(|(root, token)| root.append(s, s.sale("henry", token)));
    let height = s.mine(&tx);
    s.stack.mine(1);
    root.expect("henry", held(9));
    let first = s.same("an append", root);
    s.stack.remove_blocks(height.into());
    s.stack.block(&[]);
    let place = s.stack.block(&[&tx]);
    s.stack.mine(1);
    let moved = s.same("the append in another block", root);
    let fact = format!("{} moved from block {height} to {place}: henry {}", tx.compute_txid(), moved.word("henry"));
    let result = |found: &Answers| (found.names.clone(), found.states.clone(), found.log, found.coin);
    assert_eq!(place, u64::from(height) + 1);
    equal("REQ-53", "moved-append-same-result", result(&moved), result(&first), fact);

    let old = root.files().clone();
    s.stack.replace_blocks(place, &[]);
    s.stack.wait_same_tip();
    s.stack.send(&tx);
    root.expect("henry", "pending");
    let without = s.same("the append left the chain", root);
    let with_old_proof = s.readers.all(root.id(), old.copy(), &root.names(), &["henry"]);
    let found = [&moved, &without, &with_old_proof].map(|found| (found.all, found.word("henry")));
    let all = first.all;
    let expected = [(all, held(9)), (all - 1, "pending".into()), (all - 1, "pending".into())];
    let fact = format!("henry in block {place}, without it and with the old block proof: {found:?}");
    equal("REQ-53", "reorganization-removes-an-append", found, expected, fact);

    let tip = s.stack.replace_blocks(place, &[&instead]);
    other.expect("henry", held(10));
    let taken = s.same("another append in its place", &mut other);
    let with_old_file = s.readers.all(root.id(), old.copy(), &["henry"], &["henry"]);
    let found = [&taken, &with_old_file].map(|found| found.word("henry"));
    let fact = format!("henry at height {tip}: {}, with the old file {}", found[0], found[1]);
    equal("REQ-53", "other-append-takes-its-place", found, [held(10), "not proven".into()], fact);
    *root = other;
}

/// A link leaves the chain, and then an append of the old log takes its place.
fn link_leaves(s: &mut Scenario, root: &mut Root) {
    let old = root.registrar.log().id();
    let next = root.registrar.next_log(&s.stack, test_keys(6));
    let mut linked = root.clone();
    let coin = linked.registrar.log_coin();
    let link = linked.registrar.link(next, true, &[coin]);
    let height = s.mine(&link);
    linked.mine(s, s.sale("iris", 16));
    s.stack.mine(1);
    linked.expect("iris", held(16));
    let with_link = s.same("a link", &mut linked);

    s.stack.replace_blocks(height.into(), &[]);
    s.stack.wait_same_tip();
    s.stack.send(&link);
    // the link waits and spends the last log coin, so no name is proven free
    for name in ["iris", "zoe", "bob"] {
        linked.expect(name, "not proven");
    }
    let without = s.same("the link left the chain", &mut linked);

    let tx = root.append(s, s.sale("iris", 17));
    s.stack.block(&[&tx]);
    s.stack.mine(1);
    root.expect("iris", held(17));
    let goes_on = s.same("an append behind it", root);
    let links = without.links;
    let found = [&with_link, &without, &goes_on].map(|found| (found.links, found.log, found.word("iris")));
    let expected = [(links + 1, next, held(16)), (links, old, "not proven".into()), (links, old, held(17))]
        .map(|(links, log, word)| (links, Some(log), word));
    let fact = format!(
        "{} in block {height} and without it: {:?}",
        link.compute_txid(),
        [&found[0], &found[1], &found[2]].map(|(links, _, word)| (links, word))
    );
    equal("REQ-53", "reorganization-removes-a-link", found, expected, fact);
}

/// The second node deletes every block of the logs, and the last append waits.
fn deleted_blocks(s: &mut Scenario, root: &mut Root) {
    let goal = u64::from(s.height()) + LATER;
    while s.stack.height() < goal {
        s.stack.mine((goal - s.stack.height()).min(BLOCKS));
    }
    s.stack.wait_same_tip();
    let second = s.stack.second();
    let deleted = second.rpc("pruneblockchain", json!([goal - KEPT]));
    let info = second.rpc("getblockchaininfo", json!([]));
    assert_eq!((&info["pruned"], second.rpc("getindexinfo", json!([]))), (&json!(true), json!({})));
    let copy = root.files().copy();
    let txs: Vec<_> = copy.logs.values().flat_map(|log| log.txs()).chain(&copy.others).map(|tx| tx.id()).collect();
    for tx in &txs {
        let place = s.stack.rpc("getrawtransaction", json!([tx, 1]));
        let gone = second.try_rpc("getblock", json!([place["blockhash"]])).expect_err("a deleted block");
        assert!(gone.contains("pruned data"), "{gone}");
        second.try_rpc("getrawtransaction", json!([tx, 0])).expect_err("no index");
    }
    let tx = root.append(s, s.sale("kate", 20));
    s.stack.send(&tx);
    root.expect("kate", "pending");
    s.same("the blocks of the logs are deleted", root);
    s.readers.node.honest();
    let [full, pruned, server, _] = s.readers.each(root.id(), root.files().copy(), &root.names(), &root.names());
    let calls: Vec<_> = s.readers.node.calls().into_iter().map(|(method, _)| method).collect();
    let methods: BTreeSet<_> = calls.iter().map(String::as_str).collect();
    let words: BTreeMap<_, _> = root.names().into_iter().map(|name| (name, pruned.word(name))).collect();
    let fact = format!(
        "{} transactions in deleted blocks up to the height {deleted}, {} calls of {methods:?}: {words:?}",
        txs.len(),
        calls.len()
    );
    let expected = (root.expected.clone(), BTreeSet::from(CALLS));
    equal("REQ-50", "pruned-node-without-an-index-ok", (words, methods), expected, fact);
    let fact = format!("the same {} answers in {} states, at the end at height {}", s.names, s.states, pruned.tip);
    equal("REQ-50", "same-answer-as-a-full-node", &pruned, &full, &fact);
    equal("REQ-51", "same-answer-as-the-own-node", &server, &full, &fact);
}
