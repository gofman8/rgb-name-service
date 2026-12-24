//! Failing and hostile sources: proxies change true answers of Bitcoin Core and of the Electrum server.
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::{Block, CompactTarget, FeeRate, Network, OutPoint, ScriptBuf, Transaction, Txid};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rgb_names::commit::Missing;
use rgb_names::numbers::Numbers;
use rgb_names::replay::{NameState, NoEffect};
use rgb_names_chain::electrum::script_hash;
use rgb_names_chain::proof::ProofError;
use rgb_names_chain::source::{MAX_TIP_AGE, MAX_TIP_LEAD};
use rgb_names_chain::{Electrum, Limits, OutputState, Reading, Source, SourceError, Unknown, Unspent, at_one_tip};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::proxy::ElectrumLine;
use rgb_names_e2e::stack::{core_at, now};
use rgb_names_e2e::test_wallet::{coins, output, pay_to_anchor};
use rgb_names_e2e::{Coin, Proxy, Reply, Stack, TestChain, TestRoot, TestWallet};
use serde_json::{Value, json};

const PRICE: u64 = 1_000;
const HEADER_DIGITS: usize = 160;
/// Changed answers for each source.
const CHANGES: usize = 300;

/// Each name has its own history.
const HELD: &str = "held-name";
const LAPSED: &str = "lapsed-name";
const NEVER: &str = "never-claimed";
const JUNK: &str = "junk-payment";
const UNIT: &str = "full-unit";
const NODE_PARENT: &str = "parent-of-64-bytes";
const MINED: &str = "mined-claim";
const TWO_INPUTS: &str = "two-inputs";
const DURING: [&str; 2] = ["during-core", "during-electrum"];
const INVENTED: &str = "invented-name";

struct Scenario {
    stack: Arc<Stack>,
    root: TestRoot,
    core: Proxy,
    electrum: Proxy,
    /// The transaction that gave the wallet its coins. Payments without a commit spend it.
    funding: Txid,
    commit: Txid,
    claim: Transaction,
    claim_height: u64,
    /// The claims of the names that confirm while a program reads their history.
    during: Vec<Transaction>,
    wallet_script: ScriptBuf,
}

type Outcome = Result<Reading, Unknown>;
type Answer = Result<Value, Value>;
/// Makes a wrong header from a true one and a target that is too easy.
type Forge = fn(Header, CompactTarget) -> Header;

/// Changes the answers to one method.
fn on(
    method: &'static str,
    mut edit: impl FnMut(&Value, Answer) -> Reply + Send + 'static,
) -> impl FnMut(&str, &Value, Answer) -> Reply + Send + 'static {
    move |found, params, answer| if found == method { edit(params, answer) } else { answer.into() }
}

/// Changes the results of one method.
fn edit(
    method: &'static str,
    mut edit: impl FnMut(&Value, &mut Value) + Send + 'static,
) -> impl FnMut(&str, &Value, Answer) -> Reply + Send + 'static {
    on(method, move |params, mut answer| {
        if let Ok(result) = &mut answer {
            edit(params, result);
        }
        answer.into()
    })
}

fn refuse(message: &str) -> Reply {
    Reply::Error(1, message.to_owned())
}

/// The error of both sources for a transaction that they do not have.
fn unknown_transaction() -> Reply {
    Reply::Error(-5, "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.".into())
}

/// The reads of one case that must fail, each with the words of its reason.
struct Faults {
    id: &'static str,
    case: &'static str,
    good: bool,
    found: Vec<String>,
}

impl Faults {
    fn new(id: &'static str, case: &'static str) -> Self {
        Faults { id, case, good: true, found: vec![] }
    }

    fn expect(&mut self, source: &str, outcome: Outcome, reason: &str) {
        let text = match outcome {
            Err(why) => why.to_string(),
            Ok(reading) => format!("the state {:?}", reading.standing.state),
        };
        self.good &= text.contains(reason);
        self.found.push(format!("{source}: {text}"));
    }

    /// One more fact that the case needs.
    fn also(&mut self, what: &str, good: bool) {
        self.good &= good;
        self.found.push(format!("{what}: {good}"));
    }

    fn report(self) {
        holds(self.id, self.case, self.good && !self.found.is_empty(), self.found.join("; "));
    }
}

impl Scenario {
    fn core_with(&self, limits: Limits, label: &str) -> Outcome {
        let source = core_at(&format!("http://{}", self.core.address()), Network::Regtest, limits);
        self.root.read(&source, label)
    }

    fn core(&self, label: &str) -> Outcome {
        self.core_with(Limits::default(), label)
    }

    fn electrum_with(&self, limits: Limits, trusted: bool, label: &str) -> Outcome {
        let source = Electrum::connect(&self.electrum.address(), trusted, Network::Regtest, limits)?;
        self.root.read(&source, label)
    }

    fn electrum(&self, label: &str) -> Outcome {
        self.electrum_with(Limits::default(), true, label)
    }

    /// Without a fault both sources give the state.
    fn without_fault(&self, label: &str, state: NameState) -> Reading {
        self.core.honest();
        self.electrum.honest();
        let [from_node, from_server] = [self.core(label), self.electrum(label)].map(|r| r.expect("a known state"));
        assert_eq!((from_node.standing.state, &from_node.standing), (state, &from_server.standing), "{label}");
        from_node
    }
}

fn main() {
    let scenario = prepare();
    scenario.without_fault(HELD, NameState::Held);

    forged_branch(&scenario);
    forged_height(&scenario);
    forged_position(&scenario);
    forged_header(&scenario);

    errors(&scenario);
    time_outs(&scenario);
    cut_histories(&scenario);
    old_tips(&scenario);
    missing_commits(&scenario);
    untrusted_servers(&scenario);
    index_behind(&scenario);
    payments_without_a_commit(&scenario);
    repeated_reads(&scenario);
    output_states(&scenario);
    fee_estimates(&scenario);
    changed_answers(&scenario);
    new_blocks(&scenario);
}

/// Gives each name its history. The claim of the held name has the position 4 of a block with 6 transactions.
fn prepare() -> Scenario {
    let stack = Arc::new(Stack::from_env());
    let root = TestRoot::new(0x61, Numbers { start_height: 90, ..Numbers::regtest() });
    let (wallet, owner) = (TestWallet::new(0x34), TestWallet::new(0x35).script());
    let funds = wallet.fund(&stack, 12, 100_000);
    let funding = funds[0].outpoint.txid;
    let commit = |coin, label: &str| wallet.commit(coin, &root.commit_value(label, &owner));
    let claim = |coin, label: &str, paid| wallet.claim(coin, &root.addresses(label), paid, &owner);

    let (lapsed, coin) = commit(&funds[0], LAPSED);
    stack.block(&[&lapsed]);
    stack.mine(root.numbers.commit_min - 1);
    let end = stack.block(&[&claim(&coin, LAPSED, PRICE)]) + root.numbers.term_unit + root.numbers.grace;
    stack.mine_until(end);

    let (held, coin) = commit(&funds[1], HELD);
    stack.block(&[&held]);
    stack.mine(root.numbers.commit_min - 1);
    let held_claim = claim(&coin, HELD, 2 * PRICE);
    let junk = [2, 3, 4].map(|n| claim(&funds[n], JUNK, PRICE - 1));
    let unit = claim(&funds[5], UNIT, PRICE);
    let claim_height = stack.block(&[&junk[0], &unit, &junk[1], &held_claim, &junk[2]]);

    stack.mine_to(&root.addresses(MINED).claim);
    // the first input carries no commit
    let (commit_of_two, coin) = commit(&funds[9], TWO_INPUTS);
    let mut two_inputs = claim(&coin, TWO_INPUTS, PRICE);
    let inputs = [&funds[10], &coin].map(|coin| (coin, bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME));
    two_inputs = wallet.sign(3, &inputs, two_inputs.output);
    let commits = [(6, DURING[0]), (7, DURING[1])].map(|(n, label)| commit(&funds[n], label));
    // a claim of a name that is not free
    let second = claim(&funds[8], HELD, 9 * PRICE);
    stack.block(&[&commits[0].0, &commits[1].0, &second, &commit_of_two]);
    stack.mine(root.numbers.commit_min - 1);
    // a parent with the size of an inner node of a Merkle tree
    let inputs = [(&funds[11], bitcoin::Sequence::MAX)];
    let small = wallet.sign(2, &inputs, vec![output(90_000, pay_to_anchor())]);
    assert_eq!(small.base_size(), 64);
    let anchor = coins(&small, &pay_to_anchor()).remove(0);
    let of_small = claim(&anchor, NODE_PARENT, PRICE);
    stack.block(&[&two_inputs, &small, &of_small]);
    stack.mine(1);
    let during = commits.iter().zip(DURING).map(|((_, coin), label)| claim(coin, label, PRICE)).collect();
    stack.wait_electrs();
    // the call waits until the filter index of the node has the tip
    stack.rpc("getblockfilter", json!([stack.best_hash()]));

    let core = Proxy::core(stack.port(), stack.core_url().trim_start_matches("http://"));
    let electrum = Proxy::electrum(stack.port(), stack.electrs());
    let (commit, wallet_script) = (held.compute_txid(), wallet.script());
    let claim = held_claim;
    Scenario { stack, root, core, electrum, funding, commit, claim, claim_height, during, wallet_script }
}

/// The status that fits a history, so that only the proofs can show a change.
fn status(history: &Value) -> Value {
    let entries = history.as_array().expect("a history");
    let text: String =
        entries.iter().map(|e| format!("{}:{}:", e["tx_hash"].as_str().expect("an ID"), e["height"])).collect();
    if entries.is_empty() { Value::Null } else { json!(sha256::Hash::hash(text.as_bytes()).to_string()) }
}

/// Changes the block that a node gives.
fn edit_block(hash: Value, change: impl Fn(&mut Block) + Send + 'static) -> impl FnMut(&str, &Value, Answer) -> Reply {
    edit("getblock", move |params, result| {
        if params[0] == hash {
            let mut block: Block = deserialize_hex(result.as_str().expect("a block")).expect("a block");
            change(&mut block);
            *result = json!(serialize_hex(&block));
        }
    })
}

fn mined(mut header: Header) -> Header {
    while header.validate_pow(header.target()).is_err() {
        header.nonce += 1;
    }
    header
}

impl Scenario {
    fn block_hash(&self, height: u64) -> Value {
        self.stack.rpc("getblockhash", json!([height]))
    }

    /// Changes the block of the claim.
    fn forge_block(&self, change: impl Fn(&mut Block) + Send + 'static) {
        self.core.change(edit_block(self.block_hash(self.claim_height), change));
    }

    /// The server shows a signet chain of its own, in which a name has a holder. Gives the root and the time of the tip.
    fn invented_chain(&self) -> (TestRoot, u64) {
        let numbers = Numbers { start_height: 1, commit_min: 1, premium: 0, confirmations: 1, ..Numbers::regtest() };
        let (root, thief) = (TestRoot::new(0x62, numbers), TestWallet::new(0x36));
        let outpoint = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 };
        let coin = Coin { outpoint, output: output(100_000, thief.script()) };
        let (commit, coin) = thief.commit(&coin, &root.commit_value(INVENTED, &thief.script()));
        let claim = thief.claim(&coin, &root.addresses(INVENTED), PRICE, &thief.script());
        let chain = TestChain::signet(&commit, &claim, &script_hash(&root.addresses(INVENTED).claim));
        let time = chain.time();
        self.electrum.change(move |method, params, answer| chain.answer(method, params, answer));
        (root, time)
    }
}

fn forged_branch(s: &Scenario) {
    s.without_fault(HELD, NameState::Held);
    let mut faults = Faults::new("REQ-32", "forged-branch-refused");
    for (what, forged) in [("claim", s.claim.compute_txid()), ("commit", s.commit)] {
        s.electrum.change(edit("blockchain.transaction.get_merkle", move |params, result| {
            if params[0] == json!(forged) {
                result["merkle"][0] = json!(Txid::from_byte_array([7; 32]));
            }
        }));
        faults.expect(what, s.electrum(HELD), "Merkle branch does not lead");
    }
    // the payment of a transaction with another value
    let claim = s.claim.compute_txid();
    s.forge_block(move |block| {
        let tx = block.txdata.iter_mut().find(|tx| tx.compute_txid() == claim).expect("the claim");
        tx.output[0].value = bitcoin::Amount::from_sat(3 * PRICE);
    });
    faults.expect("node", s.core(HELD), "transactions that its header names");
    // the commit with another value, and then in a block that does not have it
    let (commit, block) = (s.commit, s.block_hash(s.claim_height));
    s.core.change(edit("getrawtransaction", move |params, result| {
        if params == &json!([commit, 0]) {
            let mut tx: Transaction = deserialize_hex(result.as_str().expect("a transaction")).expect("a transaction");
            tx.output[1].value += bitcoin::Amount::ONE_SAT;
            *result = json!(serialize_hex(&tx));
        }
    }));
    faults.expect("commit of the node", s.core(HELD), "does not have the ID");
    s.core.change(edit("getrawtransaction", move |params, result| {
        if params == &json!([commit, 1]) {
            result["blockhash"] = block.clone();
        }
    }));
    faults.expect("commit of the node", s.core(HELD), "Merkle branch does not lead");
    s.electrum.change(edit("blockchain.transaction.get", move |params, result| {
        if params == &json!([claim]) {
            let mut tx: Transaction = deserialize_hex(result.as_str().expect("a transaction")).expect("a transaction");
            tx.output[0].value = bitcoin::Amount::from_sat(3 * PRICE);
            *result = json!(serialize_hex(&tx));
        }
    }));
    faults.expect("claim", s.electrum(HELD), "does not have the ID");
    s.electrum.change(edit("blockchain.transaction.id_from_pos", move |params, result| {
        if params[2] == json!(true) {
            result["tx_hash"] = json!(claim);
        }
    }));
    faults.expect("coinbase", s.electrum(HELD), "is not a coinbase transaction");

    // a tree that has the claim one level below the coinbase transaction, and the same tree without this fault
    let root = TestRoot::new(0x61, Numbers { start_height: 1, ..Numbers::regtest() });
    for levels in [2, 1] {
        let chain = TestChain::with_payment(&s.claim, &script_hash(&root.addresses(HELD).claim), levels);
        s.electrum.change(move |method, params, answer| chain.answer(method, params, answer));
        let source = Electrum::connect(&s.electrum.address(), true, Network::Regtest, Limits::default());
        let outcome = root.read(&source.expect("a server"), HELD);
        if levels == 2 {
            assert_eq!(outcome.expect("a known state").payments.len(), 1);
        } else {
            faults.expect("uneven tree", outcome, "different lengths");
        }
    }
    faults.report();
}

fn forged_height(s: &Scenario) {
    s.without_fault(HELD, NameState::Held);
    let mut faults = Faults::new("REQ-32", "forged-height-refused");
    let mut server = ElectrumLine::open(s.stack.electrs()).expect("a connection");
    let (claim, commit, height) = (s.claim.compute_txid(), s.commit, s.claim_height);
    let hash = script_hash(&s.root.addresses(HELD).claim);
    let mut history = server.call("blockchain.scripthash.get_history", &json!([hash])).expect("a history");
    let entry = history.as_array_mut().expect("entries").iter_mut().find(|e| e["tx_hash"] == json!(claim));
    entry.expect("the claim")["height"] = json!(height + 1);
    let commit_height = height - s.root.numbers.commit_min;
    let commit_branch = server.call("blockchain.transaction.get_merkle", &json!([commit, commit_height]));
    let claim_branch = server.call("blockchain.transaction.get_merkle", &json!([claim, height]));
    let (claim_branch, commit_branch) = (claim_branch.expect("a branch"), commit_branch.expect("a branch"));

    // the claim one block later, with a status that fits
    s.electrum.change(move |method, params, answer| match method {
        "blockchain.scripthash.get_history" if params[0] == json!(hash) => Reply::Result(history.clone()),
        "blockchain.scripthash.subscribe" if params[0] == json!(hash) => Reply::Result(status(&history)),
        "blockchain.transaction.get_merkle" if params[0] == json!(claim) => Reply::Result(claim_branch.clone()),
        _ => answer.into(),
    });
    faults.expect("claim", s.electrum(HELD), "Merkle branch does not lead");
    // the commit one block later, with the hash of its own block and then with the hash of the later block
    for (block, reason) in [(commit_height, "not at the height"), (commit_height + 1, "Merkle branch does not lead")] {
        let (block, branch) = (s.block_hash(block), commit_branch.clone());
        s.electrum.change(move |method, params, answer| match (method, answer) {
            ("blockchain.transaction.get", Ok(mut result)) if params == &json!([commit, true]) => {
                result["confirmations"] = json!(result["confirmations"].as_u64().expect("a count") - 1);
                result["blockhash"] = block.clone();
                Reply::Result(result)
            }
            ("blockchain.transaction.get_merkle", _) if params[0] == json!(commit) => Reply::Result(branch.clone()),
            (_, answer) => answer.into(),
        });
        faults.expect("commit", s.electrum(HELD), reason);
    }
    // a node one block ahead of its server counts one confirmation more, and the block hash still gives the height
    s.electrum.change(edit("blockchain.transaction.get", move |params, result| {
        if params == &json!([commit, true]) {
            result["confirmations"] = json!(result["confirmations"].as_u64().expect("a count") + 1);
        }
    }));
    assert_eq!(s.electrum(HELD).expect("a known state").standing.state, NameState::Held);
    for forged in [height, commit_height] {
        let block = s.block_hash(forged);
        s.core.change(edit("getblockheader", move |params, result| {
            if params[0] == block {
                result["height"] = json!(forged + 1);
            }
        }));
        faults.expect("node", s.core(HELD), "not at the height");
    }
    faults.report();
}

fn forged_position(s: &Scenario) {
    let reading = s.without_fault(HELD, NameState::Held);
    assert_eq!(reading.payments[0].at.index, 4);
    let mut faults = Faults::new("REQ-32", "forged-position-refused");
    let claim = s.claim.compute_txid();
    // 6 transactions: the last pair of the block has a second place at 6 and 7
    for (position, reason) in [(6, "second place"), (12, "does not fit"), (5, "does not lead")] {
        s.electrum.change(edit("blockchain.transaction.get_merkle", move |params, result| {
            if params[0] == json!(claim) {
                assert_eq!((&result["pos"], result["merkle"].as_array().map(Vec::len)), (&json!(4), Some(3)));
                result["pos"] = json!(position);
            }
        }));
        faults.expect(&format!("position {position}"), s.electrum(HELD), reason);
    }
    s.forge_block(|block| {
        assert_eq!(block.txdata.len(), 6);
        block.txdata.extend_from_within(4..);
        assert!(block.check_merkle_root());
    });
    faults.expect("node", s.core(HELD), "second place");
    s.forge_block(|block| block.txdata.swap(1, 4));
    faults.expect("node", s.core(HELD), "transactions that its header names");
    faults.report();
}

fn forged_header(s: &Scenario) {
    s.without_fault(HELD, NameState::Held);
    let mut faults = Faults::new("REQ-32", "forged-header-refused");
    let too_easy = CompactTarget::from_consensus(0x2100_ffff);
    let forgeries: [(&str, Forge); 3] = [
        ("target that the retarget rule requires", |header, bits| mined(Header { bits, ..header })),
        ("does not follow", |header, _| mined(Header { time: header.time + 1, ..header })),
        ("does not have the proof of work", |mut header, _| {
            while header.validate_pow(header.target()).is_ok() {
                header.nonce += 1;
            }
            header
        }),
    ];
    let place = usize::try_from(s.claim_height).expect("a height") * HEADER_DIGITS;
    let block = s.block_hash(s.claim_height);
    for (reason, forge) in forgeries {
        s.electrum.change(edit("blockchain.block.headers", move |params, result| {
            assert_eq!(params[0], json!(0), "a new source reads all headers");
            let text = result["hex"].as_str().expect("headers");
            // the server reads from the genesis block on, first with one header
            if let Some(header) = text.get(place..place + HEADER_DIGITS) {
                let forged = serialize_hex(&forge(deserialize_hex(header).expect("a header"), too_easy));
                result["hex"] = json!(text.replace(header, &forged));
            }
        }));
        faults.expect("server", s.electrum(HELD), reason);
        s.core.change(edit_block(block.clone(), move |block| block.header = forge(block.header, too_easy)));
        faults.expect("node", s.core(HELD), "does not have the hash");
    }
    faults.report();
}

fn errors(s: &Scenario) {
    s.without_fault(HELD, NameState::Held);
    let mut faults = Faults::new("REQ-34", "error-is-unknown");
    s.core.change(on("scanblocks", |_, _| refuse("the scan failed")));
    faults.expect("node", s.core(HELD), "the scan failed");
    s.electrum.change(on("blockchain.scripthash.get_history", |_, _| refuse("history too large")));
    faults.expect("server", s.electrum(HELD), "history too large");

    // no service, and a wrong password
    let port = s.stack.port();
    let source = core_at(&format!("http://127.0.0.1:{port}"), Network::Regtest, Limits::default());
    faults.expect("node", s.root.read(&source, HELD), "no connection");
    let source = Electrum::connect(&format!("127.0.0.1:{port}"), true, Network::Regtest, Limits::default());
    faults.expect("server", source.map_err(Unknown::from).and_then(|e| s.root.read(&e, HELD)), "no connection");
    let source = rgb_names_chain::Core::new(s.stack.core_url(), "user", "x", Network::Regtest, Limits::default());
    faults.expect("node", s.root.read(&source, HELD), "error 401");

    // a server that cannot prove the height of a transaction by its ID
    s.electrum.change(on("blockchain.transaction.get", |params, answer| match params[1] {
        Value::Bool(true) => refuse("verbose transactions are not supported"),
        _ => answer.into(),
    }));
    faults.expect("server", s.electrum(HELD), "with its block hash");

    // an answer without an end
    let small = || Limits { answer: 1 << 20, ..Limits::default() };
    let endless = |_: &Value, _: Answer| Reply::Endless(vec![b' '; 1 << 16], Duration::ZERO);
    s.core.change(on("getblock", endless));
    faults.expect("node", s.core_with(small(), HELD), "longer than the limit");
    s.electrum.change(on("blockchain.scripthash.get_history", endless));
    faults.expect("server", s.electrum_with(small(), true, HELD), "longer than the limit");

    // the scan of another program
    let busy = || Reply::Error(-8, "Scan already in progress, use action \"abort\" or \"status\"".into());
    s.core.change(on("scanblocks", move |_, _| busy()));
    let short = Limits { busy: Duration::from_secs(3), ..Limits::default() };
    faults.expect("node", s.core_with(short, HELD), "scan of another program");
    let scans = |calls: &[(String, Value)]| calls.iter().filter(|(method, _)| method == "scanblocks").count();
    let calls = s.core.calls();
    assert!(scans(&calls) > 1 && !calls.iter().any(|(_, params)| params[0] == json!("abort")));
    faults.report();

    // a scan that ends in time does no harm
    let mut left = 3;
    s.core.change(on("scanblocks", move |_, answer| {
        left -= 1;
        if left >= 0 { busy() } else { answer.into() }
    }));
    assert_eq!(s.core(HELD).expect("a known state").standing.state, NameState::Held);
    assert_eq!(scans(&s.core.calls()), 4);
}

fn time_outs(s: &Scenario) {
    s.without_fault(HELD, NameState::Held);
    let mut faults = Faults::new("REQ-34", "time-out-is-unknown");
    let short = || Limits { call: Duration::from_secs(1), scan: Duration::from_secs(1), ..Limits::default() };
    // no answer, and one byte after the other
    let slow = || Reply::Endless(vec![b' '], Duration::from_millis(50));
    let start = Instant::now();
    s.core.change(on("scanblocks", |_, _| Reply::Silence));
    faults.expect("node", s.core_with(short(), HELD), "within the time limit");
    s.core.change(on("getblock", move |_, _| slow()));
    faults.expect("node", s.core_with(short(), HELD), "within the time limit");
    s.electrum.change(on("blockchain.transaction.get_merkle", |_, _| Reply::Silence));
    faults.expect("server", s.electrum_with(short(), true, HELD), "within the time limit");
    s.electrum.change(on("blockchain.scripthash.get_history", move |_, _| slow()));
    faults.expect("server", s.electrum_with(short(), true, HELD), "within the time limit");
    let seconds = start.elapsed().as_secs();
    assert!((4..60).contains(&seconds), "{seconds} s for four time-outs");

    // each answer comes in time, but the complete read takes too long
    let (pause, limit) = (Duration::from_millis(150), Duration::from_secs(1));
    let slow = || {
        s.electrum.change(move |_, _, answer| {
            thread::sleep(pause);
            answer.into()
        });
    };
    let whole = || Limits { read: limit, ..Limits::default() };
    s.electrum.honest();
    let source = Electrum::connect(&s.electrum.address(), true, Network::Regtest, whole()).expect("a server");
    slow();
    let start = Instant::now();
    faults.expect("slow server", s.electrum_with(whole(), true, HELD), "within the time limit");
    let (took, calls) = (start.elapsed(), s.electrum.calls().len());
    faults.also(&format!("{calls} answers in {} ms", took.as_millis()), took < 3 * limit);
    // the limit counts for the questions of one read together, and outside of a read for each question
    let ask = || (0..10).try_for_each(|_| source.fee_rate().map(drop));
    let together = at_one_tip(&source, now(), |_| ask()).map(drop);
    faults.also(&format!("ten questions in one read: {together:?}"), together == Err(SourceError::TimeOut));
    assert_eq!(ask(), Ok(()));
    faults.report();
    assert_eq!(s.electrum(HELD).map(|reading| reading.standing.state), Ok(NameState::Held));
}

fn cut_histories(s: &Scenario) {
    s.without_fault(HELD, NameState::Held);
    let mut faults = Faults::new("REQ-34", "cut-history-is-unknown");
    s.core.change(edit("scanblocks", |_, result| result["completed"] = json!(false)));
    faults.expect("node", s.core(HELD), "did not reach the chain tip");
    s.core.change(edit("scanblocks", |_, result| {
        result["to_height"] = json!(result["to_height"].as_u64().expect("a height") - 1);
    }));
    faults.expect("node", s.core(HELD), "did not reach the chain tip");
    let half = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{\"result\":{\"from_height\":90,";
    s.core.change(on("scanblocks", |_, _| Reply::Raw(half.to_vec())));
    faults.expect("node", s.core(HELD), "ends too early");

    // the history loses one payment, or all of them
    for keep in [1, 0] {
        s.electrum.change(edit("blockchain.scripthash.get_history", move |_, result| {
            result.as_array_mut().expect("a history").truncate(keep);
        }));
        faults.expect("server", s.electrum(HELD), "does not have the status");
    }
    s.electrum.change(on("blockchain.scripthash.get_history", |_, _| Reply::Raw(b"{\"id\":5,\"result\":[{".to_vec())));
    faults.expect("server", s.electrum(HELD), "ends too early");
    faults.report();
}

fn old_tips(s: &Scenario) {
    let reading = s.without_fault(HELD, NameState::Held);
    let mut faults = Faults::new("REQ-34", "stale-tip-is-unknown");
    // regtest has no age limit
    let later = |source: &dyn Source| s.root.read_at(source, HELD, reading.tip.time + 1_000 * MAX_TIP_AGE);
    assert!(later(&s.stack.core()).is_ok() && later(&s.stack.electrum(true)).is_ok());

    // the answers of the node with the name of signet
    let limit = reading.tip.time + MAX_TIP_AGE;
    let source = core_at(&format!("http://{}", s.core.address()), Network::Signet, Limits::default());
    let as_signet = |change: fn(&mut Value)| {
        edit("getblockchaininfo", move |_, result| {
            result["chain"] = json!("signet");
            change(result);
        })
    };
    assert_eq!(s.root.read_at(&source, HELD, limit), Err(SourceError::Network.into()));
    s.core.change(as_signet(|_| ()));
    assert_eq!(s.root.read_at(&source, HELD, limit).map(|r| r.standing), Ok(reading.standing));
    faults.expect("node", s.root.read_at(&source, HELD, limit + 1), "tip is too old");
    let early = reading.tip.time - MAX_TIP_LEAD;
    assert!(s.root.read_at(&source, HELD, early).is_ok());
    faults.expect("node", s.root.read_at(&source, HELD, early - 1), "ahead of the clock");
    s.core.change(as_signet(|info| info["initialblockdownload"] = json!(true)));
    faults.expect("node", s.root.read_at(&source, HELD, limit), "still loads the block chain");
    s.core.change(as_signet(|info| info["headers"] = json!(info["headers"].as_u64().expect("a count") + 1)));
    faults.expect("node", s.root.read_at(&source, HELD, limit), "headers");

    // an Electrum server with a chain that has the proof of work of signet
    let (root, time) = s.invented_chain();
    let source = Electrum::connect(&s.electrum.address(), true, Network::Signet, Limits::default());
    let source = source.expect("a signet server");
    for now in [time + MAX_TIP_AGE, time - MAX_TIP_LEAD] {
        let known = root.read_at(&source, NEVER, now).expect("a known state");
        assert_eq!((known.standing.state, known.tip.height), (NameState::Free, 2));
    }
    faults.expect("server", root.read_at(&source, NEVER, time + MAX_TIP_AGE + 1), "tip is too old");
    faults.expect("server", root.read_at(&source, NEVER, time - MAX_TIP_LEAD - 1), "ahead of the clock");
    faults.report();
}

fn missing_commits(s: &Scenario) {
    s.without_fault(HELD, NameState::Held);
    let mut faults = Faults::new("REQ-34", "missing-commit-is-unknown");
    let commit = json!(s.commit);
    let is_verbose = |params: &Value| params[1] == json!(true) || params[1] == json!(1);
    // no answer for the transaction, then only no proof of its height
    let no_parent = format!("does not give the transaction {} that a claim needs", s.commit);
    let no_height = format!("does not prove the height of the commit {}", s.commit);
    for (only_height, reason) in [(false, &no_parent), (true, &no_height)] {
        let hide = |commit: Value| {
            move |params: &Value, answer: Answer| {
                let hidden = params[0] == commit && (is_verbose(params) || !only_height);
                if hidden { unknown_transaction() } else { answer.into() }
            }
        };
        s.core.change(on("getrawtransaction", hide(commit.clone())));
        faults.expect("node", s.core(HELD), reason);
        s.electrum.change(on("blockchain.transaction.get", hide(commit.clone())));
        faults.expect("server", s.electrum(HELD), reason);
    }
    let (one, other) = (commit.clone(), commit.clone());
    s.electrum.change(on("blockchain.transaction.get", move |params, answer| {
        if params == &json!([one]) { refuse("server busy") } else { answer.into() }
    }));
    faults.expect("server", s.electrum(HELD), &no_parent);
    s.electrum.change(on("blockchain.transaction.get_merkle", move |params, answer| {
        if params[0] == other { refuse("no such block") } else { answer.into() }
    }));
    faults.expect("server", s.electrum(HELD), &no_height);
    faults.report();
}

fn untrusted_servers(s: &Scenario) {
    s.electrum.honest();
    for (case, label) in
        [("empty-untrusted-history-is-unknown", NEVER), ("lapsed-untrusted-history-is-unknown", LAPSED)]
    {
        let reading = s.without_fault(label, NameState::Free);
        assert_eq!(reading.payments.len(), usize::from(label == LAPSED));
        let mut faults = Faults::new("REQ-34", case);
        let outcome = s.electrum_with(Limits::default(), false, label);
        faults.expect(&format!("{} payments", reading.payments.len()), outcome, "does not trust the server");
        faults.report();
    }
    let on_trust = |reading: Reading| (reading.standing.state, reading.on_trust_of);
    let held = s.electrum_with(Limits::default(), false, HELD).map(on_trust);
    assert_eq!(held, Ok((NameState::Held, Some(s.electrum.address()))));

    // outside of regtest a server can also invent a holder
    let (root, time) = s.invented_chain();
    let read = |trusted| {
        let source = Electrum::connect(&s.electrum.address(), trusted, Network::Signet, Limits::default())?;
        root.read_at(&source, INVENTED, time).map(on_trust)
    };
    assert_eq!(read(true), Ok((NameState::Held, Some(s.electrum.address()))));
    assert_eq!(read(false), Err(SourceError::NeedsTrust.into()));
}

fn index_behind(s: &Scenario) {
    let reading = s.without_fault(HELD, NameState::Held);
    let calls = s.core.calls();
    let filter = calls.iter().position(|call| *call == ("getblockfilter".into(), json!([reading.tip.hash])));
    let scan = calls.iter().position(|(method, _)| method == "scanblocks");
    let mut faults = Faults::new("REQ-34", "index-behind-is-unknown");
    faults.also("the filter of the tip comes before the scan", filter.is_some() && filter < scan);

    // the node without the last filters: its scan leaves out blocks and still says that it is complete
    let growing = "Filter not found. Block filters are still in the process of being indexed.";
    s.core.change(move |method, _, answer| match (method, answer) {
        ("getblockfilter", _) => Reply::Error(-1, growing.into()),
        ("scanblocks", Ok(mut result)) => {
            result["relevant_blocks"] = json!([]);
            Reply::Result(result)
        }
        (_, answer) => answer.into(),
    });
    faults.expect("node", s.core(HELD), "index has not reached the chain tip");
    faults.report();
}

/// Claims whose parents do not matter, or carry no commit.
fn payments_without_a_commit(s: &Scenario) {
    let parent = json!(s.funding);
    let asks_for = |proxy: &Proxy, txid: &Value| proxy.calls().iter().filter(|(_, params)| params[0] == *txid).count();
    let states =
        |label: &str| [s.core(label), s.electrum(label)].map(|outcome| outcome.map(|reading| reading.standing.state));
    let refuse_parent = || {
        let (one, other) = (parent.clone(), parent.clone());
        let hide = |parent: Value| {
            move |params: &Value, answer: Answer| {
                if params[0] == parent { unknown_transaction() } else { answer.into() }
            }
        };
        s.core.change(on("getrawtransaction", hide(one)));
        s.electrum.change(on("blockchain.transaction.get", hide(other)));
    };

    // claims below the price of a name that nobody holds, and a claim of a name that is not free
    let mut found = vec![];
    for (label, state, payments) in [(JUNK, NameState::Free, 3), (HELD, NameState::Held, 2)] {
        assert_eq!(s.without_fault(label, state).payments.len(), payments);
        refuse_parent();
        found.push((states(label), asks_for(&s.core, &parent) + asks_for(&s.electrum, &parent)));
    }
    let expected =
        vec![([Ok(NameState::Free), Ok(NameState::Free)], 0), ([Ok(NameState::Held), Ok(NameState::Held)], 0)];
    let fact = format!("states of two names and requests for the refused parent: {found:?}");
    equal("REQ-34", "junk-without-parent-ignored", found, expected, fact);
    // the refused parent of one input does not hide the good commit of the other
    assert_eq!(s.without_fault(TWO_INPUTS, NameState::Held).payments.len(), 1);
    refuse_parent();
    assert_eq!(states(TWO_INPUTS), [Ok(NameState::Held), Ok(NameState::Held)]);
    assert!(asks_for(&s.core, &parent) <= 1 && asks_for(&s.electrum, &parent) <= 1);
    // the same refusal counts for a claim of a full unit
    refuse_parent();
    let missing = || Err(Missing::Transaction(s.funding).into());
    assert_eq!(states(UNIT), [missing(), missing()]);

    s.core.honest();
    s.electrum.honest();
    let of_coinbase = |outcome: Outcome| {
        let Reading { payments, standing, .. } = outcome?;
        let first: Vec<_> = payments.iter().map(|p| (p.at.index, p.value > PRICE)).collect();
        Ok::<_, Unknown>((standing.state, first, standing.confirmed.effects.into_iter().map(|(_, e)| e).collect()))
    };
    let found = [s.core(MINED), s.electrum(MINED)].map(of_coinbase);
    let ignored = || Ok((NameState::Free, vec![(0, true)], vec![Err(NoEffect::NoCommit)]));
    let fact = format!("position, value above the price and effect of the coinbase payment: {found:?}");
    equal("REQ-34", "coinbase-claim-ignored", found, [ignored(), ignored()], fact);

    // the server refuses the history of the script that the payment spent
    let reading = s.without_fault(UNIT, NameState::Free);
    let effect = reading.standing.confirmed.effects[0].1;
    let hash = json!(script_hash(&s.wallet_script));
    let spent = hash.clone();
    s.electrum.change(move |method, params, answer| {
        if method.starts_with("blockchain.scripthash.") && params[0] == spent {
            return refuse("history too large");
        }
        answer.into()
    });
    let found = [states(UNIT), states(NODE_PARENT)];
    assert_eq!((reading.payments[0].value, asks_for(&s.electrum, &hash)), (PRICE, 0));
    let fact = format!("payment of {PRICE} sat, {effect:?}, states of it and with a parent of 64 bytes {found:?}");
    let free = || [Ok(NameState::Free), Ok(NameState::Free)];
    equal("REQ-34", "unit-without-commit-stays-free", found, [free(), free()], fact);
}

/// A server gives each transaction once, and the second read of a name has the same result.
fn repeated_reads(s: &Scenario) {
    s.electrum.honest();
    let source = Electrum::connect(&s.electrum.address(), true, Network::Regtest, Limits::default()).expect("a server");
    let read = || {
        let reading = s.root.read(&source, TWO_INPUTS).expect("a known state");
        let calls = s.electrum.calls();
        s.electrum.honest();
        // the verbose form also tells the height
        let is_plain = |(method, params): &&(String, Value)| {
            method == "blockchain.transaction.get" && params.as_array().is_some_and(|params| params.len() == 1)
        };
        (reading, calls.iter().filter(is_plain).count())
    };
    let ((first, asked), (second, again)) = (read(), read());
    println!("{asked} transactions in the first read of a name, {again} in the second one");
    assert_eq!((asked > 2, again, first), (true, 0, second));
}

/// The state of one output from both sources, and what a server can hide about it.
fn output_states(s: &Scenario) {
    s.electrum.honest();
    let node = s.stack.core();
    let state = |source: &dyn Source, outpoint: &OutPoint| {
        at_one_tip(source, now(), |tip| source.output(outpoint, tip)).map(|(_, state)| state)
    };
    let server = |outpoint: &OutPoint| {
        let source = Electrum::connect(&s.electrum.address(), false, Network::Regtest, Limits::default());
        state(&source.expect("a server"), outpoint)
    };
    let (claim, spent) = (s.claim.compute_txid(), s.claim.input[0].previous_output);
    let [kept, no_output] = [1, 9].map(|vout| OutPoint { txid: claim, vout });
    let unknown = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 };
    // the coinbase transaction commits to the witnesses in an output that nobody can spend
    let block = s.stack.rpc("getblock", json!([s.block_hash(s.claim_height)]));
    let coinbase = block["tx"][0].as_str().expect("an ID").parse().expect("an ID");
    let data = OutPoint { txid: coinbase, vout: 1 };
    let unspent =
        || OutputState::Unspent(Unspent { outpoint: kept, output: s.claim.output[1].clone(), height: s.claim_height });
    let by_claim = || OutputState::Spent(Some(claim));
    for (outpoint, from_node, from_server) in [
        (kept, unspent(), unspent()),
        (spent, OutputState::Spent(None), by_claim()),
        (no_output, OutputState::NoOutput, OutputState::NoOutput),
        (data, OutputState::NoOutput, OutputState::NoOutput),
        (unknown, OutputState::NotConfirmed, OutputState::NotConfirmed),
    ] {
        assert_eq!([state(&node, &outpoint), server(&outpoint)], [Ok(from_node), Ok(from_server)], "{outpoint}");
    }

    let hash = |script: &ScriptBuf| json!(script_hash(script));
    let [of_kept, of_spent] = [hash(&s.claim.output[1].script_pubkey), hash(&s.wallet_script)];
    // the server does not list the output, and nothing in the history of its script spends it
    let script = of_kept.clone();
    s.electrum.change(edit("blockchain.scripthash.listunspent", move |params, result| {
        if params[0] == script {
            *result = json!([]);
        }
    }));
    assert_eq!(server(&kept), Err(SourceError::NoSpender(kept)));
    // the history without the transaction that spends the output, with a status that fits
    let mut line = ElectrumLine::open(s.stack.electrs()).expect("a connection");
    let mut history = line.call("blockchain.scripthash.get_history", &json!([of_spent])).expect("a history");
    history.as_array_mut().expect("a history").retain(|entry| entry["tx_hash"] != json!(claim));
    let script = of_spent.clone();
    s.electrum.change(move |method, params, answer| match method {
        "blockchain.scripthash.get_history" if params[0] == script => Reply::Result(history.clone()),
        "blockchain.scripthash.subscribe" if params[0] == script => Reply::Result(status(&history)),
        _ => answer.into(),
    });
    assert_eq!(server(&spent), Err(SourceError::NoSpender(spent)));

    // the place of the transaction that spends the output needs a proof, and also the one of an unspent output
    s.electrum.change(edit("blockchain.transaction.get_merkle", move |params, result| {
        if params[0] == json!(claim) {
            result["merkle"][0] = json!(Txid::from_byte_array([7; 32]));
        }
    }));
    assert_eq!([server(&spent), server(&kept)], [(); 2].map(|()| Err(ProofError::Branch.into())));

    // a history that is too long for the server matters only for a spent output
    for method in ["blockchain.scripthash.get_history", "blockchain.scripthash.subscribe"] {
        s.electrum.change(on(method, |_, _| refuse("history too large")));
        let why = Box::new(SourceError::Refused { code: 1, message: "history too large".into() });
        assert_eq!(server(&spent), Err(SourceError::LongHistory { output: spent, why }), "{method}");
        assert_eq!(server(&kept), Ok(unspent()));
    }
    println!("both sources give the same states of five outputs, and what a server leaves out is unknown");
}

/// The estimates that a new node does not have.
fn fee_estimates(s: &Scenario) {
    let source = core_at(&format!("http://{}", s.core.address()), Network::Regtest, Limits::default());
    s.electrum.honest();
    let server = Electrum::connect(&s.electrum.address(), true, Network::Regtest, Limits::default()).expect("a server");
    for (estimate, expected) in [(json!(0.000_12), Some(12)), (json!(1), None), (json!("x"), None)] {
        let (one, other) = (estimate.clone(), estimate);
        s.core.change(edit("estimatesmartfee", move |_, result| result["feerate"] = one.clone()));
        s.electrum.change(edit("blockchain.estimatefee", move |_, result| *result = other.clone()));
        for source in [&source as &dyn Source, &server] {
            let rate = source.fee_rate().ok().flatten().map(FeeRate::to_sat_per_vb_ceil);
            assert_eq!(rate, expected);
        }
        let asked = s.electrum.calls().into_iter().filter(|(method, _)| method == "blockchain.estimatefee");
        assert_eq!(asked.map(|(_, params)| params).collect::<Vec<_>>(), [json!([1])], "the next block");
    }
}

/// Changes one part of an answer at random.
fn change(value: &mut Value, rng: &mut StdRng) {
    let inside = rng.random_bool(0.8);
    match value {
        Value::Object(fields) if inside && !fields.is_empty() => {
            let place = rng.random_range(0..fields.len());
            change(fields.values_mut().nth(place).expect("a field"), rng);
        }
        Value::Array(items) if inside && !items.is_empty() => {
            let place = rng.random_range(0..items.len());
            match rng.random_range(0..4) {
                0 => drop(items.remove(place)),
                1 => items.push(items[place].clone()),
                _ => change(&mut items[place], rng),
            }
        }
        Value::String(text) if inside && !text.is_empty() => {
            let place = rng.random_range(0..text.len());
            match rng.random_range(0..3) {
                0 => text.truncate(place),
                1 => text.insert(place, '0'),
                _ => text.replace_range(place..=place, "7"),
            }
        }
        Value::Number(number) if inside => {
            let old = number.as_i64().unwrap_or_default();
            *value = json!(old.wrapping_add(rng.random_range(-3..=3)));
        }
        _ => {
            let others =
                [json!(null), json!(true), json!(-1), json!(u64::MAX), json!(1e300), json!(""), json!([]), json!({})];
            *value = others[rng.random_range(0..others.len())].clone();
        }
    }
}

/// Changes one of the next answers at random.
fn change_one(proxy: &Proxy, count: usize, rng: &mut StdRng) {
    let (mut left, mut own) = (rng.random_range(0..count), StdRng::seed_from_u64(rng.random()));
    proxy.change(move |_, _, mut answer| {
        if left == 0
            && let Ok(result) = &mut answer
        {
            change(result, &mut own);
        }
        left = left.wrapping_sub(1);
        answer.into()
    });
}

/// One wrong answer of an address server never gives a wrong state, and no wrong answer ends the program.
fn changed_answers(s: &Scenario) {
    let truth = s.without_fault(HELD, NameState::Held);
    let seed = rand::rng().random();
    println!("changed answers with the seed {seed}");
    let mut rng = StdRng::seed_from_u64(seed);
    let counts = [s.core.calls().len(), s.electrum.calls().len()];
    let mut refused = [0, 0];
    for _ in 0..CHANGES {
        for (n, proxy) in [&s.core, &s.electrum].into_iter().enumerate() {
            change_one(proxy, counts[n], &mut rng);
            match if n == 0 { s.core(HELD) } else { s.electrum(HELD) } {
                Err(_) => refused[n] += 1,
                // the user trusts the own node
                Ok(_) if n == 0 => {}
                Ok(reading) => assert_eq!((&reading.payments, &reading.standing), (&truth.payments, &truth.standing)),
            }
        }
    }
    println!("{CHANGES} changed answers of each source, unknown after {refused:?} of them");
    assert!(refused.iter().all(|count| *count > CHANGES / 3));

    // the state of an unspent and of a spent output
    let mut refused = 0;
    for outpoint in [OutPoint { txid: s.claim.compute_txid(), vout: 1 }, s.claim.input[0].previous_output] {
        let state = || {
            let source = Electrum::connect(&s.electrum.address(), true, Network::Regtest, Limits::default())?;
            at_one_tip(&source, now(), |tip| source.output(&outpoint, tip)).map(|(_, state)| state)
        };
        s.electrum.honest();
        let truth = state().expect("a state");
        let count = s.electrum.calls().len();
        for _ in 0..CHANGES / 3 {
            change_one(&s.electrum, count, &mut rng);
            match state() {
                Err(_) | Ok(OutputState::NotConfirmed) => refused += 1,
                Ok(state) => assert_eq!(state, truth),
            }
        }
    }
    println!("{} changed answers about two outputs, unknown after {refused} of them", CHANGES / 3 * 2);
    assert!(refused > CHANGES / 6);
}

/// A block arrives between the history and the next question for the tip.
fn new_blocks(s: &Scenario) {
    let mut found = vec![];
    let ways = [(&s.core, "scanblocks"), (&s.electrum, "blockchain.scripthash.get_history")];
    for ((proxy, method), (label, claim)) in ways.into_iter().zip(DURING.iter().zip(&s.during)) {
        s.without_fault(label, NameState::Free);
        let (stack, claim) = (s.stack.clone(), claim.clone());
        let mut is_first = true;
        proxy.change(on(method, move |_, answer| {
            if std::mem::take(&mut is_first) {
                stack.block(&[&claim]);
                stack.wait_electrs();
            }
            answer.into()
        }));
        let outcome = if method == "scanblocks" { s.core(label) } else { s.electrum(label) };
        let reading = outcome.expect("a known state");
        let reads = proxy.calls().iter().filter(|(called, _)| called == method).count();
        let tip = reading.tip.height;
        found.push((reading.standing.state, tip == s.stack.height(), reading.payments.len(), reads));
    }
    // the server has two histories for each read
    let expected = vec![(NameState::Pending, true, 1, 2), (NameState::Pending, true, 1, 4)];
    let fact = format!("state, last tip, payments and requests for the history: {found:?}");
    equal("REQ-34", "new-block-during-read-repeats", found, expected, fact);

    // a program does not repeat for ever
    let stack = s.stack.clone();
    s.core.change(on("scanblocks", move |_, answer| {
        stack.mine(1);
        answer.into()
    }));
    assert_eq!(s.core(NEVER), Err(SourceError::NewBlocks.into()));
}
