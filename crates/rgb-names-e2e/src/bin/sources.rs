//! Bitcoin Core with everything, a pruned node without an index and an Electrum server give the same answers about
//! outputs and headers. The outputs stand at one address with many transactions, each of which spends output 1 of the one
//! before, as the appends of a log do.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, absolute, transaction,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rgb_names_chain::checkpoint::TIMES;
use rgb_names_chain::{Chain, Checkpoint, Electrum, Limits, Source, SourceError, at_newest_block};
use rgb_names_e2e::stack::{core_at, now};
use rgb_names_e2e::{Proxy, Reply, Stack};
use serde_json::{Value, json};

/// The numbers of transactions at the address for which the scenario counts the requests.
const FEW: usize = 10;
const MANY: usize = 200;
/// Transactions in one block.
const TOGETHER: usize = 5;
const FEE: Amount = Amount::from_sat(1_000);
/// The first header of the second difficulty period.
const PERIOD: u64 = 2_016;
/// Bitcoin Core keeps so many blocks at least.
const KEPT: u64 = 288;
/// Blocks of one call.
const BLOCKS: u64 = 200;
/// Changed answers for each source.
const CHANGES: usize = 150;

/// The calls that a reader of a log needs, on both sides.
const OF_CORE: [&str; 4] = ["getblockchaininfo", "getblockhash", "getblockheader", "gettxout"];
const OF_ELECTRUM: [&str; 5] = [
    "blockchain.headers.subscribe",
    "blockchain.block.headers",
    "blockchain.transaction.get",
    "blockchain.scripthash.listunspent",
    "blockchain.scripthash.get_history",
];

/// The program checks the version of the server and that it gives the place of a transaction.
const OF_A_CONNECTION: [&str; 2] = ["server.version", "blockchain.transaction.id_from_pos"];

/// Unspent in the chain, and unspent if the transactions of the mempool count too.
type State = [bool; 2];
type Answers = Result<Vec<State>, SourceError>;

struct Scenario {
    stack: Stack,
    /// In front of the first node, the second node and the Electrum server.
    proxies: [Proxy; 3],
    /// A connection that stays open and keeps its transactions.
    electrum: Electrum,
    /// Every transaction at the address in the order of the chain.
    chain: Vec<Transaction>,
}

/// Anybody can spend it with the script that is always true.
fn address() -> ScriptBuf {
    truth().to_p2wsh()
}

fn truth() -> ScriptBuf {
    ScriptBuf::from(vec![0x51])
}

/// Spends output 1 of a transaction. The marker makes two versions different.
fn next(before: &Transaction, marker: u8, fee: Amount) -> Transaction {
    spend(OutPoint { txid: before.compute_txid(), vout: 1 }, before.output[1].value - fee, marker)
}

fn spend(previous_output: OutPoint, value: Amount, marker: u8) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output,
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::from_slice(&[truth().into_bytes()]),
            ..Default::default()
        }],
        output: vec![
            TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([marker; 32]) },
            TxOut { value, script_pubkey: address() },
        ],
    }
}

fn output(tx: &Transaction, vout: u32) -> OutPoint {
    OutPoint { txid: tx.compute_txid(), vout }
}

fn states_of(chain: &impl Chain, coins: &[OutPoint]) -> Answers {
    coins.iter().map(|coin| Ok([chain.unspent(*coin, false)?, chain.unspent(*coin, true)?])).collect()
}

/// Asks for all outputs at one newest block.
fn ask(source: &dyn Source, coins: &[OutPoint]) -> Answers {
    at_newest_block(source, now(), |chain| states_of(chain, coins))
}

fn connect(server: &str, checkpoint: Option<Checkpoint>) -> Result<Electrum, SourceError> {
    Electrum::connect_from(checkpoint, server, true, Network::Regtest, limits())
}

/// A hostile answer ends soon.
fn limits() -> Limits {
    Limits { call: Duration::from_secs(10), answer: 4 << 20, ..Limits::default() }
}

impl Scenario {
    fn new() -> Self {
        let stack = Stack::from_env();
        let electrum = stack.electrum(true);
        let node = |url: &str| Proxy::core(stack.port(), url.trim_start_matches("http://"));
        let server = Proxy::electrum(stack.port(), stack.electrs());
        let proxies = [node(stack.core_url()), node(stack.second().core_url()), server];
        let first = stack.pay(&address(), Amount::ONE_BTC);
        // the miner has its change at the other output
        let paid = (0..).zip(&first.output).find(|(_, output)| output.script_pubkey == address());
        let start = spend(output(&first, paid.expect("the payment").0), Amount::ONE_BTC - FEE, 0);
        stack.block(&[&first, &start]);
        Scenario { stack, proxies, electrum, chain: vec![first, start] }
    }

    fn last(&self) -> &Transaction {
        self.chain.last().expect("a transaction")
    }

    /// Adds transactions at the address until it has this number.
    fn grow(&mut self, count: usize) {
        while self.chain.len() < count {
            let mut block = vec![];
            while block.len() < TOGETHER && self.chain.len() < count {
                let tx = next(self.last(), 0, FEE);
                block.push(tx.clone());
                self.chain.push(tx);
            }
            self.stack.block(&block.iter().collect::<Vec<_>>());
        }
        self.stack.wait_same_tip();
    }

    /// A source through its proxy: 0 is the first node, 1 the second one and 2 the Electrum server.
    fn source(&self, place: usize) -> Result<Box<dyn Source>, SourceError> {
        let address = self.proxies[place].address();
        Ok(match place {
            2 => Box::new(connect(&address, None)?),
            _ => Box::new(core_at(&format!("http://{address}"), Network::Regtest, limits())),
        })
    }

    /// Each source gives exactly these states, also an old connection to the Electrum server.
    fn same(&self, what: &str, expected: &[(OutPoint, State)]) {
        let (coins, states): (Vec<_>, Vec<_>) = expected.iter().copied().unzip();
        for place in 0..3 {
            self.proxies[place].honest();
            let found = self.source(place).and_then(|source| ask(source.as_ref(), &coins));
            assert_eq!(found, Ok(states.clone()), "{what}: source {place}");
            let mut calls = self.methods(place);
            let methods: &[&str] = if place == 2 { &OF_ELECTRUM } else { &OF_CORE };
            let start: &[&str] = if place == 2 { &OF_A_CONNECTION } else { &[] };
            calls.retain(|method, _| !methods.contains(&method.as_str()) && !start.contains(&method.as_str()));
            assert_eq!(calls, BTreeMap::new(), "{what}: other calls of source {place}");
        }
        assert_eq!(ask(&self.electrum, &coins), Ok(states), "{what}: the old connection");
        println!("{what}: {} outputs, the same answers from 4 readers", coins.len());
    }

    /// How often each method was called since the last change of the proxy.
    fn methods(&self, place: usize) -> BTreeMap<String, usize> {
        let mut found = BTreeMap::new();
        for (method, _) in self.proxies[place].calls() {
            *found.entry(method).or_default() += 1;
        }
        found
    }

    /// The transactions that a new connection to the Electrum server loads for one question.
    fn loaded(&self, coin: OutPoint, waiting: bool) -> (bool, usize) {
        let proxy = &self.proxies[2];
        let source = connect(&proxy.address(), None).expect("the server");
        source.tip(now()).expect("the headers");
        proxy.honest();
        let start = Instant::now();
        let found = at_newest_block(&source, now(), |chain| chain.unspent(coin, waiting)).expect("an answer");
        let took = start.elapsed().as_millis();
        let calls = self.methods(2);
        let loaded = calls.get("blockchain.transaction.get").copied().unwrap_or_default();
        println!(
            "  {} transactions at the address, waiting {waiting}: {found}, {took} ms, {calls:?}",
            self.chain.len()
        );
        (found, loaded)
    }
}

fn main() {
    let mut s = Scenario::new();
    s.stack.prune_second();
    let few = states(&mut s, FEW);
    let many = states(&mut s, MANY);
    println!("transactions loaded for an unspent output, one with a spend that waits, and one with three: {few:?}");
    assert_eq!(few, many);
    delete_blocks(&s);
    let pruned = states(&mut s, MANY + 1);
    assert_eq!(pruned, many);
    headers(&s);
    reorganization(&mut s);
    second_alone(&mut s);
    new_block(&mut s);
    failures(&s);
    changed_answers(&s);
}

/// The answers about spent, unspent, waiting and unknown outputs. Gives the number of loaded transactions.
fn states(s: &mut Scenario, count: usize) -> Vec<usize> {
    s.grow(count);
    let last = s.last().clone();
    let unknown = OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 1 };
    let mut always = vec![
        (output(&s.chain[1], 1), [false; 2]),
        (output(&s.chain[count / 2], 1), [false; 2]),
        (output(&s.chain[count - 2], 1), [false; 2]),
        (output(&last, 0), [false; 2]),
        (output(&last, 2), [false; 2]),
        (output(&last, u32::MAX), [false; 2]),
        (unknown, [false; 2]),
        (OutPoint::null(), [false; 2]),
    ];
    let with = |more: &[(OutPoint, State)]| [always.as_slice(), more].concat();
    let coin = output(&last, 1);
    s.same("unspent", &with(&[(coin, [true, true])]));
    let mut loaded = vec![s.loaded(coin, true), s.loaded(coin, false)];

    // one transaction waits, and then a chain of three
    let waiting = {
        let first = next(&last, 1, FEE);
        let second = next(&first, 1, FEE);
        let third = next(&second, 1, FEE);
        [first, second, third]
    };
    let [first, second, third] = [0, 1, 2].map(|n| output(&waiting[n], 1));
    assert!(!s.stack.mempool().contains(&first.txid));
    s.stack.send(&waiting[0]);
    s.same("a spend waits", &with(&[(coin, [true, false]), (first, [false, true]), (second, [false; 2])]));
    loaded.extend([s.loaded(coin, false), s.loaded(first, true), s.loaded(coin, true)]);
    s.stack.send(&waiting[1]);
    s.stack.send(&waiting[2]);
    let all = [(coin, [true, false]), (first, [false; 2]), (second, [false; 2]), (third, [false, true])];
    s.same("three transactions wait", &with(&all));
    loaded.extend([s.loaded(third, true)]);
    let [(found, of_three), (is_open, _)] = [s.loaded(coin, false), s.loaded(coin, true)];
    // the order of the waiting transactions in the answer of the server is not fixed
    assert!(found && !is_open && (2..=4).contains(&of_three), "{of_three} transactions");

    // another version takes the place of all three
    let other = next(&last, 2, FEE * 20);
    s.stack.send(&other);
    let coin_of_other = output(&other, 1);
    always.extend([(first, [false; 2]), (second, [false; 2]), (third, [false; 2])]);
    let with = |more: &[(OutPoint, State)]| [always.as_slice(), more].concat();
    s.same("another version waits", &with(&[(coin, [true, false]), (coin_of_other, [false, true])]));
    s.stack.block(&[&other]);
    s.stack.wait_same_tip();
    s.same("the other version is in a block", &with(&[(coin, [false; 2]), (coin_of_other, [true; 2])]));
    s.chain.push(other);
    let open: Vec<_> = loaded.iter().map(|(open, _)| *open).collect();
    assert_eq!(open, [true, true, true, true, false, true]);
    loaded.into_iter().map(|(_, loaded)| loaded).collect()
}

/// The second node deletes the blocks of every transaction at the address.
fn delete_blocks(s: &Scenario) {
    let (start, height) = (Instant::now(), s.stack.height());
    let goal = PERIOD + 20;
    assert!(goal > height + KEPT);
    while s.stack.height() < goal {
        s.stack.mine((goal - s.stack.height()).min(BLOCKS));
    }
    s.stack.wait_same_tip();
    println!("{} more blocks in {} ms", goal - height, start.elapsed().as_millis());
    let second = s.stack.second();
    let info = second.rpc("getblockchaininfo", json!([]));
    assert_eq!((&info["pruned"], second.rpc("getindexinfo", json!([]))), (&json!(true), json!({})));
    let deleted = second.rpc("pruneblockchain", json!([goal - KEPT]));
    for tx in &s.chain {
        let place = s.stack.rpc("getrawtransaction", json!([tx.compute_txid(), 1]));
        let gone = second.try_rpc("getblock", json!([place["blockhash"]])).expect_err("a deleted block");
        assert!(gone.contains("pruned data"), "{gone}");
        second.try_rpc("getrawtransaction", json!([tx.compute_txid(), 0])).expect_err("no index");
    }
    println!(
        "the second node deleted its blocks up to the height {deleted}: all of the {} transactions",
        s.chain.len()
    );
}

/// The headers at these heights at one newest block.
fn headers_at(source: &dyn Source, heights: &[u32]) -> Result<Vec<Option<Header>>, SourceError> {
    at_newest_block(source, now(), |chain| heights.iter().map(|height| chain.header(*height)).collect())
}

/// Each source has the same headers, with a checkpoint from its height on.
fn headers(s: &Scenario) {
    let tip = s.stack.height() as u32;
    let first = PERIOD as u32;
    let heights = [0, 1, 1_000, first - 1, first, first + 1, tip, tip + 1, u32::MAX];
    let known = headers_at(&s.stack.core(), &heights).expect("headers");
    for (height, header) in heights.into_iter().zip(&known) {
        let hash = s.stack.try_rpc("getblockhash", json!([height])).ok();
        assert_eq!(header.map(|header| json!(header.block_hash())), hash);
    }
    assert_eq!(headers_at(&s.stack.second().core(), &heights), Ok(known.clone()));
    let before: [u32; TIMES] = std::array::from_fn(|back| first - 1 - back as u32);
    let before = headers_at(&s.stack.core(), &before).expect("headers");
    let times = std::array::from_fn(|back| before[back].expect("a header").time);
    let checkpoint = Checkpoint { height: PERIOD, header: known[4].expect("a header"), times };
    let mut calls = vec![];
    for start in [None, Some(checkpoint)] {
        let base = start.map_or(0, |checkpoint| checkpoint.height as u32);
        s.proxies[2].honest();
        let begin = Instant::now();
        let source = connect(&s.proxies[2].address(), start).expect("the server");
        let expected = heights.iter().zip(&known).map(|(height, header)| header.filter(|_| *height >= base));
        assert_eq!(headers_at(&source, &heights), Ok(expected.collect()));
        let took = begin.elapsed().as_millis();
        let is_part = |(method, _): &(String, Value)| method == "blockchain.block.headers";
        let asked: Vec<_> = s.proxies[2].calls().into_iter().filter(is_part).collect();
        let count: u64 = asked.iter().filter_map(|(_, params)| params[1].as_u64()).sum();
        println!("headers from the height {base} on: {count} in {} calls, {took} ms", asked.len());
        calls.push((base, count, asked.len()));
    }
    let all = u64::from(tip) + 1;
    assert_eq!(calls, [(0, all, 2), (first, all - PERIOD, 1)]);
    // a header of another height, and one inside of a period
    let wrong = Checkpoint { header: known[3].expect("a header"), ..checkpoint };
    let source = connect(s.stack.electrs(), Some(wrong)).expect("the server");
    assert_eq!(source.tip(now()), Err(SourceError::Network));
    let inside = Checkpoint { height: PERIOD + 1, header: known[5].expect("a header"), ..checkpoint };
    assert!(matches!(connect(s.stack.electrs(), Some(inside)), Err(SourceError::Header(_))));
}

/// Transactions that leave the chain, move to another block, or lose their place to another version.
fn reorganization(s: &mut Scenario) {
    let (last, coin) = (s.last().clone(), output(s.last(), 1));
    let (moved, other) = (next(&last, 3, FEE), next(&last, 4, FEE));
    let [of_moved, of_other] = [&moved, &other].map(|tx| output(tx, 1));
    let height = s.stack.block(&[&moved]);
    s.stack.mine(1);
    s.stack.wait_same_tip();
    s.same("in the chain", &[(coin, [false; 2]), (of_moved, [true; 2]), (of_other, [false; 2])]);
    // the transaction waits again
    let mut tip = s.stack.replace_blocks(height, &[]);
    s.stack.wait_same_tip();
    assert_eq!(tip, height + 2);
    s.stack.send(&moved);
    s.same("left the chain", &[(coin, [true, false]), (of_moved, [false, true]), (of_other, [false; 2])]);
    tip = s.stack.replace_blocks(tip, &[&moved]);
    s.stack.wait_same_tip();
    assert_eq!(tip, height + 3);
    s.same("in another block", &[(coin, [false; 2]), (of_moved, [true; 2]), (of_other, [false; 2])]);
    // the server keeps the short form of a transaction whose block left the chain
    s.stack.replace_blocks(height, &[&other]);
    s.stack.wait_same_tip();
    s.same("another version in its place", &[(coin, [false; 2]), (of_moved, [false; 2]), (of_other, [true; 2])]);
    s.chain.push(other);
}

/// The second node answers at its own newest block while it is cut off.
fn second_alone(s: &mut Scenario) {
    let (last, coin) = (s.last().clone(), output(s.last(), 1));
    let tx = next(&last, 5, FEE);
    s.stack.leave_second();
    let height = s.stack.block(&[&tx]);
    s.stack.wait_electrs();
    let read = |source: &dyn Source| {
        at_newest_block(source, now(), |chain| {
            Ok::<_, SourceError>((chain.tip(), chain.unspent(coin, true)?, chain.unspent(output(&tx, 1), true)?))
        })
    };
    let height = height as u32;
    let found = [&s.stack.core() as &dyn Source, &s.stack.second().core(), &s.electrum].map(read);
    assert_eq!(found, [Ok((height, false, true)), Ok((height - 1, true, false)), Ok((height, false, true))]);
    s.stack.join_second();
    assert_eq!(read(&s.stack.second().core()), Ok((height, false, true)));
    println!("the second node: height {} while it is cut off, {height} after it", height - 1);
    s.chain.push(tx);
}

/// A block that comes during a read starts it again, and the answers all belong to the new block.
fn new_block(s: &mut Scenario) {
    for place in 0..3 {
        s.proxies[place].honest();
        let source = s.source(place).expect("the source");
        let tx = next(s.last(), 6, FEE);
        let [coin, new] = [s.last(), &tx].map(|tx| output(tx, 1));
        let mut reads = vec![];
        let found = at_newest_block(source.as_ref(), now(), |chain| {
            let first = chain.unspent(coin, false)?;
            if reads.is_empty() {
                s.stack.block(&[&tx]);
                s.stack.wait_same_tip();
            }
            let second = chain.unspent(new, false);
            reads.push((chain.tip(), first, second.clone()));
            Ok::<_, SourceError>((chain.tip(), first, second?))
        });
        let height = s.stack.height() as u32;
        println!("a new block during a read of source {place}: {reads:?}");
        assert_eq!((found, reads.len()), (Ok((height, false, true)), 2));
        assert_eq!((reads[0].0, reads[0].1, &reads[0].2), (height - 1, true, &Err(SourceError::OtherTip)));
        s.chain.push(tx);
    }
    // a program does not repeat for ever
    let endless = at_newest_block(&s.stack.core(), now(), |_| {
        s.stack.mine(1);
        Ok::<_, SourceError>(())
    });
    assert_eq!(endless, Err(SourceError::NewBlocks));
    s.stack.wait_same_tip();
}

/// Each call of each source fails in each way. The reader gets the reason as an error, and then the true answer again.
fn failures(s: &Scenario) {
    let short = || Limits { call: Duration::from_millis(500), answer: 1 << 20, ..Limits::default() };
    let coins = [output(s.last(), 1), output(&s.chain[1], 1)];
    let mut seen = BTreeMap::new();
    for (place, proxy) in s.proxies.iter().enumerate() {
        let address = proxy.address();
        let methods: &[&'static str] = if place == 2 { &OF_ELECTRUM } else { &OF_CORE };
        // the connection is good, and then one call fails
        let read = |fault: Option<(&'static str, u8)>| -> Answers {
            proxy.honest();
            // a silent call ends soon, and a good answer has time
            let limits = if fault.is_some() { short() } else { limits() };
            let source: Box<dyn Source> = match place {
                2 => Box::new(Electrum::connect(&address, true, Network::Regtest, limits)?),
                _ => Box::new(core_at(&format!("http://{address}"), Network::Regtest, limits)),
            };
            if let Some((method, fault)) = fault {
                proxy.change(move |found, _, answer| match fault {
                    _ if found != method => answer.into(),
                    0 => Reply::Error(1, "the server is busy".into()),
                    1 => Reply::Silence,
                    2 => Reply::Raw(vec![]),
                    3 => Reply::Endless(vec![b' '; 1 << 16], Duration::ZERO),
                    _ => Reply::Endless(vec![b' '], Duration::from_millis(50)),
                });
            }
            at_newest_block(source.as_ref(), now(), |chain| {
                chain.header(chain.tip())?;
                states_of(chain, &coins)
            })
        };
        let truth = Ok(vec![[true; 2], [false; 2]]);
        assert_eq!(read(None), truth);
        for method in methods {
            for fault in 0..5 {
                let error = read(Some((method, fault))).expect_err(method).to_string();
                *seen.entry(error).or_insert(0) += 1;
            }
        }
        assert_eq!(read(None), truth);
    }
    println!("failures of single calls: {seen:?}");
}

/// Changes one value inside of an answer at random.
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

/// No wrong answer ends the program, and a header chain shows no wrong header below its newest one.
fn changed_answers(s: &Scenario) {
    let seed = rand::rng().random();
    println!("changed answers with the seed {seed}");
    let mut rng = StdRng::seed_from_u64(seed);
    s.stack.send(&next(s.last(), 7, FEE));
    let coins = [output(s.last(), 1), output(&s.chain[1], 1)];
    for (place, proxy) in s.proxies.iter().enumerate() {
        let read = || {
            let source = s.source(place)?;
            at_newest_block(source.as_ref(), now(), |chain| {
                let header = chain.header(PERIOD as u32)?;
                Ok::<_, SourceError>((header, states_of(chain, &coins)?))
            })
        };
        proxy.honest();
        let truth = read().expect("an answer");
        assert_eq!(truth.1, [[true, false], [false, false]]);
        let count = proxy.calls().len();
        let mut results = [0, 0, 0];
        for _ in 0..CHANGES {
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
            match read() {
                Err(_) => results[0] += 1,
                Ok(found) => {
                    assert_eq!(found.0, truth.0);
                    results[if found == truth { 1 } else { 2 }] += 1;
                }
            }
        }
        println!("{CHANGES} changed answers of source {place}: errors, true answers, other answers {results:?}");
    }
}
