//! The regtest services that `scripts/stack.sh` starts.
use std::ops::Deref;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, fs};

use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Address, Amount, BlockHash, Network, OutPoint, Script, Transaction, Txid};
use rgb_names_chain::electrum::script_hash;
use rgb_names_chain::{Core, Electrum, Limits};
use serde_json::{Map, Value, json};

use crate::proxy::ElectrumLine;
use crate::servers::script;

pub const USER: &str = "user";
pub const PASSWORD: &str = "default_password";
const WALLET: &str = "wallet/miner";
/// The services of the stack take the ports below this distance from the first one.
const FIRST_PROXY: u16 = 20;
const POLL: Duration = Duration::from_millis(100);
const LIMIT: Duration = Duration::from_secs(60);
/// One call mines at most this number of blocks, because a call has a time limit.
const MINED: u64 = 100;
/// The mempool of Bitcoin Core forgets a transaction before this many seconds.
const FORGET: u64 = 15 * 24 * 60 * 60;
/// The payment for which a node looks at its mempool.
const NEW_COIN: Amount = Amount::from_sat(100_000);

/// A node of the stack.
pub struct Node {
    core: Core,
    core_url: String,
}

impl Node {
    fn at(port: u16) -> Self {
        let core_url = format!("http://127.0.0.1:{port}");
        Node { core: core_at(&core_url, Network::Regtest, Limits::default()), core_url }
    }

    pub fn core_url(&self) -> &str {
        &self.core_url
    }

    /// The node as a source.
    pub fn core(&self) -> Core {
        core_at(&self.core_url, Network::Regtest, Limits::default())
    }

    /// The error of the node, if it refuses the call.
    pub fn try_rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        self.core.call(method, params).map_err(|e| e.to_string())
    }

    pub fn rpc(&self, method: &str, params: Value) -> Value {
        self.try_rpc(method, params).unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    pub fn height(&self) -> u64 {
        self.rpc("getblockcount", json!([])).as_u64().expect("a height")
    }

    pub fn best_hash(&self) -> BlockHash {
        self.core.call("getbestblockhash", json!([])).expect("a hash")
    }

    /// A transaction that the node knows.
    pub fn transaction(&self, txid: &Txid) -> Transaction {
        let raw = self.rpc("getrawtransaction", json!([txid, 0]));
        deserialize_hex(raw.as_str().expect("a transaction")).expect("a transaction")
    }

    /// The IDs in the mempool of the node.
    pub fn mempool(&self) -> Vec<Txid> {
        serde_json::from_value(self.rpc("getrawmempool", json!([]))).expect("IDs")
    }

    /// True if no transaction of the chain or the mempool spends the output.
    pub fn is_unspent(&self, outpoint: &OutPoint) -> bool {
        !self.rpc("gettxout", json!([outpoint.txid, outpoint.vout, true])).is_null()
    }

    /// The number of confirmations, which is 0 in the mempool.
    pub fn confirmations(&self, txid: &Txid) -> u64 {
        self.rpc("getrawtransaction", json!([txid, 1]))["confirmations"].as_u64().unwrap_or(0)
    }
}

/// The services. A question without a node goes to the first one, which has every block and a transaction index. The
/// miner, the Electrum server and the RGB proxy belong to it too.
pub struct Stack {
    first: Node,
    second: Node,
    miner: Core,
    electrs: String,
    next_port: AtomicU16,
}

impl Deref for Stack {
    type Target = Node;

    fn deref(&self) -> &Node {
        &self.first
    }
}

impl Stack {
    /// Takes the variables that `scripts/stack.sh env` prints.
    pub fn from_env() -> Self {
        let port = |name: &str| -> u16 {
            let value = env::var(name).unwrap_or_else(|_| panic!("{name} is not set: use scripts/e2e.sh"));
            value.parse().expect("a port")
        };
        let port_of_first = port("RNS_BITCOIND_PORT");
        let first = Node::at(port_of_first);
        Stack {
            miner: core_at(&format!("{}/{WALLET}", first.core_url), Network::Regtest, Limits::default()),
            first,
            second: Node::at(port("RNS_SECOND_PORT")),
            electrs: format!("127.0.0.1:{}", port("RNS_ELECTRS_PORT")),
            next_port: AtomicU16::new(port_of_first + FIRST_PROXY),
        }
    }

    /// The node that follows the first one.
    pub fn second(&self) -> &Node {
        &self.second
    }

    /// Starts the second node again without an index. From now on `pruneblockchain` deletes its old blocks.
    pub fn prune_second(&self) {
        second("prune");
    }

    /// Cuts the second node off. It gets no block and no transaction until it joins again.
    pub fn leave_second(&self) {
        second("leave");
    }

    /// Connects the second node again and waits until it has the newest block of the first one.
    pub fn join_second(&self) {
        second("join");
    }

    /// `host:port` of the Electrum server.
    pub fn electrs(&self) -> &str {
        &self.electrs
    }

    /// The Electrum server as a source.
    pub fn electrum(&self, trusted: bool) -> Electrum {
        let source = Electrum::connect(&self.electrs, trusted, Network::Regtest, Limits::default());
        source.expect("the Electrum server answers")
    }

    /// A free port for a service of the scenario.
    pub fn port(&self) -> u16 {
        self.next_port.fetch_add(1, Ordering::Relaxed)
    }

    /// A new address, so that no block equals a block that left the chain.
    fn new_address(&self) -> String {
        self.miner.call("getnewaddress", json!([])).expect("an address")
    }

    /// Mines blocks with the transactions of the mempool.
    pub fn mine(&self, blocks: u64) {
        let address = self.new_address();
        for done in (0..blocks).step_by(MINED as usize) {
            self.rpc("generatetoaddress", json!([MINED.min(blocks - done), address]));
        }
    }

    pub fn mine_until(&self, height: u64) {
        self.mine(height.checked_sub(self.height()).expect("a later height"));
    }

    /// Mines one block whose coinbase transaction pays the script.
    pub fn mine_to(&self, script: &Script) {
        self.rpc("generatetoaddress", json!([1, address(script).to_string()]));
    }

    /// Mines one block with exactly these transactions and gives its height. The first one has the position 1.
    pub fn block(&self, transactions: &[&Transaction]) -> u64 {
        let raw: Vec<_> = transactions.iter().map(|tx| serialize_hex(*tx)).collect();
        self.rpc("generateblock", json!([self.new_address(), raw]));
        self.height()
    }

    /// Removes the block at the height and every later one. Their transactions return to the mempool.
    pub fn remove_blocks(&self, height: u64) {
        self.rpc("invalidateblock", json!([self.first.core.block_hash(height).expect("a block")]));
    }

    /// Replaces the block at the height and every later one. The first new block has exactly these transactions, and
    /// empty ones follow until the chain has one block more than before. Gives the new height.
    pub fn replace_blocks(&self, height: u64, transactions: &[&Transaction]) -> u64 {
        let before = self.height();
        self.remove_blocks(height);
        self.block(transactions);
        while self.height() <= before {
            self.block(&[]);
        }
        self.height()
    }

    /// Both nodes forget every waiting transaction.
    pub fn forget(&self) {
        self.leave_second();
        for node in [&self.first, &self.second] {
            node.rpc("setmocktime", json!([now() + FORGET]));
        }
        // a node looks for old transactions when it takes a new one
        let new = self.pay(&script(&self.new_address()), NEW_COIN);
        self.second.rpc("sendrawtransaction", json!([serialize_hex(&new)]));
        for node in [&self.first, &self.second] {
            node.rpc("setmocktime", json!([0]));
            assert_eq!(node.mempool(), [new.compute_txid()], "the mempool of the node is empty but for the new one");
        }
        self.join_second();
    }

    /// Sends coins of the miner to a script. The transaction waits in the mempool.
    pub fn pay(&self, script: &Script, value: Amount) -> Transaction {
        self.pay_all(&[(script, value)])
    }

    /// Sends coins of the miner to several scripts in one transaction.
    pub fn pay_all(&self, outputs: &[(&Script, Amount)]) -> Transaction {
        let outputs: Map<_, _> =
            outputs.iter().map(|(script, value)| (address(script).to_string(), json!(value.to_btc()))).collect();
        let txid: Txid = self.miner.call("sendmany", json!(["", outputs])).expect("the miner pays");
        self.transaction(&txid)
    }

    /// Gives both nodes a transaction and waits until the Electrum server has it too.
    pub fn send(&self, tx: &Transaction) {
        let (txid, raw) = (tx.compute_txid(), json!([serialize_hex(tx)]));
        self.rpc("sendrawtransaction", raw.clone());
        // a node offers its peer no transaction twice, also if the peer lost it with a replaced block
        wait("the second node has the transaction", || self.second.try_rpc("sendrawtransaction", raw.clone()).is_ok());
        let output = tx.output.iter().find(|output| !output.script_pubkey.is_op_return()).expect("an output");
        let params = json!([script_hash(&output.script_pubkey)]);
        let mut line = ElectrumLine::open(&self.electrs).expect("a connection");
        wait("the Electrum server has the transaction", || {
            let history = line.call("blockchain.scripthash.get_history", &params).expect("a history");
            history.as_array().expect("a list").iter().any(|entry| entry["tx_hash"] == json!(txid))
        });
    }

    /// Waits until the Electrum server has the best block of the node.
    pub fn wait_electrs(&self) {
        let best = self.best_hash().to_string();
        let mut line = None;
        wait("the Electrum server reaches the node", || {
            let open = line.get_or_insert_with(|| ElectrumLine::open(&self.electrs).expect("a connection"));
            let tip = open.call("blockchain.headers.subscribe", &json!([])).expect("the tip");
            let header: Header = deserialize_hex(tip["hex"].as_str().expect("a header")).expect("a header");
            header.block_hash().to_string() == best
        });
    }

    /// Waits until the second node and the Electrum server have the best block of the first node.
    pub fn wait_same_tip(&self) {
        wait("the second node reaches the first one", || self.second.best_hash() == self.best_hash());
        self.wait_electrs();
    }
}

/// Runs an order for the second node.
fn second(order: &str) {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/stack.sh");
    let status = Command::new(script).args(["second", order]).status().expect("scripts/stack.sh starts");
    assert!(status.success(), "scripts/stack.sh second {order}: {status}");
}

pub fn core_at(url: &str, network: Network, limits: Limits) -> Core {
    Core::new(url, USER, PASSWORD, network, limits)
}

pub fn address(script: &Script) -> Address {
    Address::from_script(script, Network::Regtest).expect("a script with an address")
}

/// Polls until the condition holds and panics after a minute.
pub fn wait(what: &str, condition: impl FnMut() -> bool) {
    assert!(reaches(condition), "time-out: {what}");
}

/// Polls until the condition holds, for a minute at most. True if it holds at the end.
pub fn reaches(mut condition: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + LIMIT;
    while !condition() {
        if Instant::now() >= end {
            return false;
        }
        thread::sleep(POLL);
    }
    true
}

/// Writes a file that only its owner can read.
pub fn secret_file(path: impl AsRef<Path>, text: &str) {
    fs::write(&path, text).expect("a file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("a private file");
}

/// The clock in Unix seconds.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("a clock after 1970").as_secs()
}
