//! A made-up chain and zone, and names with keys that only tests use.
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, Secp256k1, TapTweak};
use bitcoin::secp256k1::SecretKey;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Transaction, TxIn, TxMerkleNode, TxOut, Txid,
    absolute, transaction,
};
use rgb_names::alias;
use rgb_names::root::ChainNet;
use rgb_names::select::Context;
use rgb_names::spec::free_root_id;
use rgb_names::text::{Body, RecordKey, Signed, Signer, Statement};
use rgb_names::uri;
use rgb_names_chain::SourceError;
use rgb_names_testkit::RULE_SET;
use rgb_names_verify::Proof;
use rgbstd::ContractId;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

use crate::clock::Clock;
use crate::config::{Config, DnsConfig, Limits, Roots};
use crate::copy::Other;
use crate::dns::{Change, DnsError, Served};
use crate::http::{More, serve};
use crate::logs::{NotTaken, Rows};
use crate::names::{Look, NotProved, Proved, Reader, Watched};
use crate::nameserver::{Nameserver, Remotes, Shared, Tasks};
use crate::store::{ChainState, NotStored, Rules, Store, hash_of};
use crate::texts::{Checked, Report};
use crate::zone::{Server, update};

pub const NETWORK: ChainNet = ChainNet::BitcoinRegtest;
pub const NOW: u64 = 1_800_000_000;
pub const DAY: u64 = 24 * 60 * 60;
/// The height of the first block of the made-up chain.
pub const FIRST: u64 = 200;

pub fn roots() -> Roots {
    Roots { depth: 1, network: NETWORK, log: Some(ContractId::from([1; 32])), free: free_root_id(NETWORK) }
}

/// Without a pause between two texts of one signer.
pub fn limits() -> Limits {
    Limits { text_seconds: 0, ..Limits::default() }
}

pub fn rules() -> Rules {
    Rules { roots: roots(), limits: limits(), unknown_seconds: DAY }
}

/// A new database that has read one block.
pub fn store() -> Store {
    let mut store = Store::with(rusqlite::Connection::open_in_memory().unwrap(), rules(), NOW).unwrap();
    let height = FIRST as u32;
    let blocks = Some((height, vec![(height, BlockHash::all_zeros())]));
    store.save_logs(&Rows { blocks, ..Rows::default() }, NOW).unwrap();
    store
}

/// Uploads with the checks that the nameserver makes before it locks the store.
impl Store {
    pub fn check(&self, holder: &Context, texts: &[String]) -> Checked {
        let delegation = self.delegation(holder).unwrap();
        Checked::new(holder, delegation, NETWORK, self.rules.limits.uri_bytes, texts)
    }

    pub fn put_texts(&mut self, name: &str, texts: &[String], now: u64) -> Result<Vec<Report>, NotStored> {
        let holder = self.holder(name)?.ok_or(NotStored::NoName)?;
        let texts = self.check(&holder, texts);
        self.add_texts(name, &texts, now)
    }

    pub fn put_proof(&mut self, proof: &Proof, proved: &Proved, now: u64) -> Result<Vec<Report>, NotStored> {
        let holder = Context::readable(proof.root, NETWORK, &proof.name, proved.output, proved.script.clone());
        let (texts, consignment) = (self.check(&holder, &proof.texts), proof.consignment.as_deref());
        self.add_proof(&proof.name, proved, consignment, &hash_of(consignment.unwrap_or_default()), &texts, now)
    }
}

pub fn config() -> Config {
    Config {
        confirmation_depth: None,
        network: "regtest".into(),
        domain: Some("names.example".into()),
        url: "https://nameserver.example".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        database: "unused".into(),
        log_root: None,
        free_root: true,
        source: None,
        dns: Some(DnsConfig { server: "127.0.0.1:1".parse().unwrap(), key_file: "unused".into() }),
        mirror_of: None,
        poll_seconds: 1,
        compare_seconds: 3_600,
        unknown_seconds: DAY,
        lists: true,
        client_header: None,
        limits: limits(),
    }
}

pub fn pair(byte: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
}

pub fn record_key(byte: u8) -> RecordKey {
    RecordKey::Bip340(pair(byte).x_only_public_key().0)
}

/// The URI of an invoice with this expiry. `part` tells two URIs apart.
pub fn uri(part: &str, expiry: Option<u64>) -> String {
    let invoice = "rgb:~/~/~/bcrt:wvout:BfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg";
    let expiry = expiry.map(|expiry| format!("?expiry={expiry}")).unwrap_or_default();
    let uri = uri::from_invoice(&format!("{invoice}{expiry}")).unwrap();
    uri.replace("?rgb=", &format!("?lno={part}&rgb="))
}

/// Who signs the texts of one name.
#[derive(Clone)]
pub struct Holder {
    pub name: String,
    pub signer: Signer,
    root: [u8; 32],
    pub script: ScriptBuf,
    key: Keypair,
}

impl Holder {
    /// A label whose token is on the output with this number.
    pub fn sold(name: &str, byte: u8) -> Self {
        let secp = Secp256k1::new();
        let output = pair(byte).tap_tweak(&secp, None).to_keypair().x_only_public_key().0;
        let script = ScriptBuf::new_p2tr_tweaked(output.dangerous_assume_tweaked());
        let root = roots().log_root().unwrap();
        Holder { name: name.into(), signer: Signer::Output(outpoint(byte)), root, script, key: pair(byte) }
    }

    pub fn free(byte: u8) -> Self {
        Self::of_key(pair(byte))
    }

    /// The free name of this key.
    pub fn of_key(key: Keypair) -> Self {
        let name_key = key.x_only_public_key().0;
        let (name, root) = (alias::encode(&name_key), roots().free.unwrap());
        Holder { name, signer: Signer::NameKey(name_key), root, script: ScriptBuf::new(), key }
    }

    fn sign(&self, signer: Signer, seq: u64, expires: u64, body: Body) -> Statement {
        Statement { root: self.root, name: self.name.clone(), signer, seq, expires, body }
    }

    fn signed(&self, statement: Statement) -> String {
        match self.signer {
            Signer::Output(_) => statement.sign_bip322(&self.script, &self.key.secret_key()).unwrap().encode(),
            _ => statement.sign_bip340(&self.key).unwrap().encode(),
        }
    }

    pub fn record(&self, seq: u64, expires: u64, uri: &str) -> String {
        self.signed(self.sign(self.signer, seq, expires, Body::Record { uri: uri.into() }))
    }

    pub fn delegation(&self, seq: u64, expires: u64, byte: u8) -> String {
        self.signed(self.sign(self.signer, seq, expires, Body::Delegation { record_key: record_key(byte) }))
    }

    /// A record that the key of the delegation signs.
    pub fn delegated(&self, delegation: &str, byte: u8, seq: u64, expires: u64, uri: &str) -> String {
        let signer = Signer::Delegation(digest(delegation));
        let statement = self.sign(signer, seq, expires, Body::Record { uri: uri.into() });
        statement.sign_bip340(&pair(byte)).unwrap().encode()
    }

    pub fn proof(&self, texts: &[&String]) -> Proof {
        let consignment = matches!(self.signer, Signer::Output(_)).then(|| self.name.clone().into_bytes());
        Proof {
            root: self.root,
            name: self.name.clone(),
            consignment,
            texts: texts.iter().map(|t| t.to_string()).collect(),
        }
    }

    /// The result of the checks at this block, for a term up to the height `end`.
    pub fn proved(&self, end: u64, tip: (u64, BlockHash)) -> Proved {
        let Signer::Output(output) = self.signer else { panic!("a free name") };
        Proved { output, script: self.script.clone(), sale: self.name.clone(), end, made: FIRST, tip }
    }
}

pub fn digest(text: &str) -> [u8; 32] {
    Signed::parse(text).unwrap().statement().digest()
}

pub fn outpoint(byte: u8) -> OutPoint {
    OutPoint { txid: Txid::hash(&[byte]), vout: byte.into() }
}

/// A transaction that spends the output.
pub fn spend(input: OutPoint) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: input, ..Default::default() }],
        output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey: ScriptBuf::new_op_return([1]) }],
    }
}

#[derive(Default)]
pub struct Made {
    pub blocks: Vec<Block>,
    /// What a look finds for each name. The others are held.
    pub looks: BTreeMap<String, Look>,
    pub proofs: BTreeMap<String, Result<Proved, NotProved>>,
    pub fault: Option<SourceError>,
    /// The names of the checked proofs, in their order.
    pub checks: Vec<String>,
    /// So many checks wait until the test drops the other ends.
    pub waits: Vec<Receiver<()>>,
    /// The clock of a test without a running nameserver.
    pub now: Option<u64>,
}

/// A chain and a log that a test makes. The database gets its blocks as from the real ones.
#[derive(Clone, Default)]
pub struct MadeChain {
    made: Arc<Mutex<Made>>,
    clock: Clock,
}

impl MadeChain {
    pub fn new(clock: Clock) -> Self {
        let chain = MadeChain { clock, ..Default::default() };
        chain.add(vec![]);
        chain
    }

    pub fn made(&self) -> MutexGuard<'_, Made> {
        self.made.lock().unwrap()
    }

    pub fn add(&self, transactions: Vec<Transaction>) {
        let mut made = self.made();
        let previous = made.blocks.last().map_or(BlockHash::all_zeros(), Block::block_hash);
        let count = made.blocks.len() as u32;
        let header = Header {
            version: Version::ONE,
            prev_blockhash: previous,
            merkle_root: TxMerkleNode::all_zeros(),
            time: count,
            bits: CompactTarget::from_consensus(0),
            nonce: 0,
        };
        let mut block = Block { header, txdata: transactions };
        block.header.merkle_root = block.compute_merkle_root().unwrap_or(header.merkle_root);
        made.blocks.push(block);
    }

    pub fn cut(&self, count: usize) {
        let mut made = self.made();
        let left = made.blocks.len() - count;
        made.blocks.truncate(left);
    }

    pub fn last(&self) -> (u64, BlockHash) {
        let made = self.made();
        (FIRST + made.blocks.len() as u64 - 1, made.blocks.last().unwrap().block_hash())
    }

    pub fn set(&self, name: &str, look: Look) {
        self.made().looks.insert(name.into(), look);
    }

    /// The result of the next checks of a proof for this name.
    pub fn prove(&self, name: &str, result: Result<Proved, NotProved>) {
        self.made().proofs.insert(name.into(), result);
    }

    /// The names of the proofs that were checked since the last question.
    pub fn checks(&self) -> Vec<String> {
        std::mem::take(&mut self.made().checks)
    }
}

impl Reader for MadeChain {
    fn follow(&self, shared: &Shared) -> Result<u32, NotTaken> {
        if let Some(fault) = self.made().fault.clone() {
            return Err(fault.into());
        }
        let made = self.made();
        let now = made.now.unwrap_or_else(|| self.clock.now());
        let blocks = made.blocks.iter().zip(FIRST as u32..);
        let mut store = shared.lock();
        let known = store.log_blocks()?;
        let new: Vec<_> = blocks.skip_while(|(block, height)| known.get(height) == Some(&block.block_hash())).collect();
        let height = FIRST as u32 + made.blocks.len() as u32 - 1;
        let from = new.first().map_or(height + 1, |(_, height)| *height);
        if !new.is_empty() || known.len() != made.blocks.len() || store.is_behind() {
            let hashes = new.iter().map(|(block, height)| (*height, block.block_hash())).collect();
            let spends = |block: &Block| {
                let inputs = block.txdata.iter().flat_map(|tx| &tx.input);
                inputs.map(|input| input.previous_output).collect::<Vec<_>>()
            };
            let spent = new.iter().flat_map(|(block, height)| spends(block).into_iter().map(|coin| (*height, coin)));
            let rows = Rows { blocks: Some((from, hashes)), spent: spent.collect(), ..Rows::default() };
            store.save_logs(&rows, now)?;
        }
        let look = |name: Watched| {
            let look = made.looks.get(&name.name).cloned().unwrap_or(Look::Held(FIRST + 100));
            (name, look)
        };
        let looks: Vec<_> = store.watched()?.into_iter().map(look).collect();
        store.add_looks(&looks, height.into(), now)?;
        Ok(height)
    }

    fn verify(&self, _: &Shared, proof: &Proof) -> Result<Proved, NotProved> {
        let wait = self.made().waits.pop();
        if let Some(wait) = wait {
            wait.recv().ok();
        }
        let mut made = self.made();
        made.checks.push(proof.name.clone());
        let unknown = NotProved::Unknown { check: 3, why: "no such name".into() };
        made.proofs.get(&proof.name).cloned().unwrap_or(Err(unknown))
    }
}

/// The name under which a test finds the address of the nameserver in the zone.
pub const ADDRESS: &str = "_rgb-names";

#[derive(Default)]
pub struct Shown {
    pub records: BTreeMap<String, (String, u32)>,
    pub address: Option<String>,
    pub fault: Option<DnsError>,
    /// The server refuses every message with a new record of this name, which can be [`ADDRESS`].
    pub refuses: Option<String>,
    /// The server takes the changes, and its answer gets lost.
    pub loses: bool,
    pub messages: usize,
}

/// A zone that a test makes.
#[derive(Clone, Default)]
pub struct MadeZone(Arc<Mutex<Shown>>);

impl MadeZone {
    pub fn shown(&self) -> MutexGuard<'_, Shown> {
        self.0.lock().unwrap()
    }

    /// The URI of the name in the zone.
    pub fn uri(&self, name: &str) -> Option<String> {
        self.shown().records.get(name).map(|(uri, _)| uri.clone())
    }
}

impl Server for MadeZone {
    fn change(&self, changes: &[Change]) -> Result<(), DnsError> {
        let mut shown = self.shown();
        shown.messages += 1;
        if let Some(fault) = shown.fault {
            return Err(fault);
        }
        let name = |change: &Change| match change {
            Change::Set { name, .. } | Change::Remove { name } => name.to_string(),
            Change::Address { .. } => ADDRESS.into(),
        };
        // like a server that takes no new record, but every removal
        let sets = |change: &&Change| !matches!(change, Change::Remove { .. });
        if changes.iter().filter(sets).any(|change| Some(name(change)) == shown.refuses) {
            return Err(DnsError::Refused(crate::dns::Refusal::Failure));
        }
        for change in changes {
            match change {
                Change::Set { uri, ttl, .. } => drop(shown.records.insert(name(change), (uri.to_string(), *ttl))),
                Change::Remove { .. } => drop(shown.records.remove(&name(change))),
                Change::Address { address } => shown.address = Some(address.to_string()),
            }
        }
        if shown.loses { Err(DnsError::TimeLimit) } else { Ok(()) }
    }

    fn read(&self) -> Result<Vec<Served>, DnsError> {
        let shown = self.shown();
        let served =
            |(name, (uri, ttl)): (&String, &(String, u32))| Served { name: name.clone(), uri: uri.clone(), ttl: *ttl };
        shown.fault.map_or_else(|| Ok(shown.records.iter().map(served).collect()), Err)
    }
}

/// The store with a made-up chain and zone.
pub struct Bench {
    pub chain: MadeChain,
    pub zone: MadeZone,
    pub shared: Shared,
}

impl Bench {
    pub fn new(store: Store) -> Self {
        Bench { chain: MadeChain::new(Clock::default()), zone: MadeZone::default(), shared: Shared::new(store) }
    }

    /// The same chain and zone after a new start of the nameserver.
    pub fn restart(self, store: Store) -> Self {
        Bench { shared: Shared::new(store), ..self }
    }

    /// The names in the zone.
    pub fn shown(&self) -> Vec<String> {
        self.zone.shown().records.keys().cloned().collect()
    }

    /// The names in the directory of the log or of the free root.
    pub fn directory(&self, free: bool, now: u64) -> Vec<String> {
        let entries = self.shared.lock().directory(free, "", 10, now).unwrap();
        entries.into_iter().map(|entry| entry.name).collect()
    }

    /// Reads the blocks and looks at the names as the task of the nameserver does.
    pub fn follow(&self, now: u64) -> ChainState {
        self.chain.made().now = Some(now);
        let state = self.chain.follow(&self.shared).map_or(ChainState::Unknown, |_| ChainState::Known);
        self.shared.lock().set_chain(state, now).ok();
        state
    }

    /// Brings the plan into the zone.
    pub fn update(&self, now: u64) {
        while !update(Some(&self.zone), &self.shared, now).unwrap() {}
    }

    pub fn step(&self, now: u64) {
        self.follow(now);
        self.update(now);
    }

    /// A readable name with a proof that is good at the tip, and these texts.
    pub fn add(&self, holder: &Holder, texts: &[&String]) {
        let proof = holder.proof(texts);
        let proved = holder.proved(FIRST + 100, self.chain.last());
        self.shared.lock().put_proof(&proof, &proved, NOW).unwrap();
    }
}

/// A running nameserver with a made-up chain and zone.
pub struct Running {
    pub address: SocketAddr,
    pub nameserver: Arc<Nameserver>,
    pub chain: MadeChain,
    pub zone: MadeZone,
    pub now: u64,
    tasks: Tasks,
    _runtime: Runtime,
}

impl Running {
    pub fn new(change: impl FnOnce(&mut Config)) -> Self {
        Self::at(Clock::default(), change)
    }

    /// Without a zone if the configuration has none.
    pub fn at(clock: Clock, change: impl FnOnce(&mut Config)) -> Self {
        let mut config = config();
        change(&mut config);
        config.check().unwrap();
        let depth = config.roots().unwrap().depth;
        let roots = Roots { log: config.log_id().unwrap().or(roots().log), depth, ..roots() };
        let rules = Nameserver::rules(&config, &roots);
        let store = Store::with(rusqlite::Connection::open_in_memory().unwrap(), rules, clock.now()).unwrap();
        let log = Nameserver::open_log(&config, &roots, &store, RULE_SET, clock.clone()).unwrap();
        let (chain, zone) = (MadeChain::new(clock.clone()), MadeZone::default());
        let server = config.dns.as_ref().map(|_| Box::new(zone.clone()) as Box<dyn Server>);
        let other = config.other().unwrap().map(Other::new);
        let made = Arc::new(chain.clone()) as Arc<dyn Reader>;
        let names = Some(log.clone().map_or(made, |log| log as Arc<dyn Reader>));
        let remotes = Remotes { names, server, other, log };
        let now = clock.now();
        let nameserver = Nameserver::with(config, roots, store, remotes, clock);
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let address = listener.local_addr().unwrap();
        let tasks = nameserver.start().unwrap();
        runtime.spawn(serve(nameserver.clone(), More::default(), listener));
        let running = Running { address, nameserver, chain, zone, now, tasks, _runtime: runtime };
        running.until("the chain is read", |running| running.get("/v1/status").1["chain"] == "known");
        running
    }

    #[track_caller]
    pub fn until(&self, what: &str, good: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        while !good(self) {
            assert!(start.elapsed() < Duration::from_secs(30), "{what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Ends the tasks as the program does.
    pub fn end(self) -> bool {
        let Running { tasks, _runtime, .. } = self;
        tasks.end()
    }

    pub fn ask(&self, method: &str, path: &str) -> ureq::Request {
        ureq::request(method, &format!("http://{}{path}", self.address)).timeout(Duration::from_secs(30))
    }

    pub fn get(&self, path: &str) -> (u16, Value) {
        read(self.ask("GET", path).call())
    }

    pub fn post(&self, proof: &Proof) -> (u16, Value) {
        read(self.ask("POST", &format!("/v1/names/{}", proof.name)).send_string(&proof.to_json().unwrap()))
    }

    pub fn put(&self, holder: &Holder, texts: &[&String]) -> (u16, Value) {
        read(self.ask("PUT", &format!("/v1/names/{}/record", holder.name)).send_json(json!({ "texts": texts })))
    }

    pub fn record(&self, holder: &Holder, seq: u64) -> String {
        holder.record(seq, self.now + 10_000, &uri("a", None))
    }
}

pub fn answered(result: Result<ureq::Response, ureq::Error>) -> ureq::Response {
    match result {
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(e) => panic!("{e}"),
    }
}

pub fn read(result: Result<ureq::Response, ureq::Error>) -> (u16, Value) {
    let response = answered(result);
    let status = response.status();
    let text = response.into_string().unwrap();
    (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// A server that answers every request with a status and a text, whatever a nameserver would say.
pub struct Fake {
    pub address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    _runtime: Runtime,
}

impl Fake {
    pub fn new(answer: impl Fn(&str) -> (u16, String) + Send + Sync + 'static) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let (address, requests) = (listener.local_addr().unwrap(), Arc::new(Mutex::new(vec![])));
        let (seen, answer) = (requests.clone(), Arc::new(answer));
        let app = axum::Router::new().fallback(async move |uri: axum::http::Uri| {
            seen.lock().unwrap().push(uri.to_string());
            // an answer can take its time
            let answer = answer.clone();
            let (status, body) = tokio::task::spawn_blocking(move || answer(&uri.to_string())).await.unwrap();
            (axum::http::StatusCode::from_u16(status).unwrap(), body)
        });
        runtime.spawn(async move { axum::serve(listener, app).await });
        Fake { address, requests, _runtime: runtime }
    }

    /// The requests since the last question.
    pub fn requests(&self) -> Vec<String> {
        std::mem::take(&mut self.requests.lock().unwrap())
    }
}
