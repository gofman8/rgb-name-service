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
use rgb_names::address::NameAddresses;
use rgb_names::alias;
use rgb_names::numbers::Numbers;
use rgb_names::root::{ChainNet, PaidRoot, Parameters};
use rgb_names::select::Context;
use rgb_names::spec::free_root_id;
use rgb_names::text::{Body, RecordKey, Signed, Signer, Statement};
use rgb_names::uri;
use rgb_names_chain::{SourceError, Tip};
use rgb_names_testkit::RULE_SET;
use rgb_names_verify::Proof;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

use crate::chain::{Chain, Fate, Known, NotProved, Proved, Scripts};
use crate::clock::Clock;
use crate::config::{Config, DnsConfig, Limits, Roots};
use crate::copy::Other;
use crate::dns::{Change, DnsError, Served};
use crate::http::serve;
use crate::publisher::{Publisher, Remotes, Shared, Tasks};
use crate::store::{ChainState, NotStored, Rules, Store, hash_of};
use crate::texts::{Checked, Report};
use crate::watch::{follow, read_names};
use crate::zone::{Server, update};

pub const NETWORK: ChainNet = ChainNet::BitcoinRegtest;
pub const NOW: u64 = 1_800_000_000;
pub const DAY: u64 = 24 * 60 * 60;
/// The height of the first block of the made-up chain.
pub const FIRST: u64 = 200;

pub fn roots() -> Roots {
    let key = pair(1).x_only_public_key().0.serialize();
    let parameters = Parameters::new(NETWORK, NOW as i64, key, Numbers::regtest());
    Roots {
        network: NETWORK,
        paid: Some(PaidRoot::issue(&parameters, NETWORK).unwrap().0),
        free: free_root_id(NETWORK),
        log: None,
    }
}

/// Without a pause between two texts of one signer.
pub fn limits() -> Limits {
    Limits { text_seconds: 0, ..Limits::default() }
}

pub fn rules() -> Rules {
    Rules { roots: roots(), limits: limits(), unknown_seconds: DAY }
}

pub fn store() -> Store {
    Store::with(rusqlite::Connection::open_in_memory().unwrap(), rules(), NOW).unwrap()
}

/// Uploads with the checks that the publisher makes before it locks the store.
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
        let holder = Context::paid(proof.root, NETWORK, &proof.name, proved.output, proved.script.clone());
        let (texts, consignment) = (self.check(&holder, &proof.texts), proof.consignment.as_ref().unwrap());
        self.add_proof(&proof.name, proved, consignment, &hash_of(consignment), &texts, now)
    }
}

pub fn config() -> Config {
    Config {
        network: "regtest".into(),
        domain: Some("names.example".into()),
        url: "https://publisher.example".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        database: "unused".into(),
        paid_root: None,
        free_root: true,
        log_root: None,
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
    pub fn paid(name: &str, byte: u8) -> Self {
        let secp = Secp256k1::new();
        let output = pair(byte).tap_tweak(&secp, None).to_keypair().x_only_public_key().0;
        let script = ScriptBuf::new_p2tr_tweaked(output.dangerous_assume_tweaked());
        let root = roots().paid.unwrap().contract_id();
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

    /// The result of the checks at this block.
    pub fn proved(&self, expiry: u64, tip: (u64, BlockHash)) -> Proved {
        let Signer::Output(output) = self.signer else { panic!("a free name") };
        Proved { owner: outpoint(100), output, script: self.script.clone(), expiry, tip }
    }
}

pub fn digest(text: &str) -> [u8; 32] {
    Signed::parse(text).unwrap().statement().digest()
}

pub fn outpoint(byte: u8) -> OutPoint {
    OutPoint { txid: Txid::hash(&[byte]), vout: byte.into() }
}

pub fn addresses(name: &str) -> NameAddresses {
    let root = roots().paid.unwrap();
    NameAddresses::new(root.key(), &root.contract_id(), name).unwrap()
}

/// A transaction that spends the output and pays the script.
pub fn spend(input: OutPoint, script: ScriptBuf) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: input, ..Default::default() }],
        output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey: script }],
    }
}

#[derive(Default)]
pub struct Made {
    pub blocks: Vec<Block>,
    /// The state that a check or a reading finds, for each name.
    pub fates: BTreeMap<String, Fate>,
    pub proofs: BTreeMap<String, Result<Proved, NotProved>>,
    pub fault: Option<SourceError>,
    /// The source fails from the next reading of a name on.
    pub fails: bool,
    /// An address server gives no blocks.
    pub no_blocks: bool,
    /// From this height on the source gives the blocks of another chain, as if the chain changed during a reading.
    pub later: Option<(u64, MadeChain)>,
    /// The histories of the scripts that no payment shows, as a server without blocks gives them.
    pub histories: BTreeMap<ScriptBuf, u64>,
    /// So many more blocks arrive, each while the server gives the histories.
    pub arrives: usize,
    /// The server refuses the history of this script.
    pub refuses: Option<ScriptBuf>,
    /// Runs during the next reading, after it has read the state.
    pub during: Option<Box<dyn FnOnce() + Send>>,
    /// The names in the order in which they were read.
    pub reads: Vec<String>,
    /// So many checks wait until the test drops the other ends.
    pub waits: Vec<Receiver<()>>,
}

/// A chain that a test makes.
#[derive(Clone, Default)]
pub struct MadeChain(Arc<Mutex<Made>>);

impl MadeChain {
    pub fn new() -> Self {
        let chain = MadeChain::default();
        chain.add(vec![]);
        chain
    }

    pub fn made(&self) -> MutexGuard<'_, Made> {
        self.0.lock().unwrap()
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

    pub fn set(&self, name: &str, fate: Fate) {
        self.made().fates.insert(name.into(), fate);
    }

    /// The result of the next checks of a proof for this name.
    pub fn prove(&self, name: &str, result: Result<Proved, NotProved>) {
        self.made().proofs.insert(name.into(), result);
    }

    /// The names that were read since the last question.
    pub fn reads(&self) -> Vec<String> {
        std::mem::take(&mut self.made().reads)
    }
}

impl Chain for MadeChain {
    fn tip(&self, _: u64) -> Result<Tip, SourceError> {
        let (height, hash) = self.last();
        self.made().fault.clone().map_or(Ok(Tip { hash, height, time: NOW }), Err)
    }

    fn block_hash(&self, height: u64) -> Result<BlockHash, SourceError> {
        let made = self.made();
        if let Some((_, other)) = made.later.as_ref().filter(|(from, _)| height >= *from) {
            return other.block_hash(height);
        }
        let block = height.checked_sub(FIRST).and_then(|place| made.blocks.get(place as usize));
        block.map(|block| block.block_hash()).ok_or(SourceError::Cut)
    }

    fn gives_blocks(&self) -> bool {
        !self.made().no_blocks
    }

    fn block(&self, hash: &BlockHash) -> Result<Block, SourceError> {
        let made = self.made();
        let block = made.blocks.iter().find(|block| block.block_hash() == *hash).cloned();
        block.map_or_else(|| made.later.as_ref().ok_or(SourceError::Cut)?.1.block(hash), Ok)
    }

    fn marks(&self, tip: &Tip, names: &[Scripts]) -> Result<Vec<Option<[u8; 32]>>, SourceError> {
        let arrives = self.made().arrives;
        if arrives > 0 {
            self.made().arrives = arrives - 1;
            self.add(vec![]);
        }
        if (tip.height, tip.hash) != self.last() {
            return Err(SourceError::NewBlocks);
        }
        let made = self.made();
        let mark = |scripts: &Scripts| {
            let refused = scripts.iter().any(|script| Some(script) == made.refuses.as_ref());
            let paid = |(place, block): (usize, &Block)| {
                let mut outputs = block.txdata.iter().flat_map(|tx| &tx.output);
                outputs.any(|output| scripts.contains(&output.script_pubkey)).then(|| (place, block.block_hash()))
            };
            let payments: Vec<_> = made.blocks.iter().enumerate().filter_map(paid).collect();
            let others: Vec<_> = scripts.iter().map(|script| made.histories.get(script)).collect();
            (!refused).then(|| hash_of(format!("{payments:?} {others:?}").as_bytes()))
        };
        Ok(names.iter().map(mark).collect())
    }

    fn read(
        &self,
        _: &PaidRoot,
        known: &Known,
        consignment: &dyn Fn() -> Option<Vec<u8>>,
        _: u64,
    ) -> (Fate, Option<BlockHash>) {
        assert!(consignment().is_some());
        let (tip, hash) = self.last();
        let fate = self.fate(known, tip);
        let during = self.made().during.take();
        if let Some(during) = during {
            during();
        }
        (fate, Some(hash))
    }

    fn verify(&self, _: &PaidRoot, proof: &Proof, _: u64) -> Result<Proved, NotProved> {
        let wait = self.made().waits.pop();
        if let Some(wait) = wait {
            wait.recv().ok();
        }
        let mut made = self.made();
        made.reads.push(proof.name.clone());
        made.proofs
            .get(&proof.name)
            .cloned()
            .unwrap_or(Err(NotProved::Unknown { check: 3, why: "no such name".into() }))
    }
}

impl MadeChain {
    fn fate(&self, known: &Known, tip: u64) -> Fate {
        let mut made = self.made();
        made.reads.push(known.label.clone());
        if made.fails {
            made.fault = Some(SourceError::TimeOut);
            return Fate::Unknown(SourceError::TimeOut.to_string());
        }
        match made.fates.get(&known.label).cloned().unwrap_or(Fate::Held { expiry: FIRST + 100, tip }) {
            Fate::Held { expiry, .. } => Fate::Held { expiry, tip },
            Fate::Gone { why, .. } => Fate::Gone { why, tip },
            Fate::Waits { why, .. } => Fate::Waits { why, tip },
            unknown => unknown,
        }
    }
}

#[derive(Default)]
pub struct Shown {
    pub records: BTreeMap<String, (String, u32)>,
    pub fault: Option<DnsError>,
    /// The server refuses every message with a new record of this name.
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
        };
        // like a server that takes no new record, but every removal
        let sets = |change: &&Change| matches!(change, Change::Set { .. });
        if changes.iter().filter(sets).any(|change| Some(name(change)) == shown.refuses) {
            return Err(DnsError::Refused(crate::dns::Refusal::Failure));
        }
        for change in changes {
            match change {
                Change::Set { uri, ttl, .. } => shown.records.insert(name(change), (uri.to_string(), *ttl)),
                Change::Remove { .. } => shown.records.remove(&name(change)),
            };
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
        Bench { chain: MadeChain::new(), zone: MadeZone::default(), shared: Shared::new(store) }
    }

    /// The same chain and zone after a new start of the publisher.
    pub fn restart(self, store: Store) -> Self {
        Bench { shared: Shared::new(store), ..self }
    }

    /// The names in the zone.
    pub fn shown(&self) -> Vec<String> {
        self.zone.shown().records.keys().cloned().collect()
    }

    /// The names in the directory of the paid or of the free root.
    pub fn directory(&self, free: bool, now: u64) -> Vec<String> {
        let entries = self.shared.lock().directory(free, "", 10, now).unwrap();
        entries.into_iter().map(|entry| entry.name).collect()
    }

    /// Adds the blocks as the task of the publisher does.
    pub fn blocks(&self, now: u64) -> ChainState {
        let state = follow(&self.chain, &self.shared, now).map_or(ChainState::Unknown, |_| ChainState::Known);
        self.shared.lock().set_chain(state, now).ok();
        state
    }

    /// Adds the blocks and reads the names. The next question for the tip shows a source that failed at a name.
    pub fn follow(&self, now: u64) -> ChainState {
        let state = self.blocks(now);
        let read = read_names(&self.chain, &roots().paid.unwrap(), &self.shared, || now);
        if read.is_err() { self.blocks(now) } else { state }
    }

    /// Brings the plan into the zone.
    pub fn update(&self, now: u64) {
        while !update(Some(&self.zone), &self.shared, now).unwrap() {}
    }

    pub fn step(&self, now: u64) {
        self.follow(now);
        self.update(now);
    }

    /// A paid name with a proof that is good at the tip, and these texts.
    pub fn add(&self, holder: &Holder, texts: &[&String]) {
        let proof = holder.proof(texts);
        let proved = holder.proved(FIRST + 100, self.chain.last());
        self.shared.lock().put_proof(&proof, &proved, NOW).unwrap();
    }
}

/// A running publisher with a made-up chain and zone.
pub struct Running {
    pub address: SocketAddr,
    pub publisher: Arc<Publisher>,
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
        let roots = Roots { log: config.log_id().unwrap(), ..roots() };
        let rules = Publisher::rules(&config, &roots);
        let store = Store::with(rusqlite::Connection::open_in_memory().unwrap(), rules, clock.now()).unwrap();
        let log = Publisher::open_log(&config, &roots, &store, RULE_SET, clock.clone()).unwrap();
        let (chain, zone) = (MadeChain::new(), MadeZone::default());
        let server = config.dns.as_ref().map(|_| Box::new(zone.clone()) as Box<dyn Server>);
        let other = config.other().unwrap().map(Other::new);
        let remotes = Remotes { chain: Some(Box::new(chain.clone())), server, other, log };
        let now = clock.now();
        let publisher = Publisher::with(config, roots, store, remotes, clock);
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let address = listener.local_addr().unwrap();
        let tasks = publisher.start().unwrap();
        runtime.spawn(serve(publisher.clone(), listener));
        let running = Running { address, publisher, chain, zone, now, tasks, _runtime: runtime };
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
        read(self.ask("POST", "/v1/proofs").send_string(&proof.to_json().unwrap()))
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

/// A server that answers every request with a status and a text, whatever a publisher would say.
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
