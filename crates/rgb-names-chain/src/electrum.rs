//! An Electrum server as the source. The program checks headers, IDs and Merkle branches. The server can hide a
//! transaction, and outside of regtest it can also invent one.
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write as _};
use std::net::{TcpStream, ToSocketAddrs};
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use amplify::confinement::Confined;
use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize, serialize_hex};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxMerkleNode, TxOut, Txid};
use rgbcore::validation::SpvProof;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::answer::{Answer, Limited, Question, from_hex, io_error, json_error, known, read_line};
use crate::checkpoint::Checkpoint;
use crate::headers::Headers;
use crate::proof::{ProofError, check_branch, check_id, check_size};
use crate::source::{
    Limits, OutputState, Source, SourceError, Tip, Unspent, check_age, counted, fee_rate, read_start, spendable,
};

const PROTOCOL: &str = "1.4";
const HEADER_SIZE: usize = 80;
/// The most headers that servers send in one answer.
const HEADERS_PART: u64 = 2016;
/// How often a program asks again while a new block or a transaction in the mempool changes the answers.
const READS: usize = 5;
const NEXT_BLOCK: u32 = 1;

/// A server that speaks the Electrum protocol over TCP.
pub struct Electrum {
    address: String,
    trusted: bool,
    network: Network,
    state: Mutex<State>,
}

struct State {
    address: String,
    limits: Limits,
    /// The end of the read that asks now.
    end: Instant,
    line: Option<Line>,
    headers: Headers,
    /// The number of levels of the Merkle tree of each block that the program looked at.
    levels: HashMap<BlockHash, usize>,
    kept: Kept,
}

/// Transactions with a checked ID. The ID fixes what the program uses of them, so it does not ask again.
#[derive(Default)]
struct Kept {
    transactions: HashMap<Txid, Transaction>,
    size: usize,
}

impl Kept {
    /// Forgets the earlier transactions at the limit.
    fn add(&mut self, txid: Txid, tx: &Transaction, limit: usize) {
        if self.size.saturating_add(tx.total_size()) > limit {
            *self = Self::default();
        }
        self.size = self.size.saturating_add(tx.total_size());
        self.transactions.insert(txid, tx.clone());
    }
}

/// One connection.
struct Line {
    stream: TcpStream,
    rest: Vec<u8>,
    last_id: u64,
}

#[derive(Deserialize)]
struct Announced {
    height: u64,
    hex: String,
}

#[derive(Deserialize)]
struct HeadersPart {
    hex: String,
}

#[derive(Debug, Deserialize)]
struct Entry {
    tx_hash: Txid,
    height: i64,
}

#[derive(Deserialize)]
struct Listed {
    tx_hash: Txid,
    tx_pos: u32,
    height: i64,
}

#[derive(Deserialize)]
struct Verbose {
    hex: String,
    blockhash: Option<BlockHash>,
    confirmations: Option<u64>,
}

#[derive(Deserialize)]
struct Branch {
    merkle: Vec<TxMerkleNode>,
    pos: u32,
}

#[derive(Deserialize)]
struct FirstTransaction {
    tx_hash: Txid,
    merkle: Vec<TxMerkleNode>,
}

impl Electrum {
    /// `address` is `host:port`. Refuses a server that cannot prove the height of a transaction by its ID.
    pub fn connect(address: &str, trusted: bool, network: Network, limits: Limits) -> Result<Self, SourceError> {
        Self::connect_from(Checkpoint::of(network), address, trusted, network, limits)
    }

    /// As [`Electrum::connect`], with the header chain from a checkpoint on, or from the first block on without one.
    pub fn connect_from(
        checkpoint: Option<Checkpoint>,
        address: &str,
        trusted: bool,
        network: Network,
        limits: Limits,
    ) -> Result<Self, SourceError> {
        let mut headers = Headers::new(network).ok_or(SourceError::NoHeaderRules)?;
        if let Some(checkpoint) = checkpoint {
            headers = headers.start_at(&checkpoint)?;
        }
        // a header does not show the signature of a signet block, and from the first block on of mainnet a false chain
        // costs little work
        if network != Network::Regtest && !trusted {
            return Err(SourceError::NeedsTrust);
        }
        let address = address.strip_prefix("tcp://").unwrap_or(address).to_owned();
        let mut state = State {
            address: address.clone(),
            end: read_start() + limits.read,
            limits,
            line: None,
            headers,
            levels: HashMap::new(),
            kept: Kept::default(),
        };
        state.check_verbose_form()?;
        Ok(Electrum { address, trusted, network, state: Mutex::new(state) })
    }

    /// The height of a server, and the hash of its block at `height` if it has one there. It checks no rule of the
    /// network, so it only shows that a server is behind another source.
    pub fn block_of(address: &str, height: u64, limits: &Limits) -> Result<(u64, Option<BlockHash>), SourceError> {
        let mut line = Line::open(address.strip_prefix("tcp://").unwrap_or(address), limits)?;
        let Announced { height: tip, .. } = line.ask("blockchain.headers.subscribe", &json!([]), limits)?.result()?;
        if tip < height {
            return Ok((tip, None));
        }
        let header: String = line.ask("blockchain.block.header", &json!([height]), limits)?.result()?;
        Ok((tip, Some(from_hex::<Header>(&header)?.block_hash())))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.end = read_start() + state.limits.read;
        state
    }
}

impl Line {
    fn open(address: &str, limits: &Limits) -> Result<Self, SourceError> {
        let mut last = io::Error::from(ErrorKind::NotFound);
        for address in address.to_socket_addrs().map_err(|e| io_error(&e))? {
            match TcpStream::connect_timeout(&address, limits.call) {
                Ok(stream) => {
                    stream.set_nodelay(true).map_err(|e| io_error(&e))?;
                    let mut line = Line { stream, rest: vec![], last_id: 0 };
                    let version = json!(["", [PROTOCOL, PROTOCOL]]);
                    line.ask::<(String, String)>("server.version", &version, limits)?.result()?;
                    return Ok(line);
                }
                Err(e) => last = e,
            }
        }
        Err(io_error(&last))
    }

    /// Sends one request and reads until its answer. The size limit also holds for the notifications before it.
    fn ask<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: &Value,
        limits: &Limits,
    ) -> Result<Answer<T>, SourceError> {
        self.last_id += 1;
        let question = Question { jsonrpc: "2.0", id: self.last_id, method, params };
        let mut text = serde_json::to_vec(&question).map_err(|e| json_error(&e))?;
        text.push(b'\n');
        let end = Instant::now() + limits.call;
        self.stream.set_write_timeout(Some(limits.call)).map_err(|e| io_error(&e))?;
        self.stream.write_all(&text).map_err(|e| io_error(&e))?;
        let mut answer = Limited { inner: Timed { stream: &self.stream, end }, left: limits.answer };
        loop {
            let line = read_line(&mut answer, &mut self.rest).map_err(|e| io_error(&e))?;
            let found: Answer<T> = serde_json::from_slice(&line).map_err(|e| json_error(&e))?;
            // a server gives no ID in the error for a request that it cannot read
            if found.id == Some(self.last_id) || (found.id.is_none() && found.error.is_some()) {
                return Ok(found);
            }
        }
    }
}

/// Reads until a fixed time, however slowly the bytes arrive.
struct Timed<'a> {
    stream: &'a TcpStream,
    end: Instant,
}

impl Read for Timed<'_> {
    fn read(&mut self, part: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left < Duration::from_millis(1) {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(part)
    }
}

/// The hash that names a script in the protocol, with its bytes reversed.
pub fn script_hash(script: &ScriptBuf) -> String {
    let mut bytes = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    bytes.reverse();
    sha256::Hash::from_byte_array(bytes).to_string()
}

/// The status of a history by the protocol. None for an empty history.
fn status(history: &[Entry]) -> Option<sha256::Hash> {
    let mut text = String::new();
    for entry in history {
        write!(text, "{}:{}:", entry.tx_hash, entry.height).ok()?;
    }
    (!history.is_empty()).then(|| sha256::Hash::hash(text.as_bytes()))
}

/// The height of a confirmed transaction. The server gives 0 or less for one in the mempool.
fn height_of(listed: i64) -> Option<u64> {
    u64::try_from(listed).ok().filter(|height| *height > 0)
}

/// The heights of the confirmed transactions of a history.
fn confirmed(history: &[Entry]) -> BTreeMap<Txid, u64> {
    history.iter().filter_map(|e| Some((e.tx_hash, height_of(e.height)?))).collect()
}

fn spends(tx: &Transaction, outpoint: &OutPoint) -> bool {
    tx.input.iter().any(|input| input.previous_output == *outpoint)
}

impl State {
    fn call<T: DeserializeOwned>(&mut self, method: &str, params: Value) -> Result<T, SourceError> {
        loop {
            let left = self.end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(SourceError::TimeOut);
            }
            let limits = Limits { call: self.limits.call.min(left), ..self.limits };
            let (mut line, is_new) = match self.line.take() {
                Some(line) => (line, false),
                None => (Line::open(&self.address, &limits)?, true),
            };
            match line.ask(method, &params, &limits) {
                Ok(answer) => {
                    self.line = Some(line);
                    return answer.result();
                }
                // the server closed the connection since the last call
                Err(SourceError::Cut | SourceError::Connection(_)) if !is_new => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Asks for the verbose form of the first transaction above the genesis block.
    fn check_verbose_form(&mut self) -> Result<(), SourceError> {
        let first: Txid = self.call("blockchain.transaction.id_from_pos", json!([1, 0]))?;
        match self.verbose(&first) {
            Ok(Some(Verbose { blockhash: Some(_), confirmations: Some(_), .. })) => Ok(()),
            Ok(_) | Err(SourceError::Refused { .. } | SourceError::Form(_)) => Err(SourceError::NoVerboseForm),
            Err(e) => Err(e),
        }
    }

    fn verbose(&mut self, txid: &Txid) -> Result<Option<Verbose>, SourceError> {
        known(self.call("blockchain.transaction.get", json!([txid, true])))
    }

    fn transaction(&mut self, txid: &Txid) -> Result<Option<Transaction>, SourceError> {
        if let Some(tx) = self.kept.transactions.get(txid) {
            return Ok(Some(tx.clone()));
        }
        let Some(text) = known(self.call::<String>("blockchain.transaction.get", json!([txid])))? else {
            return Ok(None);
        };
        let tx = checked(&text, txid)?;
        self.kept.add(*txid, &tx, self.limits.kept);
        Ok(Some(tx))
    }

    /// A transaction that a history names.
    fn listed(&mut self, txid: &Txid) -> Result<Transaction, SourceError> {
        self.transaction(txid)?.ok_or(SourceError::NoTransaction(*txid))
    }

    /// Reads the headers from the last block that the known chain and the server share up to `height`.
    fn follow(&mut self, height: u64) -> Result<(), SourceError> {
        let base = self.headers.base();
        match height.checked_sub(base) {
            None => return Err(SourceError::BelowCheckpoint { blocks: height, checkpoint: base }),
            Some(count) if count > self.limits.headers => return Err(SourceError::TooLong),
            Some(_) => {}
        }
        let (mut from, mut back) = (self.headers.height().min(height), 1);
        let mut part = self.headers_part(from, height)?;
        while part.first().map(Header::block_hash) != self.headers.hash_at(from) {
            if from == base {
                return Err(SourceError::Network);
            }
            from = from.saturating_sub(back).max(base);
            back = back.saturating_mul(2);
            part = self.headers_part(from, height)?;
        }
        let mut next = from;
        let mut later = vec![];
        loop {
            next += part.len() as u64;
            later.append(&mut part);
            if next > height {
                break;
            }
            part = self.headers_part(next, height)?;
        }
        let mut branch = self.headers.branch(from);
        for header in later.into_iter().skip(1) {
            branch.push(header)?;
        }
        Ok(branch.adopt()?)
    }

    /// At least one and at most the headers up to `last`.
    fn headers_part(&mut self, from: u64, last: u64) -> Result<Vec<Header>, SourceError> {
        let count = (last.saturating_sub(from) + 1).min(HEADERS_PART);
        let part: HeadersPart = self.call("blockchain.block.headers", json!([from, count]))?;
        let bytes = Vec::from_hex(&part.hex).map_err(|e| SourceError::Form(e.to_string()))?;
        let headers = bytes.chunks(HEADER_SIZE).map(deserialize).collect::<Result<Vec<Header>, _>>();
        let headers = headers.map_err(|e| SourceError::Form(e.to_string()))?;
        match headers.len() as u64 {
            0 => Err(SourceError::Cut),
            found if found > count => Err(SourceError::Form("more headers than the program asked for".into())),
            _ => Ok(headers),
        }
    }

    /// The history of a script, if it has the status that the server gives for the script.
    fn history(&mut self, script: &ScriptBuf) -> Result<Vec<Entry>, SourceError> {
        let hash = script_hash(script);
        for _ in 0..READS {
            let named: Option<sha256::Hash> = self.call("blockchain.scripthash.subscribe", json!([hash]))?;
            let history: Vec<Entry> = self.call("blockchain.scripthash.get_history", json!([hash]))?;
            if named == status(&history) {
                return Ok(history);
            }
        }
        Err(SourceError::HistoryCut)
    }

    /// Proves that the block at the height holds the transaction.
    fn prove(&mut self, tx: &Transaction, height: u64) -> Result<SpvProof, SourceError> {
        check_size(tx)?;
        let txid = tx.compute_txid();
        if height < self.headers.base() {
            return Err(ProofError::Height.into());
        }
        let header = *self.headers.at(height).ok_or(SourceError::OtherTip)?;
        let Branch { merkle, pos } = self.call("blockchain.transaction.get_merkle", json!([txid, height]))?;
        check_branch(&txid, pos, &merkle, &header.merkle_root)?;
        // an inner node that a server sells as a transaction has a shorter branch, and its child a longer one
        if merkle.len() != self.levels(height, &header)? {
            return Err(ProofError::Length.into());
        }
        let block_height = u32::try_from(height).ok().and_then(NonZeroU32::new).ok_or(ProofError::Height)?;
        Ok(SpvProof { block_height, pos, merkle: Confined::try_from(merkle).map_err(|_| ProofError::Position)? })
    }

    /// The length of the branch of the coinbase transaction. No inner node has the form of such a transaction.
    fn levels(&mut self, height: u64, header: &Header) -> Result<usize, SourceError> {
        let hash = header.block_hash();
        if let Some(levels) = self.levels.get(&hash) {
            return Ok(*levels);
        }
        let first: FirstTransaction = self.call("blockchain.transaction.id_from_pos", json!([height, 0, true]))?;
        if !self.listed(&first.tx_hash)?.is_coinbase() {
            return Err(ProofError::Coinbase.into());
        }
        check_branch(&first.tx_hash, 0, &first.merkle, &header.merkle_root)?;
        self.levels.insert(hash, first.merkle.len());
        Ok(first.merkle.len())
    }

    fn listed_unspent(&mut self, script: &ScriptBuf) -> Result<Vec<Listed>, SourceError> {
        self.call("blockchain.scripthash.listunspent", json!([script_hash(script)]))
    }

    /// The state of one output. [`PROTOCOL`] can ask only for a script, so each payment to the script makes the answer
    /// longer, and a server can refuse the long history that shows a spent output.
    fn output(&mut self, outpoint: &OutPoint) -> Result<OutputState, SourceError> {
        let Some(tx) = self.transaction(&outpoint.txid)? else {
            return Ok(OutputState::NotConfirmed);
        };
        let Some(output) = spendable(&tx, outpoint.vout) else {
            return Ok(OutputState::NoOutput);
        };
        self.output_of(&tx, outpoint, output).map_err(|e| match e {
            e if is_too_long(&e) => SourceError::LongHistory { output: *outpoint, why: Box::new(e) },
            e => e,
        })
    }

    fn output_of(&mut self, tx: &Transaction, outpoint: &OutPoint, output: &TxOut) -> Result<OutputState, SourceError> {
        let script = &output.script_pubkey;
        let unspent = |state: &mut Self, height: u64| {
            state.prove(tx, height)?;
            Ok(OutputState::Unspent(Unspent { outpoint: *outpoint, output: output.clone(), height }))
        };
        // the list is enough for an unspent output, so a server that refuses the history does not matter
        let listed = self.listed_unspent(script)?;
        let listed = listed.iter().find(|o| (o.tx_hash, o.tx_pos) == (outpoint.txid, outpoint.vout));
        if let Some(height) = listed.and_then(|o| height_of(o.height)) {
            return unspent(self, height);
        }
        let history = self.history(script)?;
        let own_height = confirmed(&history).get(&outpoint.txid).copied();
        for entry in history.iter().filter(|e| e.tx_hash != outpoint.txid) {
            match (height_of(entry.height), own_height) {
                (Some(height), _) => {
                    let by = self.listed(&entry.tx_hash)?;
                    if spends(&by, outpoint) {
                        self.prove(&by, height)?;
                        return Ok(OutputState::Spent(Some(entry.tx_hash)));
                    }
                }
                // the list leaves out an output that a transaction in the mempool spends
                (None, Some(height)) => {
                    if self.transaction(&entry.tx_hash)?.is_some_and(|by| spends(&by, outpoint)) {
                        return unspent(self, height);
                    }
                }
                (None, None) => {}
            }
        }
        if own_height.is_some() { Err(SourceError::NoSpender(*outpoint)) } else { Ok(OutputState::NotConfirmed) }
    }

    /// The header chain still ends at the tip of the read. Another read can have moved it.
    fn check_tip(&self, tip: &Tip) -> Result<(), SourceError> {
        let is_same = self.headers.height() == tip.height && self.headers.hash_at(tip.height) == Some(tip.hash);
        if is_same { Ok(()) } else { Err(SourceError::OtherTip) }
    }

    /// True if nothing spends the output. It loads the transaction of the output, and of the other transactions with
    /// the script only those without a block, so a long history costs no more questions than a short one.
    fn is_unspent(&mut self, outpoint: &OutPoint, waiting: bool, tip: &Tip) -> Result<bool, SourceError> {
        self.check_tip(tip)?;
        let Some(tx) = self.transaction(&outpoint.txid)? else {
            return Ok(false);
        };
        let Some(output) = spendable(&tx, outpoint.vout) else {
            return Ok(false);
        };
        for _ in 0..READS {
            // the list leaves out an output that a transaction in the mempool spends
            let listed = self.listed_unspent(&output.script_pubkey)?;
            if let Some(found) = listed.iter().find(|o| (o.tx_hash, o.tx_pos) == (outpoint.txid, outpoint.vout)) {
                return Ok(waiting || is_in_chain(found.height, tip)?);
            }
            let hash = script_hash(&output.script_pubkey);
            let history: Vec<Entry> = self.call("blockchain.scripthash.get_history", json!([hash]))?;
            let Some(own) = history.iter().find(|e| e.tx_hash == outpoint.txid) else {
                if self.is_gone(&outpoint.txid)? {
                    return Ok(false);
                }
                continue;
            };
            let is_confirmed = is_in_chain(own.height, tip)?;
            // an output of the chain that the list leaves out is spent, and one of the mempool is not in the chain
            if waiting == is_confirmed {
                return Ok(false);
            }
            for entry in history.iter().filter(|e| height_of(e.height).is_none()) {
                if spends(&self.listed(&entry.tx_hash)?, outpoint) {
                    return Ok(is_confirmed);
                }
            }
            // no waiting transaction spends the output, so one of the chain does
            if is_confirmed {
                return Ok(false);
            }
        }
        Err(SourceError::NotListed(outpoint.txid))
    }

    /// True if the transaction is neither in the chain nor in the mempool. The short form of a transaction can come from
    /// a block that left the chain, and the verbose form shows this.
    fn is_gone(&mut self, txid: &Txid) -> Result<bool, SourceError> {
        Ok(match self.verbose(txid)? {
            None => true,
            Some(found) => found.blockhash.is_some() && found.confirmations.unwrap_or_default() == 0,
        })
    }

    /// The script of an output, if the server knows its transaction.
    fn script_of(&mut self, outpoint: &OutPoint) -> Result<Option<ScriptBuf>, SourceError> {
        let outputs = self.transaction(&outpoint.txid)?.map(|tx| tx.output).unwrap_or_default();
        let vout = usize::try_from(outpoint.vout).unwrap_or(usize::MAX);
        Ok(outputs.into_iter().nth(vout).map(|output| output.script_pubkey))
    }
}

/// True for the height of a confirmed transaction. The server can already know a block above the tip of the read.
fn is_in_chain(listed: i64, tip: &Tip) -> Result<bool, SourceError> {
    match height_of(listed) {
        Some(height) if height > tip.height => Err(SourceError::OtherTip),
        height => Ok(height.is_some()),
    }
}

/// True for an answer that a server can give because the history of a script is too long for it.
fn is_too_long(e: &SourceError) -> bool {
    matches!(e, SourceError::Refused { .. } | SourceError::TooLong | SourceError::TimeOut)
}

fn checked(text: &str, txid: &Txid) -> Result<Transaction, SourceError> {
    let tx = from_hex(text)?;
    check_id(&tx, txid)?;
    Ok(tx)
}

impl Source for Electrum {
    fn network(&self) -> Network {
        self.network
    }

    fn server(&self) -> Option<&str> {
        Some(&self.address)
    }

    fn is_trusted(&self) -> bool {
        self.trusted
    }

    fn tip(&self, now: u64) -> Result<Tip, SourceError> {
        self.newest(now).and_then(counted)
    }

    fn newest(&self, now: u64) -> Result<(Tip, Option<SourceError>), SourceError> {
        let mut state = self.state();
        for _ in 0..READS {
            let Announced { height, hex } = state.call("blockchain.headers.subscribe", json!([]))?;
            let hash = from_hex::<Header>(&hex)?.block_hash();
            if state.headers.height() != height || state.headers.hash_at(height) != Some(hash) {
                state.follow(height)?;
            }
            let known = state.headers.tip();
            if known.block_hash() != hash {
                continue;
            }
            let tip = Tip { hash, height, time: known.time.into() };
            let fault = if self.network == Network::Regtest { None } else { check_age(&tip, now).err() };
            return Ok((tip, fault));
        }
        Err(SourceError::OtherTip)
    }

    fn header(&self, height: u64, tip: &Tip) -> Result<Option<Header>, SourceError> {
        let state = self.state();
        state.check_tip(tip)?;
        Ok(state.headers.at(height).copied())
    }

    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, SourceError> {
        self.state().transaction(txid)
    }

    fn block_proof(&self, txid: &Txid, tip: &Tip) -> Result<Option<SpvProof>, SourceError> {
        let mut state = self.state();
        let Some(Verbose { hex, blockhash: Some(hash), confirmations: Some(count @ 1..) }) = state.verbose(txid)?
        else {
            return Ok(None);
        };
        let tx = checked(&hex, txid)?;
        // the node behind the server can already count blocks that the server does not know
        let from = tip.height_of(count)?;
        let height = (from..=tip.height).take(READS).find(|height| state.headers.hash_at(*height) == Some(hash));
        let height = height.ok_or(ProofError::Height)?;
        Ok(Some(state.prove(&tx, height)?))
    }

    fn output(&self, outpoint: &OutPoint, _tip: &Tip) -> Result<OutputState, SourceError> {
        self.state().output(outpoint)
    }

    fn spender(&self, outpoint: &OutPoint) -> Result<Option<Txid>, SourceError> {
        let mut state = self.state();
        let Some(script) = state.script_of(outpoint)? else {
            return Ok(None);
        };
        for entry in state.history(&script)?.iter().filter(|e| e.height <= 0) {
            let spent = state.transaction(&entry.tx_hash)?.map(|tx| tx.input).unwrap_or_default();
            if spent.iter().any(|input| input.previous_output == *outpoint) {
                return Ok(Some(entry.tx_hash));
            }
        }
        Ok(None)
    }

    fn is_unspent(&self, outpoint: &OutPoint, waiting: bool, tip: &Tip) -> Result<bool, SourceError> {
        if !self.trusted {
            return Err(SourceError::NoTrust(self.address.clone()));
        }
        self.state().is_unspent(outpoint, waiting, tip)
    }

    fn keep(&self, tx: &Transaction) {
        let mut state = self.state();
        let limit = state.limits.kept;
        state.kept.add(tx.compute_txid(), tx, limit);
    }

    fn fee_rate(&self) -> Result<Option<FeeRate>, SourceError> {
        // the server gives -1 without an estimate
        let estimate: f64 = self.state().call("blockchain.estimatefee", json!([NEXT_BLOCK]))?;
        (estimate > 0.0).then(|| fee_rate(estimate)).transpose()
    }

    fn broadcast(&self, tx: &Transaction) -> Result<(), SourceError> {
        let txid: Txid = self.state().call("blockchain.transaction.broadcast", json!([serialize_hex(tx)]))?;
        Ok(check_id(tx, &txid)?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::{Amount, Block, TxIn};
    use rgb_names_testkit::server::{self, Answer, unknown_transaction};

    use super::*;
    use crate::headers::HeaderError;
    use crate::node::Core;
    use crate::proof::{BlockProof, block_proof};
    use crate::source::{MAX_TIP_AGE, MAX_TIP_LEAD};

    /// The transaction that a new connection asks for.
    fn first() -> Txid {
        Txid::from_byte_array([0xff; 32])
    }

    fn mined(mut header: Header) -> Header {
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        header
    }

    /// The headers of a regtest chain with this number of blocks behind the first one.
    fn chain(blocks: usize) -> Vec<Header> {
        let mut headers = vec![genesis_block(Network::Regtest).header];
        for n in 0..blocks {
            let last = headers[n];
            headers.push(mined(Header { prev_blockhash: last.block_hash(), time: last.time + 1, ..last }));
        }
        headers
    }

    /// The answers about the headers, and what a connection asks first.
    fn headers_of(headers: &[Header], method: &str, params: &Value) -> Answer {
        let hex = |headers: &[Header]| headers.iter().map(serialize_hex).collect::<String>();
        let number = |n: usize| params[n].as_u64().expect("a number") as usize;
        Ok(match method {
            "blockchain.headers.subscribe" => {
                json!({ "height": headers.len() - 1, "hex": hex(&headers[headers.len() - 1..]) })
            }
            "blockchain.block.header" => json!(hex(&headers[number(0)..=number(0)])),
            "blockchain.block.headers" => {
                let found: Vec<_> = headers.iter().skip(number(0)).take(number(1)).copied().collect();
                json!({ "count": found.len(), "hex": hex(&found), "max": HEADERS_PART })
            }
            "blockchain.transaction.id_from_pos" => json!(first()),
            "blockchain.transaction.get" if params[0] == json!(first()) => {
                json!({ "hex": "", "blockhash": headers[0].block_hash(), "confirmations": 1 })
            }
            method => panic!("{method}"),
        })
    }

    fn regtest(address: &str, trusted: bool) -> Result<Electrum, SourceError> {
        Electrum::connect(address, trusted, Network::Regtest, Limits::default())
    }

    #[test]
    fn script_hashes_and_statuses() {
        // the example of the protocol documentation: the first address that a block paid
        let script = ScriptBuf::from_hex("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac").expect("a script");
        assert_eq!(script_hash(&script), "8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161");
        assert_eq!(status(&[]), None);
        let entry = |n: u8, height| Entry { tx_hash: Txid::from_byte_array([n; 32]), height };
        let text = format!("{}:7:{}:-1:", "01".repeat(32), "02".repeat(32));
        assert_eq!(status(&[entry(1, 7), entry(2, -1)]), Some(sha256::Hash::hash(text.as_bytes())));
        assert_eq!(confirmed(&[entry(1, 7), entry(2, -1), entry(3, 0)]), [(entry(1, 0).tx_hash, 7)].into());
    }

    #[test]
    fn a_server_without_trust_only_on_regtest() {
        // no server listens here
        let connect = |trusted, network| Electrum::connect("127.0.0.1:1", trusted, network, Limits::default()).err();
        for network in [Network::Bitcoin, Network::Signet] {
            assert_eq!(connect(false, network), Some(SourceError::NeedsTrust));
            assert!(matches!(connect(true, network), Some(SourceError::Connection(_))));
        }
        assert!(matches!(connect(false, Network::Regtest), Some(SourceError::Connection(_))));
    }

    #[test]
    fn the_block_of_a_server_needs_no_rule_of_the_network() {
        let header = genesis_block(Network::Testnet).header;
        let (tip, hash) = (2, header.block_hash());
        let address = server::electrum(move |method, _| {
            Ok(match method {
                "blockchain.headers.subscribe" => json!({ "height": tip, "hex": serialize_hex(&header) }),
                _ => json!(serialize_hex(&header)),
            })
        });
        let block_of = |height| Electrum::block_of(&address, height, &Limits::default());
        assert_eq!(block_of(tip), Ok((tip, Some(hash))));
        assert_eq!(block_of(tip + 1), Ok((tip, None)));
    }

    #[test]
    fn kept_transactions_have_a_limit() {
        let tx = |n: u32| Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::from_consensus(n),
            input: vec![],
            output: vec![],
        };
        let (mut kept, size) = (Kept::default(), tx(0).total_size());
        let mut held = vec![];
        for n in 0..5 {
            kept.add(tx(n).compute_txid(), &tx(n), 2 * size);
            assert_eq!(kept.transactions.get(&tx(n).compute_txid()), Some(&tx(n)));
            held.push((kept.transactions.len(), kept.size / size));
        }
        assert_eq!(held, [(1, 1), (2, 2), (1, 1), (2, 2), (1, 1)]);
    }

    #[test]
    fn a_header_chain_from_a_checkpoint() {
        let headers = Arc::new(chain(4_050));
        let calls = Arc::new(Mutex::new(vec![]));
        let connect = |headers: Arc<Vec<Header>>, checkpoint| {
            calls.lock().expect("no panic").clear();
            let calls = calls.clone();
            let address = server::electrum(move |method, params| {
                if method == "blockchain.block.headers" {
                    calls.lock().expect("no panic").push(params.clone());
                }
                headers_of(&headers, method, params)
            });
            Electrum::connect_from(checkpoint, &address, true, Network::Regtest, Limits::default())
        };
        let checkpoint = |height: u64| {
            let times = std::array::from_fn(|back| headers[height as usize - 1 - back].time);
            Checkpoint { height, header: headers[height as usize], times }
        };
        let tip = Tip { hash: headers[4_050].block_hash(), height: 4_050, time: headers[4_050].time.into() };
        for (start, base, asked) in [
            (None, 0, [json!([0, 2_016]), json!([2_016, 2_016]), json!([4_032, 19])].to_vec()),
            (Some(checkpoint(2_016)), 2_016, [json!([2_016, 2_016]), json!([4_032, 19])].to_vec()),
            (Some(checkpoint(4_032)), 4_032, [json!([4_032, 19])].to_vec()),
        ] {
            let server = connect(headers.clone(), start).expect("a server");
            assert_eq!(server.tip(0), Ok(tip));
            for (height, header) in (0..).zip(headers.iter()) {
                assert_eq!(server.header(height, &tip), Ok((height >= base).then_some(*header)));
            }
            // the read has another newest block than the header chain
            let other = Tip { hash: headers[4_049].block_hash(), height: 4_049, ..tip };
            assert_eq!(server.header(4_049, &other), Err(SourceError::OtherTip));
            assert_eq!(*calls.lock().expect("no panic"), asked);
        }
        assert_eq!(
            connect(headers.clone(), Some(checkpoint(2_017))).err(),
            Some(HeaderError::Checkpoint(2_017).into())
        );
        // a chain without the checkpoint, and one that ends before it
        let mut other = checkpoint(2_016);
        other.header = headers[2_015];
        let tip_of = |headers, checkpoint| connect(headers, Some(checkpoint)).expect("a server").tip(0);
        assert_eq!(tip_of(headers.clone(), other), Err(SourceError::Network));
        let short = Arc::new(headers[..2_000].to_vec());
        let below = SourceError::BelowCheckpoint { blocks: 1_999, checkpoint: 2_016 };
        assert_eq!(tip_of(short, checkpoint(2_016)), Err(below));
    }

    /// Transactions with one script at output 1: `coin` has the output of the question, `spend` spends it, and `other`
    /// has another one.
    struct Sent {
        coin: Transaction,
        spend: Transaction,
        other: Transaction,
    }

    impl Sent {
        fn new() -> Self {
            let tx = |previous_output| Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn { previous_output, ..Default::default() }],
                output: vec![
                    TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([1]) },
                    TxOut { value: Amount::from_sat(900), script_pubkey: ScriptBuf::from(vec![0x51]) },
                ],
            };
            let [first, second] = [1, 2].map(|n| OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 0 });
            let coin = tx(first);
            let spend = tx(OutPoint { txid: coin.compute_txid(), vout: 1 });
            Sent { coin, spend, other: tx(second) }
        }

        fn output(&self, vout: u32) -> OutPoint {
            OutPoint { txid: self.coin.compute_txid(), vout }
        }
    }

    /// What the server lists for the script: the unspent outputs and the history, with the height of each transaction.
    type Lists<'a> = (&'a [(&'a Transaction, i64)], &'a [(&'a Transaction, i64)]);

    /// Asks a server with a chain of two blocks for an output in the chain and also with the mempool. `lists` are its
    /// answers one after the other, and `verbose` is the verbose form of the transaction. Gives the answers and the
    /// number of transactions that each one loaded.
    fn ask(
        sent: &Sent,
        outpoint: OutPoint,
        lists: &[Lists],
        verbose: Answer,
    ) -> [(Result<bool, SourceError>, usize); 2] {
        let entries = |list: &[(&Transaction, i64)]| {
            let entry = |(tx, height): &(&Transaction, i64)| json!({ "tx_hash": tx.compute_txid(), "tx_pos": 1, "height": height, "value": 900 });
            Value::Array(list.iter().map(entry).collect())
        };
        let lists: Vec<_> = lists.iter().map(|(unspent, history)| (entries(unspent), entries(history))).collect();
        let known = [&sent.coin, &sent.spend, &sent.other].map(|tx| (json!(tx.compute_txid()), serialize_hex(tx)));
        [false, true].map(|waiting| {
            let (lists, known, verbose) = (lists.clone(), known.clone(), verbose.clone());
            let (headers, asked, loaded) = (chain(2), AtomicUsize::new(0), Arc::new(AtomicUsize::new(0)));
            let count = loaded.clone();
            let address = server::electrum(move |method, params| {
                let list = |n: usize| &lists[n.min(lists.len() - 1)];
                match method {
                    "blockchain.scripthash.listunspent" => Ok(list(asked.fetch_add(1, Ordering::SeqCst)).0.clone()),
                    "blockchain.scripthash.get_history" => Ok(list(asked.load(Ordering::SeqCst) - 1).1.clone()),
                    "blockchain.transaction.get" if params[0] != json!(first()) => {
                        if params[1] == json!(true) {
                            return verbose.clone();
                        }
                        count.fetch_add(1, Ordering::SeqCst);
                        let found = known.iter().find(|(txid, _)| *txid == params[0]);
                        found.map_or_else(unknown_transaction, |(_, hex)| Ok(json!(hex)))
                    }
                    _ => headers_of(&headers, method, params),
                }
            });
            let server = regtest(&address, true).expect("a server");
            let tip = server.tip(0).expect("a tip");
            let first = server.is_unspent(&outpoint, waiting, &tip);
            (first, loaded.load(Ordering::SeqCst))
        })
    }

    #[test]
    fn the_state_of_an_output() {
        let sent = Sent::new();
        let Sent { coin, spend, other } = &sent;
        let state = |lists: Lists| ask(&sent, sent.output(1), &[lists], unknown_transaction());
        let unspent = |chain, mempool, loaded: [usize; 2]| [(Ok(chain), loaded[0]), (Ok(mempool), loaded[1])];
        // in the chain, unspent and then spent in both ways
        assert_eq!(state((&[(coin, 1)], &[(coin, 1)])), unspent(true, true, [1, 1]));
        assert_eq!(state((&[(spend, 0)], &[(coin, 1), (spend, 0)])), unspent(true, false, [2, 1]));
        assert_eq!(state((&[(spend, 2)], &[(coin, 1), (spend, 2)])), unspent(false, false, [1, 1]));
        // another payment to the script waits
        let waits: Lists = (&[(spend, 2), (other, 0)], &[(coin, 1), (spend, 2), (other, 0)]);
        assert_eq!(state(waits), unspent(false, false, [2, 1]));
        // in the mempool, unspent and then spent
        assert_eq!(state((&[(coin, 0)], &[(coin, 0)])), unspent(false, true, [1, 1]));
        assert_eq!(state((&[(spend, -1)], &[(coin, 0), (spend, -1)])), unspent(false, false, [1, 2]));
        // outputs that do not exist, and the marker that nobody can spend
        let unknown = OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 0 };
        for outpoint in [unknown, OutPoint::null(), sent.output(0), sent.output(2), sent.output(u32::MAX)] {
            let found = ask(&sent, outpoint, &[(&[(coin, 1)], &[(coin, 1)])], unknown_transaction());
            assert_eq!(found, unspent(false, false, [1, 1]), "{outpoint}");
        }
    }

    #[test]
    fn a_long_history_loads_no_more_transactions() {
        let sent = Sent::new();
        let filler: Vec<_> =
            (0..500).map(|n| Transaction { lock_time: LockTime::from_consensus(n), ..sent.other.clone() }).collect();
        for count in [0, 10, 500] {
            let mut history: Vec<_> = filler.iter().take(count).map(|tx| (tx, 1)).collect();
            history.extend([(&sent.coin, 1), (&sent.spend, 0)]);
            let found = ask(&sent, sent.output(1), &[(&[(&sent.spend, 0)], &history)], unknown_transaction());
            assert_eq!(found, [(Ok(true), 2), (Ok(false), 1)], "{count} transactions");
        }
    }

    #[test]
    fn a_transaction_that_the_lists_leave_out() {
        let sent = Sent::new();
        let (coin, other) = (&sent.coin, &sent.other);
        let missing: Lists = (&[(other, 1)], &[(other, 1)]);
        let results =
            |lists: &[Lists], verbose: Value| ask(&sent, sent.output(1), lists, Ok(verbose)).map(|(result, _)| result);
        let waits = json!({ "hex": serialize_hex(coin) });
        let stands = |confirmations: u32| json!({ "hex": serialize_hex(coin), "blockhash": BlockHash::all_zeros(), "confirmations": confirmations });
        // the server knows it, so the lists are old
        let old = || Err(SourceError::NotListed(coin.compute_txid()));
        assert_eq!(results(&[missing], waits.clone()), [old(), old()]);
        assert_eq!(results(&[missing], stands(1)), [old(), old()]);
        // its block left the chain, and it does not wait
        assert_eq!(results(&[missing], stands(0)), [Ok(false), Ok(false)]);
        let found = ask(&sent, sent.output(1), &[missing], unknown_transaction());
        assert_eq!(found.map(|(result, _)| result), [Ok(false), Ok(false)]);
        // the next lists have it
        let later: Lists = (&[(coin, 0)], &[(coin, 0)]);
        assert_eq!(results(&[missing, later], waits.clone()), [Ok(false), Ok(true)]);
        // it came between the two lists, and nothing spends it
        assert_eq!(results(&[(&[], &[(coin, 0)])], waits.clone()), [Ok(false), old()]);
        assert_eq!(results(&[(&[], &[(coin, 0)]), later], waits), [Ok(false), Ok(true)]);
    }

    #[test]
    fn answers_of_a_later_block_or_without_trust() {
        let sent = Sent::new();
        let (coin, spend) = (&sent.coin, &sent.spend);
        // the chain of the read has two blocks
        let later: Lists = (&[(coin, 3)], &[(coin, 3)]);
        let found = ask(&sent, sent.output(1), &[later], unknown_transaction()).map(|(result, _)| result);
        assert_eq!(found[0], Err(SourceError::OtherTip));
        // a history names a transaction that the server does not give
        let mut lost = Sent::new();
        lost.spend.output.clear();
        let lists: Lists = (&[(spend, 0)], &[(coin, 1), (spend, 0)]);
        let found = ask(&lost, lost.output(1), &[lists], unknown_transaction()).map(|(result, _)| result);
        assert_eq!(found, [Err(SourceError::NoTransaction(spend.compute_txid())), Ok(false)]);

        let headers = chain(2);
        let address = server::electrum(move |method, params| headers_of(&headers, method, params));
        let server = regtest(&address, false).expect("a server");
        let tip = server.tip(0).expect("a tip");
        for waiting in [false, true] {
            let result = server.is_unspent(&sent.output(1), waiting, &tip);
            assert_eq!(result, Err(SourceError::NoTrust(address.clone())));
        }
    }

    /// A chain whose last block has a coinbase transaction, `sent.coin` and three others.
    fn with_block(sent: &Sent) -> (Vec<Header>, Block) {
        let other = |n| Transaction { lock_time: LockTime::from_consensus(n), ..sent.other.clone() };
        let mut coinbase = other(0);
        coinbase.input[0].previous_output = OutPoint::null();
        let txdata = vec![coinbase, other(1), other(2), sent.coin.clone(), other(3)];
        let mut headers = chain(2);
        let mut block = Block { header: headers[2], txdata };
        block.header.merkle_root = block.compute_merkle_root().expect("a transaction");
        block.header = mined(block.header);
        headers[2] = block.header;
        (headers, block)
    }

    /// What both sources say about a transaction of the block.
    fn place_of(block: &Block, params: &Value) -> Answer {
        let Some(tx) = block.txdata.iter().find(|tx| json!(tx.compute_txid()) == params[0]) else {
            return unknown_transaction();
        };
        if params[1] == json!(true) || params[1] == json!(1) {
            return Ok(json!({ "hex": serialize_hex(tx), "blockhash": block.block_hash(), "confirmations": 1 }));
        }
        Ok(json!(serialize_hex(tx)))
    }

    fn node_of(block: Block) -> Core {
        let url = server::node(move |method, params| match method {
            "getrawtransaction" => place_of(&block, params),
            "getblock" => Ok(json!(serialize_hex(&block))),
            "getblockheader" => Ok(json!({ "height": 2 })),
            "getblockhash" => Ok(json!(block.block_hash())),
            method => panic!("{method}"),
        });
        Core::new(&url, "user", "password", Network::Regtest, Limits::default())
    }

    /// The server moves each transaction by `shift` positions.
    fn server_of(headers: Vec<Header>, block: Block, shift: u32) -> Electrum {
        let ids: Vec<_> = block.txdata.iter().map(Transaction::compute_txid).collect();
        let address = server::electrum(move |method, params| match method {
            "blockchain.transaction.get" if params[0] != json!(first()) => place_of(&block, params),
            "blockchain.transaction.get_merkle" => {
                let txid = serde_json::from_value(params[0].clone()).expect("a transaction ID");
                let SpvProof { pos, merkle, .. } = block_proof(2, &ids, &txid).expect("a transaction of the block");
                Ok(json!({ "pos": pos + shift, "merkle": merkle.to_vec(), "block_height": 2 }))
            }
            "blockchain.transaction.id_from_pos" if params[0] == json!(2) => {
                let proof = block_proof(2, &ids, &ids[0]).expect("a transaction of the block");
                Ok(json!({ "tx_hash": ids[0], "merkle": proof.merkle.to_vec() }))
            }
            _ => headers_of(&headers, method, params),
        });
        let server = regtest(&address, false).expect("a server");
        server.tip(0).expect("a tip");
        server
    }

    #[test]
    fn both_sources_give_the_same_block_proof() {
        let sent = Sent::new();
        let (headers, block) = with_block(&sent);
        let sources: [Box<dyn Source>; 2] =
            [Box::new(node_of(block.clone())), Box::new(server_of(headers.clone(), block.clone(), 0))];
        let tip = Tip { hash: block.block_hash(), height: 2, time: block.header.time.into() };
        for source in sources {
            for (position, tx) in (0..).zip(&block.txdata) {
                let proof = source.block_proof(&tx.compute_txid(), &tip).expect("an answer").expect("a block");
                assert_eq!((proof.block_height.get(), proof.pos), (2, position));
                assert_eq!(BlockProof::from(&proof).check(tx, &block.header), Ok(()));
                assert_eq!(source.height(&tx.compute_txid(), &tip), Ok(Some(2)));
            }
            assert_eq!(source.block_proof(&sent.spend.compute_txid(), &tip), Ok(None));
        }
        let wrong = server_of(headers, block, 1).block_proof(&sent.coin.compute_txid(), &tip);
        assert_eq!(wrong, Err(ProofError::Branch.into()));
    }

    #[test]
    fn a_block_without_the_transaction_proves_nothing() {
        let sent = Sent::new();
        let (_, block) = with_block(&sent);
        let txid = sent.coin.compute_txid();
        let tip = Tip { hash: block.block_hash(), height: 2, time: 0 };
        // the block of the answer, and the confirmations that the node names
        for (moved, confirmations, expected) in
            [(false, 1, Err(ProofError::Branch.into())), (false, 0, Ok(None)), (true, 1, Err(ProofError::Block.into()))]
        {
            let mut other = block.clone();
            other.txdata.remove(3);
            if !moved {
                other.header.merkle_root = other.compute_merkle_root().expect("a transaction");
            }
            let hash = other.block_hash();
            let url = server::node(move |method, _| {
                Ok(match method {
                    "getrawtransaction" => json!({ "blockhash": hash, "confirmations": confirmations }),
                    "getblock" => json!(serialize_hex(&other)),
                    "getblockheader" => json!({ "height": 2 }),
                    _ => json!(hash),
                })
            });
            let node = Core::new(&url, "user", "password", Network::Regtest, Limits::default());
            assert_eq!(node.block_proof(&txid, &tip), expected);
        }
    }

    #[test]
    fn the_age_of_the_tip_of_a_server() {
        let header = genesis_block(Network::Signet).header;
        let address = server::electrum(move |method, params| headers_of(&[header], method, params));
        let server = Electrum::connect(&address, true, Network::Signet, Limits::default()).expect("a server");
        let time = u64::from(header.time);
        for (now, fault) in [
            (time + MAX_TIP_AGE, None),
            (time - MAX_TIP_LEAD, None),
            (time + MAX_TIP_AGE + 1, Some(SourceError::OldTip(MAX_TIP_AGE + 1))),
            (time - MAX_TIP_LEAD - 1, Some(SourceError::FutureTip(MAX_TIP_LEAD + 1))),
        ] {
            let tip = Tip { hash: header.block_hash(), height: 0, time };
            assert_eq!(server.newest(now), Ok((tip, fault.clone())));
            assert_eq!(server.tip(now), fault.map_or(Ok(tip), Err));
        }
    }
}
