//! An Electrum server as the source. The program checks headers, IDs and Merkle branches. The server can hide a payment,
//! and outside of regtest it can also invent one.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write as _};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize, serialize_hex};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxMerkleNode, TxOut, Txid};
use rgb_names::address::NameAddresses;
use rgb_names::replay::{Payment, payments};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::answer::{Answer, Limited, Question, from_hex, io_error, json_error, known, read_line};
use crate::headers::Headers;
use crate::proof::{ProofError, check_branch, check_id, check_size};
use crate::source::{
    Limits, OutputState, Place, Source, SourceError, Tip, Unspent, check_age, fee_rate, read_start, spendable,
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
        let headers = Headers::new(network).ok_or(SourceError::NoHeaderRules)?;
        // a header does not show the signature of a signet block, and the program has no checkpoint for mainnet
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
        if height > self.limits.headers {
            return Err(SourceError::TooLong);
        }
        let (mut from, mut back) = (self.headers.height().min(height), 1);
        let mut part = self.headers_part(from, height)?;
        while part.first().map(Header::block_hash) != self.headers.hash_at(from) {
            if from == 0 {
                return Err(SourceError::Network);
            }
            from = from.saturating_sub(back);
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

    /// Proves that the block at the height holds the transaction, and gives its position.
    fn prove(&mut self, tx: &Transaction, height: u64) -> Result<u32, SourceError> {
        check_size(tx)?;
        let txid = tx.compute_txid();
        let header = *self.headers.at(height).ok_or(SourceError::OtherTip)?;
        let Branch { merkle, pos } = self.call("blockchain.transaction.get_merkle", json!([txid, height]))?;
        check_branch(&txid, pos, &merkle, &header.merkle_root)?;
        // an inner node that a server sells as a transaction has a shorter branch, and its child a longer one
        if merkle.len() != self.levels(height, &header)? {
            return Err(ProofError::Length.into());
        }
        Ok(pos)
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

    /// The outputs with the script that no confirmed transaction spends.
    fn unspent_of(&mut self, script: &ScriptBuf, history: &[Entry]) -> Result<Vec<Unspent>, SourceError> {
        let heights = confirmed(history);
        let listed = self.listed_unspent(script)?;
        let mut outpoints: BTreeSet<_> =
            listed.iter().filter(|o| o.height > 0).map(|o| OutPoint { txid: o.tx_hash, vout: o.tx_pos }).collect();
        // the list leaves out an output that a transaction in the mempool spends
        for entry in history.iter().filter(|e| e.height <= 0) {
            let spent = self.transaction(&entry.tx_hash)?.map(|tx| tx.input).unwrap_or_default();
            outpoints.extend(spent.iter().map(|i| i.previous_output).filter(|o| heights.contains_key(&o.txid)));
        }
        let mut found = vec![];
        for outpoint in outpoints {
            let height = *heights.get(&outpoint.txid).ok_or(SourceError::HistoryCut)?;
            let tx = self.listed(&outpoint.txid)?;
            let Some(output) = spendable(&tx, outpoint.vout).filter(|output| output.script_pubkey == *script) else {
                continue;
            };
            self.prove(&tx, height)?;
            found.push(Unspent { outpoint, output: output.clone(), height });
        }
        Ok(found)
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

    /// The script of an output, if the server knows its transaction.
    fn script_of(&mut self, outpoint: &OutPoint) -> Result<Option<ScriptBuf>, SourceError> {
        let outputs = self.transaction(&outpoint.txid)?.map(|tx| tx.output).unwrap_or_default();
        let vout = usize::try_from(outpoint.vout).unwrap_or(usize::MAX);
        Ok(outputs.into_iter().nth(vout).map(|output| output.script_pubkey))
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
            if self.network != Network::Regtest {
                check_age(&tip, now)?;
            }
            return Ok(tip);
        }
        Err(SourceError::OtherTip)
    }

    fn payments(&self, addresses: &NameAddresses, from: u64, tip: &Tip) -> Result<Vec<Payment>, SourceError> {
        let mut state = self.state();
        let mut heights = BTreeSet::new();
        for script in [&addresses.claim, &addresses.renewal] {
            heights.extend(confirmed(&state.history(script)?).into_iter().map(|(txid, height)| (height, txid)));
        }
        let mut found = vec![];
        for (height, txid) in heights.into_iter().filter(|(height, _)| *height >= from) {
            if height > tip.height {
                return Err(SourceError::OtherTip);
            }
            let tx = state.listed(&txid)?;
            // the history also names the transactions that spend a payment
            if payments(&tx, height, 0, addresses).is_empty() {
                continue;
            }
            found.extend(payments(&tx, height, state.prove(&tx, height)?, addresses));
        }
        Ok(found)
    }

    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, SourceError> {
        self.state().transaction(txid)
    }

    fn place(&self, txid: &Txid, tip: &Tip) -> Result<Option<Place>, SourceError> {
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
        Ok(Some(Place { height, index: state.prove(&tx, height)? }))
    }

    fn unspent(&self, scripts: &[ScriptBuf], gap: usize, _tip: &Tip) -> Result<Vec<Unspent>, SourceError> {
        let mut state = self.state();
        let (mut found, mut unused) = (vec![], 0);
        for script in scripts {
            let history = state.history(script).map_err(|e| match e {
                e if is_too_long(&e) => SourceError::LongScript { script: script.clone(), why: Box::new(e) },
                e => e,
            })?;
            if history.is_empty() {
                unused += 1;
                if unused >= gap {
                    break;
                }
                continue;
            }
            unused = 0;
            found.extend(state.unspent_of(script, &history)?);
        }
        Ok(found)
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
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;

    use bitcoin::blockdata::constants::genesis_block;

    use super::*;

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
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("its address").to_string();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("a client");
                let lines = BufReader::new(stream.try_clone().expect("a second handle")).lines();
                for line in lines.map_while(Result::ok) {
                    let question: Value = serde_json::from_str(&line).expect("a question");
                    let result = match question["method"].as_str() {
                        Some("server.version") => json!(["test", PROTOCOL]),
                        Some("blockchain.headers.subscribe") => json!({ "height": tip, "hex": serialize_hex(&header) }),
                        _ => json!(serialize_hex(&header)),
                    };
                    let answer = json!({ "jsonrpc": "2.0", "id": question["id"], "result": result });
                    writeln!(stream, "{answer}").expect("the client reads");
                }
            }
        });
        let block_of = |height| Electrum::block_of(&address, height, &Limits::default());
        assert_eq!(block_of(tip), Ok((tip, Some(hash))));
        assert_eq!(block_of(tip + 1), Ok((tip, None)));
        server.join().expect("the server ends");
    }

    #[test]
    fn kept_transactions_have_a_limit() {
        let tx = |n: u32| Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(n),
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
}
