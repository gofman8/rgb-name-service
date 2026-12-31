//! A nameserver that takes the operations of a registrar as its node would: a new version of an append in the place of
//! the old one, and a next log as soon as a link names it.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, MutexGuard};

use bitcoin::hex::FromHex;
use bitcoin::{Transaction, Txid};
use rgb_names::audit_log::file;
use rgb_names_verify::log_files::LogFiles;
use rgbstd::containers::{Transfer, WitnessBundle};
use rgbstd::{ContractId, Operation};
use serde_json::json;

use crate::server::start;

/// The most operations in one answer.
const MOST: usize = 1_000;

struct State {
    files: LogFiles,
    is_shut: bool,
    is_mute: bool,
    is_deaf: bool,
    /// Its node does not take this transaction.
    refused: Option<Txid>,
    requests: Vec<String>,
    /// Each transaction that it took, in their order.
    taken: Vec<Transaction>,
}

/// It keeps running until the end of the test program.
#[derive(Clone)]
pub struct Uploads {
    /// `http://host:port`.
    pub address: String,
    state: Arc<Mutex<State>>,
}

/// A status and a body.
type Answer = (u16, Vec<u8>);

fn problem(status: u16, error: &str) -> Answer {
    (status, json!({ "error": error, "reason": "a test" }).to_string().into_bytes())
}

impl Uploads {
    /// Starts it with the logs that it has already.
    pub fn new(files: LogFiles) -> Self {
        let (is_shut, is_mute, is_deaf) = (false, false, false);
        let state = State { files, is_shut, is_mute, is_deaf, refused: None, requests: vec![], taken: vec![] };
        let state = Arc::new(Mutex::new(state));
        let own = state.clone();
        let address = start(move |stream| serve(stream, &own));
        Uploads { address: format!("http://{address}"), state }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("no panic")
    }

    /// The operations of a log that it has.
    pub fn txs(&self, log: ContractId) -> Vec<Txid> {
        let state = self.state();
        state.files.log(log).map(|log| log.txs().iter().map(|tx| tx.id()).collect()).unwrap_or_default()
    }

    /// Its file of a log.
    pub fn file(&self, log: ContractId) -> Option<Transfer> {
        self.state().files.file(log).cloned()
    }

    pub fn has_log(&self, log: ContractId) -> bool {
        self.state().files.log(log).is_some()
    }

    /// The transactions that it took since the last call.
    pub fn taken(&self) -> Vec<Transaction> {
        std::mem::take(&mut self.state().taken)
    }

    /// The requests since the last call, as `<method> <path>`.
    pub fn requests(&self) -> Vec<String> {
        std::mem::take(&mut self.state().requests)
    }

    /// It answers no request as long as it is shut.
    pub fn shut(&self, is_shut: bool) {
        self.state().is_shut = is_shut;
    }

    /// It takes what comes, and its answers get lost as long as it is mute.
    pub fn mute(&self, is_mute: bool) {
        self.state().is_mute = is_mute;
    }

    /// It says that it takes nothing, and this is true, as long as it is deaf.
    pub fn deafen(&self, is_deaf: bool) {
        self.state().is_deaf = is_deaf;
    }

    /// Its node refuses this transaction, for example because the fee is too low there.
    pub fn refuse(&self, tx: Txid) {
        self.state().refused = Some(tx);
    }

    /// Loses the operations of a log from this place on.
    pub fn cut(&self, log: ContractId, at: usize) {
        self.state().files.cut(log, at);
    }
}

fn serve(stream: TcpStream, state: &Mutex<State>) -> Option<()> {
    let mut stream = BufReader::new(stream);
    let (mut head, mut length) = (String::new(), 0);
    stream.read_line(&mut head).ok()?;
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).ok()?;
        match line.split_once(':') {
            Some((name, value)) if name.eq_ignore_ascii_case("content-length") => length = value.trim().parse().ok()?,
            None => break,
            _ => {}
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    let mut words = head.split(' ');
    let (method, path) = (words.next()?, words.next()?);
    let mut state = state.lock().ok()?;
    if state.is_shut {
        return None;
    }
    state.requests.push(format!("{method} {path}"));
    let (status, body) = answer(method, path, &body, &mut state);
    if state.is_mute {
        return None;
    }
    let head = format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.get_mut().write_all(&[head.as_bytes(), &body].concat()).ok()
}

fn answer(method: &str, path: &str, body: &[u8], state: &mut State) -> Answer {
    let (path, after) = path.split_once("?after=").map_or((path, None), |(path, after)| (path, Some(after)));
    let id = path.strip_prefix("/v1/logs/").and_then(|id| <[u8; 32]>::from_hex(id).ok()).map(ContractId::from);
    let Some(id) = id.filter(|id| is_named(&state.files, *id)) else { return problem(404, "no-log") };
    if method == "POST" && state.is_deaf {
        return (200, json!({ "taken": 0 }).to_string().into_bytes());
    }
    if method == "POST" {
        return take(state, id, &file::load(body, file::MAX_FILE).expect("a part of a log"));
    }
    let Some(content) = state.files.file(id) else { return problem(404, "no-log") };
    let part = file::part(content, after.map(|txid| txid.parse().expect("a transaction ID")), MOST);
    part.map_or_else(|| problem(404, "no-place"), |part| (200, file::save(&part).expect("a short file")))
}

/// The root, or a log that a link names.
fn is_named(files: &LogFiles, id: ContractId) -> bool {
    let next = |log: ContractId| files.log(log).and_then(|log| log.link()).map(|link| link.next_log);
    id == files.root() || files.chain().into_iter().any(|log| next(log) == Some(id))
}

fn take(state: &mut State, id: ContractId, part: &Transfer) -> Answer {
    if part.genesis.contract_id() != id {
        return problem(409, "refused");
    }
    state.files.add_log(&part.genesis).expect("a log of the test");
    let known: Vec<_> = state.files.log(id).into_iter().flat_map(|log| log.txs()).map(|tx| tx.id()).collect();
    let new: Vec<_> = part.bundles.iter().filter(|witness| !known.contains(&witness.tx.compute_txid())).collect();
    let mut taken = 0;
    for &witness in &new {
        // a node refuses a transaction without signatures
        let is_signed = witness.tx.input.iter().all(|input| !input.witness.is_empty());
        if !is_signed || state.refused == Some(witness.witness_id()) {
            return problem(409, "refused-by-node");
        }
        // what stands in front of it stays
        if !add(&mut state.files, id, witness) {
            return problem(409, "no-place");
        }
        state.taken.push(witness.tx.clone());
        taken += 1;
    }
    (200, json!({ "taken": taken }).to_string().into_bytes())
}

/// Adds an operation at the end, or in the place of those that spend one of its coins and of everything behind them.
fn add(files: &mut LogFiles, id: ContractId, witness: &WitnessBundle) -> bool {
    if files.add(id, witness).is_ok() {
        return true;
    }
    let old = files.file(id).cloned().expect("a log");
    let spends = |other: &WitnessBundle| {
        let coins = || witness.tx.input.iter().map(|input| input.previous_output);
        other.tx.input.iter().any(|input| coins().any(|coin| coin == input.previous_output))
    };
    let Some(at) = old.bundles.iter().position(spends) else { return false };
    files.cut(id, at);
    let is_good = files.add(id, witness).is_ok();
    // a refused one changes nothing, and what does not hang on the old version stays
    let from = if is_good { at + 1 } else { at };
    old.bundles.iter().skip(from).for_each(|other| drop(files.add(id, other)));
    is_good
}
