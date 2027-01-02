//! A nameserver of logs that takes everything RGB accepts and asks no node. Like the real one it takes the first log, and a
//! further one behind a link that names it.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, MutexGuard};

use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::audit_log::{Log, Tx, file};
use rgb_names::root::network_name;
use rgb_names_verify::Proof;
use rgb_names_verify::log_files::{LogFiles, OtherForm};
use rgbstd::ContractId;
use serde_json::{Value, json};

use crate::server::start;
use crate::{NETWORK, RULE_SET};

#[derive(Clone)]
pub struct TestNameserver {
    /// `http://host:port`.
    pub address: String,
    files: Arc<Mutex<LogFiles>>,
    /// The answers that a check chose for these paths.
    fixed: Arc<Mutex<BTreeMap<String, Answer>>>,
    /// The requests so far, as `<method> <path>`.
    requests: Arc<Mutex<Vec<String>>>,
}

/// A status and a body.
pub type Answer = (u16, Vec<u8>);

pub fn problem(status: u16, error: &str) -> Answer {
    (status, json!({ "error": error, "reason": "a test" }).to_string().into_bytes())
}

impl TestNameserver {
    /// Starts it with these logs. A part has at most `most` operations.
    pub fn new(files: LogFiles, most: usize) -> Self {
        let (files, requests) = (Arc::new(Mutex::new(files)), Arc::new(Mutex::new(vec![])));
        let fixed = Arc::<Mutex<BTreeMap<String, Answer>>>::default();
        let (own, chosen) = (files.clone(), fixed.clone());
        let give = move |method: &str, path: &str, body: &[u8]| {
            let chosen = chosen.lock().expect("no panic").get(path).cloned();
            chosen.unwrap_or_else(|| answer(method, path, body, &mut own.lock().expect("no panic"), most))
        };
        TestNameserver { address: listen(give, requests.clone()), files, fixed, requests }
    }

    /// Starts one that answers a path as this function says. It has only the root ID.
    pub fn false_one(root: ContractId, give: impl Fn(&str) -> Answer + Send + Sync + 'static) -> Self {
        let (files, requests) = (LogFiles::new(NETWORK, RULE_SET, root, 1), Arc::new(Mutex::new(vec![])));
        let address = listen(move |_: &str, path: &str, _: &[u8]| give(path), requests.clone());
        TestNameserver { address, files: Arc::new(Mutex::new(files)), fixed: Arc::default(), requests }
    }

    /// Gives this answer for the path from now on, whatever the logs hold.
    pub fn set(&self, path: &str, answer: Answer) {
        self.fixed.lock().expect("no panic").insert(path.into(), answer);
    }

    /// Gives its own answers again.
    pub fn honest(&self) {
        self.fixed.lock().expect("no panic").clear();
    }

    /// Serves the proof of a name.
    pub fn set_proof(&self, proof: &Proof) {
        let json = proof.to_json().expect("a short proof");
        self.set(&format!("/v1/names/{}", proof.name), (200, json.into_bytes()));
    }

    /// The logs that it has.
    pub fn files(&self) -> MutexGuard<'_, LogFiles> {
        self.files.lock().expect("no panic")
    }

    /// The requests since the last call.
    pub fn requests(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().expect("no panic"))
    }
}

/// Gives the address of a server.
fn listen(give: impl Fn(&str, &str, &[u8]) -> Answer + Send + Sync + 'static, seen: Arc<Mutex<Vec<String>>>) -> String {
    format!("http://{}", start(move |stream| serve(stream, &give, &seen)))
}

fn serve(stream: TcpStream, give: &impl Fn(&str, &str, &[u8]) -> Answer, seen: &Mutex<Vec<String>>) -> Option<()> {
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
    seen.lock().ok()?.push(format!("{method} {path}"));
    let (status, body) = give(method, path, &body);
    let head = format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.get_mut().write_all(&[head.as_bytes(), &body].concat()).ok()
}

fn answer(method: &str, path: &str, body: &[u8], files: &mut LogFiles, most: usize) -> Answer {
    let took = |taken: usize| (200, json!({ "taken": taken }).to_string().into_bytes());
    if path == "/v1/root" {
        if method == "POST" {
            let before = files.copy().others.len();
            others(body).into_iter().for_each(|tx| files.add_other(tx).expect("room"));
            return took(files.copy().others.len() - before);
        }
        return (200, root(files).to_string().into_bytes());
    }
    if path.starts_with("/v1/names/") {
        return problem(404, "no-name");
    }
    let (path, after) = path.split_once("?after=").map_or((path, None), |(path, after)| (path, Some(after)));
    let id = path.strip_prefix("/v1/logs/").and_then(|id| <[u8; 32]>::from_hex(id).ok()).map(ContractId::from);
    let names = |id: ContractId| move |log: &Log| log.link().is_some_and(|link| link.next_log == id);
    let takes = |id: ContractId| id == files.root() || files.copy().logs.values().any(names(id));
    let has = |id: ContractId| files.file(id).is_some();
    let Some(id) = id.filter(|id| has(*id) || method == "POST" && takes(*id)) else { return problem(404, "no-log") };
    if method == "POST" {
        let part = file::load(body, file::MAX_FILE).expect("a part of a log");
        let before: Vec<_> = files.log(id).map_or(&[][..], Log::txs).iter().map(Tx::id).collect();
        // a block proof of an operation that it has is nothing new
        for witness in part.bundles.iter().filter(|witness| witness.spv_proof.is_some()) {
            if let Some(at) = before.iter().position(|tx| *tx == witness.tx.compute_txid()) {
                files.prove(id, at, witness.spv_proof.clone());
            }
        }
        let taken = files.add_new(&part).expect("a log of the test");
        return taken.map_or_else(|| problem(409, "no-place"), took);
    }
    let after = after.map(|txid| txid.parse().expect("a transaction ID"));
    let part = file::part(files.file(id).expect("a log"), after, most);
    part.map_or_else(|| problem(404, "no-place"), |part| (200, file::save(&part).expect("a short file")))
}

/// The transactions of the body of `POST /v1/root`.
fn others(body: &[u8]) -> Vec<Tx> {
    let mut body: Value = serde_json::from_slice(body).expect("JSON");
    let others: Vec<OtherForm> = serde_json::from_value(body["others"].take()).expect("a list of transactions");
    others.iter().map(|other| other.read().expect("a transaction")).collect()
}

/// The answer about the root.
pub fn root(files: &LogFiles) -> Value {
    let id = |id: ContractId| id.to_byte_array().to_lower_hex_string();
    json!({
        "root": id(files.root()),
        "network": network_name(files.network()),
        "logs": files.chain().into_iter().map(id).collect::<Vec<_>>(),
        "others": files.copy().others.iter().map(OtherForm::from).collect::<Vec<_>>(),
        "tip": { "height": 0, "hash": "00".repeat(32) },
    })
}
