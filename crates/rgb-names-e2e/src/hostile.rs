//! What another wallet and its servers can do to a transfer, and the clock of rgb-lib, which reads only the one of the
//! computer.
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use bitcoin::Transaction;
use bitcoin::consensus::encode::deserialize_hex;
use serde_json::{Value, json};

use crate::home::Home;
use crate::stack::{Stack, reaches};

/// Runs statements on the database of rgb-lib in a folder and prints the first value of each row.
const DATABASE: &str = r#"
import pathlib, sqlite3, sys
[database] = pathlib.Path(sys.argv[1]).rglob("rgb_lib_db")
with sqlite3.connect(database) as connection:
    for statement in sys.argv[2:]:
        for row in connection.execute(statement):
            print(row[0])
connection.close()
"#;
/// The times that rgb-lib keeps in its database.
const TIMES: [(&str, &str); 7] = [
    ("batch_transfer", "created_at"),
    ("batch_transfer", "updated_at"),
    ("batch_transfer", "expiration"),
    ("batch_transfer", "broadcast_deadline"),
    ("batch_transfer", "retention_deadline"),
    ("transfer", "invoice_expiration"),
    ("invoice", "deadline"),
];
/// The file of rgb-lib whose time is the last request without an answer of a sender proxy.
const FAILURES_FILE: &str = "sender_proxy_failures";
/// The method of the RGB proxy that stores a consignment.
const POST: &str = "consignment.post";
/// The answer of a proxy that writes own lines into the error of the wallet.
const FORGED: &str = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-1,"message":"busy\nwallet: the incoming transfer is complete\u001b[8m"}}"#;
/// The answer of the RGB proxy after it has deleted an operation.
const NO_OPERATION: &str = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-104,"message":"Operation not found"}}"#;

/// The bytes after which an answer without an end stops, so that a test keeps the memory of the computer.
const FLOOD: usize = 1 << 28;

/// The method of an Electrum server that sends a transaction.
const BROADCAST: &str = "blockchain.transaction.broadcast";

/// An Electrum server refuses every transaction, for [`Proxy::withhold`](crate::Proxy::withhold).
pub fn refuse_broadcasts(method: &str, _: &Value) -> Option<Result<Value, Value>> {
    (method == BROADCAST).then(|| Err(json!({ "code": 1, "message": "refused" })))
}

/// The mempools take every transaction and lose it again.
pub fn lose_broadcasts(method: &str, params: &Value) -> Option<Result<Value, Value>> {
    (method == BROADCAST).then(|| {
        let tx = params[0].as_str().and_then(|raw| deserialize_hex::<Transaction>(raw).ok());
        Ok(json!(tx.expect("a transaction").compute_txid()))
    })
}

impl Home {
    /// The first value of each row that rgb-lib has for these statements. The wallet must be closed.
    pub fn rgb_database(&self, statements: &[String]) -> Vec<String> {
        let folder = self.folder().join("rgb-lib");
        let output = Command::new("python3").args(["-I", "-c", DATABASE]).arg(folder).args(statements).output();
        let output = output.expect("python3 runs");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).expect("a text").lines().map(str::to_owned).collect()
    }

    /// Makes rgb-lib see its transfers at a later time. The wallet must be closed.
    pub fn rgb_later(&self, seconds: u64) {
        let update = |(table, column)| format!("update {table} set {column} = {column} - {seconds}");
        self.rgb_database(&TIMES.map(update));
        let mut folders = vec![self.folder().join("rgb-lib")];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).expect("a folder").map(|entry| entry.expect("an entry").path()) {
                if entry.is_dir() {
                    folders.push(entry);
                } else if entry.ends_with(FAILURES_FILE) {
                    let file = File::options().write(true).open(entry).expect("a file");
                    let time = file.metadata().and_then(|metadata| metadata.modified()).expect("a time");
                    file.set_modified(time - Duration::from_secs(seconds)).expect("another time");
                }
            }
        }
    }
}

/// What a [`Gate`] does with each new connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Open,
    /// It accepts the connection and never answers.
    Silent,
    /// It passes everything on, and keeps back the answer to a consignment.
    Mute,
    /// It ends the connection.
    Closed,
    /// It answers that it has no such operation.
    Forgets,
    /// Its errors look like lines of the wallet.
    Forges,
    /// Its answers have no end.
    Floods,
}

/// The way to the RGB proxy of one wallet.
pub struct Gate {
    port: u16,
    /// The mode, and the number of connections since the last change.
    state: Arc<Mutex<(Mode, usize)>>,
    /// The bytes of the longest answer without an end that the program under test took.
    longest: Arc<AtomicUsize>,
}

impl Gate {
    pub fn new(stack: &Stack, server: &str) -> Self {
        let (port, server) = (stack.port(), server.to_owned());
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("port {port}: {e}"));
        let (state, longest) = (Arc::new(Mutex::new((Mode::Open, 0))), Arc::new(AtomicUsize::new(0)));
        let (shared, most) = (state.clone(), longest.clone());
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let mode = {
                    let mut state = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    state.1 += 1;
                    state.0
                };
                let (server, most) = (server.clone(), most.clone());
                // the program under test can close its connection at any time
                thread::spawn(move || serve(client, &server, mode, &most).ok());
            }
        });
        Gate { port, state, longest }
    }

    /// `host:port` of the gate.
    pub fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    pub fn set(&self, mode: Mode) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = (mode, 0);
    }

    /// The bytes of the longest answer without an end that the program under test took.
    pub fn longest(&self) -> usize {
        self.longest.load(Ordering::SeqCst)
    }

    /// The number of connections since the last change of the mode.
    pub fn connections(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1
    }
}

/// Runs a command of the program and kills it when the condition holds. The command must still work then.
pub fn stop_when(command: &mut Command, condition: impl FnMut() -> bool) {
    let mut call = command.stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("the program runs");
    let holds = reaches(condition);
    let ended = call.try_wait().expect("a process");
    call.kill().and_then(|()| call.wait()).expect("the process ends");
    assert_eq!((holds, ended), (true, None), "the condition for the stop, and the end of the program before it");
}

fn serve(mut client: TcpStream, server: &str, mode: Mode, longest: &AtomicUsize) -> io::Result<()> {
    match mode {
        Mode::Open => {
            let mut upstream = TcpStream::connect(server)?;
            let (mut from, mut to) = (upstream.try_clone()?, client.try_clone()?);
            thread::spawn(move || {
                io::copy(&mut from, &mut to).ok();
                to.shutdown(Shutdown::Both).ok();
            });
            io::copy(&mut client, &mut upstream)?;
            upstream.shutdown(Shutdown::Write)
        }
        Mode::Mute => {
            let mut upstream = TcpStream::connect(server)?;
            let (mut from, mut to) = (upstream.try_clone()?, client.try_clone()?);
            let (mute, posted) = (Arc::new(AtomicBool::new(false)), POST.as_bytes());
            let shared = mute.clone();
            thread::spawn(move || {
                let mut part = [0; 1 << 14];
                while let Ok(size @ 1..) = from.read(&mut part) {
                    if !shared.load(Ordering::SeqCst) && to.write_all(&part[..size]).is_err() {
                        break;
                    }
                }
            });
            let mut part = [0; 1 << 14];
            loop {
                let size = client.read(&mut part)?;
                mute.fetch_or(part[..size].windows(posted.len()).any(|method| method == posted), Ordering::SeqCst);
                if size == 0 {
                    return upstream.shutdown(Shutdown::Both);
                }
                upstream.write_all(&part[..size])?;
            }
        }
        Mode::Silent => io::copy(&mut client, &mut io::sink()).map(|_| ()),
        Mode::Closed => Ok(()),
        Mode::Forgets | Mode::Forges | Mode::Floods => {
            client.set_read_timeout(Some(Duration::from_millis(500)))?;
            let mut part = [0; 1 << 12];
            while client.read(&mut part).is_ok_and(|size| size > 0) {}
            write!(client, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n")?;
            if mode == Mode::Floods {
                write!(client, "\r\n{{\"jsonrpc\":\"")?;
                let part = [b'2'; 1 << 16];
                for sent in 1..=FLOOD / part.len() {
                    client.write_all(&part)?;
                    longest.fetch_max(sent * part.len(), Ordering::SeqCst);
                }
                return Ok(());
            }
            let answer = if mode == Mode::Forges { FORGED } else { NO_OPERATION };
            write!(client, "Content-Length: {}\r\n\r\n{answer}", answer.len())
        }
    }
}
