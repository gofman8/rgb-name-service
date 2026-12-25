//! A small server in the place of the chain on which an asset of the schema BFA is locked. It answers the questions of
//! rgb-lib to a node of that chain.
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use rgb_lib::wallet::ReceivedMint;
use serde_json::{Value, json};

use crate::proxy::read_http;

/// The number of the chain.
pub const CHAIN: u64 = 42_161;
/// The contract that has the locks, and the one with the refused units, which has none.
pub const BRIDGE: &str = "0x1111111111111111111111111111111111111111";
pub const REJECT_LIST: &str = "0x2222222222222222222222222222222222222222";
/// The questions to the contracts: the block of a lock, the locked units, and the length of the list.
const LOCK: &str = "0x2ce06e2d";
const LOCKED_UNITS: &str = "0x9358928b";
const LENGTH: &str = "0x1f7b6d32";
/// The newest block. Every block is final.
const NEWEST: u64 = 1_000;

pub struct OtherChain {
    /// `host:port` of the server.
    pub address: String,
    /// The questions for the locks that it has.
    locks: Arc<Mutex<Vec<String>>>,
}

impl OtherChain {
    #[expect(clippy::new_without_default)]
    pub fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address").to_string();
        let locks = Arc::<Mutex<Vec<_>>>::default();
        let for_threads = locks.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let locks = for_threads.clone();
                // the program under test can close its connection at any time
                thread::spawn(move || serve(stream, &locks).ok());
            }
        });
        OtherChain { address, locks }
    }

    /// Locks the units of a mint in the newest block.
    pub fn lock(&self, mint: &ReceivedMint) {
        let question = format!("{LOCK}{}{:064x}", mint.lock_id.trim_start_matches("0x"), mint.amount);
        self.locks.lock().unwrap_or_else(PoisonError::into_inner).push(question);
    }
}

fn serve(stream: TcpStream, locks: &Mutex<Vec<String>>) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    let (_, body) = read_http(&mut stream)?;
    let question: Value = serde_json::from_slice(&body)?;
    let result = answer(&question, &locks.lock().unwrap_or_else(PoisonError::into_inner));
    let body = json!({ "jsonrpc": "2.0", "id": question["id"], "result": result }).to_string();
    let head = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.get_mut().write_all((head + &body).as_bytes())
}

/// The result, or null for an unknown question.
fn answer(question: &Value, locks: &[String]) -> Value {
    let (params, word) = (&question["params"], |number: u64| json!(format!("0x{number:064x}")));
    match question["method"].as_str().unwrap_or_default() {
        "eth_chainId" => json!(format!("0x{CHAIN:x}")),
        "eth_blockNumber" => json!(format!("0x{NEWEST:x}")),
        "eth_getBlockByNumber" => json!({ "number": format!("0x{NEWEST:x}") }),
        "eth_call" => {
            let [to, data] = ["to", "data"].map(|field| params[0][field].as_str().unwrap_or_default());
            match (to, data.get(..LOCK.len()).unwrap_or_default()) {
                // the answer about a lock is its block and one more
                (BRIDGE, LOCK) => word(if locks.iter().any(|lock| lock == data) { NEWEST + 1 } else { 0 }),
                (BRIDGE, LOCKED_UNITS) => word(u64::from(u32::MAX)),
                (REJECT_LIST, LENGTH) => word(0),
                _ => json!("0x"),
            }
        }
        _ => Value::Null,
    }
}
