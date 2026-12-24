//! An HTTP server that sends any bytes, and names with keys that only tests use.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use bitcoin::key::{Keypair, Secp256k1};
use bitcoin::secp256k1::SecretKey;
use rgb_names::root::ChainNet;
use rgb_names::spec::free_root_id;
use rgb_names::text::{Body, RecordKey, Signer, Statement};
use rgb_names::{alias, uri};
use rgb_names_verify::Proof;

use crate::http::Address;

pub struct TestServer {
    address: Address,
    requests: Arc<Mutex<Vec<String>>>,
}

/// The bytes of an answer with its length. Each line of `headers` ends with CRLF.
pub fn answer(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let head = format!("HTTP/1.1 {status} X\r\n{headers}content-length: {}\r\n\r\n", body.len());
    [head.as_bytes(), body].concat()
}

/// True if the request has its body.
fn is_whole(request: &str) -> bool {
    let Some((head, body)) = request.split_once("\r\n\r\n") else { return false };
    let head = head.to_ascii_lowercase();
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: "));
    body.len() >= length.map_or(0, |length| length.parse().unwrap())
}

impl TestServer {
    /// Answers each request, which it gets as text, and closes the connection.
    pub fn new(answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Self {
        Self::parts(move |request| vec![(Duration::ZERO, answer(request))])
    }

    /// Keeps the connection open after the answer.
    pub fn open(answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Self {
        Self::start(move |request| vec![(Duration::ZERO, answer(request))], true)
    }

    /// Sends each part of the answer after a pause.
    pub fn parts(answer: impl Fn(&str) -> Vec<(Duration, Vec<u8>)> + Send + Sync + 'static) -> Self {
        Self::start(answer, false)
    }

    fn start(answer: impl Fn(&str) -> Vec<(Duration, Vec<u8>)> + Send + Sync + 'static, stays: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
        let (requests, answer) = (Arc::new(Mutex::new(vec![])), Arc::new(answer));
        let seen = requests.clone();
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let (answer, seen) = (answer.clone(), seen.clone());
                thread::spawn(move || {
                    let (mut request, mut part) = (String::new(), [0; 1024]);
                    while !is_whole(&request) {
                        match stream.read(&mut part) {
                            Ok(count @ 1..) => request += std::str::from_utf8(&part[..count]).unwrap(),
                            _ => return,
                        }
                    }
                    seen.lock().unwrap().push(request.clone());
                    for (pause, part) in answer(&request) {
                        thread::sleep(pause);
                        stream.write_all(&part).ok();
                    }
                    while stays && matches!(stream.read(&mut part), Ok(1..)) {}
                });
            }
        });
        TestServer { address, requests }
    }

    pub fn address(&self) -> Address {
        self.address.clone()
    }

    /// The requests so far.
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// The time of the tests in Unix seconds.
pub const NOW: u64 = 1_800_000_000;

/// The URI of an invoice with this expiry. `part` tells two URIs apart.
pub fn uri(part: &str, expiry: Option<u64>) -> String {
    let invoice = "rgb:~/~/~/bcrt:wvout:BfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg";
    let expiry = expiry.map(|expiry| format!("?expiry={expiry}")).unwrap_or_default();
    let uri = uri::from_invoice(&format!("{invoice}{expiry}")).unwrap();
    uri.replace("?rgb=", &format!("?lno={part}&rgb="))
}

/// A free name on regtest.
pub struct FreeName {
    pub alias: String,
    root: [u8; 32],
    key: Keypair,
}

impl FreeName {
    pub fn new(byte: u8) -> Self {
        let key = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap());
        let root = free_root_id(ChainNet::BitcoinRegtest).unwrap();
        FreeName { alias: alias::encode(&key.x_only_public_key().0), root, key }
    }

    pub fn record(&self, seq: u64, expires: u64, uri: &str) -> String {
        let (signer, body) = (Signer::NameKey(self.key.x_only_public_key().0), Body::Record { uri: uri.into() });
        let statement = Statement { root: self.root, name: self.alias.clone(), signer, seq, expires, body };
        statement.sign_bip340(&self.key).unwrap().encode()
    }

    /// A delegation to a record key, and a record of this key.
    pub fn delegated(&self, delegation_expires: u64, record_expires: u64, uri: &str) -> [String; 2] {
        let record_key = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[99; 32]).unwrap());
        let text = |signer, expires, body| Statement {
            root: self.root,
            name: self.alias.clone(),
            signer,
            seq: 1,
            expires,
            body,
        };
        let body = Body::Delegation { record_key: RecordKey::Bip340(record_key.x_only_public_key().0) };
        let delegation = text(Signer::NameKey(self.key.x_only_public_key().0), delegation_expires, body);
        let signer = Signer::Delegation(delegation.digest());
        let record = text(signer, record_expires, Body::Record { uri: uri.into() });
        [delegation.sign_bip340(&self.key).unwrap().encode(), record.sign_bip340(&record_key).unwrap().encode()]
    }

    pub fn proof(&self, texts: &[String]) -> Proof {
        Proof { root: self.root, name: self.alias.clone(), consignment: None, texts: texts.into() }
    }
}
