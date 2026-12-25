//! An HTTP server that sends any bytes.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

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
