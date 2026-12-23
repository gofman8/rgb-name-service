//! Reads the interface of a publisher or a mirror. Its answers come from a stranger, so their size and time have limits.
use std::error::Error;
use std::fmt;
use std::io::{self, Read};
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use serde::Deserialize;
use ureq::{Agent, AgentBuilder, Response, Transport};

/// The time for one complete answer.
pub const TIME_LIMIT: Duration = Duration::from_secs(60);
/// The slowest transfer of a large proof that a time limit allows.
const BYTES_IN_SECOND: u64 = 256 * 1024;
/// The document that leads from a domain to its interface and its roots.
pub const DOCUMENT: &str = "/.well-known/rgb-names.json";
/// The most bytes of this document and of an answer with an error.
const MAX_DOCUMENT: u64 = 64 * 1024;
/// The most characters of the word that names an error.
const MAX_WORD: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    #[error(
        "the address of a publisher starts with https://, or with http:// on this computer, and it has no user, no \
         question mark and no slash at the end"
    )]
    Address,
    #[error("no connection to the publisher: {0}")]
    Connection(String),
    #[error("the publisher does not give a complete answer in time")]
    TimeLimit,
    #[error("the answer of the publisher has more than {0} bytes")]
    TooLong(u64),
    /// `word` is the name of the error in the interface. `wait` is the number of seconds until a new try has a sense.
    #[error("the publisher answers with the status {status}{}", word.as_ref().map(|w| format!(" ({w})")).unwrap_or_default())]
    Status { status: u16, word: Option<String>, wait: Option<u64> },
    #[error("the publisher gives no readable document about its roots")]
    Document,
}

impl From<io::Error> for HttpError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => HttpError::TimeLimit,
            _ => HttpError::Connection(e.to_string()),
        }
    }
}

impl From<Transport> for HttpError {
    fn from(e: Transport) -> Self {
        match e.source().and_then(|source| source.downcast_ref::<io::Error>()) {
            Some(io) if io.kind() == io::ErrorKind::TimedOut => HttpError::TimeLimit,
            _ => HttpError::Connection(match e.message() {
                Some(message) => format!("{}: {message}", e.kind()),
                None => e.kind().to_string(),
            }),
        }
    }
}

/// The address of an interface without a slash at the end. Outside of this computer it always starts with `https://`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    text: String,
    is_local: bool,
}

impl Address {
    /// True for a server of this computer.
    pub fn is_local(&self) -> bool {
        self.is_local
    }
}

impl FromStr for Address {
    type Err = HttpError;

    fn from_str(text: &str) -> Result<Self, HttpError> {
        let parsed = ureq::get(text).request_url().map_err(|_| HttpError::Address)?;
        let (url, host) = (parsed.as_url(), parsed.host());
        let ip = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>();
        let is_local = host == "localhost" || ip.is_ok_and(|ip| is_own(&ip));
        let is_plain = url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && !host.is_empty()
            && !text.ends_with('/');
        if !is_plain || !(url.scheme() == "https" || (url.scheme() == "http" && is_local)) {
            return Err(HttpError::Address);
        }
        Ok(Address { text: url.as_str().trim_end_matches('/').to_owned(), is_local })
    }
}

/// An address of this computer, also in its form for IPv6.
fn is_own(ip: &IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || ip.is_unspecified()
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// The answer to a question for something that the program can have already.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// It has the tag of the question.
    Same,
    New(Vec<u8>),
}

/// What a publisher says about itself in its document.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Document {
    /// The address of the interface.
    pub interface: String,
    /// The contract IDs with 64 hexadecimal digits.
    #[serde(default, deserialize_with = "root")]
    pub paid_root: Option<[u8; 32]>,
    #[serde(default, deserialize_with = "root")]
    pub free_root: Option<[u8; 32]>,
}

fn root<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<[u8; 32]>, D::Error> {
    use bitcoin::hex::FromHex;
    let text = Option::<String>::deserialize(value)?;
    let root = text.map(|text| <[u8; 32]>::from_hex(&text)).transpose();
    root.map_err(|_| serde::de::Error::custom("the root has no 64 hexadecimal digits"))
}

/// The time that an upload or an answer with at most `limit` bytes gets beside its fixed time.
pub fn more_time(limit: u64) -> Duration {
    Duration::from_secs(limit / BYTES_IN_SECOND)
}

/// Asks publishers and mirrors.
#[derive(Clone, Debug)]
pub struct Client {
    agent: Agent,
    limit: Duration,
}

impl Default for Client {
    fn default() -> Self {
        Client::new(TIME_LIMIT)
    }
}

impl Client {
    /// Ends each question after this time. A question that allows a large answer gets [`more_time`].
    pub fn new(limit: Duration) -> Self {
        // a redirect could lead to a server of this computer
        Client { agent: AgentBuilder::new().redirects(0).build(), limit }
    }

    /// Reads at most `limit` bytes.
    pub fn get(&self, address: &Address, path: &str, limit: u64) -> Result<Vec<u8>, HttpError> {
        match self.ask(address, path, None, limit)? {
            Found::New(body) => Ok(body),
            Found::Same => Err(HttpError::Status { status: 304, word: None, wait: None }),
        }
    }

    /// Reads at most `limit` bytes, or nothing if the server has the same as the tag says.
    pub fn get_new(&self, address: &Address, path: &str, tag: &[u8; 32], limit: u64) -> Result<Found, HttpError> {
        self.ask(address, path, Some(tag), limit)
    }

    /// The document at this address.
    pub fn document(&self, address: &Address) -> Result<Document, HttpError> {
        let json = self.get(address, DOCUMENT, MAX_DOCUMENT)?;
        serde_json::from_slice(&json).map_err(|_| HttpError::Document)
    }

    fn ask(&self, address: &Address, path: &str, tag: Option<&[u8; 32]>, limit: u64) -> Result<Found, HttpError> {
        use bitcoin::hex::DisplayHex;
        let time = self.limit.saturating_add(more_time(limit));
        let mut request = self.agent.get(&format!("{address}{path}")).timeout(time);
        if let Some(tag) = tag {
            request = request.set("If-None-Match", &format!("\"{}\"", tag.as_hex()));
        }
        let response = match request.call() {
            Ok(response) | Err(ureq::Error::Status(_, response)) => response,
            Err(ureq::Error::Transport(e)) => return Err(e.into()),
        };
        match response.status() {
            200 => body(response, limit).map(Found::New),
            304 if tag.is_some() => Ok(Found::Same),
            status => {
                let wait = response.header("Retry-After").and_then(|value| value.trim().parse().ok());
                Err(HttpError::Status { status, word: word(response), wait })
            }
        }
    }
}

fn body(response: Response, limit: u64) -> Result<Vec<u8>, HttpError> {
    let mut body = vec![];
    // the limit holds for the bytes after the decompression
    let count = response.into_reader().take(limit.saturating_add(1)).read_to_end(&mut body)?;
    if count as u64 > limit { Err(HttpError::TooLong(limit)) } else { Ok(body) }
}

/// The word that names the error in the interface of a publisher. The user sees no other text of a stranger.
fn word(response: Response) -> Option<String> {
    #[derive(Deserialize)]
    struct Problem {
        error: String,
    }
    let Problem { error } = serde_json::from_slice(&body(response, MAX_DOCUMENT).ok()?).ok()?;
    let is_word = error.len() <= MAX_WORD && error.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
    is_word.then_some(error)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::test_server::{TestServer, answer};

    #[test]
    fn the_address_of_a_publisher() {
        let read = |text: &str| text.parse::<Address>().map(|address| (address.to_string(), address.is_local()));
        for (text, is_local) in [
            ("https://publisher.example", false),
            ("https://publisher.example:8443/names", false),
            ("http://127.0.0.1:8353", true),
            ("http://localhost:8353", true),
            ("http://[::1]:8353", true),
            ("https://localhost", true),
            ("https://[::ffff:7f00:1]", true),
        ] {
            assert_eq!(read(text), Ok((text.into(), is_local)));
        }
        assert_eq!(read("https://PUBLISHER.example"), Ok(("https://publisher.example".into(), false)));
        for text in [
            "",
            "publisher.example",
            "http://publisher.example",
            "http://127.0.0.1.example",
            "http://localhost@publisher.example",
            "https://user@publisher.example",
            "https://publisher.example/",
            "https://publisher.example?a=b",
            "https://publisher.example#a",
            "ftp://publisher.example",
            "file:///etc/passwd",
        ] {
            assert_eq!(read(text), Err(HttpError::Address), "{text}");
        }
    }

    #[test]
    fn an_answer_has_limits() {
        let client = Client::new(Duration::from_millis(500));
        let get = |bytes: Vec<u8>| client.get(&TestServer::new(move |_| bytes.clone()).address(), "/a", 100);
        assert_eq!(get(answer(200, "", &[7; 100])), Ok(vec![7; 100]));
        assert_eq!(get(answer(200, "", &[7; 101])), Err(HttpError::TooLong(100)));
        // no length, and a chunk after the other
        let chunked = [&b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"[..], &b"5\r\nabcde\r\n".repeat(21)];
        assert_eq!(get(chunked.concat()), Err(HttpError::TooLong(100)));
        // a body that ends too early
        let cut = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nabc".to_vec();
        assert!(matches!(get(cut), Err(HttpError::Connection(_))));
        assert!(matches!(get(b"no answer\r\n\r\n".to_vec()), Err(HttpError::Connection(_))));

        // neither a redirect nor an answer that nobody asked for
        let status = |status, word: Option<&str>, wait| HttpError::Status { status, word: word.map(Into::into), wait };
        let other = TestServer::new(|_| answer(200, "", b"secret"));
        let location = format!("location: {}/a\r\n", other.address());
        assert_eq!(get(answer(302, &location, b"")), Err(status(302, None, None)));
        assert!(other.requests().is_empty());
        assert_eq!(get(answer(304, "", b"")), Err(status(304, None, None)));
        let problem = br#"{"error":"too-many-requests","reason":"x"}"#;
        let many = status(429, Some("too-many-requests"), Some(7));
        assert_eq!(get(answer(429, "retry-after: 7\r\n", problem)), Err(many.clone()));
        assert_eq!(many.to_string(), "the publisher answers with the status 429 (too-many-requests)");
        assert_eq!(get(answer(500, "", b"{\"error\":\"\x1b[2J\"}")), Err(status(500, None, None)));

        let silent = TestServer::new(|_| {
            loop {
                std::thread::park();
            }
        });
        let start = Instant::now();
        assert_eq!(client.get(&silent.address(), "/a", 100), Err(HttpError::TimeLimit));
        assert!(start.elapsed() < Duration::from_secs(20));
        let slow = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nabc".to_vec();
        let slow = TestServer::open(move |_| slow.clone());
        assert_eq!(client.get(&slow.address(), "/a", 100), Err(HttpError::TimeLimit));
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let closed = format!("http://{closed}").parse().unwrap();
        assert!(matches!(client.get(&closed, "/a", 100), Err(HttpError::Connection(_))));
    }

    #[test]
    fn a_large_answer_gets_more_time() {
        let server = TestServer::new(|_| {
            std::thread::sleep(Duration::from_millis(900));
            answer(200, "", b"a")
        });
        let client = Client::new(Duration::from_millis(300));
        let get = |limit: u64| client.get(&server.address(), "/a", limit);
        assert_eq!(get(BYTES_IN_SECOND - 1), Err(HttpError::TimeLimit));
        assert_eq!(get(BYTES_IN_SECOND * 5), Ok(b"a".to_vec()));
    }

    #[test]
    fn the_same_content_comes_only_once() {
        let server = TestServer::new(|request| {
            let same = request.contains(&format!("\"{}\"", "07".repeat(32)));
            if same { answer(304, "", b"") } else { answer(200, "", b"new") }
        });
        let get = |tag: [u8; 32]| Client::default().get_new(&server.address(), "/a", &tag, 100);
        assert_eq!([get([7; 32]), get([8; 32])], [Ok(Found::Same), Ok(Found::New(b"new".to_vec()))]);
        assert!(server.requests()[0].starts_with("GET /a HTTP/1.1\r\n"));
    }

    #[test]
    fn the_document_of_a_publisher() {
        let read = |json: String| {
            let server = TestServer::new(move |_| answer(200, "", json.as_bytes()));
            Client::default().document(&server.address())
        };
        let id = "ab".repeat(32);
        let text = format!(r#"{{"interface":"https://a.example","paidRoot":"{id}","freeRoot":null,"new":1}}"#);
        let expected = Document { interface: "https://a.example".into(), paid_root: Some([0xab; 32]), free_root: None };
        assert_eq!(read(text.clone()), Ok(expected));
        for wrong in ["".into(), "[]".into(), text.replace(&id, "ab"), text.replace("interface", "address")] {
            assert_eq!(read(wrong), Err(HttpError::Document));
        }
    }
}
