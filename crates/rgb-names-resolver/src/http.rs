//! Reads the interface of a nameserver or a mirror, and sends proofs and texts to a nameserver. The answers come from a
//! stranger, so their size and time have limits.
use std::error::Error;
use std::fmt;
use std::io::{self, Read};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use ureq::{Agent, AgentBuilder, Request, Response, Transport};

/// The time for one complete answer.
pub const TIME_LIMIT: Duration = Duration::from_secs(60);
/// The slowest transfer of a large proof that a time limit allows.
const BYTES_IN_SECOND: u64 = 256 * 1024;
/// The status for an upload that fails a check.
const REFUSED: u16 = 422;
/// The document in which a nameserver names its address and its roots.
pub const DOCUMENT: &str = "/.well-known/rgb-names.json";
/// The most bytes of this document and of an answer with an error.
const MAX_DOCUMENT: u64 = 64 * 1024;
/// The most characters of the word that names an error.
const MAX_WORD: usize = 40;
/// The most characters of a text that comes from a stranger.
const MAX_REASON: usize = 300;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    #[error(
        "the address of a nameserver starts with https://, or with http:// on this computer, and it has no user, no \
         question mark and no slash at the end"
    )]
    Address,
    #[error("no connection to the nameserver: {0}")]
    Connection(String),
    #[error("the nameserver does not give a complete answer in time")]
    TimeLimit,
    #[error("the answer of the nameserver has more than {0} bytes")]
    TooLong(u64),
    /// `word` is the name of the error in the interface. `wait` is the number of seconds until a new try has a sense.
    #[error("the nameserver answers with the status {status}{}", word.as_ref().map(|w| format!(" ({w})")).unwrap_or_default())]
    Status { status: u16, word: Option<String>, wait: Option<u64> },
    /// The nameserver has checked an upload and refuses it. `check` is the number of the failed check.
    #[error("{}{reason}", check.map(|check| format!("check {check}: ")).unwrap_or_default())]
    Refused { check: Option<u8>, reason: String },
    #[error("the nameserver gives no readable document about its roots")]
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
        let name = host.trim_end_matches('.');
        let is_local = name == "localhost" || name.ends_with(".localhost") || ip.is_ok_and(|ip| is_own(&ip));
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

/// What a nameserver says about itself in its document.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Document {
    /// The address of the interface.
    pub interface: String,
    /// The root of the readable names. Like the free root it has 64 hexadecimal digits.
    #[serde(default, deserialize_with = "root_id")]
    pub root: Option<[u8; 32]>,
    #[serde(default, deserialize_with = "root_id")]
    pub free_root: Option<[u8; 32]>,
}

fn root_id<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<[u8; 32]>, D::Error> {
    use bitcoin::hex::FromHex;
    let text = Option::<String>::deserialize(value)?;
    let root = text.map(|text| <[u8; 32]>::from_hex(&text)).transpose();
    root.map_err(|_| serde::de::Error::custom("the root has no 64 hexadecimal digits"))
}

/// The time that an upload or an answer with this number of bytes gets beside its fixed time.
pub fn more_time(bytes: u64) -> Duration {
    Duration::from_secs(bytes / BYTES_IN_SECOND)
}

/// Counts the bytes that arrive.
struct Counted<R> {
    from: R,
    count: Arc<AtomicU64>,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let size = self.from.read(to)?;
        self.count.fetch_add(size as u64, Ordering::Relaxed);
        Ok(size)
    }
}

/// Waits for an answer as long as its bytes arrive: they add [`more_time`] to the fixed time. The question counts its
/// bytes and has an own end, because its thread can live longer than this call.
fn in_time<T: Send + 'static>(
    fixed: Duration,
    question: impl FnOnce(Arc<AtomicU64>) -> Result<T, HttpError> + Send + 'static,
) -> Result<T, HttpError> {
    let (start, count, (done, answer)) = (Instant::now(), Arc::new(AtomicU64::new(0)), mpsc::channel());
    let counter = count.clone();
    thread::Builder::new().spawn(move || done.send(question(counter)).ok())?;
    loop {
        let time = fixed.saturating_add(more_time(count.load(Ordering::Relaxed)));
        let left = time.checked_sub(start.elapsed()).ok_or(HttpError::TimeLimit)?;
        match answer.recv_timeout(left) {
            Ok(answer) => return answer,
            // the bytes that came meanwhile give more time
            Err(RecvTimeoutError::Timeout) => (),
            Err(RecvTimeoutError::Disconnected) => return Err(HttpError::Connection("no answer".into())),
        }
    }
}

/// Asks nameservers and mirrors.
#[derive(Clone, Debug)]
pub struct Client {
    agent: Agent,
    /// Keeps no connection for the next upload: one that the server closes meanwhile would lose the upload.
    uploads: Agent,
    /// The time for the start of an answer.
    limit: Duration,
    upload_limit: Duration,
    /// The header in which each request names its client.
    header: Option<String>,
}

impl Default for Client {
    fn default() -> Self {
        Client::new(TIME_LIMIT)
    }
}

impl Client {
    /// Ends each question after this time. The bytes that arrive, and those of an upload, add [`more_time`].
    pub fn new(limit: Duration) -> Self {
        // a redirect could lead to a server of this computer
        let agent = || AgentBuilder::new().redirects(0);
        let uploads = agent().max_idle_connections(0).build();
        Client { agent: agent().build(), uploads, limit, upload_limit: limit, header: None }
    }

    /// Names this computer as the client in a header, for a server that finds its clients there because a proxy stands in
    /// front of it.
    pub fn naming(self, header: Option<String>) -> Self {
        Client { header, ..self }
    }

    fn named(&self, request: Request) -> Request {
        match &self.header {
            Some(header) => request.set(header, "127.0.0.1"),
            None => request,
        }
    }

    /// Ends each question after another time than an upload, which a nameserver answers only after its checks.
    pub fn answers_in(self, limit: Duration) -> Self {
        Client { limit, ..self }
    }

    /// Ends each question and each upload after this time.
    pub fn within(self, limit: Duration) -> Self {
        Client { limit, upload_limit: limit, ..self }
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

    /// Sends the JSON form of the proof of a name. Ok means that the nameserver keeps every text of it.
    pub fn add_proof(&self, address: &Address, name: &str, proof: &str) -> Result<(), HttpError> {
        self.send("POST", &format!("{address}/v1/names/{name}"), proof)
    }

    /// Sends texts for a name whose token the nameserver has, or for an alias. Ok means that it keeps every text.
    pub fn add_texts(&self, address: &Address, name: &str, texts: &[String]) -> Result<(), HttpError> {
        let texts = serde_json::json!({ "texts": texts }).to_string();
        self.send("PUT", &format!("{address}/v1/names/{name}/record"), &texts)
    }

    fn send(&self, method: &str, url: &str, json: &str) -> Result<(), HttpError> {
        self.send_bytes(method, url, "application/json", json.as_bytes()).map(|_| ())
    }

    /// Sends a JSON question and reads at most `limit` bytes of the answer.
    pub fn post(&self, address: &Address, path: &str, json: &str, limit: u64) -> Result<Vec<u8>, HttpError> {
        self.send_and_read("POST", &format!("{address}{path}"), "application/json", json.as_bytes(), limit)
    }

    /// Uploads the bytes and gives the answer.
    pub(crate) fn send_bytes(&self, method: &str, url: &str, kind: &str, bytes: &[u8]) -> Result<Vec<u8>, HttpError> {
        self.send_and_read(method, url, kind, bytes, MAX_DOCUMENT)
    }

    fn send_and_read(
        &self,
        method: &str,
        url: &str,
        kind: &str,
        bytes: &[u8],
        limit: u64,
    ) -> Result<Vec<u8>, HttpError> {
        let time = self.upload_limit.saturating_add(more_time(bytes.len() as u64 + limit));
        let request = self.named(self.uploads.request(method, url)).timeout(time).set("Content-Type", kind);
        let response = answered(request.send_bytes(bytes))?;
        match response.status() {
            200 => body(response, limit),
            _ => Err(problem(response)),
        }
    }

    fn ask(&self, address: &Address, path: &str, tag: Option<&[u8; 32]>, limit: u64) -> Result<Found, HttpError> {
        use bitcoin::hex::DisplayHex;
        let time = self.limit.saturating_add(more_time(limit));
        let mut request = self.named(self.agent.get(&format!("{address}{path}"))).timeout(time);
        if let Some(tag) = tag {
            request = request.set("If-None-Match", &format!("\"{}\"", tag.as_hex()));
        }
        let has_tag = tag.is_some();
        in_time(self.limit, move |count| {
            let response = answered(request.call())?;
            match response.status() {
                200 => read(Counted { from: response.into_reader(), count }, limit).map(Found::New),
                304 if has_tag => Ok(Found::Same),
                _ => Err(problem(response)),
            }
        })
    }
}

/// The answer with any status.
fn answered(result: Result<Response, ureq::Error>) -> Result<Response, HttpError> {
    match result {
        Ok(response) | Err(ureq::Error::Status(_, response)) => Ok(response),
        Err(ureq::Error::Transport(e)) => Err(e.into()),
    }
}

fn body(response: Response, limit: u64) -> Result<Vec<u8>, HttpError> {
    read(response.into_reader(), limit)
}

fn read(from: impl Read, limit: u64) -> Result<Vec<u8>, HttpError> {
    let mut body = vec![];
    // the limit holds for the bytes after the decompression
    let count = from.take(limit.saturating_add(1)).read_to_end(&mut body)?;
    if count as u64 > limit { Err(HttpError::TooLong(limit)) } else { Ok(body) }
}

/// What the interface of a nameserver says about an error.
#[derive(Default, Deserialize)]
struct Problem {
    error: String,
    reason: Option<String>,
    check: Option<u8>,
    #[serde(default)]
    texts: Vec<TextProblem>,
}

#[derive(Deserialize)]
struct TextProblem {
    reason: Option<String>,
}

fn problem(response: Response) -> HttpError {
    let status = response.status();
    let wait = response.header("Retry-After").and_then(|value| value.trim().parse().ok());
    let json = body(response, MAX_DOCUMENT).unwrap_or_default();
    let Problem { error, reason, check, texts } = serde_json::from_slice(&json).unwrap_or_default();
    // the reason of a text says more than the one of the whole upload
    let reason = texts.into_iter().find_map(|text| text.reason).or(reason);
    match reason.filter(|_| status == REFUSED) {
        Some(reason) => HttpError::Refused { check, reason: plain(&reason) },
        None => HttpError::Status { status, word: Some(error).filter(|error| is_word(error)), wait },
    }
}

fn is_word(error: &str) -> bool {
    (1..=MAX_WORD).contains(&error.len()) && error.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

/// The text of a stranger in one line, with the characters that every terminal shows as they are.
pub fn plain(text: &str) -> String {
    let text = text.chars().map(|c| if c.is_whitespace() { ' ' } else { c });
    text.filter(|c| *c == ' ' || c.is_ascii_graphic()).take(MAX_REASON).collect()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use rgb_names_verify::MAX_PROOF;

    use super::*;
    use crate::test_server::{TestServer, answer};

    #[test]
    fn the_address_of_a_nameserver() {
        let read = |text: &str| text.parse::<Address>().map(|address| (address.to_string(), address.is_local()));
        for (text, is_local) in [
            ("https://nameserver.example", false),
            ("https://nameserver.example:8443/names", false),
            ("http://127.0.0.1:8353", true),
            ("http://localhost:8353", true),
            ("http://[::1]:8353", true),
            ("https://localhost", true),
            ("https://localhost.", true),
            ("https://names.localhost", true),
            ("https://localhost.example", false),
            ("https://[::ffff:7f00:1]", true),
        ] {
            assert_eq!(read(text), Ok((text.into(), is_local)));
        }
        assert_eq!(read("https://NAMESERVER.example"), Ok(("https://nameserver.example".into(), false)));
        for text in [
            "",
            "nameserver.example",
            "http://nameserver.example",
            "http://127.0.0.1.example",
            "http://localhost@nameserver.example",
            "https://user@nameserver.example",
            "https://nameserver.example/",
            "https://nameserver.example?a=b",
            "https://nameserver.example#a",
            "ftp://nameserver.example",
            "file:///etc/passwd",
        ] {
            assert_eq!(read(text), Err(HttpError::Address), "{text}");
        }
    }

    #[test]
    fn a_request_names_its_client() {
        let named = |header: Option<&str>| {
            let server = TestServer::new(|_| answer(200, "", b"{}"));
            let client = Client::default().naming(header.map(Into::into));
            client.get(&server.address(), "/a", 100).unwrap();
            client.post(&server.address(), "/b", "{}", 100).unwrap();
            let requests = server.requests();
            requests
                .iter()
                .filter(|request| request.to_ascii_lowercase().contains("\r\nx-client: 127.0.0.1\r\n"))
                .count()
        };
        assert_eq!([named(None), named(Some("X-Client"))], [0, 2]);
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
        assert_eq!(many.to_string(), "the nameserver answers with the status 429 (too-many-requests)");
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
    fn an_upload_has_an_answer() {
        let client = Client::new(Duration::from_millis(500));
        let answers = |status: u16, headers: &str, body: &str| {
            let bytes = answer(status, headers, body.as_bytes());
            // it reads one request of each connection, so an upload on a used one has no answer
            let server = TestServer::open(move |_| bytes.clone());
            let found = client.add_proof(&server.address(), "alice", r#"{"root":"ab"}"#);
            assert_eq!(client.add_texts(&server.address(), "alice", &["a\nb".into()]), found);
            let [proof, texts] = &server.requests()[..] else { panic!("two requests") };
            assert!(proof.starts_with("POST /v1/names/alice HTTP/1.1\r\n"), "{proof}");
            assert!(proof.ends_with("\r\n\r\n{\"root\":\"ab\"}"), "{proof}");
            assert!(texts.starts_with("PUT /v1/names/alice/record HTTP/1.1\r\n"), "{texts}");
            assert!(texts.ends_with("\r\n\r\n{\"texts\":[\"a\\nb\"]}"), "{texts}");
            found
        };
        let refused = |check, reason: &str| Err(HttpError::Refused { check, reason: reason.into() });
        let status =
            |status, word: Option<&str>| Err(HttpError::Status { status, word: word.map(Into::into), wait: None });
        assert_eq!(answers(200, "", r#"{"texts":[]}"#), Ok(()));
        // only the whole answer counts
        assert_eq!(answers(200, "", &"a".repeat(MAX_DOCUMENT as usize + 1)), Err(HttpError::TooLong(MAX_DOCUMENT)));
        let of_text = r#"{"error":"refused","check":6,"reason":"a","texts":[{"reason":null},{"reason":"b"}]}"#;
        assert_eq!(answers(422, "", of_text), refused(Some(6), "b"));
        assert_eq!(answers(422, "", r#"{"error":"refused","check":1,"reason":"a"}"#), refused(Some(1), "a"));
        assert_eq!(answers(422, "", r#"{"error":"refused","reason":"a"}"#).unwrap_err().to_string(), "a");
        let unclean =
            format!(r#"{{"error":"refused","check":4,"reason":"\u001b[2J\u202e{}"}}"#, "é1".repeat(MAX_REASON));
        let clean = format!("[2J{}", "1".repeat(MAX_REASON - 3));
        assert_eq!(answers(422, "", &unclean).unwrap_err().to_string(), format!("check 4: {clean}"));
        assert_eq!(answers(422, "", "a"), status(422, None));
        // another status with a reason is no result of a check
        assert_eq!(
            answers(409, "", r#"{"error":"not-kept","reason":"a","texts":[{"reason":"b"}]}"#),
            status(409, Some("not-kept"))
        );
        assert_eq!(answers(503, "", r#"{"error":"unknown","check":3,"reason":"a"}"#), status(503, Some("unknown")));
        // a proof goes to no other server
        assert_eq!(answers(307, "location: http://127.0.0.1:9/a\r\n", ""), status(307, None));
    }

    #[test]
    fn only_the_bytes_that_arrive_give_more_time() {
        let whole = 4 * BYTES_IN_SECOND + 1;
        // the first part after no time, and the last byte after the fixed time
        let get = |first: u64| {
            let server = TestServer::parts(move |_| {
                let bytes = answer(200, "", &vec![7; whole as usize]);
                let head = bytes.len() - whole as usize;
                let (first, last) = bytes.split_at(head + first as usize);
                vec![(Duration::ZERO, first.to_vec()), (Duration::from_secs(2), last.to_vec())]
            });
            let start = Instant::now();
            let found = Client::new(Duration::from_secs(1)).get(&server.address(), "/a", MAX_PROOF as u64);
            (found.map(|body| body.len() as u64), start.elapsed() < Duration::from_millis(1_900))
        };
        assert_eq!(get(whole - 1), (Ok(whole), false));
        assert_eq!(get(BYTES_IN_SECOND - 1), (Err(HttpError::TimeLimit), true));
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
    fn the_document_of_a_nameserver() {
        let read = |json: String| {
            let server = TestServer::new(move |_| answer(200, "", json.as_bytes()));
            Client::default().document(&server.address())
        };
        let id = "ab".repeat(32);
        let text = format!(r#"{{"interface":"https://a.example","root":"{id}","freeRoot":null,"new":1}}"#);
        let expected = Document { interface: "https://a.example".into(), root: Some([0xab; 32]), free_root: None };
        assert_eq!(read(text.clone()), Ok(expected));
        for wrong in ["".into(), "[]".into(), text.replace(&id, "ab"), text.replace("interface", "address")] {
            assert_eq!(read(wrong), Err(HttpError::Document));
        }
    }
}
