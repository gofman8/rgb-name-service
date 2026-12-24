//! What the wallet asks a publisher for, and the two kinds of publishers: one with an HTTP interface, and a folder.
use std::cell::RefCell;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rgb_names::clock::UnixTime;
use rgb_names::label;
use rgb_names::spec::free_root_id;
use rgb_names_resolver::full::MAX_FREE_PROOF;
use rgb_names_resolver::http::{Address, Client, HttpError};
use rgb_names_verify::{MAX_PROOF, Proof, check};

use crate::error::WalletError;
use crate::store::{Settings, write_json, write_public};
use crate::wallet::{SETTINGS, Wallet};

/// The word of a publisher for a name that it does not have.
const NO_NAME: &str = "no-name";
/// The time for the start of an answer. The wallet is closed for other programs meanwhile.
const ANSWER: Duration = Duration::from_secs(20);
/// How long an open publisher does not ask its server again that gave no answer.
const REST: Duration = Duration::from_secs(60);

/// A publisher. The wallet trusts none of its answers.
pub trait Publisher: Send {
    /// Its address in the settings of the wallet.
    fn address(&self) -> &str;

    /// The signed texts that it has for a name. A name that it does not know has none.
    fn texts(&self, name: &str) -> Result<Vec<String>, PublisherError>;

    /// Offers a proof. Ok means that the publisher keeps every text of it.
    fn send(&self, proof: &Proof) -> Result<(), PublisherError>;

    /// The contract IDs of the roots whose names it takes. None for the names of every root.
    fn roots(&self) -> Result<Option<Vec<[u8; 32]>>, PublisherError> {
        Ok(None)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublisherError {
    #[error("it gives no usable answer: {0}")]
    NoAnswer(String),
    #[error("it was slow, so the wallet asks it again after the Unix time {0}")]
    Rests(UnixTime),
    #[error("it refuses the proof: {0}")]
    Refused(String),
    #[error("it does not serve the root of this name, so it never keeps the record")]
    OtherRoot,
    #[error("it has a text of this holder that counts more")]
    NotKept,
}

/// The publisher with this text in the settings: the address of an HTTP interface, or else a folder.
pub fn open(text: &str) -> Result<Box<dyn Publisher>, WalletError> {
    if !text.contains("://") {
        return Ok(Box::new(FolderPublisher::new(text)));
    }
    let wrong = |e: HttpError| WalletError::PublisherAddress { address: text.to_owned(), why: e.to_string() };
    Ok(Box::new(HttpPublisher::new(&text.parse().map_err(wrong)?, Client::default().answers_in(ANSWER))))
}

pub(crate) fn open_all(texts: &[String]) -> Result<Vec<Box<dyn Publisher>>, WalletError> {
    texts.iter().map(|text| open(text)).collect()
}

/// A folder with the file `<name>.json` for the proof of each name. Another program can serve or copy it.
pub struct FolderPublisher {
    address: String,
}

impl FolderPublisher {
    pub fn new(folder: &str) -> Self {
        FolderPublisher { address: folder.to_owned() }
    }

    fn file(&self, name: &str) -> PathBuf {
        Path::new(&self.address).join(format!("{name}.json"))
    }
}

fn no_answer(error: impl ToString) -> PublisherError {
    PublisherError::NoAnswer(error.to_string())
}

impl Publisher for FolderPublisher {
    fn address(&self) -> &str {
        &self.address
    }

    fn texts(&self, name: &str) -> Result<Vec<String>, PublisherError> {
        fs::read_dir(&self.address).map_err(no_answer)?;
        match fs::read(self.file(name)) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(vec![]),
            json => Ok(Proof::from_json(&json.map_err(no_answer)?).map_err(no_answer)?.texts),
        }
    }

    fn send(&self, proof: &Proof) -> Result<(), PublisherError> {
        let json = proof.to_json().map_err(|e| PublisherError::Refused(e.to_string()))?;
        write_public(&self.file(&proof.name), json.as_bytes()).map_err(no_answer)
    }

    fn roots(&self) -> Result<Option<Vec<[u8; 32]>>, PublisherError> {
        fs::read_dir(&self.address).map(|_| None).map_err(no_answer)
    }
}

/// A publisher with the HTTP interface of `rgb-names publisher`.
pub struct HttpPublisher {
    address: String,
    server: Address,
    client: Client,
    /// The end of the rest after a question without an answer, and why there was none.
    rest: RefCell<Option<(Instant, HttpError)>>,
}

impl HttpPublisher {
    pub fn new(server: &Address, client: Client) -> Self {
        HttpPublisher { address: server.to_string(), server: server.clone(), client, rest: RefCell::new(None) }
    }

    /// One silent publisher takes the time of one question from the other work of the wallet, not one for each name.
    fn ask<T>(&self, question: impl FnOnce(&Client, &Address) -> Result<T, HttpError>) -> Result<T, HttpError> {
        if let Some((end, why)) = &*self.rest.borrow()
            && Instant::now() < *end
        {
            return Err(why.clone());
        }
        let answer = question(&self.client, &self.server);
        if let Err(why @ (HttpError::Connection(_) | HttpError::TimeLimit)) = &answer {
            self.rest.replace(Some((Instant::now() + REST, why.clone())));
        }
        answer
    }
}

impl HttpPublisher {
    /// The roots that the publisher names in its document.
    fn served(&self) -> Result<Vec<[u8; 32]>, PublisherError> {
        let document = self.ask(|client, server| client.document(server)).map_err(no_answer)?;
        Ok(document.paid_root.into_iter().chain(document.free_root).collect())
    }
}

/// Why a publisher does not keep a proof. Only a refusal that a new try does not change is one.
fn refusal(error: HttpError) -> PublisherError {
    match error {
        HttpError::Refused { check: Some(check::ROOT), .. } => PublisherError::OtherRoot,
        HttpError::Refused { .. } | HttpError::Status { status: 400 | 403 | 413, .. } => {
            PublisherError::Refused(error.to_string())
        }
        HttpError::Status { status: 409, .. } => PublisherError::NotKept,
        _ => no_answer(error),
    }
}

impl Publisher for HttpPublisher {
    fn address(&self) -> &str {
        &self.address
    }

    fn texts(&self, name: &str) -> Result<Vec<String>, PublisherError> {
        let limit = if label::has_alias_form(name) { MAX_FREE_PROOF } else { MAX_PROOF };
        match self.ask(|client, server| client.get(server, &format!("/v1/names/{name}"), limit as u64)) {
            Ok(json) => Ok(Proof::from_json(&json).map_err(no_answer)?.texts),
            // the same status without the word comes from another program, such as a proxy in front of the publisher
            Err(HttpError::Status { status: 404, word: Some(word), .. }) if word == NO_NAME => Ok(vec![]),
            Err(e) => Err(no_answer(e)),
        }
    }

    fn send(&self, proof: &Proof) -> Result<(), PublisherError> {
        match self.ask(|client, server| client.add_texts(server, &proof.name, &proof.texts)) {
            // the publisher does not know the name, or an earlier holder of it
            Err(HttpError::Refused { .. } | HttpError::Status { status: 404, .. }) => {
                // a token has up to several megabytes, which only a publisher of its root gets
                if !self.served()?.contains(&proof.root) {
                    return Err(PublisherError::OtherRoot);
                }
                let json = proof.to_json().map_err(|e| PublisherError::Refused(e.to_string()))?;
                self.ask(|client, server| client.add_proof(server, &json)).map_err(refusal)
            }
            answer => answer.map_err(refusal),
        }
    }

    fn roots(&self) -> Result<Option<Vec<[u8; 32]>>, PublisherError> {
        self.served().map(Some)
    }
}

/// The roots of the wallet whose names a publisher takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roots {
    pub paid: bool,
    pub free: bool,
}

/// A publisher of the settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherStatus {
    pub address: String,
    pub roots: Result<Roots, PublisherError>,
}

impl Wallet {
    /// Asks each publisher for its roots.
    pub fn publishers(&self) -> Vec<PublisherStatus> {
        let status = |publisher: &dyn Publisher| PublisherStatus {
            address: publisher.address().to_owned(),
            roots: self.roots_of(publisher),
        };
        self.publishers.iter().map(|publisher| status(&**publisher)).collect()
    }

    fn roots_of(&self, publisher: &dyn Publisher) -> Result<Roots, PublisherError> {
        let roots = publisher.roots()?;
        let takes = |id: Option<[u8; 32]>| roots.as_ref().is_none_or(|roots| id.is_some_and(|id| roots.contains(&id)));
        Ok(Roots { paid: takes(Some(self.root.contract_id())), free: takes(free_root_id(self.root.network())) })
    }

    /// Adds a publisher to the settings. The next [`Wallet::advance`] sends it every record. It must answer and serve a
    /// root of this wallet, because the wallet signs no record while one of its publishers is silent.
    pub fn add_publisher(&mut self, text: &str) -> Result<PublisherStatus, WalletError> {
        let publisher = open(text)?;
        let address = publisher.address().to_owned();
        if self.has_publisher(&address) {
            return Err(WalletError::KnownPublisher(address));
        }
        match self.roots_of(&*publisher) {
            Err(why) => Err(WalletError::Publisher { address, why }),
            Ok(Roots { paid: false, free: false }) => Err(WalletError::PublisherRoot(address)),
            Ok(roots) => {
                let mut publishers = self.settings.publishers.clone();
                publishers.push(address.clone());
                self.change_publishers(publishers)?;
                Ok(PublisherStatus { address, roots: Ok(roots) })
            }
        }
    }

    /// Takes a publisher out of the settings, also one that does not answer. The wallet does not wait for it any more.
    pub fn remove_publisher(&mut self, text: &str) -> Result<(), WalletError> {
        let address = open(text)?.address().to_owned();
        if !self.has_publisher(&address) {
            return Err(WalletError::NotPublisher(address));
        }
        let others = self.settings.publishers.iter().filter(|text| !is_at(text, &address));
        self.change_publishers(others.cloned().collect())
    }

    fn has_publisher(&self, address: &str) -> bool {
        self.settings.publishers.iter().any(|text| is_at(text, address))
    }

    /// The next [`Wallet::advance`] looks at the publishers of every record.
    fn change_publishers(&mut self, publishers: Vec<String>) -> Result<(), WalletError> {
        let opened = open_all(&publishers)?;
        self.change(|state| {
            for record in state.records.values_mut() {
                record.kept_by.retain(|address| opened.iter().any(|publisher| publisher.address() == address));
                record.other_root.clear();
                record.looked = 0;
            }
        })?;
        let settings = Settings { publishers, ..self.settings.clone() };
        write_json(&self.folder.join(SETTINGS), &settings)?;
        (self.publishers, self.settings) = (opened, settings);
        Ok(())
    }
}

/// True if this text of the settings means the address. Two texts can mean one address.
fn is_at(text: &str, address: &str) -> bool {
    open(text).is_ok_and(|publisher| publisher.address() == address)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use bitcoin::hex::DisplayHex;
    use rgb_names::numbers::Numbers;
    use rgb_names::root::{ChainNet, PaidRoot, Parameters};
    use rgb_names_chain::Limits;
    use serde_json::json;

    use super::*;
    use crate::store::Record;
    use crate::{WalletError, publisher};

    const REGTEST: ChainNet = ChainNet::BitcoinRegtest;

    /// The status and the body for each method and path. Any other request ends without an answer.
    type Answers = Arc<Mutex<Vec<(&'static str, u16, String)>>>;

    /// An HTTP server with these answers, and the requests that it got.
    struct Server {
        address: Address,
        answers: Answers,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
            let address = format!("http://{}", listener.local_addr().expect("a port")).parse().expect("an address");
            let server = Server { address, answers: Answers::default(), requests: Arc::default() };
            let (answers, requests) = (server.answers.clone(), server.requests.clone());
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let (mut stream, mut head, mut length) = (BufReader::new(stream), String::new(), 0);
                    while !head.ends_with("\r\n\r\n") {
                        let start = head.len();
                        stream.read_line(&mut head).expect("a line");
                        let line = head[start..].to_ascii_lowercase();
                        length = line
                            .strip_prefix("content-length: ")
                            .map_or(length, |n| n.trim().parse().expect("a length"));
                    }
                    stream.read_exact(&mut vec![0; length]).expect("a body");
                    let request = head.split(" HTTP/1.1").next().expect("a line").to_owned();
                    let answer =
                        answers.lock().expect("the answers").iter().find(|(asked, ..)| *asked == request).cloned();
                    requests.lock().expect("the requests").push(request);
                    if let Some((_, status, body)) = answer {
                        let head =
                            format!("HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}", body.len());
                        stream.get_mut().write_all(format!("{head}\r\n\r\n{body}").as_bytes()).ok();
                    }
                }
            });
            server
        }

        fn answers(&self, answers: &[(&'static str, u16, &str)]) {
            let answers = answers.iter().map(|(request, status, body)| (*request, *status, (*body).to_owned()));
            *self.answers.lock().expect("the answers") = answers.collect();
        }

        /// The requests since the last question.
        fn requests(&self) -> Vec<String> {
            std::mem::take(&mut self.requests.lock().expect("the requests"))
        }

        fn publisher(&self) -> HttpPublisher {
            HttpPublisher::new(&self.address, Client::default())
        }
    }

    const GET: &str = "GET /v1/names/alice";
    const PUT: &str = "PUT /v1/names/alice/record";
    const POST: &str = "POST /v1/proofs";
    const DOCUMENT: &str = "GET /.well-known/rgb-names.json";
    const NO_SUCH_NAME: &str = r#"{"error":"no-name","reason":"a"}"#;

    fn alice() -> Proof {
        Proof { root: [1; 32], name: "alice".into(), consignment: Some(vec![7]), texts: vec!["a\nb".into()] }
    }

    #[test]
    fn only_the_publisher_itself_can_say_that_a_name_has_no_texts() {
        let server = Server::new();
        let texts = |status: u16, body: &str| {
            server.answers(&[(GET, status, body)]);
            server.publisher().texts("alice")
        };
        let json = alice().to_json().expect("the JSON form");
        assert_eq!(texts(200, &json), Ok(alice().texts));
        assert_eq!(texts(404, NO_SUCH_NAME), Ok(vec![]));
        for (status, body, why) in [
            (404, "", "the status 404"),
            (404, r#"{"error":"not-found"}"#, "the status 404 (not-found)"),
            (200, "", "a wrong form"),
            (200, &json[1..], "a wrong form"),
            (429, r#"{"error":"too-many-requests"}"#, "the status 429 (too-many-requests)"),
            (409, r#"{"error":"not-kept"}"#, "the status 409 (not-kept)"),
            (422, r#"{"error":"refused","check":1,"reason":"b"}"#, "check 1: b"),
            (503, r#"{"error":"busy"}"#, "the status 503 (busy)"),
            (302, "", "the status 302"),
        ] {
            let Err(PublisherError::NoAnswer(found)) = texts(status, body) else { panic!("{status} {body}") };
            assert!(found.contains(why), "{found}");
        }
        server.answers(&[]);
        assert!(matches!(server.publisher().texts("alice"), Err(PublisherError::NoAnswer(_))));
    }

    #[test]
    fn a_publisher_gets_the_token_only_if_the_texts_are_not_enough() {
        let server = Server::new();
        let send = |answers: &[(&'static str, u16, &str)]| {
            server.answers(answers);
            let sent = server.publisher().send(&alice());
            (sent, server.requests())
        };
        let refused = |why: &str| Err(PublisherError::Refused(why.into()));
        assert_eq!(send(&[(PUT, 200, "{}")]), (Ok(()), vec![PUT.into()]));
        let other_holder = r#"{"error":"refused","check":6,"reason":"the text names another holder"}"#;
        let document =
            |root: u8| format!(r#"{{"interface":"a","paidRoot":null,"freeRoot":"{}"}}"#, [root; 32].as_hex());
        for (status, body) in [(404, NO_SUCH_NAME), (422, other_holder)] {
            for (answer, expected) in [
                ((200, "{}"), Ok(())),
                ((422, r#"{"error":"refused","check":4,"reason":"b"}"#), refused("check 4: b")),
                ((422, r#"{"error":"refused","check":1,"reason":"b"}"#), Err(PublisherError::OtherRoot)),
                ((409, r#"{"error":"not-kept","reason":"b"}"#), Err(PublisherError::NotKept)),
                (
                    (413, r#"{"error":"too-large","reason":"b"}"#),
                    refused("the publisher answers with the status 413 (too-large)"),
                ),
            ] {
                let sent = send(&[(PUT, status, body), (DOCUMENT, 200, &document(1)), (POST, answer.0, answer.1)]);
                assert_eq!(sent, (expected, [PUT, DOCUMENT, POST].map(String::from).to_vec()));
            }
            // the token goes to no publisher of another root
            let sent = send(&[(PUT, status, body), (DOCUMENT, 200, &document(2)), (POST, 200, "{}")]);
            assert_eq!(sent, (Err(PublisherError::OtherRoot), [PUT, DOCUMENT].map(String::from).to_vec()));
            let (sent, _) = send(&[(PUT, status, body), (DOCUMENT, 503, ""), (POST, 200, "{}")]);
            assert!(matches!(sent, Err(PublisherError::NoAnswer(_))), "{sent:?}");
        }
        // the publisher has the token, so that the proof would change nothing
        assert_eq!(send(&[(PUT, 409, "{}")]), (Err(PublisherError::NotKept), vec![PUT.into()]));
        for (status, word) in [(408, "too-slow"), (429, "too-many-texts"), (500, "internal"), (503, "unknown")] {
            let (sent, requests) = send(&[(PUT, status, &format!(r#"{{"error":"{word}","reason":"a","check":3}}"#))]);
            let why = format!("the publisher answers with the status {status} ({word})");
            assert_eq!((sent, requests.len()), (Err(PublisherError::NoAnswer(why)), 1));
        }
    }

    #[test]
    fn a_silent_publisher_rests() {
        let server = Server::new();
        let publisher = server.publisher();
        let silent = publisher.texts("alice");
        assert!(matches!(silent, Err(PublisherError::NoAnswer(_))), "{silent:?}");
        server.answers(&[(GET, 404, NO_SUCH_NAME), (PUT, 200, "{}")]);
        assert_eq!((publisher.texts("alice"), publisher.send(&alice()).is_err()), (silent, true));
        assert_eq!(server.requests(), [GET]);
        // an answer that tells of a fault costs no time
        let publisher = server.publisher();
        server.answers(&[(GET, 503, "")]);
        assert!(publisher.texts("alice").is_err());
        server.answers(&[(GET, 404, NO_SUCH_NAME)]);
        assert_eq!(publisher.texts("alice"), Ok(vec![]));
        *publisher.rest.borrow_mut() = Some((Instant::now(), HttpError::TimeLimit));
        assert_eq!(publisher.texts("alice"), Ok(vec![]));
    }

    #[test]
    fn the_list_of_publishers_changes() {
        let files = tempfile::tempdir().expect("a folder");
        let key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let key = bitcoin::hex::FromHex::from_hex(key).expect("a key");
        let parameters = Parameters::new(REGTEST, 1_750_000_000, key, Numbers::regtest());
        let (root, contract) = PaidRoot::issue(&parameters, REGTEST).expect("a root");
        let server = Server::new();
        let (web, one) = (server.address.to_string(), files.path().join("one"));
        fs::create_dir(&one).expect("a folder");
        let one = one.to_str().expect("a path in UTF-8").to_owned();
        let mut settings = Settings {
            root_id: root.contract_id(),
            electrum: "127.0.0.1:1".into(),
            trust_electrum: true,
            core: None,
            rgb_proxy: None,
            publishers: vec!["http://publisher.example".into()],
        };
        let folder = files.path().join("wallet");
        let wrong = Wallet::create(&folder, &contract, &settings, None);
        assert!(matches!(wrong, Err(WalletError::PublisherAddress { .. })), "{wrong:?}");
        settings.publishers = vec![one.clone(), web.clone()];
        Wallet::create(&folder, &contract, &settings, None).expect("a wallet");
        let open = || Wallet::open(&folder, Limits::default()).expect("a wallet");

        let mut wallet = open();
        let kept_by = [one.clone(), web.clone()].into();
        let record = Record { live: true, kept_by, looked: 1_800_000_000, ..Record::default() };
        wallet.change(|state| _ = state.records.insert("alice".into(), record)).expect("a write");
        // a publisher that is gone for ever leaves the list without an answer
        assert_eq!(wallet.remove_publisher(&web), Ok(()));
        assert_eq!(wallet.remove_publisher(&web), Err(WalletError::NotPublisher(web.clone())));
        assert_eq!(wallet.add_publisher(&one), Err(WalletError::KnownPublisher(one.clone())));
        drop(wallet);
        let mut wallet = open();
        assert_eq!(wallet.records()[0].kept_by, std::slice::from_ref(&one));
        assert_eq!(wallet.records()[0].missing, Vec::<String>::new());
        let record = wallet.state().records["alice"].clone();
        assert_eq!((record.looked, record.kept_by.len()), (0, 1));
        let both = Roots { paid: true, free: true };
        assert_eq!(wallet.publishers(), [PublisherStatus { address: one.clone(), roots: Ok(both) }]);

        let (paid, free) = (root.contract_id().to_lower_hex_string(), free_root_id(REGTEST).expect("a free root"));
        let serves = |paid: Option<&str>, free: Option<[u8; 32]>| {
            let free = free.map(|id| id.to_lower_hex_string());
            let document = json!({ "interface": web, "paidRoot": paid, "freeRoot": free });
            server.answers(&[(DOCUMENT, 200, &document.to_string())]);
        };
        serves(Some(&"ab".repeat(32)), None);
        assert_eq!(wallet.add_publisher(&web), Err(WalletError::PublisherRoot(web.clone())));
        serves(Some(&"ab".repeat(32)), Some(free));
        let status = |paid, free| PublisherStatus { address: web.clone(), roots: Ok(Roots { paid, free }) };
        assert_eq!(wallet.add_publisher(&web.to_uppercase()), Ok(status(false, true)));
        assert_eq!(wallet.records()[0].missing, std::slice::from_ref(&web));
        serves(Some(&paid), None);
        assert_eq!(wallet.publishers()[1], status(true, false));
        assert_eq!((wallet.remove_publisher(&web), wallet.remove_publisher(&one)), (Ok(()), Ok(())));
        server.answers(&[]);
        let silent = wallet.add_publisher(&web);
        let is_silent = matches!(&silent, Err(WalletError::Publisher { why: PublisherError::NoAnswer(_), .. }));
        assert!(is_silent, "{silent:?}");
        drop(wallet);
        // without a publisher the wallet does not say that a record is published
        let mut wallet = open();
        assert_eq!(wallet.publishers(), []);
        assert_eq!(wallet.advance_record("alice", 1_800_000_000), Err(WalletError::NoPublisher));
        assert!(publisher::open(&one).is_ok());
    }

    #[test]
    fn a_folder_keeps_the_last_proof_of_each_name() {
        let folder = tempfile::tempdir().expect("a folder");
        let publisher = FolderPublisher::new(folder.path().to_str().expect("a path in UTF-8"));
        assert_eq!(publisher.texts("alice"), Ok(vec![]));
        let proof = |name: &str, text: &str| Proof {
            root: [1; 32],
            name: name.into(),
            consignment: None,
            texts: vec![text.into()],
        };
        for (name, text) in [("alice", "one"), ("bob", "two"), ("alice", "three")] {
            assert_eq!(publisher.send(&proof(name, text)), Ok(()));
            assert_eq!(publisher.texts(name), Ok(vec![text.into()]));
        }
        assert_eq!(publisher.texts("bob"), Ok(vec!["two".into()]));

        // a damaged file is no empty list: the wallet would sign a number that loses
        fs::write(folder.path().join("bob.json"), "{").expect("a file");
        assert!(matches!(publisher.texts("bob"), Err(PublisherError::NoAnswer(_))));
        let missing = FolderPublisher::new(folder.path().join("missing").to_str().expect("a path in UTF-8"));
        assert!(matches!(missing.texts("alice"), Err(PublisherError::NoAnswer(_))));
        assert!(matches!(missing.send(&proof("alice", "one")), Err(PublisherError::NoAnswer(_))));
    }
}
