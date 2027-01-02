//! What the wallet asks a nameserver for, and the two kinds of nameservers: one with an HTTP interface, and a folder.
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

/// The word of a nameserver for a name that it does not have.
const NO_NAME: &str = "no-name";
/// The time for the start of an answer. The wallet is closed for other programs meanwhile.
const ANSWER: Duration = Duration::from_secs(20);
/// How long an open nameserver does not ask its server again that gave no answer.
const REST: Duration = Duration::from_secs(60);

/// A nameserver. The wallet trusts none of its answers.
pub trait Nameserver: Send {
    /// Its address in the settings of the wallet.
    fn address(&self) -> &str;

    /// The signed texts that it has for a name. A name that it does not know has none.
    fn texts(&self, name: &str) -> Result<Vec<String>, NameserverError>;

    /// Offers a proof. Ok means that the nameserver keeps every text of it.
    fn send(&self, proof: &Proof) -> Result<(), NameserverError>;

    /// The contract IDs of the roots whose names it takes. None for the names of every root.
    fn roots(&self) -> Result<Option<Vec<[u8; 32]>>, NameserverError> {
        Ok(None)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NameserverError {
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

/// The nameserver with this text in the settings: the address of an HTTP interface, or else a folder.
pub fn open(text: &str) -> Result<Box<dyn Nameserver>, WalletError> {
    if !text.contains("://") {
        return Ok(Box::new(FolderNameserver::new(text)));
    }
    let wrong = |e: HttpError| WalletError::NameserverAddress { address: text.to_owned(), why: e.to_string() };
    Ok(Box::new(HttpNameserver::new(&text.parse().map_err(wrong)?, Client::default().answers_in(ANSWER))))
}

pub(crate) fn open_all(texts: &[String]) -> Result<Vec<Box<dyn Nameserver>>, WalletError> {
    texts.iter().map(|text| open(text)).collect()
}

/// A folder with the file `<name>.json` for the proof of each name. Another program can serve or copy it.
pub struct FolderNameserver {
    address: String,
}

impl FolderNameserver {
    pub fn new(folder: &str) -> Self {
        FolderNameserver { address: folder.to_owned() }
    }

    fn file(&self, name: &str) -> PathBuf {
        Path::new(&self.address).join(format!("{name}.json"))
    }
}

fn no_answer(error: impl ToString) -> NameserverError {
    NameserverError::NoAnswer(error.to_string())
}

impl Nameserver for FolderNameserver {
    fn address(&self) -> &str {
        &self.address
    }

    fn texts(&self, name: &str) -> Result<Vec<String>, NameserverError> {
        fs::read_dir(&self.address).map_err(no_answer)?;
        match fs::read(self.file(name)) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(vec![]),
            json => Ok(Proof::from_json(&json.map_err(no_answer)?).map_err(no_answer)?.texts),
        }
    }

    fn send(&self, proof: &Proof) -> Result<(), NameserverError> {
        let json = proof.to_json().map_err(|e| NameserverError::Refused(e.to_string()))?;
        write_public(&self.file(&proof.name), json.as_bytes()).map_err(no_answer)
    }

    fn roots(&self) -> Result<Option<Vec<[u8; 32]>>, NameserverError> {
        fs::read_dir(&self.address).map(|_| None).map_err(no_answer)
    }
}

/// A nameserver with the HTTP interface of `rgb-names nameserver`.
pub struct HttpNameserver {
    address: String,
    server: Address,
    client: Client,
    /// The end of the rest after a question without an answer, and why there was none.
    rest: RefCell<Option<(Instant, HttpError)>>,
}

impl HttpNameserver {
    pub fn new(server: &Address, client: Client) -> Self {
        HttpNameserver { address: server.to_string(), server: server.clone(), client, rest: RefCell::new(None) }
    }

    /// One silent nameserver takes the time of one question from the other work of the wallet, not one for each name.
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

impl HttpNameserver {
    /// The roots that the nameserver names in its document.
    fn served(&self) -> Result<Vec<[u8; 32]>, NameserverError> {
        let document = self.ask(|client, server| client.document(server)).map_err(no_answer)?;
        Ok(document.root.into_iter().chain(document.free_root).collect())
    }
}

/// Why a nameserver does not keep a proof. Only a refusal that a new try does not change is one.
fn refusal(error: HttpError) -> NameserverError {
    match error {
        HttpError::Refused { check: Some(check::ROOT), .. } => NameserverError::OtherRoot,
        HttpError::Refused { .. } | HttpError::Status { status: 400 | 403 | 413, .. } => {
            NameserverError::Refused(error.to_string())
        }
        HttpError::Status { status: 409, .. } => NameserverError::NotKept,
        _ => no_answer(error),
    }
}

impl Nameserver for HttpNameserver {
    fn address(&self) -> &str {
        &self.address
    }

    fn texts(&self, name: &str) -> Result<Vec<String>, NameserverError> {
        let limit = if label::has_alias_form(name) { MAX_FREE_PROOF } else { MAX_PROOF };
        match self.ask(|client, server| client.get(server, &format!("/v1/names/{name}"), limit as u64)) {
            Ok(json) => Ok(Proof::from_json(&json).map_err(no_answer)?.texts),
            // the same status without the word comes from another program, such as a proxy in front of the nameserver
            Err(HttpError::Status { status: 404, word: Some(word), .. }) if word == NO_NAME => Ok(vec![]),
            Err(e) => Err(no_answer(e)),
        }
    }

    fn send(&self, proof: &Proof) -> Result<(), NameserverError> {
        match self.ask(|client, server| client.add_texts(server, &proof.name, &proof.texts)) {
            // the nameserver does not know the name, or an earlier holder of it
            Err(HttpError::Refused { .. } | HttpError::Status { status: 404, .. }) => {
                // a token has up to several megabytes, which only a nameserver of its root gets
                if !self.served()?.contains(&proof.root) {
                    return Err(NameserverError::OtherRoot);
                }
                let json = proof.to_json().map_err(|e| NameserverError::Refused(e.to_string()))?;
                self.ask(|client, server| client.add_proof(server, &proof.name, &json)).map_err(refusal)
            }
            answer => answer.map_err(refusal),
        }
    }

    fn roots(&self) -> Result<Option<Vec<[u8; 32]>>, NameserverError> {
        self.served().map(Some)
    }
}

/// The roots of the wallet whose names a nameserver takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roots {
    pub paid: bool,
    pub free: bool,
}

/// A nameserver of the settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameserverStatus {
    pub address: String,
    pub roots: Result<Roots, NameserverError>,
}

impl Wallet {
    /// Asks each nameserver for its roots.
    pub fn nameservers(&self) -> Vec<NameserverStatus> {
        let status = |nameserver: &dyn Nameserver| NameserverStatus {
            address: nameserver.address().to_owned(),
            roots: self.roots_of(nameserver),
        };
        self.nameservers.iter().map(|nameserver| status(&**nameserver)).collect()
    }

    fn roots_of(&self, nameserver: &dyn Nameserver) -> Result<Roots, NameserverError> {
        let roots = nameserver.roots()?;
        let takes = |id: Option<[u8; 32]>| roots.as_ref().is_none_or(|roots| id.is_some_and(|id| roots.contains(&id)));
        Ok(Roots { paid: takes(Some(self.settings.root_id)), free: takes(free_root_id(self.settings.network)) })
    }

    /// Adds a nameserver to the settings. The next [`Wallet::advance`] sends it every record. It must answer and serve
    /// a root of this wallet, because the wallet signs no record while one of its nameservers is silent.
    pub fn add_nameserver(&mut self, text: &str) -> Result<NameserverStatus, WalletError> {
        let nameserver = open(text)?;
        let address = nameserver.address().to_owned();
        if self.has_nameserver(&address) {
            return Err(WalletError::KnownNameserver(address));
        }
        match self.roots_of(&*nameserver) {
            Err(why) => Err(WalletError::Nameserver { address, why }),
            Ok(Roots { paid: false, free: false }) => Err(WalletError::NameserverRoot(address)),
            Ok(roots) => {
                let mut nameservers = self.settings.nameservers.clone();
                nameservers.push(address.clone());
                self.change_nameservers(nameservers)?;
                Ok(NameserverStatus { address, roots: Ok(roots) })
            }
        }
    }

    /// Takes a nameserver out of the settings, also one that does not answer. The wallet does not wait for it any more.
    pub fn remove_nameserver(&mut self, text: &str) -> Result<(), WalletError> {
        let address = open(text)?.address().to_owned();
        if !self.has_nameserver(&address) {
            return Err(WalletError::NotNameserver(address));
        }
        let others = self.settings.nameservers.iter().filter(|text| !is_at(text, &address));
        self.change_nameservers(others.cloned().collect())
    }

    fn has_nameserver(&self, address: &str) -> bool {
        self.settings.nameservers.iter().any(|text| is_at(text, address))
    }

    /// The next [`Wallet::advance`] looks at the nameservers of every record, and at what they have of the log.
    fn change_nameservers(&mut self, nameservers: Vec<String>) -> Result<(), WalletError> {
        let opened = open_all(&nameservers)?;
        self.names = None;
        self.change(|state| {
            state.given = None;
            for record in state.records.values_mut() {
                record.kept_by.retain(|address| opened.iter().any(|nameserver| nameserver.address() == address));
                record.other_root.clear();
                record.looked = 0;
            }
        })?;
        let settings = Settings { nameservers, ..self.settings.clone() };
        write_json(&self.folder.join(SETTINGS), &settings)?;
        (self.nameservers, self.settings) = (opened, settings);
        Ok(())
    }
}

/// True if this text of the settings means the address. Two texts can mean one address.
fn is_at(text: &str, address: &str) -> bool {
    open(text).is_ok_and(|nameserver| nameserver.address() == address)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use bitcoin::hex::DisplayHex;
    use rgb_names::root::ChainNet;
    use rgb_names_chain::Limits;
    use serde_json::json;

    use super::*;
    use crate::store::Record;
    use crate::{WalletError, nameserver};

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

        fn nameserver(&self) -> HttpNameserver {
            HttpNameserver::new(&self.address, Client::default())
        }
    }

    const GET: &str = "GET /v1/names/alice";
    const PUT: &str = "PUT /v1/names/alice/record";
    const POST: &str = "POST /v1/names/alice";
    const DOCUMENT: &str = "GET /.well-known/rgb-names.json";
    const NO_SUCH_NAME: &str = r#"{"error":"no-name","reason":"a"}"#;

    fn alice() -> Proof {
        Proof { root: [1; 32], name: "alice".into(), consignment: Some(vec![7]), texts: vec!["a\nb".into()] }
    }

    #[test]
    fn only_the_nameserver_itself_can_say_that_a_name_has_no_texts() {
        let server = Server::new();
        let texts = |status: u16, body: &str| {
            server.answers(&[(GET, status, body)]);
            server.nameserver().texts("alice")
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
            let Err(NameserverError::NoAnswer(found)) = texts(status, body) else { panic!("{status} {body}") };
            assert!(found.contains(why), "{found}");
        }
        server.answers(&[]);
        assert!(matches!(server.nameserver().texts("alice"), Err(NameserverError::NoAnswer(_))));
    }

    #[test]
    fn a_nameserver_gets_the_token_only_if_the_texts_are_not_enough() {
        let server = Server::new();
        let send = |answers: &[(&'static str, u16, &str)]| {
            server.answers(answers);
            let sent = server.nameserver().send(&alice());
            (sent, server.requests())
        };
        let refused = |why: &str| Err(NameserverError::Refused(why.into()));
        assert_eq!(send(&[(PUT, 200, "{}")]), (Ok(()), vec![PUT.into()]));
        let other_holder = r#"{"error":"refused","check":6,"reason":"the text names another holder"}"#;
        let document = |root: u8| format!(r#"{{"interface":"a","root":null,"freeRoot":"{}"}}"#, [root; 32].as_hex());
        for (status, body) in [(404, NO_SUCH_NAME), (422, other_holder)] {
            for (answer, expected) in [
                ((200, "{}"), Ok(())),
                ((422, r#"{"error":"refused","check":4,"reason":"b"}"#), refused("check 4: b")),
                ((422, r#"{"error":"refused","check":1,"reason":"b"}"#), Err(NameserverError::OtherRoot)),
                ((409, r#"{"error":"not-kept","reason":"b"}"#), Err(NameserverError::NotKept)),
                (
                    (413, r#"{"error":"too-large","reason":"b"}"#),
                    refused("the nameserver answers with the status 413 (too-large)"),
                ),
            ] {
                let sent = send(&[(PUT, status, body), (DOCUMENT, 200, &document(1)), (POST, answer.0, answer.1)]);
                assert_eq!(sent, (expected, [PUT, DOCUMENT, POST].map(String::from).to_vec()));
            }
            // the token goes to no nameserver of another root
            let sent = send(&[(PUT, status, body), (DOCUMENT, 200, &document(2)), (POST, 200, "{}")]);
            assert_eq!(sent, (Err(NameserverError::OtherRoot), [PUT, DOCUMENT].map(String::from).to_vec()));
            let (sent, _) = send(&[(PUT, status, body), (DOCUMENT, 503, ""), (POST, 200, "{}")]);
            assert!(matches!(sent, Err(NameserverError::NoAnswer(_))), "{sent:?}");
        }
        // the nameserver has the token, so that the proof would change nothing
        assert_eq!(send(&[(PUT, 409, "{}")]), (Err(NameserverError::NotKept), vec![PUT.into()]));
        for (status, word) in [(408, "too-slow"), (429, "too-many-texts"), (500, "internal"), (503, "unknown")] {
            let (sent, requests) = send(&[(PUT, status, &format!(r#"{{"error":"{word}","reason":"a","check":3}}"#))]);
            let why = format!("the nameserver answers with the status {status} ({word})");
            assert_eq!((sent, requests.len()), (Err(NameserverError::NoAnswer(why)), 1));
        }
    }

    #[test]
    fn a_silent_nameserver_rests() {
        let server = Server::new();
        let nameserver = server.nameserver();
        let silent = nameserver.texts("alice");
        assert!(matches!(silent, Err(NameserverError::NoAnswer(_))), "{silent:?}");
        server.answers(&[(GET, 404, NO_SUCH_NAME), (PUT, 200, "{}")]);
        assert_eq!((nameserver.texts("alice"), nameserver.send(&alice()).is_err()), (silent, true));
        assert_eq!(server.requests(), [GET]);
        // an answer that tells of a fault costs no time
        let nameserver = server.nameserver();
        server.answers(&[(GET, 503, "")]);
        assert!(nameserver.texts("alice").is_err());
        server.answers(&[(GET, 404, NO_SUCH_NAME)]);
        assert_eq!(nameserver.texts("alice"), Ok(vec![]));
        *nameserver.rest.borrow_mut() = Some((Instant::now(), HttpError::TimeLimit));
        assert_eq!(nameserver.texts("alice"), Ok(vec![]));
    }

    #[test]
    fn the_list_of_nameservers_changes() {
        let files = tempfile::tempdir().expect("a folder");
        let root = [1; 32];
        let server = Server::new();
        let (web, one) = (server.address.to_string(), files.path().join("one"));
        fs::create_dir(&one).expect("a folder");
        let one = one.to_str().expect("a path in UTF-8").to_owned();
        let mut settings = Settings {
            confirmation_depth: None,
            domains: vec![],
            root_id: root,
            network: REGTEST,
            electrum: "127.0.0.1:1".into(),
            trust_electrum: true,
            core: None,
            registrar: None,
            chains: [].into(),
            rgb_proxy: None,
            nameservers: vec!["http://nameserver.example".into()],
        };
        let folder = files.path().join("wallet");
        let wrong = Wallet::create(&folder, &settings, None);
        assert!(matches!(wrong, Err(WalletError::NameserverAddress { .. })), "{wrong:?}");
        settings.nameservers = vec![one.clone(), web.clone()];
        Wallet::create(&folder, &settings, None).expect("a wallet");
        let open = || Wallet::open(&folder, Limits::default()).expect("a wallet");

        let mut wallet = open();
        let kept_by = [one.clone(), web.clone()].into();
        let record = Record { live: true, kept_by, looked: 1_800_000_000, ..Record::default() };
        wallet.change(|state| _ = state.records.insert("alice".into(), record)).expect("a write");
        // a nameserver that is gone for ever leaves the list without an answer
        assert_eq!(wallet.remove_nameserver(&web), Ok(()));
        assert_eq!(wallet.remove_nameserver(&web), Err(WalletError::NotNameserver(web.clone())));
        assert_eq!(wallet.add_nameserver(&one), Err(WalletError::KnownNameserver(one.clone())));
        drop(wallet);
        let mut wallet = open();
        assert_eq!(wallet.records()[0].kept_by, std::slice::from_ref(&one));
        assert_eq!(wallet.records()[0].missing, Vec::<String>::new());
        let record = wallet.state().records["alice"].clone();
        assert_eq!((record.looked, record.kept_by.len()), (0, 1));
        let both = Roots { paid: true, free: true };
        assert_eq!(wallet.nameservers(), [NameserverStatus { address: one.clone(), roots: Ok(both) }]);

        let (paid, free) = (root.to_lower_hex_string(), free_root_id(REGTEST).expect("a free root"));
        let serves = |paid: Option<&str>, free: Option<[u8; 32]>| {
            let free = free.map(|id| id.to_lower_hex_string());
            let document = json!({ "interface": web, "root": paid, "freeRoot": free });
            server.answers(&[(DOCUMENT, 200, &document.to_string())]);
        };
        serves(Some(&"ab".repeat(32)), None);
        assert_eq!(wallet.add_nameserver(&web), Err(WalletError::NameserverRoot(web.clone())));
        serves(Some(&"ab".repeat(32)), Some(free));
        let status = |paid, free| NameserverStatus { address: web.clone(), roots: Ok(Roots { paid, free }) };
        assert_eq!(wallet.add_nameserver(&web.to_uppercase()), Ok(status(false, true)));
        assert_eq!(wallet.records()[0].missing, std::slice::from_ref(&web));
        serves(Some(&paid), None);
        assert_eq!(wallet.nameservers()[1], status(true, false));
        assert_eq!((wallet.remove_nameserver(&web), wallet.remove_nameserver(&one)), (Ok(()), Ok(())));
        server.answers(&[]);
        let silent = wallet.add_nameserver(&web);
        let is_silent = matches!(&silent, Err(WalletError::Nameserver { why: NameserverError::NoAnswer(_), .. }));
        assert!(is_silent, "{silent:?}");
        drop(wallet);
        // without a nameserver the wallet does not say that a record is published
        let mut wallet = open();
        assert_eq!(wallet.nameservers(), []);
        assert_eq!(wallet.advance_record("alice", 1_800_000_000), Err(WalletError::NoNameserver));
        assert!(nameserver::open(&one).is_ok());
    }

    #[test]
    fn a_folder_keeps_the_last_proof_of_each_name() {
        let folder = tempfile::tempdir().expect("a folder");
        let nameserver = FolderNameserver::new(folder.path().to_str().expect("a path in UTF-8"));
        assert_eq!(nameserver.texts("alice"), Ok(vec![]));
        let proof = |name: &str, text: &str| Proof {
            root: [1; 32],
            name: name.into(),
            consignment: None,
            texts: vec![text.into()],
        };
        for (name, text) in [("alice", "one"), ("bob", "two"), ("alice", "three")] {
            assert_eq!(nameserver.send(&proof(name, text)), Ok(()));
            assert_eq!(nameserver.texts(name), Ok(vec![text.into()]));
        }
        assert_eq!(nameserver.texts("bob"), Ok(vec!["two".into()]));

        // a damaged file is no empty list: the wallet would sign a number that loses
        fs::write(folder.path().join("bob.json"), "{").expect("a file");
        assert!(matches!(nameserver.texts("bob"), Err(NameserverError::NoAnswer(_))));
        let missing = FolderNameserver::new(folder.path().join("missing").to_str().expect("a path in UTF-8"));
        assert!(matches!(missing.texts("alice"), Err(NameserverError::NoAnswer(_))));
        assert!(matches!(missing.send(&proof("alice", "one")), Err(NameserverError::NoAnswer(_))));
    }
}
