//! The full mode: the user has the root in an own file, checks the proof of the name with an own source of Bitcoin data
//! and compares the record of the proof with the answer of the DNS.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::clock::UnixTime;
use rgb_names::input::{self, Input, Name};
use rgb_names::root::{ChainNet, MAX_FILE, PaidRoot, RootError};
use rgb_names::select::Selected;
use rgb_names::spec::free_root_id;
use rgb_names_chain::{Source, SourceError};
use rgb_names_verify::{
    MAX_CONSIGNMENT, MAX_PROOF, Proof, ProofFormError, Refusal, Verified, verify_free, verify_under,
};
use serde::Deserialize;

use crate::http::{Address, Client, Document, HttpError};
use crate::light::{self, Answer, ResolveError, Resolver};

/// The most bytes of the local file about the domains.
const MAX_DOMAINS: u64 = 1 << 20;
/// The most bytes of the proof of a free name, which has no consignment.
pub const MAX_FREE_PROOF: usize = MAX_PROOF - MAX_CONSIGNMENT.div_ceil(3) * 4;

/// Opens the source of Bitcoin data that the user chose. Only a readable name needs it.
pub type Open<'a> = &'a dyn Fn() -> Result<Box<dyn Source>, SourceError>;

#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("{file}: {why}")]
    Read { file: PathBuf, why: io::Error },
    #[error("{0}: the file has more bytes than the limit")]
    TooLong(PathBuf),
    #[error("{file}: {why}")]
    Form { file: PathBuf, why: serde_json::Error },
    #[error("{0} is no domain, or the file names it twice")]
    Domain(String),
    #[error("the ID of the paid root for {0} has no 64 hexadecimal digits")]
    RootId(String),
    #[error("{domain}: {why}")]
    Address { domain: String, why: HttpError },
}

#[derive(Debug, thiserror::Error)]
pub enum FullError {
    #[error(transparent)]
    Light(#[from] ResolveError),
    #[error("the local file has no paid root for the domain {0}")]
    NoEntry(String),
    #[error("a readable name needs a source of Bitcoin data")]
    NoSource,
    #[error(transparent)]
    File(#[from] FileError),
    #[error("the file of the paid root: {0}")]
    RootFile(#[from] RootError),
    #[error("this network has no free root")]
    NoFreeRoot,
    #[error(transparent)]
    Http(#[from] HttpError),
    /// Another computer sends the user to an address of this computer, or to one without encryption.
    #[error("the domain {0} names an interface that does not start with https:// or that is on this computer")]
    Interface(String),
    #[error(
        "the domain {domain} serves the root {}, and the root that counts is {}",
        found.map_or("none".into(), |id| id.to_lower_hex_string()), expected.as_hex()
    )]
    OtherRoot { domain: String, found: Option<[u8; 32]>, expected: [u8; 32] },
    #[error("the publisher gives an answer that is no proof: {0}")]
    Form(#[from] ProofFormError),
    #[error("the publisher gives the proof of another name")]
    OtherName,
    #[error("the source of Bitcoin data: {0}")]
    Source(#[from] SourceError),
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error("the record or its invoice ended during the check")]
    Ended,
    /// The zone is wrong, or a cache of the DNS still has an older record. `ask_again` is the end of the answer of the
    /// DNS in Unix seconds.
    #[error(
        "the DNS gives {dns} and the record that the holder signed gives {signed}; pay to neither: the DNS can be up to \
         one TTL behind, so ask again at the Unix time {}", UnixTime((*ask_again).into())
    )]
    OtherUri { dns: String, signed: String, ask_again: u64 },
}

/// The local file of the user: which root a domain serves and where a publisher or a mirror gives the proofs.
///
/// ```json
/// { "domains": { "names.example": {
///     "paidRoot": { "id": "64 hexadecimal digits", "file": "root.rgb" },
///     "publisher": "https://mirror.example"
/// } } }
/// ```
///
/// A relative path counts from the folder of the file. Without `publisher` the domain itself names its interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Domains(BTreeMap<String, Entry>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    paid_root: Option<RootFile>,
    publisher: Option<Address>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RootFile {
    id: [u8; 32],
    file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    domains: BTreeMap<String, EntryForm>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EntryForm {
    paid_root: Option<RootForm>,
    publisher: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootForm {
    id: String,
    file: PathBuf,
}

/// The bytes of a file, which can also be an endless device.
fn read_file(file: &Path, limit: u64) -> Result<Vec<u8>, FileError> {
    let error = |why| FileError::Read { file: file.into(), why };
    let mut bytes = vec![];
    let opened = File::open(file).map_err(error)?;
    let count = opened.take(limit.saturating_add(1)).read_to_end(&mut bytes).map_err(error)?;
    if count as u64 > limit { Err(FileError::TooLong(file.into())) } else { Ok(bytes) }
}

impl Domains {
    /// Reads the file and no root yet.
    pub fn read(file: &Path) -> Result<Self, FileError> {
        let json = read_file(file, MAX_DOMAINS)?;
        let form: Form = serde_json::from_slice(&json).map_err(|why| FileError::Form { file: file.into(), why })?;
        let folder = file.parent().unwrap_or(Path::new(""));
        let mut domains = BTreeMap::new();
        for (text, entry) in form.domains {
            // the domain of a name goes through the same rules
            let Ok(Input { domain, .. }) = input::read(&format!("a@{text}")) else {
                return Err(FileError::Domain(text));
            };
            let paid_root = entry.paid_root.map(|root| {
                let id = <[u8; 32]>::from_hex(&root.id).map_err(|_| FileError::RootId(domain.clone()))?;
                Ok::<_, FileError>(RootFile { id, file: folder.join(root.file) })
            });
            let publisher = entry.publisher.map(|address| address.parse()).transpose();
            let publisher = publisher.map_err(|why| FileError::Address { domain: domain.clone(), why })?;
            if domains.insert(domain, Entry { paid_root: paid_root.transpose()?, publisher }).is_some() {
                return Err(FileError::Domain(text));
            }
        }
        Ok(Domains(domains))
    }
}

/// What the six checks gave.
#[derive(Clone, Debug)]
pub enum Checked {
    Paid(Box<Verified>),
    /// No source and no root file took part.
    Free(Box<Selected>),
}

impl Checked {
    pub fn selected(&self) -> &Selected {
        match self {
            Checked::Paid(verified) => &verified.selected,
            Checked::Free(selected) => selected,
        }
    }
}

/// The payment instruction that the DNS and the holder of the name give.
#[derive(Clone, Debug)]
pub struct FullAnswer {
    /// `cache_until` also ends with the record and its delegation.
    pub answer: Answer,
    /// The contract ID of the root.
    pub root: [u8; 32],
    pub checked: Checked,
}

/// The Unix second in which the record stops to count: the earliest end of the record, its delegation and its invoice.
pub fn live_until(selected: &Selected) -> u64 {
    let delegation = selected.delegation.as_ref().map(|text| text.statement().expires);
    let invoice = selected.invoice.expiry.map(|expiry| u64::try_from(expiry).unwrap_or(0));
    [delegation, invoice].into_iter().flatten().fold(selected.record.statement().expires, u64::min)
}

/// The full mode for the domains of one local file.
#[derive(Clone, Debug)]
pub struct Full {
    resolver: Resolver,
    domains: Domains,
    client: Client,
}

/// The root that counts for a name. The user has it, and no domain can change it.
enum Root {
    Paid(Box<PaidRoot>),
    Free([u8; 32]),
}

impl Root {
    fn id(&self) -> [u8; 32] {
        match self {
            Root::Paid(root) => root.contract_id(),
            Root::Free(id) => *id,
        }
    }
}

impl Full {
    pub fn new(resolver: Resolver, domains: Domains) -> Self {
        Full { resolver, domains, client: Client::default() }
    }

    /// Uses this client for the questions to a publisher.
    pub fn with_client(self, client: Client) -> Self {
        Full { client, ..self }
    }

    /// Reads `name@domain` as [`Resolver::resolve`] does. Then it fetches the proof of the name from the publisher or
    /// the mirror, runs the six checks and compares the record that counts with the answer of the DNS.
    ///
    /// A readable name needs an entry in the local file and a source. A free name needs neither.
    pub fn resolve(
        &self,
        name: &str,
        confirmed: bool,
        network: ChainNet,
        source: Option<Open>,
        clock: impl Fn() -> u64,
    ) -> Result<FullAnswer, FullError> {
        let input = light::read(name, confirmed)?;
        let root = self.root(&input, network)?;
        if matches!(root, Root::Paid(_)) && source.is_none() {
            return Err(FullError::NoSource);
        }
        self.check(self.resolver.answer(input, network, &clock)?, &root, network, source, &clock)
    }

    fn root(&self, input: &Input, network: ChainNet) -> Result<Root, FullError> {
        match input.name {
            Name::Alias(_) => free_root_id(network).map(Root::Free).ok_or(FullError::NoFreeRoot),
            Name::Label(_) => {
                let entry = self.domains.0.get(&input.domain).and_then(|entry| entry.paid_root.as_ref());
                let RootFile { id, file } = entry.ok_or_else(|| FullError::NoEntry(input.domain.clone()))?;
                Ok(Root::Paid(Box::new(PaidRoot::read(&read_file(file, MAX_FILE)?, id, network)?)))
            }
        }
    }

    /// Fetches the proof, checks it and compares its record with the answer of the DNS.
    fn check(
        &self,
        mut answer: Answer,
        root: &Root,
        network: ChainNet,
        source: Option<Open>,
        clock: &dyn Fn() -> u64,
    ) -> Result<FullAnswer, FullError> {
        let input = &answer.input;
        let interface = self.interface(input, root)?;
        let name = input.name.text();
        let limit = if matches!(root, Root::Free(_)) { MAX_FREE_PROOF } else { MAX_PROOF };
        // the JSON form of a large proof does not stay in memory during the check
        let proof = Proof::from_json(&self.client.get(&interface, &format!("/v1/names/{name}"), limit as u64)?)?;
        if proof.name != name {
            return Err(FullError::OtherName);
        }
        let checked = match root {
            Root::Paid(root) => {
                let source = source.ok_or(FullError::NoSource)?()?;
                Checked::Paid(Box::new(verify_under(source.as_ref(), root, &proof, clock())?))
            }
            Root::Free(id) if proof.root != *id => {
                return Err(other_root(input, Some(proof.root), root));
            }
            Root::Free(_) => Checked::Free(Box::new(verify_free(network, &name, &proof.texts, clock())?)),
        };
        // the checks can take longer than the rest of the time of an invoice
        let end = live_until(checked.selected());
        if clock() >= end {
            return Err(FullError::Ended);
        }
        let signed = &checked.selected().uri;
        if *signed != answer.uri {
            let (dns, signed) = (answer.uri, signed.clone());
            return Err(FullError::OtherUri { dns, signed, ask_again: answer.cache_until });
        }
        answer.cache_until = answer.cache_until.min(end);
        Ok(FullAnswer { answer, root: root.id(), checked })
    }

    /// The interface that gives the proof. It has to serve the root that counts for the name.
    fn interface(&self, input: &Input, root: &Root) -> Result<Address, FullError> {
        let chosen = self.domains.0.get(&input.domain).and_then(|entry| entry.publisher.clone());
        let address = match &chosen {
            Some(address) => address.clone(),
            None => format!("https://{}", input.domain).parse()?,
        };
        let document = self.client.document(&address)?;
        let found = match root {
            Root::Paid(_) => document.paid_root,
            Root::Free(_) => document.free_root,
        };
        if found != Some(root.id()) {
            return Err(other_root(input, found, root));
        }
        chosen.map_or_else(|| remote_interface(input, &document), Ok)
    }
}

fn other_root(input: &Input, found: Option<[u8; 32]>, root: &Root) -> FullError {
    FullError::OtherRoot { domain: input.domain.clone(), found, expected: root.id() }
}

/// The interface that the document of a domain names.
fn remote_interface(input: &Input, document: &Document) -> Result<Address, FullError> {
    let interface = document.interface.parse::<Address>().ok().filter(|address| !address.is_local());
    interface.ok_or_else(|| FullError::Interface(input.domain.clone()))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rgb_names::select::NoAnswer;
    use rgb_names_verify::{Reason, check};
    use serde_json::json;

    use super::*;
    use crate::test_server::{FreeName, NOW, TestServer, answer, uri};

    const NETWORK: ChainNet = ChainNet::BitcoinRegtest;

    /// Reads a local file with this content.
    fn read(json: serde_json::Value) -> Result<Domains, FileError> {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("domains.json");
        fs::write(&file, json.to_string()).unwrap();
        Domains::read(&file)
    }

    fn full(domains: Domains) -> Full {
        Full::new(Resolver::new("127.0.0.1:1".parse().unwrap()), domains)
    }

    /// A user who takes the proofs for `names.example` from this server.
    fn with_publisher(server: &TestServer) -> Full {
        let domains = json!({ "names.example": { "publisher": server.address().to_string() } });
        full(read(json!({ "domains": domains })).unwrap())
    }

    /// A publisher with one document and one proof.
    fn publisher(document: String, proof: String) -> TestServer {
        TestServer::new(move |request| match request.split(' ').nth(1) {
            Some(crate::http::DOCUMENT) => answer(200, "", document.as_bytes()),
            Some(path) if path.starts_with("/v1/names/") => answer(200, "", proof.as_bytes()),
            _ => answer(404, "", b""),
        })
    }

    fn document(free_root: Option<[u8; 32]>) -> String {
        let id = free_root.map(|id| id.to_lower_hex_string());
        json!({ "interface": "https://elsewhere.example", "paidRoot": null, "freeRoot": id }).to_string()
    }

    /// The answer of the DNS for a free name with this URI.
    fn from_dns(name: &FreeName, uri: &str) -> Answer {
        let input = input::read(&format!("{}@names.example", name.alias)).unwrap();
        let invoice = rgb_names::uri::invoice(uri).unwrap();
        Answer { input, uri: uri.into(), invoice, cache_until: NOW + 300, proof: vec![] }
    }

    /// The check of a free name against the URI from the DNS. A question for Bitcoin data ends the test.
    fn check_free(
        name: &FreeName,
        dns: &str,
        document: String,
        proof: String,
        now: u64,
    ) -> Result<FullAnswer, FullError> {
        let server = publisher(document, proof);
        let answer = from_dns(name, dns);
        let root = full(Domains::default()).root(&answer.input, NETWORK).unwrap();
        let no_source: Open = &|| panic!("a free name asks a source of Bitcoin data");
        with_publisher(&server).check(answer, &root, NETWORK, Some(no_source), &|| now)
    }

    #[test]
    fn a_free_name_and_every_wrong_answer_for_it() {
        let (name, root) = (FreeName::new(7), free_root_id(NETWORK).unwrap());
        let (good, dns) = (name.proof(&[name.record(1, NOW + 1_000, &uri("a", None))]), uri("a", None));
        let run = |dns: &str, document: String, proof: &Proof, now| {
            check_free(&name, dns, document, proof.to_json().unwrap(), now)
        };
        let FullAnswer { answer, root: found, checked } = run(&dns, document(Some(root)), &good, NOW).unwrap();
        assert!(matches!(checked, Checked::Free(_)) && checked.selected().uri == dns);
        assert_eq!((answer.cache_until, found), (NOW + 300, root));

        let other = run(&uri("b", None), document(Some(root)), &good, NOW).unwrap_err();
        assert!(matches!(&other, FullError::OtherUri { dns, signed, ask_again }
            if *dns == uri("b", None) && *signed == uri("a", None) && *ask_again == NOW + 300));
        assert_eq!(
            other.to_string(),
            format!(
                "the DNS gives {} and the record that the holder signed gives {}; pay to neither: the DNS can be up to \
                 one TTL behind, so ask again at the Unix time {}",
                uri("b", None),
                uri("a", None),
                UnixTime((NOW + 300).into())
            )
        );

        // the document or the proof names another root
        for found in [None, Some([1; 32])] {
            let refused = run(&dns, document(found), &good, NOW).unwrap_err();
            assert!(
                matches!(refused, FullError::OtherRoot { found: f, expected, .. } if (f, expected) == (found, root))
            );
        }
        let refused = run(&dns, document(Some(root)), &Proof { root: [1; 32], ..good.clone() }, NOW).unwrap_err();
        assert!(matches!(refused, FullError::OtherRoot { found: Some(found), .. } if found == [1; 32]));

        // the proof of another name, also under the name of the question
        let other = FreeName::new(8);
        let foreign = other.proof(&[other.record(1, NOW + 1_000, &dns)]);
        assert!(matches!(run(&dns, document(Some(root)), &foreign, NOW), Err(FullError::OtherName)));
        let renamed = Proof { name: name.alias.clone(), ..foreign };
        let refused = run(&dns, document(Some(root)), &renamed, NOW);
        assert!(matches!(refused, Err(FullError::Refused(refusal)) if refusal.check == check::RECORD));
        assert!(run(&dns, document(Some(root)), &good, NOW + 999).is_ok());
        let refused = run(&dns, document(Some(root)), &good, NOW + 1_000).unwrap_err();
        let FullError::Refused(Refusal { check: 6, reason: Reason::Record(no), .. }) = &refused else {
            panic!("{refused}")
        };
        assert_eq!(no.why, NoAnswer::Expired);

        // no proof at all
        let refused = |document: String, proof: &str| check_free(&name, &dns, document, proof.into(), NOW).unwrap_err();
        assert!(matches!(refused(document(Some(root)), "{}"), FullError::Form(_)));
        let long = " ".repeat(MAX_FREE_PROOF + 1);
        assert!(matches!(refused(document(Some(root)), &long), FullError::Http(HttpError::TooLong(_))));
        assert!(matches!(refused("{}".into(), "{}"), FullError::Http(HttpError::Document)));
    }

    #[test]
    fn a_record_that_ends_during_the_check() {
        let name = FreeName::new(7);
        let (endless, ends) = (uri("a", None), uri("a", Some(NOW + 10)));
        // the first one to end is the invoice, the record or its delegation
        for (dns, texts) in [
            (&ends, vec![name.record(1, NOW + 1_000, &ends)]),
            (&endless, vec![name.record(1, NOW + 10, &endless)]),
            (&endless, name.delegated(NOW + 10, NOW + 1_000, &endless).to_vec()),
        ] {
            let server = publisher(document(free_root_id(NETWORK)), name.proof(&texts).to_json().unwrap());
            let answer = from_dns(&name, dns);
            let run = |later: u64| {
                let (full, asked) = (with_publisher(&server), std::cell::Cell::new(0));
                let clock = || if asked.replace(asked.get() + 1) == 0 { NOW + 9 } else { later };
                let root = full.root(&answer.input, NETWORK).unwrap();
                full.check(answer.clone(), &root, NETWORK, None, &clock)
            };
            // nobody uses the answer after this end
            assert_eq!(run(NOW + 9).unwrap().answer.cache_until, NOW + 10, "{texts:?}");
            assert!(matches!(run(NOW + 10), Err(FullError::Ended)), "{texts:?}");
        }
    }

    #[test]
    fn a_readable_name_needs_an_entry_and_a_source() {
        let folder = tempfile::tempdir().unwrap();
        fs::write(folder.path().join("root.rgb"), "no contract").unwrap();
        let id = "ab".repeat(32);
        let whole = json!({ "domains": {
            "names.example": { "paidRoot": { "id": id, "file": "root.rgb" } },
            "free.example": {},
        } });
        let file = folder.path().join("domains.json");
        fs::write(&file, whole.to_string()).unwrap();
        let full = full(Domains::read(&file).unwrap());
        let run = |name: &str| full.resolve(name, false, NETWORK, None, || NOW).unwrap_err();
        for domain in ["other.example", "free.example", "below.names.example"] {
            assert!(matches!(run(&format!("alice@{domain}")), FullError::NoEntry(found) if found == domain));
        }
        assert!(matches!(run("alice@NAMES.example"), FullError::RootFile(_)));
        fs::remove_file(folder.path().join("root.rgb")).unwrap();
        assert!(matches!(run("alice@names.example"), FullError::File(FileError::Read { .. })));
        // a free name needs no entry, so its first error is the closed port of the DNS server
        let free = format!("{}@other.example", FreeName::new(7).alias);
        assert!(matches!(run(&free), FullError::Light(ResolveError::Connection(_))));
        assert!(matches!(run("alice"), FullError::Light(ResolveError::Input(_))));
        assert!(matches!(run(&format!("{}@names.example", "a".repeat(57))), FullError::Light(ResolveError::AskFirst)));
    }

    #[test]
    fn the_local_file() {
        let id = "ab".repeat(32);
        let entry = json!({ "paidRoot": { "id": id, "file": "root.rgb" }, "publisher": "http://127.0.0.1:1" });
        let domains = read(json!({ "domains": { "Names.Example": entry } })).unwrap();
        let entry = &domains.0["names.example"];
        let root = entry.paid_root.as_ref().unwrap();
        assert_eq!((root.id, root.file.is_absolute()), ([0xab; 32], true));
        assert!(root.file.ends_with("root.rgb") && entry.publisher.is_some());
        for (json, why) in [
            (json!({}), "missing field `domains`"),
            (json!({ "domains": {}, "network": "regtest" }), "unknown field `network`"),
            (json!({ "domains": { "a..b": {} } }), "a..b is no domain"),
            (json!({ "domains": { "a.b": {}, "A.b": {} } }), "a.b is no domain, or the file names it twice"),
            (json!({ "domains": { "a.b": { "root": id } } }), "unknown field `root`"),
            (json!({ "domains": { "a.b": { "paidRoot": { "id": "ab", "file": "x" } } } }), "no 64 hexadecimal digits"),
            (json!({ "domains": { "a.b": { "publisher": "http://mirror.example" } } }), "starts with https://"),
        ] {
            let found = read(json).unwrap_err().to_string();
            assert!(found.contains(why), "{found}");
        }
        assert!(matches!(Domains::read(Path::new("/dev/zero")), Err(FileError::TooLong(_))));
        assert!(matches!(Domains::read(Path::new("/nowhere/file")), Err(FileError::Read { .. })));
    }

    #[test]
    fn a_domain_cannot_lead_to_this_computer() {
        let input = input::read("alice@names.example").unwrap();
        let interface = |address: &str| {
            let document = Document { interface: address.into(), paid_root: None, free_root: None };
            remote_interface(&input, &document).map(|address| address.to_string())
        };
        assert_eq!(interface("https://a.example/names").unwrap(), "https://a.example/names");
        for wrong in ["http://a.example", "http://127.0.0.1:8353", "https://localhost", "https://[::1]:8353", ""] {
            assert!(matches!(interface(wrong), Err(FullError::Interface(domain)) if domain == "names.example"));
        }
    }
}
