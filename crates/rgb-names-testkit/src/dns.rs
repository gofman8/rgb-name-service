//! A DNS server with a root and one zone below it, each with an own key. It answers as a recursive server.
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use hickory_proto::dnssec::crypto::EcdsaSigningKey;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, RRSIG};
use hickory_proto::dnssec::{Algorithm, DigestType, DnssecSigner, SigningKey};
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use rgb_names::input::address_name;
use time::OffsetDateTime;

use crate::server::start;

/// Every name of a test ends with this zone.
const ZONE: &str = "example.";
const TTL: u32 = 300;
/// How long a signature is valid. The time of the check lies in the middle.
const VALID: Duration = Duration::from_secs(2 * 86_400);
/// The longest string in a text record.
const STRING: usize = 255;

/// The server. A copy of the value is the same server.
#[derive(Clone)]
pub struct TestZone {
    pub address: SocketAddr,
    /// The key of the root as the text of a DS record.
    pub anchor: String,
    content: Arc<Mutex<Content>>,
}

struct Content {
    root: DnssecSigner,
    zone: DnssecSigner,
    /// The first second of the signatures.
    from: OffsetDateTime,
    texts: BTreeMap<String, String>,
    queries: Vec<String>,
}

fn signer(name: &str) -> DnssecSigner {
    let kind = Algorithm::ECDSAP256SHA256;
    let key = EcdsaSigningKey::generate_pkcs8(kind).expect("a new key");
    let key = EcdsaSigningKey::from_pkcs8(&key, kind).expect("the key");
    let public = DNSKEY::from_key(&key.to_public_key().expect("the public key"));
    DnssecSigner::new(public, Box::new(key), Name::from_ascii(name).expect("a zone"), VALID)
}

fn digest(signer: &DnssecSigner) -> DS {
    let public = signer.key().to_public_key().expect("the public key");
    DS::from_key(&public, signer.signer_name(), DigestType::SHA256).expect("a digest")
}

impl TestZone {
    /// New keys sign everything around this time in Unix seconds.
    pub fn new(now: u64) -> Self {
        let (root, zone) = (signer("."), signer(ZONE));
        let ds = digest(&root);
        let hex: String = ds.digest().iter().map(|byte| format!("{byte:02x}")).collect();
        let anchor = format!("{} {} {} {hex}", ds.key_tag(), u8::from(ds.algorithm()), u8::from(ds.digest_type()));
        let now = i64::try_from(now).ok().and_then(|now| OffsetDateTime::from_unix_timestamp(now).ok());
        let from = now.expect("a time of a test") - VALID / 2;
        let content = Content { root, zone, from, texts: BTreeMap::new(), queries: vec![] };
        let content = Arc::new(Mutex::new(content));
        let own = content.clone();
        let address = start(move |stream| serve(stream, &own)).parse().expect("an address");
        TestZone { address, anchor, content }
    }

    fn content(&self) -> MutexGuard<'_, Content> {
        self.content.lock().expect("no panic")
    }

    /// Puts the payment instruction of `name@domain` in the place of an old one.
    pub fn set(&self, name: &str, uri: &str) {
        self.content().texts.insert(owner(name), uri.into());
    }

    /// Puts the address of the log of a domain in the place of an old one.
    pub fn set_address(&self, domain: &str, address: &str) {
        self.content().texts.insert(format!("{}.", address_name(domain)), address.into());
    }

    pub fn remove(&self, name: &str) {
        self.content().texts.remove(&owner(name));
    }

    /// The names of the queries since the last call.
    pub fn queries(&self) -> Vec<String> {
        std::mem::take(&mut self.content().queries)
    }
}

/// The name of the text record for `name@domain`.
fn owner(name: &str) -> String {
    let (name, domain) = name.split_once('@').expect("a name with its domain");
    format!("{name}.user._bitcoin-payment.{domain}.")
}

impl Content {
    /// The record of this name and the signer of its zone.
    fn find(&self, name: &str, kind: RecordType) -> Option<(RData, &DnssecSigner)> {
        let key = |signer: &DnssecSigner| RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey()));
        match (kind, name) {
            (RecordType::DNSKEY, ".") => Some((key(&self.root), &self.root)),
            (RecordType::DNSKEY, ZONE) => Some((key(&self.zone), &self.zone)),
            (RecordType::DS, ZONE) => Some((RData::DNSSEC(DNSSECRData::DS(digest(&self.zone))), &self.root)),
            (RecordType::TXT, _) => {
                let strings = self.texts.get(name)?.as_bytes().chunks(STRING).map(<[u8]>::to_vec);
                Some((RData::TXT(TXT::try_new(strings).ok()?), &self.zone))
            }
            _ => None,
        }
    }

    fn answer(&mut self, query: &[u8]) -> Option<Vec<u8>> {
        let mut query = Message::from_vec(query).ok()?;
        let question = query.queries.pop()?;
        let name = question.name().to_ascii().to_lowercase();
        self.queries.push(name.clone());
        let mut answer = Message::response(query.metadata.id, OpCode::Query);
        (answer.metadata.recursion_available, answer.metadata.authentic_data) = (true, true);
        match self.find(&name, question.query_type()) {
            Some((data, signer)) => {
                let mut records = RecordSet::with_ttl(question.name().clone(), question.query_type(), TTL);
                records.add_rdata(data);
                let signature = RRSIG::from_rrset(&records, DNSClass::IN, self.from, signer).ok()?;
                let signature = RData::DNSSEC(DNSSECRData::RRSIG(signature));
                answer.add_answers(records.records_without_rrsigs().cloned());
                answer.add_answer(Record::from_rdata(question.name().clone(), TTL, signature));
            }
            None => answer.metadata.response_code = ResponseCode::NXDomain,
        }
        answer.add_query(question);
        answer.to_vec().ok()
    }
}

fn serve(mut stream: TcpStream, content: &Mutex<Content>) -> Option<()> {
    loop {
        let mut length = [0; 2];
        stream.read_exact(&mut length).ok()?;
        let mut query = vec![0; u16::from_be_bytes(length).into()];
        stream.read_exact(&mut query).ok()?;
        let answer = content.lock().ok()?.answer(&query)?;
        let length = u16::try_from(answer.len()).ok()?;
        stream.write_all(&[&length.to_be_bytes()[..], &answer].concat()).ok()?;
    }
}
