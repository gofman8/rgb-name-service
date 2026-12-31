//! The zone of a nameserver: one TXT record for each name and one with the address of the nameserver, changed with dynamic
//! updates that a TSIG key signs.
use std::fmt;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::base64::Engine;
use bitcoin::base64::prelude::BASE64_STANDARD;
use hickory_proto::op::update_message::UpdateMessage;
use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::rdata::tsig::{TsigAlgorithm, TsigError};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, TSigVerifier, TSigner};
use rgb_names::input::{self, InputError};
use rgb_names::uri::{self, MAX_PUBLISHED_URI, UriError};
use rgb_names_resolver::tcp::Line;

/// The longest time that a cache keeps a record, in seconds.
pub const MAX_TTL: u32 = 300;
/// The shortest one. A record that cannot stay so long does not go into the zone.
pub const MIN_TTL: u32 = 30;
/// The time that a payer needs between the answer of the DNS and the expiry of the invoice, in seconds.
pub const PAYER_TIME: u64 = 15 * 60;
/// The time from the planned removal until no server of the zone gives the record, in seconds. It covers an update that
/// already runs, the removal behind it and the transfer to other servers.
pub const REMOVAL_TIME: u64 = 30;
/// The time for one update. A later answer is an error.
pub const TIME_LIMIT: Duration = Duration::from_secs(10);
/// The time for the whole content of the zone.
pub const READ_LIMIT: Duration = Duration::from_secs(60);

/// The longest string of a TXT record.
const MAX_STRING: usize = 255;
/// So many changes with the longest URI and the longest name fit into one message.
pub(crate) const CHANGES_IN_MESSAGE: usize = 40;
/// The shortest secret that is as strong as HMAC-SHA-256, in bytes.
const MIN_SECRET: usize = 32;
const ALGORITHM: &str = "hmac-sha256";
/// The largest difference between two clocks that a signature allows, in seconds.
const FUDGE: u16 = 300;

/// The end of a record in Unix seconds: from then on no cache gives it. An invoice without an expiry sets no end.
pub fn end(record: u64, delegation: Option<u64>, invoice: Option<i64>) -> u64 {
    let invoice = invoice.map(|expiry| u64::try_from(expiry).unwrap_or(0).saturating_sub(PAYER_TIME));
    [Some(record), delegation, invoice].into_iter().flatten().min().unwrap_or(record)
}

/// How a record stays in the zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stay {
    pub ttl: u32,
    /// Unix seconds. The nameserver removes the record then.
    pub until: u64,
}

/// The stay of a record that goes into the zone at `now`, or `None` if its end is too near.
///
/// A cache that gets the record just before the removal keeps it for the TTL, which is over at the end.
pub fn stay(end: u64, now: u64) -> Option<Stay> {
    let half = end.saturating_sub(now) / 2;
    let ttl = u32::try_from(half).unwrap_or(MAX_TTL).clamp(MIN_TTL, MAX_TTL);
    let until = end.checked_sub(u64::from(ttl) + REMOVAL_TIME)?;
    (until > now).then_some(Stay { ttl, until })
}

/// Why the server refuses a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the server does not know the TSIG key")]
    Key,
    #[error("the TSIG signature is wrong")]
    Signature,
    #[error("the clocks of the server and of this computer differ too much")]
    Clock,
    #[error("the server does not allow the message")]
    NotAllowed,
    #[error("the server does not hold the zone, or the TSIG key has no right to it")]
    Zone,
    #[error("the server reports a failure")]
    Failure,
    #[error("the server gives the error code {0}")]
    Code(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    #[error(transparent)]
    Name(#[from] InputError),
    #[error(transparent)]
    Uri(#[from] UriError),
    #[error("the URI has more than {} bytes", MAX_PUBLISHED_URI)]
    TooLong,
    #[error("the TTL is not from {} to {} seconds", MIN_TTL, MAX_TTL)]
    Ttl,
    #[error("no connection to the DNS server: {0}")]
    Connection(ErrorKind),
    #[error("the DNS server does not answer in time")]
    TimeLimit,
    #[error("the DNS server refuses the message: {0}")]
    Refused(#[from] Refusal),
    #[error("the answer of the DNS server has no valid TSIG signature")]
    NotSigned,
    #[error("the answer of the DNS server does not belong to the message")]
    Answer,
    #[error("the message for the DNS server cannot be written")]
    Message,
}

impl From<io::Error> for DnsError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::TimedOut => DnsError::TimeLimit,
            kind => DnsError::Connection(kind),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("a TSIG key has the form {}:NAME:SECRET, with the secret in Base64", ALGORITHM)]
    Form,
    #[error("the secret of the TSIG key has less than {} bytes", MIN_SECRET)]
    Short,
}

/// A TSIG key for HMAC-SHA-256. Its text has the form `hmac-sha256:NAME:SECRET`, as the tools of Knot DNS print it.
#[derive(Clone)]
pub struct Key {
    name: Name,
    secret: Vec<u8>,
}

impl FromStr for Key {
    type Err = KeyError;

    fn from_str(text: &str) -> Result<Self, KeyError> {
        let parts: Vec<&str> = text.trim().split(':').collect();
        let [ALGORITHM, name, secret] = parts[..] else { return Err(KeyError::Form) };
        let name = Name::from_ascii(name).ok().filter(|name| name.num_labels() > 0);
        let secret = BASE64_STANDARD.decode(secret).map_err(|_| KeyError::Form)?;
        if secret.len() < MIN_SECRET {
            return Err(KeyError::Short);
        }
        Ok(Key { name: name.ok_or(KeyError::Form)?, secret })
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Key({})", self.name)
    }
}

/// One change of the zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change<'a> {
    /// The URI becomes the only TXT record of the name.
    Set { name: &'a str, uri: &'a str, ttl: u32 },
    /// The name has no TXT record any more. A name without one stays as it is.
    Remove { name: &'a str },
    /// The address becomes the only one that the domain has for its log.
    Address { address: &'a str },
}

/// A TXT record of a name in the zone. A name with two records occurs twice.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Served {
    /// The label or the alias.
    pub name: String,
    pub uri: String,
    pub ttl: u32,
}

/// The zone of a domain on its primary server.
#[derive(Clone)]
pub struct Zone {
    server: SocketAddr,
    /// In lower case, without a dot at its end.
    domain: String,
    origin: Name,
    signer: TSigner,
    limit: Duration,
    read_limit: Duration,
}

impl Zone {
    pub fn new(server: SocketAddr, domain: &str, key: &Key) -> Result<Self, DnsError> {
        let domain = domain.to_ascii_lowercase();
        // the reader of a name also checks its domain
        input::read(&format!("a@{domain}"))?;
        let origin = absolute(&domain)?;
        let signer = TSigner::new(key.secret.clone(), TsigAlgorithm::HmacSha256, key.name.clone(), FUDGE);
        let signer = signer.map_err(|_| DnsError::Message)?;
        Ok(Zone { server, domain, origin, signer, limit: TIME_LIMIT, read_limit: READ_LIMIT })
    }

    /// Ends each update, and each reading of the zone, after this time.
    pub fn with_limit(self, limit: Duration) -> Self {
        Zone { limit, read_limit: limit, ..self }
    }

    /// Makes the URI the only TXT record of the name. No query sees two records or none during the change.
    pub fn set(&self, name: &str, uri: &str, ttl: u32) -> Result<(), DnsError> {
        self.change(&[Change::Set { name, uri, ttl }])
    }

    /// Removes the TXT record of the name.
    pub fn remove(&self, name: &str) -> Result<(), DnsError> {
        self.change(&[Change::Remove { name }])
    }

    /// Makes many changes with few messages. After an error only [`Zone::read`] shows which of them the zone has.
    pub fn change(&self, changes: &[Change]) -> Result<(), DnsError> {
        let changes = changes.iter().map(|change| self.records(change)).collect::<Result<Vec<_>, _>>()?;
        for part in changes.chunks(CHANGES_IN_MESSAGE) {
            let mut message = Message::query();
            message.metadata.op_code = OpCode::Update;
            message.metadata.recursion_desired = false;
            message.add_zone(Query::query(self.origin.clone(), RecordType::SOA));
            message.add_updates(part.iter().flatten().cloned());
            self.ask(message, self.limit)?.next()?;
        }
        Ok(())
    }

    /// The TXT records of all names in the zone, in the order of the names.
    pub fn read(&self) -> Result<Vec<Served>, DnsError> {
        let mut message = Message::query();
        message.metadata.recursion_desired = false;
        message.add_query(Query::query(self.origin.clone(), RecordType::AXFR));
        let mut exchange = self.ask(message, self.read_limit)?;
        let mut served = vec![];
        // the content stands between two copies of the SOA record
        let mut ends = 0;
        while ends < 2 {
            let records = exchange.next()?.answers;
            if records.is_empty() {
                return Err(DnsError::Answer);
            }
            for record in records {
                match &record.data {
                    RData::SOA(_) => ends += 1,
                    _ if ends == 0 => return Err(DnsError::Answer),
                    RData::TXT(text) => served.extend(self.served(&record, text)),
                    _ => {}
                }
            }
        }
        served.sort();
        Ok(served)
    }

    /// The records of an update that make this change.
    fn records(&self, change: &Change) -> Result<Vec<Record>, DnsError> {
        let owner = match change {
            Change::Set { name, .. } | Change::Remove { name } => {
                input::read(&format!("{name}@{}", self.domain))?.dns_name()
            }
            Change::Address { .. } => input::address_name(&self.domain),
        };
        let owner = absolute(&owner)?;
        let mut remove = Record::update0(owner.clone(), 0, RecordType::TXT);
        remove.dns_class = DNSClass::ANY;
        let (text, ttl) = match change {
            Change::Remove { .. } => return Ok(vec![remove]),
            Change::Address { address } => (address, MAX_TTL),
            Change::Set { uri, ttl, .. } => {
                uri::check(uri)?;
                if uri.len() > MAX_PUBLISHED_URI {
                    return Err(DnsError::TooLong);
                }
                if !(MIN_TTL..=MAX_TTL).contains(ttl) {
                    return Err(DnsError::Ttl);
                }
                (uri, *ttl)
            }
        };
        Ok(vec![remove, Record::from_rdata(owner, ttl, RData::TXT(strings(text)?))])
    }

    /// `None` if the owner of the record is not the place of a name of this domain.
    fn served(&self, record: &Record, text: &TXT) -> Option<Served> {
        let owner = record.name.to_ascii().to_ascii_lowercase();
        let input = input::read(&format!("{}@{}", owner.split('.').next()?, self.domain)).ok()?;
        let uri = String::from_utf8_lossy(&text.txt_data.concat()).into_owned();
        (format!("{}.", input.dns_name()) == owner).then(|| Served { name: input.name.text(), uri, ttl: record.ttl })
    }

    /// Signs the message and sends it.
    fn ask(&self, mut message: Message, limit: Duration) -> Result<Exchange, DnsError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| DnsError::Message)?.as_secs();
        let verifier = message.finalize(&self.signer, now).ok().flatten().ok_or(DnsError::Message)?;
        let bytes = message.to_vec().map_err(|_| DnsError::Message)?;
        let mut line = Line::open(self.server, limit)?;
        line.send(&bytes)?;
        Ok(Exchange { line, verifier, id: message.metadata.id, op_code: message.metadata.op_code })
    }
}

/// The name with the root of the DNS at its end.
fn absolute(name: &str) -> Result<Name, DnsError> {
    Name::from_ascii(format!("{name}.")).map_err(|_| DnsError::Message)
}

/// Splits a text into the strings of a TXT record. A reader joins them without a separator.
fn strings(text: &str) -> Result<TXT, DnsError> {
    TXT::try_new(text.as_bytes().chunks(MAX_STRING)).map_err(|_| DnsError::Message)
}

/// The answers to one message.
struct Exchange {
    line: Line,
    verifier: TSigVerifier,
    id: u16,
    op_code: OpCode,
}

impl Exchange {
    /// The next answer, which has a valid signature and no error.
    fn next(&mut self) -> Result<Message, DnsError> {
        let bytes = self.line.receive(u16::MAX)?;
        let answer = Message::from_vec(&bytes).map_err(|_| DnsError::Answer)?;
        // a server cannot sign the refusal of a key that it does not know
        if let Some(refusal) = refusal(&answer) {
            return Err(refusal.into());
        }
        self.verifier.verify(&bytes).map_err(|_| DnsError::NotSigned)?;
        if (answer.metadata.id, answer.metadata.op_code) != (self.id, self.op_code) {
            return Err(DnsError::Answer);
        }
        Ok(answer)
    }
}

fn refusal(answer: &Message) -> Option<Refusal> {
    match answer.signature().and_then(|signature| signature.data.error) {
        Some(TsigError::BadKey) => return Some(Refusal::Key),
        Some(TsigError::BadSig | TsigError::BadTrunc) => return Some(Refusal::Signature),
        Some(TsigError::BadTime) => return Some(Refusal::Clock),
        Some(TsigError::Unknown(code)) if code != 0 => return Some(Refusal::Code(code)),
        _ => {}
    }
    match answer.metadata.response_code {
        ResponseCode::NoError => None,
        ResponseCode::Refused => Some(Refusal::NotAllowed),
        // Knot DNS gives this code without a signature, also for a key that it does not know
        ResponseCode::NotAuth => Some(Refusal::Zone),
        ResponseCode::ServFail => Some(Refusal::Failure),
        code => Some(Refusal::Code(code.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::MessageType;
    use hickory_proto::rr::TSigResponseContext;
    use hickory_proto::rr::rdata::TSIG;
    use hickory_proto::rr::rdata::tsig::make_tsig_record;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn secret() -> String {
        BASE64_STANDARD.encode([7; MIN_SECRET])
    }

    fn key() -> Key {
        format!("hmac-sha256:names:{}", secret()).parse().unwrap()
    }

    fn zone() -> Zone {
        Zone::new("127.0.0.1:1".parse().unwrap(), "Names.Example", &key()).unwrap()
    }

    #[test]
    fn the_end_is_the_earliest_expiry() {
        assert_eq!(end(5_000, None, None), 5_000);
        assert_eq!(end(5_000, Some(4_000), None), 4_000);
        assert_eq!(end(5_000, Some(6_000), Some(5_900)), 5_000);
        assert_eq!(end(5_000, Some(6_000), Some(5_899)), 4_999);
        assert_eq!(end(5_000, Some(4_998), Some(5_899)), 4_998);
        assert_eq!((end(5_000, None, Some(899)), end(5_000, None, Some(-1))), (0, 0));
        assert_eq!((end(0, None, Some(i64::MAX)), end(u64::MAX, None, None)), (0, u64::MAX));
    }

    #[test]
    fn no_cache_holds_a_record_after_its_end() {
        let now = 1_000_000;
        let ttl = |left: u64| stay(now + left, now).map(|stay| stay.ttl);
        assert_eq!(
            [0, 60, 61, 62, 598, 600, 100_000].map(ttl),
            [None, None, Some(30), Some(31), Some(299), Some(300), Some(300)]
        );
        for left in 0..2_000 {
            let Some(Stay { ttl, until }) = stay(now + left, now) else { continue };
            assert!((MIN_TTL..=MAX_TTL).contains(&ttl) && until > now, "{left}");
            // a cache gets the record at the end of the slowest removal, which waited for the slowest update
            let last = until + 2 * TIME_LIMIT.as_secs();
            assert!(last + u64::from(ttl) <= now + left, "{left}");
            assert_eq!(until + REMOVAL_TIME + u64::from(ttl), now + left);
        }
        assert_eq!((stay(now - 1, now), stay(0, 0), stay(5, u64::MAX)), (None, None, None));
        assert_eq!(stay(u64::MAX, 0), Some(Stay { ttl: 300, until: u64::MAX - 330 }));
    }

    #[test]
    fn a_long_uri_has_strings_of_at_most_255_bytes() {
        for (length, parts) in [(1, vec![1]), (255, vec![255]), (256, vec![255, 1]), (900, vec![255, 255, 255, 135])] {
            let text: String = ('a'..='z').cycle().take(length).collect();
            let strings = strings(&text).unwrap();
            assert_eq!(strings.txt_data.iter().map(|s| s.len()).collect::<Vec<_>>(), parts);
            assert_eq!(strings.txt_data.concat(), text.as_bytes());
        }
    }

    #[test]
    fn changes_that_never_reach_the_server() {
        let zone = zone();
        let long = |length: usize| format!("bitcoin:?rgb={}", "a".repeat(length - "bitcoin:?rgb=".len()));
        // the server of this zone does not exist
        let sent = |result: Result<(), DnsError>| assert!(matches!(result, Err(DnsError::Connection(_))), "{result:?}");
        sent(zone.set("alice", &long(900), 300));
        sent(zone.remove("alice"));
        assert_eq!(zone.set("alice", &long(901), 300), Err(DnsError::TooLong));
        assert_eq!(zone.set("alice", "bitcoin:?lno=x", 300), Err(UriError::NoRgb.into()));
        assert_eq!([29, 301].map(|ttl| zone.set("alice", &long(20), ttl)), [Err(DnsError::Ttl); 2]);
        for name in ["", "a.b", "*", "al ice", "xn--a", "k1".repeat(30).as_str()] {
            assert!(matches!(zone.remove(name), Err(DnsError::Name(_))), "{name}");
        }
        let other = Zone::new("127.0.0.1:1".parse().unwrap(), "names.example.", &key()).map(|_| ());
        assert_eq!(other, Err(InputError::Domain.into()));
    }

    #[test]
    fn the_longest_changes_fit_into_one_message() {
        let domain = [["d".repeat(63), "e".repeat(63)].join("."), "f".repeat(30)].join(".");
        let zone = Zone::new("127.0.0.1:1".parse().unwrap(), &domain, &key()).unwrap();
        let uri = format!("bitcoin:?rgb={}", "a".repeat(MAX_PUBLISHED_URI - "bitcoin:?rgb=".len()));
        let mut message = Message::query();
        for index in 0..CHANGES_IN_MESSAGE {
            let name = format!("{index:063}");
            message.add_updates(zone.records(&Change::Set { name: &name, uri: &uri, ttl: MAX_TTL }).unwrap());
        }
        let length = message.to_vec().unwrap().len();
        assert!(length < 60_000, "{length} bytes");
    }

    #[test]
    fn the_places_of_names_in_the_zone() {
        let zone = zone();
        let served = |owner: &str| {
            let text = strings("bitcoin:?rgb=a").unwrap();
            let record = Record::from_rdata(Name::from_ascii(owner).unwrap(), 300, RData::TXT(text.clone()));
            zone.served(&record, &text).map(|served| served.name)
        };
        assert_eq!(served("alice.user._bitcoin-payment.names.example."), Some("alice".into()));
        assert_eq!(served("Alice.User._bitcoin-payment.names.example."), Some("alice".into()));
        for other in [
            "names.example.",
            "user._bitcoin-payment.names.example.",
            "*.user._bitcoin-payment.names.example.",
            "a.alice.user._bitcoin-payment.names.example.",
            "alice.user._bitcoin-payment.other.example.",
        ] {
            assert_eq!(served(other), None, "{other}");
        }
    }

    #[test]
    fn the_place_of_the_address_in_the_zone() {
        let zone = zone();
        let address = format!("https://names.example/{}", "a".repeat(300));
        let records = zone.records(&Change::Address { address: &address }).unwrap();
        let [remove, set] = &records[..] else { panic!("{records:?}") };
        let kinds = [remove, set].map(|record| (record.name.to_ascii(), record.record_type(), record.dns_class));
        let place = "_rgb-names.names.example.";
        let expected = [DNSClass::ANY, DNSClass::IN].map(|class| (place.to_owned(), RecordType::TXT, class));
        assert_eq!((kinds, set.ttl), (expected, MAX_TTL));
        let RData::TXT(text) = &set.data else { panic!("{set:?}") };
        assert_eq!(text.txt_data.concat(), address.as_bytes());
        // it is no name
        assert_eq!(zone.served(set, text), None);
    }

    #[test]
    fn the_refusals_of_a_server() {
        let answer = |code: ResponseCode, error: Option<TsigError>| {
            let mut answer = Message::query();
            answer.metadata.response_code = code;
            if let Some(error) = error {
                let mac = vec![0; 32];
                let tsig = TSIG::new(TsigAlgorithm::HmacSha256, 0, FUDGE, mac, 0, Some(error), vec![]);
                answer.set_signature(Box::new(make_tsig_record(Name::from_ascii("names").unwrap(), tsig)));
            }
            refusal(&answer)
        };
        assert_eq!(answer(ResponseCode::NoError, None), None);
        assert_eq!(answer(ResponseCode::Refused, None), Some(Refusal::NotAllowed));
        assert_eq!(answer(ResponseCode::NotAuth, None), Some(Refusal::Zone));
        assert_eq!(answer(ResponseCode::ServFail, None), Some(Refusal::Failure));
        assert_eq!(answer(ResponseCode::NotZone, None), Some(Refusal::Code(10)));
        assert_eq!(answer(ResponseCode::NotAuth, Some(TsigError::BadKey)), Some(Refusal::Key));
        assert_eq!(answer(ResponseCode::NotAuth, Some(TsigError::BadSig)), Some(Refusal::Signature));
        assert_eq!(answer(ResponseCode::NotAuth, Some(TsigError::BadTime)), Some(Refusal::Clock));
        assert_eq!(answer(ResponseCode::NotAuth, Some(TsigError::Unknown(420))), Some(Refusal::Code(420)));
    }

    /// The result of an update whose answer gets this change before the server signs it with this secret.
    fn answered(change: fn(&mut Message), secret: Option<[u8; MIN_SECRET]>) -> Result<(), DnsError> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let zone = Zone::new(listener.local_addr().unwrap(), "names.example", &key()).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0; 2];
            stream.read_exact(&mut length).unwrap();
            let mut bytes = vec![0; u16::from_be_bytes(length).into()];
            stream.read_exact(&mut bytes).unwrap();
            let update = Message::from_vec(&bytes).unwrap();
            let mut answer = Message::query();
            answer.metadata.id = update.metadata.id;
            (answer.metadata.message_type, answer.metadata.op_code) = (MessageType::Response, OpCode::Update);
            change(&mut answer);
            if let Some(secret) = secret {
                let signer = TSigner::new(secret.to_vec(), TsigAlgorithm::HmacSha256, key().name, FUDGE).unwrap();
                let request = &update.signature().unwrap().data;
                let context =
                    TSigResponseContext::new(answer.metadata.id, request.time, signer, request.mac.clone(), None);
                answer.set_signature(context.sign(&answer.to_vec().unwrap()).unwrap());
            }
            let answer = answer.to_vec().unwrap();
            stream.write_all(&[&(answer.len() as u16).to_be_bytes(), &answer[..]].concat()).unwrap();
        });
        let result = zone.remove("alice");
        server.join().unwrap();
        result
    }

    #[test]
    fn only_a_signed_answer_to_the_message_counts() {
        let good = Some([7; MIN_SECRET]);
        assert_eq!(answered(|_| {}, good), Ok(()));
        assert_eq!(answered(|_| {}, Some([8; MIN_SECRET])), Err(DnsError::NotSigned));
        assert_eq!(answered(|_| {}, None), Err(DnsError::NotSigned));
        // the library takes a message that is no answer as not signed
        assert_eq!(
            answered(|answer| answer.metadata.message_type = MessageType::Query, good),
            Err(DnsError::NotSigned)
        );
        // each of these answers has a good signature
        assert_eq!(answered(|answer| answer.metadata.id ^= 1, good), Err(DnsError::Answer));
        assert_eq!(answered(|answer| answer.metadata.op_code = OpCode::Query, good), Err(DnsError::Answer));
    }

    #[test]
    fn the_text_of_a_key() {
        let read = |text: &str| text.parse::<Key>().map(|key| format!("{key:?}"));
        let secret = secret();
        // the secret does not show
        assert_eq!(read(&format!("hmac-sha256:names:{secret}\n")), Ok("Key(names)".into()));
        for (bad, why) in [
            (format!("names:{secret}"), KeyError::Form),
            (format!("hmac-sha1:names:{secret}"), KeyError::Form),
            (format!("hmac-sha256::{secret}"), KeyError::Form),
            (format!("hmac-sha256:.:{secret}"), KeyError::Form),
            ("hmac-sha256:names:?".into(), KeyError::Form),
            ("hmac-sha256:names:c2hvcnQ=".into(), KeyError::Short),
        ] {
            assert_eq!(read(&bad), Err(why), "{bad}");
        }
    }
}
