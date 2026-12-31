//! The light mode: the zone of the nameserver and the DNSSEC chain from a root key are trusted for the whole answer.
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::Duration;

use dnssec_prover::query::{ProofBuilder, ProofBuildingError, QueryBuf};
use dnssec_prover::rr::{Name, TXT_TYPE};
use rgb_names::input::{self, Input, InputError};
use rgb_names::root::ChainNet;
use rgb_names::uri::Invoice;

use crate::http::Address;
use crate::proof::{self, Anchor, ProofError};
use crate::tcp::Line;

/// The time for all queries of one name.
pub const TIME_LIMIT: Duration = Duration::from_secs(15);
/// The longest answer of a server, in bytes. An answer to one of the queries is far shorter.
const MAX_ANSWER: u16 = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    #[error(transparent)]
    Input(#[from] InputError),
    #[error(
        "this name can be the alias of a free name that lost or gained a character, and then it belongs to another \
         party: compare each character with the name that you were given, and then confirm it (--confirmed)"
    )]
    AskFirst,
    #[error("no connection to the DNS server: {0}")]
    Connection(ErrorKind),
    #[error("the DNS server does not give all answers in time")]
    TimeLimit,
    #[error("the DNS server gives an answer that is not readable")]
    Answer,
    #[error("the DNS server reports a failure")]
    ServerFailure,
    #[error("the DNS server says that the name has no record")]
    NoRecord,
    #[error("the DNS server does not mark its answer as signed")]
    NotSigned,
    #[error("the DNS server has no key for a zone above the name")]
    NoKey,
    #[error("the DNS server needs too many answers for the name")]
    TooManyAnswers,
    #[error(transparent)]
    Proof(#[from] ProofError),
}

impl From<io::Error> for ResolveError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::TimedOut => ResolveError::TimeLimit,
            ErrorKind::FileTooLarge => ResolveError::Answer,
            kind => ResolveError::Connection(kind),
        }
    }
}

/// The payment instruction of a name. It shows nothing about the root and the holder of the name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub input: Input,
    pub uri: String,
    pub invoice: Invoice,
    /// Unix seconds. From then on a program asks again.
    pub cache_until: u64,
    /// The signed records from the root down to the record, one after another in their wire format as in RFC 9102.
    /// None: nobody asked the DNS.
    pub proof: Option<Vec<u8>>,
}

/// A recursive DNS server and the root keys that the user trusts.
#[derive(Clone, Debug)]
pub struct Resolver {
    server: SocketAddr,
    anchors: Vec<Anchor>,
    limit: Duration,
}

impl Resolver {
    /// Asks this server over TCP and trusts the keys of the public DNS root. The server itself is not trusted.
    pub fn new(server: SocketAddr) -> Self {
        Resolver { server, anchors: Anchor::built_in(), limit: TIME_LIMIT }
    }

    /// Trusts these root keys only.
    pub fn with_anchors(self, anchors: Vec<Anchor>) -> Self {
        Resolver { anchors, ..self }
    }

    /// Ends all queries for one name after this time.
    pub fn with_limit(self, limit: Duration) -> Self {
        Resolver { limit, ..self }
    }

    /// Reads `name@domain` as [`read`] does and gives its payment instruction for the network. `clock` gives the Unix
    /// seconds.
    pub fn resolve(
        &self,
        name: &str,
        confirmed: bool,
        network: ChainNet,
        clock: impl Fn() -> u64,
    ) -> Result<Answer, ResolveError> {
        self.answer(read(name, confirmed)?, network, clock)
    }

    /// Asks for the name that the user typed.
    pub(crate) fn answer(
        &self,
        input: Input,
        network: ChainNet,
        clock: impl Fn() -> u64,
    ) -> Result<Answer, ResolveError> {
        let (proof, ttl) = self.query(&proof::uri_query(&input)?)?;
        // a slow server must not make an invoice or a signature look valid that ended meanwhile
        let now = clock();
        let found = proof::check(&proof, &input, &self.anchors, network, now)?;
        let mut cache_until = now.saturating_add(ttl.min(found.max_ttl).into()).min(found.valid_until);
        if let Some(expiry) = found.invoice.expiry {
            cache_until = cache_until.min(expiry.try_into().unwrap_or(0));
        }
        Ok(Answer { input, uri: found.uri, invoice: found.invoice, cache_until, proof: Some(proof) })
    }

    /// The address of the log that the DNS names for a domain. `clock` gives the time in Unix seconds.
    pub fn address(&self, domain: &str, clock: impl Fn() -> u64) -> Result<Address, ResolveError> {
        let (proof, _) = self.query(&proof::address_query(domain)?)?;
        Ok(proof::address(&proof, domain, &self.anchors, clock())?)
    }

    /// The records of the proof, which nobody has checked, and the lowest TTL that the server gives for them.
    fn query(&self, name: &Name) -> Result<(Vec<u8>, u32), ResolveError> {
        let mut line = Line::open(self.server, self.limit)?;
        let (mut builder, first) = ProofBuilder::new(name, TXT_TYPE);
        line.send(&first)?;
        let mut is_first = true;
        while builder.awaiting_responses() {
            let answer = line.receive(MAX_ANSWER)?;
            if is_empty(&answer) {
                return Err(if is_first { ResolveError::NoRecord } else { ResolveError::NoKey });
            }
            let mut buffer = QueryBuf::new_zeroed(0);
            buffer.extend_from_slice(&answer);
            for query in builder.process_response(&buffer).map_err(building)? {
                line.send(&query)?;
            }
            is_first = false;
        }
        builder.finish_proof().map_err(|()| ResolveError::TooManyAnswers)
    }
}

/// Reads the text of the user before any query. A wrong alias is refused, and a name that is nearly an alias needs
/// `confirmed`.
pub fn read(name: &str, confirmed: bool) -> Result<Input, ResolveError> {
    let input = input::read(name)?;
    if input.ask_first && !confirmed { Err(ResolveError::AskFirst) } else { Ok(input) }
}

/// The header of an answer without an error and without a record.
fn is_empty(answer: &[u8]) -> bool {
    matches!(answer, [_, _, 0x80..=0xff, code, _, _, 0, 0, ..] if code & 0xf == 0)
}

fn building(error: ProofBuildingError) -> ResolveError {
    match error {
        ProofBuildingError::InvalidResponse | ProofBuildingError::NoResponseExpected => ResolveError::Answer,
        ProofBuildingError::ServerFailure => ResolveError::ServerFailure,
        ProofBuildingError::NoSuchName => ResolveError::NoRecord,
        ProofBuildingError::MissingRecord => ResolveError::NoKey,
        ProofBuildingError::Unauthenticated => ResolveError::NotSigned,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgb_names::alias::AliasError;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    /// Answers each query with a message, or closes the connection. Counts the connections.
    fn server(answer: impl Fn(Vec<u8>) -> Option<Vec<u8>> + Send + 'static) -> (Resolver, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let resolver = Resolver::new(listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                count.fetch_add(1, Ordering::SeqCst);
                serve(stream.unwrap(), &answer).ok();
            }
        });
        (resolver, connections)
    }

    fn serve(mut stream: std::net::TcpStream, answer: &dyn Fn(Vec<u8>) -> Option<Vec<u8>>) -> io::Result<()> {
        use std::io::{Read, Write};
        loop {
            let mut length = [0; 2];
            stream.read_exact(&mut length)?;
            let mut query = vec![0; u16::from_be_bytes(length).into()];
            stream.read_exact(&mut query)?;
            let Some(answer) = answer(query) else { return Ok(()) };
            stream.write_all(&u16::try_from(answer.len()).unwrap().to_be_bytes())?;
            stream.write_all(&answer)?;
        }
    }

    fn ask(resolver: &Resolver, name: &str, confirmed: bool) -> ResolveError {
        resolver.resolve(name, confirmed, ChainNet::BitcoinRegtest, || 1_798_000_000).unwrap_err()
    }

    #[test]
    fn no_query_before_the_name_is_right_and_confirmed() {
        let alias = "k1k9jf2xmkdvrs9fm6v77ha4t0qzf8k0zsjdmwpck45fqf4q6rx2msrk7teu";
        let near = &alias[..alias.len() - 1];
        let (resolver, connections) = server(|_| None);
        let ask = |name: &str, confirmed| ask(&resolver, &format!("{name}@names.example"), confirmed);
        let checksum = ResolveError::Input(InputError::Alias(AliasError::Checksum));
        assert_eq!(ask(&alias.replace("teu", "teq"), true), checksum);
        assert_eq!(ask(near, false), ResolveError::AskFirst);
        assert_eq!(ask(&"a".repeat(63), false), ResolveError::AskFirst);
        assert!(matches!(ask(&"a".repeat(64), true), ResolveError::Input(InputError::Label(_))));
        assert_eq!(connections.load(Ordering::SeqCst), 0);
        for (name, confirmed) in [(alias, false), (near, true), (&"a".repeat(56), false)] {
            let before = connections.load(Ordering::SeqCst);
            assert!(matches!(ask(name, confirmed), ResolveError::Connection(_)), "{name}");
            assert_eq!(connections.load(Ordering::SeqCst), before + 1);
        }
    }

    #[test]
    fn answers_without_a_proof() {
        // the two bytes with the flags, and the number of records
        let with = |flags: [u8; 2], records: u8| {
            let answer = move |mut query: Vec<u8>| {
                query[2..4].copy_from_slice(&flags);
                query[7] = records;
                Some(query)
            };
            ask(&server(answer).0, "alice@names.example", false)
        };
        assert_eq!(with([0x81, 0xa0], 0), ResolveError::NoRecord);
        assert_eq!(with([0x81, 0xa3], 0), ResolveError::NoRecord);
        assert_eq!(with([0x81, 0xa2], 0), ResolveError::ServerFailure);
        assert_eq!(with([0x81, 0xa5], 0), ResolveError::Answer);
        assert_eq!(with([0x81, 0x80], 1), ResolveError::NotSigned);
        assert_eq!(with([0x01, 0xa0], 1), ResolveError::Answer);
        assert_eq!(with([0x83, 0xa0], 1), ResolveError::Answer);

        let fixed = |answer: Vec<u8>| ask(&server(move |_| Some(answer.clone())).0, "alice@names.example", false);
        assert_eq!(fixed(vec![]), ResolveError::Answer);
        assert_eq!(fixed(vec![0; 11]), ResolveError::Answer);
        assert_eq!(fixed(vec![0xff; MAX_ANSWER.into()]), ResolveError::Answer);
        assert_eq!(fixed(vec![0; usize::from(MAX_ANSWER) + 1]), ResolveError::Answer);
        let closed = server(|_| None).0;
        assert_eq!(ask(&closed, "alice@names.example", false), ResolveError::Connection(ErrorKind::UnexpectedEof));
    }

    #[test]
    fn a_server_that_always_names_one_more_zone() {
        let count = AtomicUsize::new(0);
        let answer = move |query: Vec<u8>| {
            let zone = u8::try_from(count.fetch_add(1, Ordering::SeqCst)).unwrap();
            let question = &query[12..query.len() - 11];
            let head = [0, 0, 0x81, 0xa0, 0, 1, 0, 1, 0, 0, 0, 0];
            // a signature for the root by the key of a new zone
            let record = [0, 0, 46, 0, 1, 0, 0, 0, 60, 0, 85, 0, 16, 13, 0];
            Some([&head[..], question, &record, &[0; 14], &[1, b'a' + zone, 0], &[0; 64]].concat())
        };
        let (resolver, connections) = server(answer);
        assert_eq!(ask(&resolver, "alice@names.example", false), ResolveError::TooManyAnswers);
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_silent_server_ends_at_the_time_limit() {
        let (resolver, _) = server(|_| {
            loop {
                thread::park();
            }
        });
        let resolver = resolver.with_limit(Duration::from_millis(200));
        assert_eq!(ask(&resolver, "alice@names.example", false), ResolveError::TimeLimit);
    }
}
