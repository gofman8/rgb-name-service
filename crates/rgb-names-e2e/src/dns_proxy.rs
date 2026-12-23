//! A DNS server in front of Knot DNS over TCP. It counts the queries and can change each true answer.
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use hickory_proto::op::{Edns, Message, Query};
use hickory_proto::rr::{Name, RData, RecordType};

/// The bits "recursion available" and "authentic data" in the fourth byte of an answer.
const RECURSIVE: u8 = 0xa0;
/// The most names behind one name.
const STEPS: usize = 8;

/// What the proxy sends.
pub enum DnsReply {
    Message(Vec<u8>),
    /// The length of a message and only its first bytes, then the end of the connection.
    Cut(Vec<u8>),
    /// Nothing, but the connection stays open.
    Silence,
}

/// Gets the question and the true answer.
type Change = Box<dyn FnMut(&Query, Vec<u8>) -> DnsReply + Send>;

struct Shared {
    change: Change,
    connections: usize,
    queries: Vec<Query>,
}

pub struct DnsProxy {
    address: SocketAddr,
    shared: Arc<Mutex<Shared>>,
}

impl DnsProxy {
    /// Answers like a recursive server that marks everything as signed, also what nobody signed.
    pub fn recursive(port: u16, server: SocketAddr) -> Self {
        Self::start(port, move |query| recursive(server, query))
    }

    /// Passes the bytes on as they are, for messages with an own signature.
    pub fn plain(port: u16, server: SocketAddr) -> Self {
        Self::start(port, move |query| exchange(server, query))
    }

    fn start(port: u16, answer: impl Fn(&[u8]) -> io::Result<Vec<u8>> + Send + Sync + 'static) -> Self {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let listener = TcpListener::bind(address).unwrap_or_else(|e| panic!("port {port}: {e}"));
        let shared =
            Shared { change: Box::new(|_, answer| DnsReply::Message(answer)), connections: 0, queries: vec![] };
        let shared = Arc::new(Mutex::new(shared));
        let (answer, for_threads) = (Arc::new(answer), shared.clone());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (answer, shared) = (answer.clone(), for_threads.clone());
                lock(&shared).connections += 1;
                // the program under test can close its connection at any time
                thread::spawn(move || serve(stream, &*answer, &shared).ok());
            }
        });
        DnsProxy { address, shared }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Changes each answer from now on and starts to count again.
    pub fn change(&self, change: impl FnMut(&Query, Vec<u8>) -> DnsReply + Send + 'static) {
        let mut shared = lock(&self.shared);
        *shared = Shared { change: Box::new(change), connections: 0, queries: vec![] };
    }

    /// Sends the true answers from now on and starts to count again.
    pub fn honest(&self) {
        self.change(|_, answer| DnsReply::Message(answer));
    }

    /// The connections and the queries since the last change.
    pub fn count(&self) -> (usize, usize) {
        let shared = lock(&self.shared);
        (shared.connections, shared.queries.len())
    }

    /// The queries since the last change.
    pub fn queries(&self) -> Vec<Query> {
        lock(&self.shared).queries.clone()
    }
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn serve(
    mut client: TcpStream,
    answer: &dyn Fn(&[u8]) -> io::Result<Vec<u8>>,
    shared: &Mutex<Shared>,
) -> io::Result<()> {
    loop {
        let query = read(&mut client)?;
        let question = Message::from_vec(&query).map_err(io::Error::other)?.queries.pop();
        let question = question.ok_or(io::ErrorKind::InvalidData)?;
        let answer = answer(&query)?;
        let reply = {
            let mut shared = lock(shared);
            shared.queries.push(question.clone());
            (shared.change)(&question, answer)
        };
        match reply {
            DnsReply::Message(answer) => write(&mut client, &answer)?,
            DnsReply::Cut(part) => {
                client.write_all(&u16::MAX.to_be_bytes())?;
                return client.write_all(&part);
            }
            // the end comes from the client
            DnsReply::Silence => return io::copy(&mut client, &mut io::sink()).map(|_| ()),
        }
    }
}

fn read(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let mut message = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut message)?;
    Ok(message)
}

fn write(stream: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    let length = u16::try_from(message.len()).map_err(io::Error::other)?;
    stream.write_all(&[&length.to_be_bytes(), message].concat())
}

/// Sends one message and returns the answer to it.
pub fn exchange(server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(server)?;
    write(&mut stream, query)?;
    read(&mut stream)
}

/// The answer of the server with the records behind each other name, which a recursive server adds.
fn recursive(server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut answer = exchange(server, query)?;
    let mut whole = Message::from_vec(&answer).map_err(io::Error::other)?;
    let kind = whole.queries.first().map_or(RecordType::TXT, Query::query_type);
    for _ in 0..STEPS {
        let Some(target) = open_alias(&whole) else { break };
        let more = exchange(server, &question(whole.metadata.id, target, kind)?)?;
        let more = Message::from_vec(&more).map_err(io::Error::other)?;
        whole.metadata.response_code = more.metadata.response_code;
        whole.answers.extend(more.answers);
        whole.authorities.extend(more.authorities);
        answer = whole.to_vec().map_err(io::Error::other)?;
    }
    if let Some(flags) = answer.get_mut(3) {
        *flags |= RECURSIVE;
    }
    Ok(answer)
}

/// The other name whose records the answer does not hold.
fn open_alias(answer: &Message) -> Option<Name> {
    let mut targets = answer.answers.iter().filter_map(|record| match &record.data {
        RData::CNAME(target) => Some(target.0.clone()),
        _ => None,
    });
    targets.next_back().filter(|target| answer.answers.iter().all(|record| record.name != *target))
}

/// A query that asks for the signatures too.
fn question(id: u16, name: Name, kind: RecordType) -> io::Result<Vec<u8>> {
    let mut message = Message::query();
    message.metadata.id = id;
    message.add_query(Query::query(name, kind));
    let mut edns = Edns::new();
    edns.enable_dnssec();
    message.set_edns(edns);
    message.to_vec().map_err(io::Error::other)
}

/// The answer that a recursive server gives for another question.
pub fn ask(server: SocketAddr, name: &str, kind: RecordType) -> Vec<u8> {
    let name = Name::from_ascii(format!("{name}.")).expect("a name");
    question(0, name, kind).and_then(|query| recursive(server, &query)).unwrap_or_else(|e| panic!("Knot DNS: {e}"))
}
