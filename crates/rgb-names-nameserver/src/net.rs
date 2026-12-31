//! The connections of the HTTP interface. A client that sends nothing or reads too slowly loses its connection.
use std::future::poll_fn;
use std::io::{self, ErrorKind, IoSlice};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::connect_info::Connected;
use axum::serve::{IncomingStream, Listener};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep, sleep, timeout_at};

use crate::rate::{Place, Places, client};

/// The wait after an error of the system, such as too many open files.
const PAUSE: Duration = Duration::from_millis(100);
/// The longest life of a connection.
const LIFE: Duration = Duration::from_secs(60 * 60);
/// The bytes in a second of the slowest transfer.
const SPEED: u32 = 8 << 10;
/// The start of a connection in HTTP/2, which no request in HTTP/1 has.
const HTTP_2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// One client for what runs at the same time: an IPv4 address, or an IPv6 network of 56 bits, because a provider can
/// give one customer all networks of 64 bits in it.
pub fn site(address: IpAddr) -> IpAddr {
    match client(address) {
        IpAddr::V6(network) => Ipv6Addr::from_bits(network.to_bits() >> 72 << 72).into(),
        v4 => v4,
    }
}

/// The end of a transfer whose client is slower than [`SPEED`] or stops for longer than `patience`.
struct Pace {
    patience: Duration,
    end: Instant,
}

impl Pace {
    fn new(patience: Duration) -> Self {
        Pace { patience, end: Instant::now() + patience }
    }

    /// Gives the time for these bytes. A fast client gets no more than `patience` in advance.
    fn count(&mut self, bytes: usize) {
        let time = Duration::from_secs(bytes as u64) / SPEED;
        self.end = (self.end + time).min(Instant::now() + self.patience);
    }
}

/// Why the next part of a body does not come.
pub enum NoPart {
    TooSlow,
    /// The body ends too early.
    Cut,
}

/// The parts of a body while its client keeps the pace.
pub struct Parts {
    body: Body,
    pace: Pace,
}

impl Parts {
    /// `patience` is the longest time without a part.
    pub fn new(body: Body, patience: Duration) -> Self {
        Parts { body, pace: Pace::new(patience) }
    }

    /// The next part, or None at the end.
    pub async fn next(&mut self) -> Result<Option<Bytes>, NoPart> {
        let frame = poll_fn(|context| Pin::new(&mut self.body).poll_frame(context));
        let frame = timeout_at(self.pace.end, frame).await.map_err(|_| NoPart::TooSlow)?;
        let part = frame.transpose().map_err(|_| NoPart::Cut)?.map(|frame| frame.into_data().unwrap_or_default());
        self.pace.count(part.as_ref().map_or(0, Bytes::len));
        Ok(part)
    }
}

/// The time limits of a connection.
#[derive(Clone, Copy)]
pub struct Times {
    read: Duration,
    write: Duration,
    life: Duration,
}

impl Times {
    /// `read` is the longest time between two parts of what a client sends. It also passes while a request runs.
    /// `write` is the patience with a client that reads an answer.
    pub fn new(read: Duration, write: Duration) -> Self {
        Times { read, write, life: LIFE }
    }
}

/// Limits the connections, all together and for each client.
pub struct Gate {
    listener: TcpListener,
    all: Arc<Semaphore>,
    places: Places,
    for_each: u32,
    times: Times,
}

impl Gate {
    pub fn new(listener: TcpListener, connections: usize, for_each: u32, times: Times) -> Self {
        Gate { listener, all: Arc::new(Semaphore::new(connections)), places: Places::default(), for_each, times }
    }
}

impl Listener for Gate {
    type Io = Connection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Connection, SocketAddr) {
        loop {
            let Ok((stream, address)) = self.listener.accept().await else {
                sleep(PAUSE).await;
                continue;
            };
            // a connection above a limit closes at once
            let Ok(permit) = self.all.clone().try_acquire_owned() else { continue };
            let Some(place) = self.places.take(site(address.ip()), self.for_each) else { continue };
            return (Connection::new(stream, self.times, (permit, place)), address);
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// The address at the other end of a connection.
#[derive(Clone, Copy)]
pub struct Peer(pub IpAddr);

impl Connected<IncomingStream<'_, Gate>> for Peer {
    fn connect_info(stream: IncomingStream<Gate>) -> Self {
        Peer(stream.remote_addr().ip())
    }
}

/// A connection in HTTP/1 with a limit for the time of its transfers.
pub struct Connection {
    stream: TcpStream,
    /// The rest of [`HTTP_2`] while the client has sent nothing else. The limits count one request at a time for each
    /// connection, and in HTTP/2 a client can hold back many answers without a write that waits.
    preface: Option<&'static [u8]>,
    read: Limit,
    write: Limit,
    end: Pin<Box<Sleep>>,
    _place: (OwnedSemaphorePermit, Place),
}

impl Connection {
    fn new(stream: TcpStream, times: Times, place: (OwnedSemaphorePermit, Place)) -> Self {
        let end = Box::pin(sleep(times.life));
        let (read, write) = (Limit::new(times.read), Limit::new(times.write));
        Connection { stream, preface: Some(HTTP_2), read, write, end, _place: place }
    }

    fn lives(&mut self, cx: &mut Context) -> io::Result<()> {
        if self.end.as_mut().poll(cx).is_ready() { Err(ErrorKind::TimedOut.into()) } else { Ok(()) }
    }
}

/// Ends the connection while an operation waits too long.
struct Limit {
    patience: Duration,
    /// The transfer that waits, or has waited and goes on.
    pace: Option<Pace>,
    sleep: Pin<Box<Sleep>>,
}

impl Limit {
    fn new(patience: Duration) -> Self {
        Limit { patience, pace: None, sleep: Box::pin(sleep(patience)) }
    }

    fn check<T>(&mut self, cx: &mut Context, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if result.is_ready() {
            return result;
        }
        let end = self.pace.get_or_insert_with(|| Pace::new(self.patience)).end;
        if self.sleep.deadline() != end {
            self.sleep.as_mut().reset(end);
        }
        ready!(self.sleep.as_mut().poll(cx));
        Poll::Ready(Err(ErrorKind::TimedOut.into()))
    }

    /// Checks a write, whose bytes count for the pace.
    fn written(&mut self, cx: &mut Context, result: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if let (Poll::Ready(Ok(count)), Some(pace)) = (&result, &mut self.pace) {
            pace.count(*count);
        }
        self.check(cx, result)
    }
}

impl AsyncRead for Connection {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, part: &mut ReadBuf) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.lives(cx)?;
        let before = part.filled().len();
        let result = Pin::new(&mut this.stream).poll_read(cx, part);
        if result.is_ready() {
            this.read.pace = None;
        }
        if let Some(rest) = this.preface {
            let new = part.filled().get(before..).unwrap_or_default();
            if new.starts_with(rest) {
                return Poll::Ready(Err(ErrorKind::Unsupported.into()));
            }
            this.preface = rest.strip_prefix(new);
        }
        this.read.check(cx, result)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, part: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.lives(cx)?;
        let result = Pin::new(&mut this.stream).poll_write(cx, part);
        this.write.written(cx, result)
    }

    /// Without it the server copies each answer once more.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context, parts: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.lives(cx)?;
        let result = Pin::new(&mut this.stream).poll_write_vectored(cx, parts);
        this.write.written(cx, result)
    }

    /// The server has written the whole answer.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.pace = None;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::io::{Read, Write};
    use std::net::TcpStream as Client;
    use std::thread;

    use tokio::time::timeout;

    use super::*;

    const SHORT: Duration = Duration::from_millis(300);
    /// The time until a test fails.
    const LONG: Duration = Duration::from_secs(20);

    async fn gate(connections: usize, for_each: u32, times: Times) -> (Gate, impl Fn() -> Client) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (Gate::new(listener, connections, for_each, times), move || Client::connect(address).unwrap())
    }

    async fn read(connection: &mut Connection) -> io::Result<usize> {
        let mut bytes = [0; 64];
        let mut part = ReadBuf::new(&mut bytes);
        poll_fn(|cx| Pin::new(&mut *connection).poll_read(cx, &mut part)).await?;
        Ok(part.filled().len())
    }

    /// The error that ends the connection.
    async fn end<T>(mut run: impl AsyncFnMut() -> io::Result<T>) -> ErrorKind {
        let error = async {
            loop {
                if let Err(e) = run().await {
                    return e.kind();
                }
            }
        };
        timeout(LONG, error).await.expect("no limit ends the connection")
    }

    #[tokio::test]
    async fn a_client_that_always_sends_loses_its_connection() {
        let (mut gate, connect) = gate(1, 1, Times { read: LIFE, write: LIFE, life: SHORT }).await;
        let mut client = connect();
        let (mut connection, _) = gate.accept().await;
        thread::spawn(move || {
            while client.write_all(b"a").is_ok() {
                thread::sleep(SHORT / 10);
            }
        });
        assert_eq!(end(async || read(&mut connection).await).await, ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn a_client_that_reads_nothing_loses_its_connection() {
        let (mut gate, connect) = gate(1, 1, Times { read: LIFE, write: SHORT, life: LIFE }).await;
        let _client = connect();
        let (mut connection, _) = gate.accept().await;
        let part = [0; 1 << 16];
        let write = async || poll_fn(|cx| Pin::new(&mut connection).poll_write(cx, &part)).await;
        assert_eq!(end(write).await, ErrorKind::TimedOut);
        let parts = [IoSlice::new(&part)];
        let write = async || poll_fn(|cx| Pin::new(&mut connection).poll_write_vectored(cx, &parts)).await;
        assert_eq!(end(write).await, ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn a_slow_transfer_ends_although_a_part_moves() {
        // the number of steps until the limit ends a write with this part of the slowest speed
        let steps = async |part: f64| {
            let mut limit = Limit::new(SHORT);
            for number in 0..50 {
                let start = Instant::now();
                if poll_fn(|cx| Poll::Ready(limit.written(cx, Poll::Pending))).await.is_ready() {
                    return number;
                }
                sleep(SHORT / 10).await;
                let bytes = (start.elapsed().as_secs_f64() * f64::from(SPEED) * part) as usize;
                poll_fn(|cx| limit.written(cx, Poll::Ready(Ok(bytes)))).await.unwrap();
            }
            50
        };
        let (silent, slow, fast) = (steps(0.0).await, steps(0.5).await, steps(2.0).await);
        assert!((1..=10).contains(&silent) && (silent..50).contains(&slow) && fast == 50, "{silent} {slow} {fast}");

        // a client that was fast before does not stop for longer
        let mut pace = Pace::new(SHORT);
        pace.count(usize::MAX >> 8);
        assert!(pace.end <= Instant::now() + SHORT);
    }

    #[tokio::test]
    async fn each_answer_has_a_pace_of_its_own() {
        let (mut gate, connect) = gate(1, 1, Times::new(LONG, LONG)).await;
        let _client = connect();
        let (mut connection, _) = gate.accept().await;
        let part = [0; 1 << 16];
        while poll_fn(|cx| Poll::Ready(Pin::new(&mut connection).poll_write(cx, &part))).await.is_ready() {}
        assert!(connection.write.pace.is_some());
        poll_fn(|cx| Pin::new(&mut connection).poll_flush(cx)).await.unwrap();
        assert!(connection.write.pace.is_none());
    }

    #[tokio::test]
    async fn a_connection_in_http_2_closes() {
        let (mut gate, connect) = gate(9, 9, Times::new(LONG, LONG)).await;
        let last = HTTP_2.len() - 1;
        for (parts, refused) in [
            (vec![HTTP_2], true),
            (HTTP_2.chunks(1).collect(), true),
            (vec![HTTP_2, b"more"], true),
            (vec![&HTTP_2[..last], b"x"], false),
            (vec![b"PUT / HTTP/1.1\r\n\r\n", HTTP_2], false),
        ] {
            let mut client = connect();
            let (mut connection, _) = gate.accept().await;
            let mut result = Ok(0);
            for part in &parts {
                client.write_all(part).unwrap();
                if result.is_ok() {
                    result = read(&mut connection).await;
                }
            }
            let kind = result.map_err(|e| e.kind()).err();
            assert_eq!(kind, refused.then_some(ErrorKind::Unsupported), "{parts:?}");
        }
    }

    #[test]
    fn a_network_of_56_bits_is_one_site() {
        let site = |text: &str| site(text.parse().unwrap());
        assert_eq!(site("2001:db8:1:200::1"), site("2001:db8:1:2ff:3:4:5:6"));
        assert_ne!(site("2001:db8:1:200::1"), site("2001:db8:1:300::1"));
        assert_ne!(site("192.0.2.1"), site("192.0.2.2"));
        assert_eq!(site("::ffff:192.0.2.1"), site("192.0.2.1"));
    }

    #[tokio::test]
    async fn the_places_for_connections() {
        for (connections, for_each) in [(2, 3), (3, 2)] {
            let (mut gate, connect) = gate(connections, for_each, Times::new(LONG, LONG)).await;
            let _clients = [connect(), connect()];
            let (first, _second) = (gate.accept().await, gate.accept().await);
            let mut above = connect();
            assert!(timeout(SHORT, gate.accept()).await.is_err(), "{connections} {for_each}");
            above.set_read_timeout(Some(LONG)).unwrap();
            let closed = above.read(&mut [0; 1]).map_err(|e| e.kind());
            assert!(matches!(closed, Ok(0) | Err(ErrorKind::ConnectionReset)), "{closed:?}");
            drop(first);
            let _next = connect();
            assert!(timeout(LONG, gate.accept()).await.is_ok(), "{connections} {for_each}");
        }
    }
}
