//! The connections of the HTTP interface. A client that sends or reads nothing loses its connection.
use std::io::{self, ErrorKind, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::serve::Listener;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep, sleep};

use crate::rate::{Place, Places, client};

/// The wait after an error of the system, such as too many open files.
const PAUSE: Duration = Duration::from_millis(100);
/// The time for a client to read a part of an answer.
const WRITE_LIMIT: Duration = Duration::from_secs(60);
/// The longest life of a connection.
const LIFE: Duration = Duration::from_secs(60 * 60);

/// The time limits of a connection.
#[derive(Clone, Copy)]
pub struct Times {
    read: Duration,
    write: Duration,
    life: Duration,
}

impl Times {
    /// `read` is the longest time between two parts of what a client sends. It also passes while a request runs.
    pub fn new(read: Duration) -> Self {
        Times { read, write: WRITE_LIMIT, life: LIFE }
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
            let Some(place) = self.places.take(client(address.ip()), self.for_each) else { continue };
            return (Connection::new(stream, self.times, (permit, place)), address);
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// A connection with a time limit for each part.
pub struct Connection {
    stream: TcpStream,
    read: Limit,
    write: Limit,
    end: Pin<Box<Sleep>>,
    _place: (OwnedSemaphorePermit, Place),
}

impl Connection {
    fn new(stream: TcpStream, times: Times, place: (OwnedSemaphorePermit, Place)) -> Self {
        let end = Box::pin(sleep(times.life));
        Connection { stream, read: Limit::new(times.read), write: Limit::new(times.write), end, _place: place }
    }

    fn lives(&mut self, cx: &mut Context) -> io::Result<()> {
        if self.end.as_mut().poll(cx).is_ready() { Err(ErrorKind::TimedOut.into()) } else { Ok(()) }
    }
}

/// Counts the time while an operation waits.
struct Limit {
    time: Duration,
    sleep: Pin<Box<Sleep>>,
    waits: bool,
}

impl Limit {
    fn new(time: Duration) -> Self {
        Limit { time, sleep: Box::pin(sleep(time)), waits: false }
    }

    fn check<T>(&mut self, cx: &mut Context, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.waits = false;
            return result;
        }
        if !self.waits {
            self.waits = true;
            self.sleep.as_mut().reset(Instant::now() + self.time);
        }
        ready!(self.sleep.as_mut().poll(cx));
        Poll::Ready(Err(ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for Connection {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, part: &mut ReadBuf) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.lives(cx)?;
        let result = Pin::new(&mut this.stream).poll_read(cx, part);
        this.read.check(cx, result)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, part: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.lives(cx)?;
        let result = Pin::new(&mut this.stream).poll_write(cx, part);
        this.write.check(cx, result)
    }

    /// Without it the server copies each answer once more.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context, parts: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.lives(cx)?;
        let result = Pin::new(&mut this.stream).poll_write_vectored(cx, parts);
        this.write.check(cx, result)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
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
    async fn the_places_for_connections() {
        for (connections, for_each) in [(2, 3), (3, 2)] {
            let (mut gate, connect) = gate(connections, for_each, Times::new(LONG)).await;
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
