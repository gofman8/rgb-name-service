//! The connections of the HTTP interface. A client that sends or reads nothing loses its connection.
use std::io::{self, ErrorKind};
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

/// Limits the connections, all together and for each client.
pub struct Gate {
    listener: TcpListener,
    all: Arc<Semaphore>,
    places: Places,
    for_each: u32,
    idle: Duration,
}

impl Gate {
    /// `idle` is the longest time between two parts of what a client sends. It also passes while a request runs.
    pub fn new(listener: TcpListener, connections: usize, for_each: u32, idle: Duration) -> Self {
        Gate { listener, all: Arc::new(Semaphore::new(connections)), places: Places::default(), for_each, idle }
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
            return (Connection::new(stream, self.idle, (permit, place)), address);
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
    fn new(stream: TcpStream, idle: Duration, place: (OwnedSemaphorePermit, Place)) -> Self {
        let end = Box::pin(sleep(LIFE));
        Connection { stream, read: Limit::new(idle), write: Limit::new(WRITE_LIMIT), end, _place: place }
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

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}
