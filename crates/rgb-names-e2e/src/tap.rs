//! A server between a program and its server that keeps every byte of the program and changes nothing.
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

pub struct Tap {
    port: u16,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn lock(seen: &Mutex<Vec<Vec<u8>>>) -> MutexGuard<'_, Vec<Vec<u8>>> {
    seen.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Tap {
    /// `server` is `host:port`.
    pub fn new(port: u16, server: &str) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("port {port}: {e}"));
        let (server, seen) = (server.to_owned(), Arc::new(Mutex::new(vec![])));
        let tap = Tap { port, seen: seen.clone() };
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let (server, seen) = (server.clone(), seen.clone());
                // either side can close the connection at any time
                thread::spawn(move || pass(client, &server, &seen).ok());
            }
        });
        tap
    }

    /// `host:port` of the tap.
    pub fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// The bytes of the program, one item for each connection.
    pub fn seen(&self) -> Vec<Vec<u8>> {
        lock(&self.seen).clone()
    }
}

fn pass(mut client: TcpStream, server: &str, seen: &Mutex<Vec<Vec<u8>>>) -> io::Result<()> {
    let mut upstream = TcpStream::connect(server)?;
    let (mut from_server, mut to_client) = (upstream.try_clone()?, client.try_clone()?);
    thread::spawn(move || {
        io::copy(&mut from_server, &mut to_client).ok();
        to_client.shutdown(std::net::Shutdown::Both).ok();
    });
    let index = {
        let mut seen = lock(seen);
        seen.push(vec![]);
        seen.len() - 1
    };
    let mut part = [0; 1 << 16];
    loop {
        let size = client.read(&mut part)?;
        if size == 0 {
            return upstream.shutdown(std::net::Shutdown::Write);
        }
        // kept before the server gets it
        lock(seen)[index].extend_from_slice(&part[..size]);
        upstream.write_all(&part[..size])?;
    }
}
