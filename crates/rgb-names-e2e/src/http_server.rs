//! An HTTP server whose answers the scenario chooses.
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

#[derive(Default)]
struct Shared {
    answers: BTreeMap<String, String>,
    requests: Vec<String>,
}

pub struct HttpServer {
    port: u16,
    shared: Arc<Mutex<Shared>>,
}

impl HttpServer {
    pub fn new(port: u16) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("port {port}: {e}"));
        let shared = Arc::new(Mutex::new(Shared::default()));
        let for_thread = shared.clone();
        thread::spawn(move || {
            // a client can close its connection at any time
            listener.incoming().flatten().for_each(|stream| _ = serve(stream, &for_thread).ok());
        });
        HttpServer { port, shared }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Gives this text for the path from now on. Other paths have the status 404.
    pub fn answer(&self, path: &str, text: String) {
        lock(&self.shared).answers.insert(path.to_owned(), text);
    }

    /// The paths of the requests since the last question.
    pub fn requests(&self) -> Vec<String> {
        std::mem::take(&mut lock(&self.shared).requests)
    }
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads one request without a body.
fn serve(stream: TcpStream, shared: &Mutex<Shared>) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    let (mut first, mut line) = (String::new(), String::new());
    stream.read_line(&mut first)?;
    while stream.read_line(&mut line)? > 2 {
        line.clear();
    }
    let path = first.split(' ').nth(1).unwrap_or_default();
    let answer = {
        let mut shared = lock(shared);
        shared.requests.push(path.to_owned());
        shared.answers.get(path).cloned()
    };
    let (status, text) = answer.map_or(("404 Not Found", String::new()), |text| ("200 OK", text));
    let head = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", text.len());
    stream.get_mut().write_all((head + &text).as_bytes())
}
