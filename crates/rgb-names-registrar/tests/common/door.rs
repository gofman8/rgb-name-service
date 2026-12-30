//! A door in front of an HTTP program of a check. It can keep a question or an answer back, or answer in its place.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;

use serde_json::Value;

/// What the door does with a question.
#[derive(Clone, Debug)]
pub enum Pass {
    Open,
    /// The program does not get the question, and nobody answers.
    Shut,
    /// The program gets the question, and its answer is lost.
    Lost,
    /// The program does not get the question, and this is the answer.
    Says(Value),
}

struct State {
    /// `host:port` of the program.
    program: String,
    /// What happens to the next questions. The last one stays.
    next: Vec<Pass>,
    questions: Vec<Value>,
}

/// It looks only at the questions with one path. All others pass.
#[derive(Clone)]
pub struct Door {
    pub url: String,
    path: &'static str,
    state: Arc<Mutex<State>>,
}

fn host(url: &str) -> String {
    url.strip_prefix("http://").expect("an address").into()
}

impl Door {
    /// `url`: the address of the program.
    pub fn new(url: &str, path: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let state = State { program: host(url), next: vec![Pass::Open], questions: vec![] };
        let url = format!("http://{}", listener.local_addr().unwrap());
        let door = Door { url, path, state: Arc::new(Mutex::new(state)) };
        let own = door.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let own = own.clone();
                thread::spawn(move || own.serve(stream));
            }
        });
        door
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// What happens to the next questions, one after the other. The last one stays.
    pub fn set(&self, next: &[Pass]) {
        self.state().next = next.to_vec();
    }

    /// The program runs at another address now.
    pub fn moved(&self, url: &str) {
        self.state().program = host(url);
    }

    /// Every question with the path so far.
    pub fn questions(&self) -> Vec<Value> {
        self.state().questions.clone()
    }

    /// None: the connection ends without an answer.
    fn serve(&self, stream: TcpStream) -> Option<()> {
        let mut stream = BufReader::new(stream);
        let (mut head, mut length) = (String::new(), 0);
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).ok()? == 0 {
                return None;
            }
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap_or_default();
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().ok()?;
            }
            // the end of the connection is the end of the answer
            if !name.eq_ignore_ascii_case("connection") {
                head += &line;
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).ok()?;
        let answer = match self.pass(&head, &body) {
            Pass::Open => self.ask(&head, &body)?,
            Pass::Shut => return None,
            Pass::Lost => return self.ask(&head, &body).and(None),
            Pass::Says(answer) => {
                let answer = answer.to_string();
                format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{answer}", answer.len())
                    .into()
            }
        };
        stream.get_mut().write_all(&answer).ok()
    }

    fn pass(&self, head: &str, body: &[u8]) -> Pass {
        if head.split(' ').nth(1) != Some(self.path) {
            return Pass::Open;
        }
        let mut state = self.state();
        state.questions.push(serde_json::from_slice(body).unwrap());
        if state.next.len() > 1 { state.next.remove(0) } else { state.next[0].clone() }
    }

    fn ask(&self, head: &str, body: &[u8]) -> Option<Vec<u8>> {
        let program = self.state().program.clone();
        let (mut program, mut answer) = (TcpStream::connect(program).ok()?, vec![]);
        program.write_all(&[head.as_bytes(), b"Connection: close\r\n\r\n", body].concat()).ok()?;
        program.read_to_end(&mut answer).ok()?;
        Some(answer)
    }
}
