//! A server between a source and the program under test. It can change each true answer.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use bitcoin::hashes::{Hash, sha256};
use serde_json::{Value, json};

/// What the proxy sends.
pub enum Reply {
    Result(Value),
    Error(i64, String),
    /// These bytes in the place of the whole answer, then the end of the connection.
    Raw(Vec<u8>),
    /// These bytes again and again, with a pause after each time.
    Endless(Vec<u8>, Duration),
    /// Nothing, but the connection stays open.
    Silence,
}

impl From<Result<Value, Value>> for Reply {
    fn from(answer: Result<Value, Value>) -> Self {
        match answer {
            Ok(result) => Reply::Result(result),
            Err(error) => Reply::Error(
                error["code"].as_i64().unwrap_or_default(),
                error["message"].as_str().unwrap_or_default().to_owned(),
            ),
        }
    }
}

/// Gets the method, the parameters and the true answer, which is a result or an error object.
type Change = Box<dyn FnMut(&str, &Value, Result<Value, Value>) -> Reply + Send>;

/// The answer to a method and its parameters that the server never gets, or none.
type Withhold = fn(&str, &Value) -> Option<Result<Value, Value>>;

struct Shared {
    change: Change,
    calls: Vec<(String, Value)>,
    withhold: Withhold,
}

pub struct Proxy {
    port: u16,
    shared: Arc<Mutex<Shared>>,
}

impl Proxy {
    /// The Electrum server behind the proxy knows no block above the height, and no mempool.
    pub fn end_at(&self, server: &str, height: u64) {
        let mut line = ElectrumLine::open(server).expect("a connection");
        self.change(move |method, params, answer| match method {
            "blockchain.headers.subscribe" => {
                let header = line.call("blockchain.block.header", &json!([height])).expect("a header");
                Reply::Result(json!({ "height": height, "hex": header }))
            }
            "blockchain.block.headers" => {
                let [from, count] = [0, 1].map(|at| params[at].as_u64().expect("a number"));
                line.call(method, &json!([from, count.min((height + 1).saturating_sub(from))])).into()
            }
            _ => line.cut(height, method, params, answer),
        });
    }

    /// A proxy in front of an Electrum server.
    pub fn electrum(port: u16, server: &str) -> Self {
        let server = server.to_owned();
        Self::start(port, move |stream, shared| serve_electrum(stream, &server, shared))
    }

    /// A proxy in front of the RPC interface of Bitcoin Core at `host:port`.
    pub fn core(port: u16, server: &str) -> Self {
        let server = server.to_owned();
        Self::start(port, move |stream, shared| serve_core(stream, &server, shared))
    }

    /// A proxy in front of an HTTP server at `host:port`. The method of a call is `GET /path`, its parameters are the
    /// JSON value of the body, and the true answer is the text of the whole message, or an error if there is none.
    pub fn web(port: u16, server: &str) -> Self {
        let server = server.to_owned();
        Self::start(port, move |stream, shared| serve_web(stream, &server, shared))
    }

    fn start(port: u16, serve: impl Fn(TcpStream, &Mutex<Shared>) -> io::Result<()> + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("port {port}: {e}"));
        let shared = Arc::new(Mutex::new(Shared {
            change: Box::new(|_, _, answer| answer.into()),
            calls: vec![],
            withhold: |_, _| None,
        }));
        let (serve, for_threads) = (Arc::new(serve), shared.clone());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (serve, shared) = (serve.clone(), for_threads.clone());
                // the program under test can close its connection at any time
                thread::spawn(move || serve(stream, &shared).ok());
            }
        });
        Proxy { port, shared }
    }

    /// `host:port` of the proxy.
    pub fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Changes each answer from now on and forgets the earlier calls.
    pub fn change(&self, change: impl FnMut(&str, &Value, Result<Value, Value>) -> Reply + Send + 'static) {
        let mut shared = lock(&self.shared);
        shared.change = Box::new(change);
        shared.calls.clear();
        shared.withhold = |_, _| None;
    }

    /// Answers some calls itself from now on. The Electrum server or the node never gets them.
    pub fn withhold(&self, withhold: Withhold) {
        self.honest();
        lock(&self.shared).withhold = withhold;
    }

    /// Sends the true answers from now on.
    pub fn honest(&self) {
        self.change(|_, _, answer| answer.into());
    }

    /// The methods and parameters of the calls since the last change.
    pub fn calls(&self) -> Vec<(String, Value)> {
        lock(&self.shared).calls.clone()
    }
}

fn lock(shared: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn changed(shared: &Mutex<Shared>, request: &Value, answer: Result<Value, Value>) -> Reply {
    let method = request["method"].as_str().unwrap_or_default();
    let mut shared = lock(shared);
    shared.calls.push((method.to_owned(), request["params"].clone()));
    (shared.change)(method, &request["params"], answer)
}

/// A connection to an Electrum server.
pub struct ElectrumLine {
    stream: BufReader<TcpStream>,
    id: u64,
}

impl ElectrumLine {
    pub fn open(server: &str) -> io::Result<Self> {
        Ok(ElectrumLine { stream: BufReader::new(TcpStream::connect(server)?), id: 0 })
    }

    fn ask(&mut self, method: &str, params: &Value, mut push: impl FnMut(&str)) -> io::Result<Result<Value, Value>> {
        self.id += 1;
        let request = json!({ "jsonrpc": "2.0", "id": self.id, "method": method, "params": params });
        self.stream.get_mut().write_all(format!("{request}\n").as_bytes())?;
        loop {
            let mut line = String::new();
            if self.stream.read_line(&mut line)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut answer: Value = serde_json::from_str(&line)?;
            if answer["id"] == json!(self.id) {
                let error = answer["error"].take();
                return Ok(if error.is_null() { Ok(answer["result"].take()) } else { Err(error) });
            }
            push(&line);
        }
    }

    /// The result, or the error object of the server.
    pub fn call(&mut self, method: &str, params: &Value) -> Result<Value, Value> {
        self.ask(method, params, |_| ()).unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// The answer about a script without the mempool and the blocks above the height. Other answers stay as they are.
    pub fn cut(&mut self, height: u64, method: &str, params: &Value, answer: Result<Value, Value>) -> Reply {
        let old = |mut list: Value| {
            let entries = list.as_array_mut().expect("a list");
            entries.retain(|entry| entry["height"].as_u64().is_some_and(|at| (1..=height).contains(&at)));
            list
        };
        match method {
            "blockchain.scripthash.get_history" | "blockchain.scripthash.listunspent" => answer.map(old).into(),
            "blockchain.scripthash.subscribe" => {
                let history = old(self.call("blockchain.scripthash.get_history", params).expect("a history"));
                let line =
                    |entry: &Value| format!("{}:{}:", entry["tx_hash"].as_str().expect("an ID"), entry["height"]);
                let lines: String = history.as_array().into_iter().flatten().map(line).collect();
                let digest = (!lines.is_empty()).then(|| sha256::Hash::hash(lines.as_bytes()).to_string());
                Reply::Result(digest.into())
            }
            _ => answer.into(),
        }
    }
}

fn serve_electrum(mut client: TcpStream, server: &str, shared: &Mutex<Shared>) -> io::Result<()> {
    let mut line = ElectrumLine::open(server)?;
    let mut requests = BufReader::new(client.try_clone()?);
    let mut text = String::new();
    while requests.read_line(&mut text)? > 0 {
        let request: Value = serde_json::from_str(&text)?;
        text.clear();
        let method = request["method"].as_str().unwrap_or_default();
        let withhold = lock(shared).withhold;
        let answer = match withhold(method, &request["params"]) {
            Some(answer) => answer,
            // the client also gets the notifications of the server
            None => line.ask(method, &request["params"], |push| {
                client.write_all(push.as_bytes()).ok();
            })?,
        };
        let body = |part: Value| {
            let mut whole = json!({ "jsonrpc": "2.0", "id": request["id"] });
            whole.as_object_mut().expect("an object").extend(part.as_object().expect("an object").clone());
            format!("{whole}\n").into_bytes()
        };
        send(&mut client, changed(shared, &request, answer), body)?;
    }
    Ok(())
}

/// The connections on both sides stay open, as those of the node do.
fn serve_core(client: TcpStream, server: &str, shared: &Mutex<Shared>) -> io::Result<()> {
    let (mut client, mut upstream) = (BufReader::new(client), None);
    loop {
        let (head, body) = read_http(&mut client)?;
        let request: Value = serde_json::from_slice(&body)?;
        let withhold = lock(shared).withhold;
        let answer = match withhold(request["method"].as_str().unwrap_or_default(), &request["params"]) {
            Some(answer) => answer,
            None => {
                let node = match &mut upstream {
                    Some(node) => node,
                    none => none.insert(BufReader::new(TcpStream::connect(server)?)),
                };
                node.get_mut().write_all(&[head.as_bytes(), &body].concat())?;
                let (_, answer) = read_http(node)?;
                let mut answer: Value = serde_json::from_slice(&answer)?;
                let error = answer["error"].take();
                if error.is_null() { Ok(answer["result"].take()) } else { Err(error) }
            }
        };
        let reply = changed(shared, &request, answer);
        if matches!(reply, Reply::Endless(..)) {
            client.get_mut().write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")?;
        }
        send(client.get_mut(), reply, |part| {
            // the node sends its own errors with this status
            let status = if part["error"].is_null() { "200 OK" } else { "500 Internal Server Error" };
            let part = part.to_string();
            format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{part}", part.len()).into_bytes()
        })?;
    }
}

/// A client can send several requests on one connection.
fn serve_web(client: TcpStream, server: &str, shared: &Mutex<Shared>) -> io::Result<()> {
    let mut client = BufReader::new(client);
    loop {
        let (head, body) = read_http(&mut client)?;
        let params = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let request = json!({ "method": head.split(" HTTP/").next(), "params": params });
        let ask = || {
            let mut upstream = TcpStream::connect(server)?;
            upstream.write_all(&[head.as_bytes(), &body].concat())?;
            let (head, body) = read_http(&mut BufReader::new(upstream))?;
            Ok::<_, io::Error>(head + &String::from_utf8(body).map_err(io::Error::other)?)
        };
        let answer = ask().map(Value::String).map_err(|e| json!({ "code": 0, "message": e.to_string() }));
        let reply = match changed(shared, &request, answer) {
            // without an answer of the server the client has none
            Reply::Error(..) => Reply::Raw(vec![]),
            reply => reply,
        };
        send(client.get_mut(), reply, |part| part["result"].as_str().expect("a message").into())?;
    }
}

/// The head and the body of a message with a known length.
pub(crate) fn read_http(stream: &mut BufReader<TcpStream>) -> io::Result<(String, Vec<u8>)> {
    let (mut head, mut length) = (String::new(), 0);
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().map_err(io::Error::other)?;
        }
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    Ok((head, body))
}

fn send(client: &mut TcpStream, reply: Reply, body: impl Fn(Value) -> Vec<u8>) -> io::Result<()> {
    match reply {
        Reply::Result(result) => client.write_all(&body(json!({ "result": result }))),
        Reply::Error(code, message) => {
            client.write_all(&body(json!({ "error": { "code": code, "message": message } })))
        }
        Reply::Raw(bytes) => {
            client.write_all(&bytes)?;
            Err(io::ErrorKind::ConnectionAborted.into())
        }
        Reply::Endless(part, pause) => loop {
            client.write_all(&part)?;
            thread::sleep(pause);
        },
        Reply::Silence => {
            // the end comes from the client
            io::copy(client, &mut io::sink()).map(|_| ())
        }
    }
}
