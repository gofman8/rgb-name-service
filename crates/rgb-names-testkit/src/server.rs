//! Servers of Bitcoin data on this computer. A function gives the answer to a method and its parameters: a result or an error object.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use serde_json::{Value, json};

pub type Answer = Result<Value, Value>;

/// The error of both sources for a transaction that they do not have.
pub fn unknown_transaction() -> Answer {
    Err(json!({ "code": -5, "message": "No such mempool or blockchain transaction. Use gettransaction." }))
}

fn body(id: &Value, answer: Answer) -> String {
    match answer {
        Ok(result) => json!({ "id": id, "result": result }),
        Err(error) => json!({ "id": id, "error": error }),
    }
    .to_string()
}

/// Starts a server and gives its `host:port`. Each connection has a thread that ends with it.
pub(crate) fn start(serve: impl Fn(TcpStream) -> Option<()> + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address").to_string();
    let serve = Arc::new(serve);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let serve = serve.clone();
            thread::spawn(move || serve(stream));
        }
    });
    address
}

/// An Electrum server.
pub fn electrum(answer: impl Fn(&str, &Value) -> Answer + Send + Sync + 'static) -> String {
    start(move |mut stream| {
        for line in BufReader::new(stream.try_clone().ok()?).lines() {
            let question: Value = serde_json::from_str(&line.ok()?).ok()?;
            let answer = match question["method"].as_str()? {
                "server.version" => Ok(json!(["test", "1.4"])),
                method => answer(method, &question["params"]),
            };
            writeln!(stream, "{}", body(&question["id"], answer)).ok()?;
        }
        None
    })
}

/// The next question of an HTTP connection. None: the connection has ended.
pub fn question(stream: &mut BufReader<TcpStream>) -> Option<Value> {
    let mut length = 0;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().ok()?;
        }
        if line.trim().is_empty() {
            break;
        }
    }
    let mut question = vec![0; length];
    stream.read_exact(&mut question).ok()?;
    serde_json::from_slice(&question).ok()
}

/// An HTTP answer behind which the connection stays open.
pub fn http(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

/// The RPC interface of a node. Gives its URL.
pub fn node(answer: impl Fn(&str, &Value) -> Answer + Send + Sync + 'static) -> String {
    let address = start(move |stream| {
        let mut stream = BufReader::new(stream);
        loop {
            let question = question(&mut stream)?;
            let answer = answer(question["method"].as_str()?, &question["params"]);
            stream.get_mut().write_all(http(&body(&question["id"], answer)).as_bytes()).ok()?;
        }
    });
    format!("http://{address}")
}
