//! Reads answers of a server that can be hostile: with a size limit, and into fixed types only.
use std::io::{self, ErrorKind, Read};

use bitcoin::consensus::{Decodable, encode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::source::SourceError;

/// Longer messages of a server are cut.
const MAX_MESSAGE: usize = 200;
const PART: usize = 1 << 14;

/// The request of both protocols.
#[derive(Serialize)]
pub struct Question<'a> {
    pub jsonrpc: &'static str,
    pub id: u64,
    pub method: &'a str,
    pub params: &'a Value,
}

/// The answer of both protocols. A notification of an Electrum server has no ID.
#[derive(Deserialize)]
pub struct Answer<T> {
    pub id: Option<u64>,
    result: Option<T>,
    pub error: Option<Fault>,
}

#[derive(Deserialize)]
pub struct Fault {
    code: i64,
    message: String,
}

impl<T: DeserializeOwned> Answer<T> {
    pub fn result(self) -> Result<T, SourceError> {
        match (self.error, self.result) {
            (Some(fault), _) => Err(SourceError::Refused { code: fault.code, message: printable(&fault.message) }),
            (None, Some(result)) => Ok(result),
            // only a type with an empty value takes a null
            (None, None) => T::deserialize(Value::Null).map_err(|_| SourceError::Form("an empty result".into())),
        }
    }
}

/// The start of a foreign text without control characters.
pub fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_MESSAGE).collect()
}

pub fn io_error(e: &io::Error) -> SourceError {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => SourceError::TimeOut,
        ErrorKind::FileTooLarge => SourceError::TooLong,
        ErrorKind::UnexpectedEof => SourceError::Cut,
        _ => SourceError::Connection(printable(&e.to_string())),
    }
}

pub fn json_error(e: &serde_json::Error) -> SourceError {
    match e.io_error_kind() {
        Some(kind) => io_error(&kind.into()),
        None if e.is_eof() => SourceError::Cut,
        None => SourceError::Form(printable(&e.to_string())),
    }
}

/// Reads at most `left` bytes. More bytes are an error and not an end.
pub struct Limited<R> {
    pub inner: R,
    pub left: usize,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, part: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(part)?;
        self.left = self.left.checked_sub(count).ok_or(ErrorKind::FileTooLarge)?;
        Ok(count)
    }
}

/// Reads one line. `rest` keeps the bytes behind it for the next call.
pub fn read_line(mut stream: impl Read, rest: &mut Vec<u8>) -> io::Result<Vec<u8>> {
    let mut seen = 0;
    loop {
        if let Some(end) = rest.iter().skip(seen).position(|b| *b == b'\n') {
            return Ok(rest.drain(..=seen + end).collect());
        }
        seen = rest.len();
        let mut part = [0; PART];
        match stream.read(&mut part)? {
            0 => return Err(ErrorKind::UnexpectedEof.into()),
            count => rest.extend(part.iter().take(count)),
        }
    }
}

/// A block, a header or a transaction from its hex digits.
pub fn from_hex<T: Decodable>(text: &str) -> Result<T, SourceError> {
    encode::deserialize_hex(text).map_err(|e| SourceError::Form(printable(&e.to_string())))
}

/// None for the error of a complete index that does not hold the transaction.
pub fn known<T>(result: Result<T, SourceError>) -> Result<Option<T>, SourceError> {
    match result {
        Err(SourceError::Refused { message, .. }) if message.contains("No such mempool or blockchain transaction") => {
            Ok(None)
        }
        result => result.map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse<T: DeserializeOwned>(text: &str) -> Result<T, SourceError> {
        serde_json::from_str::<Answer<T>>(text).map_err(|e| json_error(&e)).and_then(Answer::result)
    }

    #[test]
    fn answers_and_errors() {
        assert_eq!(parse::<u64>(r#"{"id":1,"result":7,"error":null}"#), Ok(7));
        assert_eq!(parse::<Option<u64>>(r#"{"id":1,"result":null}"#), Ok(None));
        assert!(matches!(parse::<u64>(r#"{"id":1,"result":null}"#), Err(SourceError::Form(_))));
        assert!(matches!(parse::<u64>(r#"{"id":1,"result":-7}"#), Err(SourceError::Form(_))));
        assert_eq!(parse::<u64>(r#"{"id":1,"result":7"#), Err(SourceError::Cut));
        let refused = SourceError::Refused { code: -5, message: "no[2J".into() };
        assert_eq!(parse::<u64>(r#"{"result":7,"error":{"code":-5,"message":"no\u001b[2J\n"}}"#), Err(refused));
        let long = format!(r#"{{"error":{{"code":1,"message":"{}"}}}}"#, "x".repeat(9_000));
        let cut = |e| matches!(e, SourceError::Refused { message, .. } if message.len() == MAX_MESSAGE);
        assert!(parse::<u64>(&long).is_err_and(cut));
    }

    #[test]
    fn an_endless_answer_ends_at_the_limit() {
        let mut rest = vec![];
        let endless = Limited { inner: io::repeat(b'['), left: 100_000 };
        let error = read_line(endless, &mut rest).expect_err("no line feed");
        assert_eq!(io_error(&error), SourceError::TooLong);
        assert!(rest.len() <= 100_000);
        let endless = Limited { inner: io::repeat(b' '), left: 100_000 };
        let error = serde_json::from_reader::<_, Answer<u64>>(endless).err().expect("no answer");
        assert_eq!(json_error(&error), SourceError::TooLong);
    }

    #[test]
    fn lines_with_a_rest() {
        let mut rest = vec![];
        let mut stream = &b"{}\n[1]\n[2"[..];
        assert_eq!(read_line(&mut stream, &mut rest).expect("a line"), b"{}\n");
        assert_eq!(read_line(&mut stream, &mut rest).expect("a line"), b"[1]\n");
        let error = read_line(&mut stream, &mut rest).expect_err("half a line");
        assert_eq!(io_error(&error), SourceError::Cut);
    }

    #[test]
    fn unknown_transactions() {
        let refused = |message: &str| Err::<u64, _>(SourceError::Refused { code: -5, message: message.into() });
        let text = "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.";
        assert_eq!((known(refused(text)), known(Ok(1))), (Ok(None), Ok(Some(1))));
        let growing = "No such mempool transaction. Blockchain transactions are still in the process of being indexed";
        assert!(known(refused(growing)).is_err() && known(refused("server busy")).is_err());
    }
}
