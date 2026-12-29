//! The interface of a signer on its own computer: `POST /v1/sign`. No request ends the program.
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::secp256k1::schnorr::Signature;
use rgb_names_nameserver::net::{Gate, Times};
use rgb_names_resolver::http::{Address, plain};
use rgb_names_verify::log_files::OtherForm;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::task::spawn_blocking;

use crate::signer::{Request, Signer};

/// The most bytes of a request: a complete log in Base64 has 90 MB.
pub const MAX_REQUEST: usize = 256 << 20;
/// The most bytes of an answer.
const MAX_ANSWER: u64 = 1 << 20;
/// The connections at the same time. The program checks one request after the other.
const CONNECTIONS: usize = 16;
/// The time for the check of a complete log.
const CHECK: Duration = Duration::from_secs(10 * 60);
const PATIENCE: Duration = Duration::from_secs(60);

/// The body of a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignForm {
    /// The files of the logs in Base64.
    pub logs: Vec<String>,
    pub others: Vec<OtherForm>,
}

/// The body of an answer. It has one field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnswerForm {
    /// One BIP 340 signature for each input in their order.
    Signatures(Vec<Signature>),
    No(String),
    Later(String),
}

impl From<&Request> for SignForm {
    fn from(request: &Request) -> Self {
        SignForm {
            logs: request.logs.iter().map(|file| BASE64_STANDARD.encode(file)).collect(),
            others: request.others.iter().map(OtherForm::from).collect(),
        }
    }
}

impl SignForm {
    /// None: a text is no Base64, or another transaction has a wrong form.
    fn read(&self) -> Option<Request> {
        let logs = self.logs.iter().map(|text| BASE64_STANDARD.decode(text).ok()).collect::<Option<_>>()?;
        Some(Request { logs, others: self.others.iter().map(OtherForm::read).collect::<Option<_>>()? })
    }
}

type App = State<Arc<Mutex<Signer>>>;

/// Answers requests as long as the program runs.
pub async fn serve(signer: Signer, listener: TcpListener) -> io::Result<()> {
    let for_each = u32::try_from(CONNECTIONS).unwrap_or(u32::MAX);
    let gate = Gate::new(listener, CONNECTIONS, for_each, Times::new(CHECK, PATIENCE));
    let limit = DefaultBodyLimit::max(MAX_REQUEST);
    let router = Router::new().route("/v1/sign", post(sign)).layer(limit).with_state(Arc::new(Mutex::new(signer)));
    axum::serve(gate, router).await
}

async fn sign(State(signer): App, body: Bytes) -> Response {
    let answer = spawn_blocking(move || {
        let form = serde_json::from_slice::<SignForm>(&body).ok();
        let request = form.and_then(|form| form.read())?;
        // the record is on the disk before the memory changes, so a lost thread leaves nothing half done
        Some(signer.lock().unwrap_or_else(PoisonError::into_inner).sign(&request))
    });
    let (status, answer) = match answer.await {
        Ok(Some(Ok(signatures))) => (StatusCode::OK, AnswerForm::Signatures(signatures)),
        Ok(Some(Err(refusal))) if refusal.is_later() => {
            (StatusCode::OK, AnswerForm::Later(plain(&refusal.to_string())))
        }
        Ok(Some(Err(refusal))) => (StatusCode::OK, AnswerForm::No(plain(&refusal.to_string()))),
        Ok(None) => (StatusCode::BAD_REQUEST, AnswerForm::No("the request has a wrong form".into())),
        Err(_) => (StatusCode::OK, AnswerForm::No("the program cannot read the request".into())),
    };
    let _ = writeln!(io::stdout(), "{}", describe(&answer));
    (status, [(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response()
}

/// The line about an answer on the standard output.
fn describe(answer: &AnswerForm) -> String {
    match answer {
        AnswerForm::Signatures(signatures) => format!("signed {} inputs", signatures.len()),
        AnswerForm::No(reason) => format!("no: {reason}"),
        AnswerForm::Later(reason) => format!("later: {reason}"),
    }
}

/// Why there is no answer of a signer.
#[derive(Debug, thiserror::Error)]
pub enum AskError {
    #[error("the signer at {0} does not answer")]
    Silent(Address),
    #[error("the answer of the signer at {0} has a wrong form")]
    Form(Address),
}

/// Asks the signer at this address.
pub fn ask(address: &Address, request: &Request) -> Result<AnswerForm, AskError> {
    let agent = ureq::AgentBuilder::new().redirects(0).max_idle_connections(0).build();
    let sent = agent.post(&format!("{address}/v1/sign")).timeout(CHECK).send_json(SignForm::from(request));
    let response = match sent {
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(ureq::Error::Transport(_)) => return Err(AskError::Silent(address.clone())),
    };
    let mut body = vec![];
    let read = response.into_reader().take(MAX_ANSWER).read_to_end(&mut body);
    read.map_err(|_| AskError::Silent(address.clone()))?;
    serde_json::from_slice(&body).map_err(|_| AskError::Form(address.clone()))
}
