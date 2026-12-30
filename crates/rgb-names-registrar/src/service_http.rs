//! The interface for the wallets: `POST /v1/price`, `/v1/order` and `/v1/payment`. No request ends the program.
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::serve::IncomingStream;
use axum::{Extension, Json, Router};
use bitcoin::XOnlyPublicKey;
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode::deserialize_hex;
use rgb_names_nameserver::net::{Gate, Times, site};
use rgb_names_nameserver::rate::{Rate, client};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::time::timeout;

use crate::offers::{OrderForm, read_id};
use crate::paid_append::PaidAppend;
use crate::seller::Outcome;
use crate::service::{Front, Paying};
use crate::settings::{SalesForm, SettingsError};
use crate::shop::{Kind, Refusal, Wish};

/// The most bytes of a question for a price or an order, and of a payment.
const MAX_QUESTION: usize = 64 << 10;
const MAX_PAYMENT: usize = 2 << 20;
/// The most bytes that the program reads of a longer body. It throws them away.
const THROWN_AWAY: usize = 2 * MAX_PAYMENT;
const MINUTE: u64 = 60;
/// The connections at the same time, all together and for each client.
const CONNECTIONS: usize = 512;
const FOR_EACH: u32 = 16;
/// The longest time for an answer. The wallet asks again after it.
const ANSWER: Duration = Duration::from_secs(60);
const PATIENCE: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PriceForm {
    root: String,
    name: String,
    term: u32,
    renewal: bool,
    #[serde(default)]
    exchange: bool,
    #[serde(default)]
    append: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaymentForm {
    offer: String,
    transaction: String,
    #[serde(default)]
    consignment: Option<String>,
    #[serde(default)]
    append: Option<String>,
    #[serde(default)]
    keys: Option<Vec<String>>,
}

/// How the interface counts its clients.
pub struct Limits {
    client_header: Option<HeaderName>,
    questions: Rate,
}

impl Limits {
    pub fn of(form: &SalesForm) -> Result<Self, SettingsError> {
        let header = form.client_header.as_ref().map(HeaderName::try_from).transpose();
        let client_header = header.map_err(|_| SettingsError::Sales("clientHeader"))?;
        Ok(Limits { client_header, questions: Rate::new(MINUTE, form.questions_per_minute) })
    }

    fn client(&self, peer: Peer, headers: &HeaderMap) -> IpAddr {
        // the proxy adds its line or its address behind those that the client sends
        let last = self.client_header.as_ref().and_then(|name| headers.get_all(name).iter().next_back());
        let named = last.and_then(|value| value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
        client(named.unwrap_or(peer.0))
    }
}

/// The address at the other end of a connection.
#[derive(Clone, Copy)]
struct Peer(IpAddr);

/// The address of the client that asks.
#[derive(Clone, Copy)]
struct Client(IpAddr);

impl Connected<IncomingStream<'_, Gate>> for Peer {
    fn connect_info(stream: IncomingStream<Gate>) -> Self {
        Peer(stream.remote_addr().ip())
    }
}

/// Answers questions as long as the program runs.
pub async fn serve(front: Front, limits: Limits, listener: TcpListener) -> io::Result<()> {
    // behind a proxy all connections have one address
    let for_each = if limits.client_header.is_some() { u32::MAX } else { FOR_EACH };
    let gate = Gate::new(listener, CONNECTIONS, for_each, Times::new(ANSWER + PATIENCE, PATIENCE));
    let router = Router::new()
        .route("/v1/price", post(price))
        .route("/v1/order", post(order))
        .layer(from_fn_with_state(MAX_QUESTION, receive))
        .merge(Router::new().route("/v1/payment", post(payment)).layer(from_fn_with_state(MAX_PAYMENT, receive)))
        .layer(DefaultBodyLimit::disable())
        .layer(from_fn_with_state(Arc::new(limits), count))
        .with_state(front);
    axum::serve(gate, router.into_make_service_with_connect_info::<Peer>()).await
}

/// Counts a question before its body is read, and keeps nothing of the body of a refused one.
async fn count(
    State(limits): State<Arc<Limits>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    mut request: Request,
    next: Next,
) -> Response {
    let client = limits.client(peer, request.headers());
    request.extensions_mut().insert(Client(client));
    match limits.questions.count(client) {
        Ok(()) => next.run(request).await,
        Err(wait) => match read_body(request.into_body(), 0).await {
            Ok(_) => (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, wait.to_string())]).into_response(),
            Err(status) => status.into_response(),
        },
    }
}

/// Reads the body of a question up to a limit.
async fn receive(State(limit): State<usize>, request: Request, next: Next) -> Response {
    let (head, body) = request.into_parts();
    match read_body(body, limit).await {
        Ok(Some(bytes)) => next.run(Request::from_parts(head, Body::from(bytes))).await,
        Ok(None) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(status) => status.into_response(),
    }
}

/// None: the body is longer than the limit. A client reads no answer while it still sends, so the rest of such a body is
/// read too and thrown away.
async fn read_body(mut body: Body, limit: usize) -> Result<Option<Vec<u8>>, StatusCode> {
    let (mut bytes, mut size) = (vec![], 0);
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let part = frame.map_err(|_| StatusCode::BAD_REQUEST)?.into_data().unwrap_or_default();
        size += part.len();
        if size <= limit {
            bytes.extend_from_slice(&part);
        } else if size > THROWN_AWAY {
            break;
        }
    }
    Ok((size <= limit).then_some(bytes))
}

/// None: the body has a wrong form.
fn read<T: DeserializeOwned>(body: &Bytes) -> Option<T> {
    serde_json::from_slice(body).ok()
}

/// The answer to a question. The reasons of the program itself stay in its own output.
fn answer(outcome: Option<Outcome<Value>>) -> Response {
    let (status, body) = match outcome {
        Some(Ok(body)) => (StatusCode::OK, body),
        Some(Err(Refusal::No(no))) => (StatusCode::OK, json!({ "no": no.to_string() })),
        Some(Err(Refusal::Later(_))) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        None => return StatusCode::BAD_REQUEST.into_response(),
    };
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

/// Waits for the thread of the seller, but not without an end.
async fn in_time<T>(outcome: impl Future<Output = Outcome<T>>) -> Outcome<T> {
    timeout(ANSWER, outcome).await.unwrap_or_else(|_| Err(Refusal::Later("the program is busy".into())))
}

async fn price(State(front): State<Front>, body: Bytes) -> Response {
    let wish = read::<PriceForm>(&body).filter(|form| form.renewal || !form.append).and_then(|form| {
        let kind = match (form.renewal, form.exchange) {
            (true, true) => return None,
            (true, false) => Kind::Renewal(None),
            (false, true) => Kind::Exchange(None),
            (false, false) => Kind::Sale(None),
        };
        Some((Wish { root: read_id(&form.root)?, label: form.name, term: form.term, kind }, form.append))
    });
    answer(wish.map(|(wish, is_in_append)| {
        let mut prices = json!({ "amounts": front.price(&wish)? });
        if is_in_append {
            prices["feeRate"] = front.append_fee_rate.into();
        }
        Ok(prices)
    }))
}

async fn order(State(front): State<Front>, Extension(client): Extension<Client>, body: Bytes) -> Response {
    let Some(form) = read::<OrderForm>(&body).filter(|form| form.read().is_some()) else { return answer(None) };
    answer(Some(in_time(front.order(form, site(client.0))).await.map(|offer| json!({ "offer": offer }))))
}

impl PaymentForm {
    fn read(self) -> Option<Paying> {
        let read = |text: Option<String>| text.map(|text| BASE64_STANDARD.decode(text)).transpose().ok();
        let append = match (read(self.append)?, self.keys) {
            (Some(part), Some(keys)) => {
                let key = |text: &String| XOnlyPublicKey::from_slice(&read_id(text)?).ok();
                Some(PaidAppend { part, keys: keys.iter().map(key).collect::<Option<_>>()? })
            }
            (None, None) => None,
            _ => return None,
        };
        let (offer, transaction) = (read_id(&self.offer)?, deserialize_hex(&self.transaction).ok()?);
        Some(Paying { offer, transaction, file: read(self.consignment)?, append })
    }
}

async fn payment(State(front): State<Front>, body: Bytes) -> Response {
    let Some(paying) = read::<PaymentForm>(&body).and_then(PaymentForm::read) else { return answer(None) };
    answer(Some(in_time(front.pay(paying)).await))
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpStream;

    use bitcoin::absolute::LockTime;
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::transaction::Version;
    use bitcoin::{Transaction, TxIn};
    use rgb_names_resolver::http::{self, Address, HttpError};
    use tokio::runtime::Runtime;

    use super::*;

    /// The x coordinate of the generator, which is a good key.
    const TAPROOT_TEST_KEY: [u8; 32] = bitcoin::secp256k1::constants::GENERATOR_X;

    /// A payment can bring a transfer file, a part of the log with the keys of the payer, or both.
    #[test]
    fn the_files_of_a_payment() {
        let (version, input) = (Version::TWO, vec![TxIn::default()]);
        let transaction = Transaction { version, lock_time: LockTime::ZERO, input, output: vec![] };
        let read = |more: Value| {
            let mut body = json!({ "offer": "01".repeat(32), "transaction": serialize_hex(&transaction) });
            body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            let paying = read::<PaymentForm>(&body.to_string().into()).and_then(PaymentForm::read)?;
            assert_eq!((paying.offer, &paying.transaction), ([1; 32], &transaction));
            Some((paying.file, paying.append.map(|append| (append.part, append.keys))))
        };
        let key = XOnlyPublicKey::from_slice(&TAPROOT_TEST_KEY).unwrap();
        let keys = [key.to_string(), key.to_string()];
        assert_eq!(read(json!({})), Some((None, None)));
        assert_eq!(read(json!({ "append": "AQI=", "keys": [] })), Some((None, Some((vec![1, 2], vec![])))));
        let both = read(json!({ "append": "AQI=", "keys": keys, "consignment": "Aw==" }));
        assert_eq!(both, Some((Some(vec![3]), Some((vec![1, 2], vec![key; 2])))));
        for wrong in [json!("AQI"), json!("AQ I="), json!("%"), json!(7)] {
            assert_eq!(read(json!({ "append": wrong, "keys": [] })), None);
            assert_eq!(read(json!({ "append": wrong, "keys": [], "consignment": "Aw==" })), None);
        }
        for wrong in [json!("02"), json!(["02"]), json!(["00".repeat(32)]), json!([7]), json!(key.to_string())] {
            assert_eq!(read(json!({ "append": "AQI=", "keys": wrong })), None);
        }
        for wrong in [json!({ "part": "AQI=" }), json!({ "append": "AQI=" }), json!({ "keys": keys })] {
            assert_eq!(read(wrong), None);
        }
    }

    /// Each client sends its whole body and gets the answer, also when the body is above the limit.
    #[test]
    fn a_body_above_the_limit_gets_an_answer() {
        let runtime = Runtime::new().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let address: Address = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
        let size = |body: Bytes| async move { body.len().to_string() };
        let router = Router::new().route("/", post(size)).layer(from_fn_with_state(MAX_PAYMENT, receive));
        runtime.spawn(axum::serve(listener, router.layer(DefaultBodyLimit::disable())).into_future());
        let ask = |size: usize| http::Client::new(PATIENCE).post(&address, "/", &"a".repeat(size), 100);
        for _ in 0..50 {
            assert_eq!(ask(MAX_PAYMENT), Ok(MAX_PAYMENT.to_string().into_bytes()));
            for size in [MAX_PAYMENT + 1, 3 << 20, THROWN_AWAY] {
                let answer = ask(size);
                assert!(matches!(answer, Err(HttpError::Status { status: 413, .. })), "{size}: {answer:?}");
            }
        }
    }

    /// A client that is above its limit sends its body later than the head. An answer before the body can get lost.
    #[test]
    fn a_client_above_its_limit_gets_the_answer_behind_its_body() {
        const WAIT: Duration = Duration::from_millis(200);
        let runtime = Runtime::new().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let address = listener.local_addr().unwrap();
        let limits = Arc::new(Limits { client_header: None, questions: Rate::new(MINUTE, 0) });
        let router = Router::new().route("/", post(|| async {})).layer(from_fn_with_state(limits, count));
        runtime.spawn(async move {
            let gate = Gate::new(listener, CONNECTIONS, FOR_EACH, Times::new(PATIENCE, PATIENCE));
            axum::serve(gate, router.into_make_service_with_connect_info::<Peer>()).await
        });
        let mut stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 4\r\n\r\n").unwrap();
        let early = stream.read(&mut [0]).map_err(|e| e.kind());
        assert!(matches!(early, Err(ErrorKind::WouldBlock | ErrorKind::TimedOut)), "{early:?}");
        stream.write_all(b"body").unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 429 "), "{answer}");
    }
}
