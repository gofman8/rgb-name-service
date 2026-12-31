//! The interface for the wallets: `POST /v1/price`, `/v1/order` and `/v1/payment`. No request ends the program.
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use bitcoin::XOnlyPublicKey;
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode::deserialize_hex;
use rgb_names_nameserver::http::More;
use rgb_names_nameserver::net::{Gate, NoPart, Parts, Peer, Times, site};
use rgb_names_nameserver::rate::{Places, Rate, client};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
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
/// The connections at the same time, all together and for each client, who can also ask so many questions at one time.
const CONNECTIONS: usize = 512;
const FOR_EACH: u32 = 16;
/// The most bytes that the program holds at one time, of all payments and of all other questions. Payments leave the room
/// of a question to each connection, and one client can take a quarter of their own.
const PAYMENTS: usize = 64 * MAX_PAYMENT;
const QUESTIONS: usize = CONNECTIONS * MAX_QUESTION;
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
    /// The questions of each client that have no answer yet, and the refused ones whose body still comes.
    open: Places,
    refused: Places,
}

impl Limits {
    pub fn of(form: &SalesForm) -> Result<Self, SettingsError> {
        let header = form.client_header.as_ref().map(HeaderName::try_from).transpose();
        let client_header = header.map_err(|_| SettingsError::Sales("clientHeader"))?;
        let questions = Rate::new(MINUTE, form.questions_per_minute);
        Ok(Limits { client_header, questions, open: Places::default(), refused: Places::default() })
    }

    fn client(&self, peer: Peer, headers: &HeaderMap) -> IpAddr {
        // the proxy adds its line or its address behind those that the client sends
        let last = self.client_header.as_ref().and_then(|name| headers.get_all(name).iter().next_back());
        let named = last.and_then(|value| value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
        client(named.unwrap_or(peer.0))
    }
}

/// The address of the client that asks.
#[derive(Clone, Copy)]
struct Client(IpAddr);

/// The room for the bodies of a kind of question.
#[derive(Clone)]
struct Room {
    /// The most bytes of one body.
    limit: usize,
    /// The bytes that are free for all of them together.
    free: Arc<Semaphore>,
    /// The time without new bytes that ends a body.
    patience: Duration,
}

impl Room {
    fn new(limit: usize, all: usize) -> Self {
        Room { limit, free: Arc::new(Semaphore::new(all)), patience: PATIENCE }
    }
}

/// Answers questions as long as the program runs.
pub async fn serve(front: Front, limits: Limits, listener: TcpListener) -> io::Result<()> {
    // behind a proxy all connections have one address
    let for_each = if limits.client_header.is_some() { u32::MAX } else { FOR_EACH };
    let More { routes, time } = more(front, limits);
    let gate = Gate::new(listener, CONNECTIONS, for_each, Times::new(time, PATIENCE));
    axum::serve(gate, routes.into_make_service_with_connect_info::<Peer>()).await
}

/// The same questions at the address of a nameserver.
pub fn more(front: Front, limits: Limits) -> More {
    let room = |limit, all| from_fn_with_state(Room::new(limit, all), receive);
    let (question, paid) = (room(MAX_QUESTION, QUESTIONS), room(MAX_PAYMENT, PAYMENTS));
    let routes = Router::new()
        .route("/v1/price", post(price))
        .route("/v1/order", post(order))
        .layer(question)
        .merge(Router::new().route("/v1/payment", post(payment)).layer(paid))
        .layer(DefaultBodyLimit::disable())
        .layer(from_fn_with_state(Arc::new(limits), count))
        .with_state(front);
    More { routes, time: ANSWER + PATIENCE }
}

/// Counts a question before its body is read, and keeps nothing of the body of a refused one.
async fn count(
    State(limits): State<Arc<Limits>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    mut request: Request,
    next: Next,
) -> Response {
    let client = limits.client(peer, request.headers());
    let later = |wait: u64| (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, wait.to_string())]).into_response();
    let place = limits.open.take(site(client), FOR_EACH);
    let wait = if place.is_some() { limits.questions.count(client).err() } else { Some(1) };
    let Some(wait) = wait else {
        request.extensions_mut().insert(Client(client));
        return next.run(request).await;
    };
    // the client reads the answer behind its body, but a stranger cannot hold more connections in this way
    if let Some(_place) = place.or_else(|| limits.refused.take(site(client), FOR_EACH)) {
        let _ = Room::new(0, 0).read(request.into_body()).await;
    }
    later(wait)
}

/// Reads the body of a question. It keeps its room until the answer is there.
async fn receive(State(room): State<Room>, request: Request, next: Next) -> Response {
    let (head, body) = request.into_parts();
    match room.read(body).await {
        Ok((bytes, _places)) => next.run(Request::from_parts(head, Body::from(bytes))).await,
        Err(status) => status.into_response(),
    }
}

impl Room {
    /// Takes the places of the bytes that have come. A client reads no answer while it still sends, so the rest of a
    /// refused body is read too and thrown away.
    async fn read(&self, body: Body) -> Result<(Vec<u8>, OwnedSemaphorePermit), StatusCode> {
        let places = |count: usize| {
            let count = u32::try_from(count).unwrap_or(u32::MAX);
            self.free.clone().try_acquire_many_owned(count).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
        };
        let ended = |why| match why {
            NoPart::TooSlow => StatusCode::REQUEST_TIMEOUT,
            NoPart::Cut => StatusCode::BAD_REQUEST,
        };
        let (mut parts, mut size, mut kept) =
            (Parts::new(body, self.patience), 0, places(0).map(|places| (vec![], places)));
        while size <= THROWN_AWAY
            && let Some(part) = parts.next().await.map_err(ended)?
        {
            size += part.len();
            kept = kept.and_then(|(mut bytes, mut taken)| {
                if size > self.limit {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                taken.merge(places(part.len())?);
                bytes.extend_from_slice(&part);
                Ok((bytes, taken))
            });
        }
        kept
    }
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
    use std::net::{SocketAddr, TcpStream};
    use std::thread;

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
        let room = Room::new(MAX_PAYMENT, MAX_PAYMENT);
        let router = Router::new().route("/", post(size)).layer(from_fn_with_state(room, receive));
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

    /// One slow body takes all the room, and the next client gets an answer all the same.
    #[test]
    fn all_bodies_together_have_a_limit() {
        let runtime = Runtime::new().unwrap();
        let room = Room::new(100, 100);
        let read = |size: usize| runtime.block_on(room.read(Body::from(vec![0; size]))).map(|(bytes, _)| bytes.len());
        let held = runtime.block_on(room.read(Body::from(vec![0; 60]))).unwrap();
        assert_eq!([40, 41].map(read), [Ok(40), Err(StatusCode::SERVICE_UNAVAILABLE)]);
        drop(held);
        assert_eq!([100, 101].map(read), [Ok(100), Err(StatusCode::PAYLOAD_TOO_LARGE)]);
        assert_eq!(room.free.available_permits(), 100);
    }

    /// Starts an interface whose only question has a body of four bytes. Gives its address.
    fn start(runtime: &Runtime, limits: Limits, patience: Duration) -> SocketAddr {
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let address = listener.local_addr().unwrap();
        let room = Room { patience, ..Room::new(4, QUESTIONS) };
        let router = Router::new().route("/", post(|| async {})).layer(from_fn_with_state(room, receive));
        let router = router.layer(from_fn_with_state(Arc::new(limits), count));
        runtime.spawn(async move {
            let gate = Gate::new(listener, CONNECTIONS, u32::MAX, Times::new(PATIENCE, PATIENCE));
            axum::serve(gate, router.into_make_service_with_connect_info::<Peer>()).await
        });
        address
    }

    fn limits(questions: u32) -> Limits {
        let client_header = Some(HeaderName::from_static("x-client"));
        let questions = Rate::new(MINUTE, questions);
        Limits { client_header, questions, open: Places::default(), refused: Places::default() }
    }

    /// Sends the head of a question and this much of its body.
    fn send(address: SocketAddr, client: &str, body: &str) -> TcpStream {
        let mut stream = TcpStream::connect(address).unwrap();
        let head = format!("POST / HTTP/1.1\r\nHost: a\r\nx-client: {client}\r\nConnection: close\r\n");
        write!(stream, "{head}Content-Length: 4\r\n\r\n{body}").unwrap();
        stream
    }

    /// The status of the answer. None: the connection has ended without one.
    fn status(mut stream: TcpStream) -> Option<u16> {
        let mut answer = String::new();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let _ = stream.read_to_string(&mut answer);
        answer.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()
    }

    /// Behind a proxy a stranger holds many questions open whose bodies do not come, and twice as many get no place. The
    /// others get their answers.
    #[test]
    fn one_client_leaves_room_for_the_others() {
        let runtime = Runtime::new().unwrap();
        let address = start(&runtime, limits(10_000), PATIENCE);
        // a question of the stranger can overtake the ones before it
        let gets = |client: &str, wanted: u16| {
            (0..200).any(|_| {
                thread::sleep(Duration::from_millis(20));
                status(send(address, client, "body")) == Some(wanted)
            })
        };
        let hold = || (0..FOR_EACH).map(|_| send(address, "192.0.2.1", "")).collect::<Vec<_>>();
        let held = hold();
        assert!(gets("192.0.2.1", 429));
        let refused = hold();
        // the stranger gets this answer before the end of the body
        let is_early = (0..200).any(|_| {
            let mut stream = send(address, "192.0.2.1", "");
            stream.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
            matches!(stream.read(&mut [0]), Ok(1))
        });
        assert!(is_early && gets("192.0.2.2", 200) && gets("192.0.2.1", 429));
        drop((held, refused));
        assert!(gets("192.0.2.1", 200));
    }

    /// A client without a place, or above its rate, sends its body later than the head. An answer before the body can get
    /// lost.
    #[test]
    fn a_client_above_a_limit_gets_the_answer_behind_its_body() {
        const WAIT: Duration = Duration::from_millis(200);
        let runtime = Runtime::new().unwrap();
        let (full, own) = (limits(10_000), "192.0.2.1".parse().unwrap());
        let _held: Vec<_> = (0..FOR_EACH).map(|_| full.open.take(own, FOR_EACH).unwrap()).collect();
        for limits in [limits(0), full] {
            let mut stream = send(start(&runtime, limits, PATIENCE), "192.0.2.1", "");
            stream.set_read_timeout(Some(WAIT)).unwrap();
            let early = stream.read(&mut [0]).map_err(|e| e.kind());
            assert!(matches!(early, Err(ErrorKind::WouldBlock | ErrorKind::TimedOut)), "{early:?}");
            stream.write_all(b"body").unwrap();
            assert_eq!(status(stream), Some(429));
        }
    }

    #[test]
    fn a_body_that_stops_gets_an_answer() {
        let runtime = Runtime::new().unwrap();
        let address = start(&runtime, limits(10_000), Duration::from_millis(100));
        assert_eq!(["bo", "body"].map(|body| status(send(address, "192.0.2.1", body))), [Some(408), Some(200)]);
    }
}
