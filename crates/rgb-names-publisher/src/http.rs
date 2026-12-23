//! The HTTP interface. Signatures authorize every upload, so it knows no accounts.
use std::fmt::Display;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, HttpBody, to_bytes};
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::serve::IncomingStream;
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::root::network_name;
use rgb_names_verify::Proof;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use crate::log::note;
use crate::net::Gate;
use crate::publisher::{Accepted, Progress, Published, Publisher, Refused};
use crate::rate::{Place, Places, Rate, client};
use crate::store::{Entry, StoreError};
use crate::texts::{Outcome, Report};

const MINUTE: u64 = 60;
/// The most entries of one page.
const CHANGES: u64 = 100;
const NAMES: u64 = 1_000;
/// The time for the running requests after a stop.
const LAST_REQUESTS: Duration = Duration::from_secs(5);
/// The most bytes of a refused upload that the publisher still reads.
const THROWN_AWAY: usize = 1 << 20;
/// The most characters of a reason.
const MAX_REASON: usize = 1_000;

/// The state that the requests share.
struct Interface {
    publisher: Arc<Publisher>,
    reads: Rate,
    writes: Rate,
    /// The uploads of each client.
    uploads: Places,
    queue: Arc<Semaphore>,
    checks: Arc<Semaphore>,
}

type App = State<Arc<Interface>>;

/// Serves the interface until the publisher stops.
pub async fn serve(publisher: Arc<Publisher>, listener: TcpListener) -> io::Result<()> {
    let limits = publisher.config.limits.clone();
    // behind a proxy all connections have one address
    let for_each = match publisher.config.client_header {
        Some(_) => u32::MAX,
        None => limits.connections_per_address,
    };
    // a connection is silent while its upload waits and while the check runs
    let idle = limits.check_time().saturating_mul(4);
    let gate = Gate::new(listener, limits.connections, for_each, idle);
    let interface = Interface {
        reads: Rate::new(MINUTE, limits.reads_per_minute),
        writes: Rate::new(MINUTE, limits.writes_per_minute),
        uploads: Places::default(),
        queue: Arc::new(Semaphore::new(limits.queue.saturating_add(limits.parallel_checks))),
        checks: Arc::new(Semaphore::new(limits.parallel_checks)),
        publisher: publisher.clone(),
    };
    let service = router(interface).into_make_service_with_connect_info::<Peer>();
    let stopped = publisher.clone();
    let server = axum::serve(gate, service).with_graceful_shutdown(async move { stopped.stopped().await });
    let last = async {
        publisher.stopped().await;
        tokio::time::sleep(LAST_REQUESTS).await;
    };
    tokio::select! {
        result = server.into_future() => result,
        () = last => Ok(()),
    }
}

fn router(interface: Interface) -> Router {
    Router::new()
        .route("/.well-known/rgb-names.json", get(well_known))
        .route("/v1/root", get(root))
        .route("/v1/status", get(status))
        .route("/v1/proofs", post(add_proof))
        .route("/v1/names/{name}", get(proof))
        .route("/v1/names/{name}/status", get(name_status))
        .route("/v1/names/{name}/record", put(add_texts))
        .route("/v1/changes", get(changes))
        .route("/v1/directory/{root}", get(directory))
        .fallback(async || Problem::new(StatusCode::NOT_FOUND, "not-found", "the publisher has no such address"))
        .with_state(Arc::new(interface))
}

/// The address at the other end of a connection.
#[derive(Clone, Copy)]
struct Peer(IpAddr);

impl Connected<IncomingStream<'_, Gate>> for Peer {
    fn connect_info(stream: IncomingStream<Gate>) -> Self {
        Peer(stream.remote_addr().ip())
    }
}

/// An answer with an error: a word for programs and a sentence for people.
#[derive(Debug)]
struct Problem {
    status: StatusCode,
    body: Value,
    /// Seconds until a new try has a sense.
    wait: Option<u64>,
}

impl Problem {
    fn new(status: StatusCode, word: &str, reason: impl Display) -> Self {
        Problem { status, body: json!({ "error": word, "reason": plain(&reason.to_string()) }), wait: None }
    }

    fn later(status: StatusCode, word: &str, reason: impl Display, wait: u64) -> Self {
        Problem { wait: Some(wait), ..Problem::new(status, word, reason) }
    }

    fn internal() -> Self {
        Problem::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", Refused::Internal)
    }
}

/// A reason without control characters and without a word that can be a path of this computer.
fn plain(reason: &str) -> String {
    let words = reason.split_whitespace().map(|word| if word.contains(['/', '\\']) { "..." } else { word });
    words.collect::<Vec<_>>().join(" ").chars().filter(|c| !c.is_control()).take(MAX_REASON).collect()
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let mut response = (self.status, axum::Json(self.body)).into_response();
        if let Some(wait) = self.wait {
            response.headers_mut().insert(header::RETRY_AFTER, wait.into());
        }
        response
    }
}

impl From<StoreError> for Problem {
    fn from(e: StoreError) -> Self {
        note(e);
        Problem::internal()
    }
}

impl From<Refused> for Problem {
    fn from(refused: Refused) -> Self {
        let text = refused.to_string();
        match refused {
            Refused::Check { check, why } => {
                let mut problem = Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "refused", why);
                problem.body["check"] = check.into();
                problem
            }
            Refused::NoName => Problem::new(StatusCode::NOT_FOUND, "no-name", text),
            Refused::Unknown { check, why } => {
                let mut problem = Problem::later(StatusCode::SERVICE_UNAVAILABLE, "unknown", why, MINUTE);
                problem.body["check"] = check.into();
                problem
            }
            Refused::TooLarge => Problem::new(StatusCode::PAYLOAD_TOO_LARGE, "too-large", text),
            Refused::Aliases => Problem::new(StatusCode::FORBIDDEN, "alias-limit", text),
            Refused::NewAliases { wait } => {
                Problem::later(StatusCode::TOO_MANY_REQUESTS, "new-alias-limit", text, wait)
            }
            Refused::Internal => Problem::internal(),
        }
    }
}

impl Interface {
    /// The client of a request, for the limits.
    fn client(&self, peer: Peer, headers: &HeaderMap) -> IpAddr {
        let named =
            self.publisher.config.client_header.as_ref().and_then(|name| headers.get_all(name).iter().next_back());
        // the proxy adds its address behind those that the client sends
        let named = named.and_then(|value| value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
        client(named.unwrap_or(peer.0))
    }

    fn count(&self, rate: &Rate, peer: Peer, headers: &HeaderMap) -> Result<IpAddr, Problem> {
        let client = self.client(peer, headers);
        let many = |wait| Problem::later(StatusCode::TOO_MANY_REQUESTS, "too-many-requests", "too many requests", wait);
        rate.count(client).map(|()| client).map_err(many)
    }

    fn read(&self, peer: Peer, headers: &HeaderMap) -> Result<(), Problem> {
        self.count(&self.reads, peer, headers).map(|_| ())
    }

    /// Runs work on the database outside of the tasks of the connections.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Publisher) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, Problem> {
        let publisher = self.publisher.clone();
        Ok(spawn_blocking(move || work(&publisher)).await.map_err(|_| Problem::internal())??)
    }

    /// The client of an upload with its places, which are free again when the values are dropped.
    fn admit(&self, peer: Peer, headers: &HeaderMap) -> Result<(IpAddr, Place, OwnedSemaphorePermit), Problem> {
        let client = self.count(&self.writes, peer, headers)?;
        let many = "too many uploads at one time";
        let many = || Problem::later(StatusCode::TOO_MANY_REQUESTS, "too-many-uploads", many, 1);
        let place = self.uploads.take(client, self.publisher.config.limits.parallel_uploads).ok_or_else(many)?;
        Ok((client, place, self.queue.clone().try_acquire_owned().map_err(|_| busy())?))
    }

    /// Throws the body of a refused upload away. The connection closes at the answer if a part of the body is left, and
    /// a client that still sends would lose the answer.
    async fn refuse(&self, mut body: Body, refused: Problem) -> Problem {
        let mut left = THROWN_AWAY;
        let rest = async {
            while let Some(Ok(frame)) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
                left = match left.checked_sub(frame.data_ref().map_or(0, Bytes::len)) {
                    Some(left) => left,
                    None => return,
                };
            }
        };
        timeout(self.publisher.config.limits.check_time(), rest).await.ok();
        refused
    }

    /// Reads a body within the limits of time and size.
    async fn body(&self, headers: &HeaderMap, body: Body, limit: usize) -> Result<Bytes, Problem> {
        let long = || Problem::new(StatusCode::PAYLOAD_TOO_LARGE, "too-large", format!("the limit is {limit} bytes"));
        let length = headers.get(header::CONTENT_LENGTH).and_then(|value| value.to_str().ok()?.parse::<usize>().ok());
        if length.is_some_and(|length| length > limit) {
            return Err(self.refuse(body, long()).await);
        }
        match timeout(self.publisher.config.limits.check_time(), to_bytes(body, limit)).await {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(_)) if length.is_some() => {
                Err(Problem::new(StatusCode::BAD_REQUEST, "bad-request", "the body ends too early"))
            }
            Ok(Err(_)) => Err(long()),
            Err(_) => Err(Problem::new(StatusCode::REQUEST_TIMEOUT, "too-slow", "the body did not arrive in time")),
        }
    }
}

fn busy() -> Problem {
    let reason = "too many proofs wait for their check";
    Problem::later(StatusCode::SERVICE_UNAVAILABLE, "busy", reason, MINUTE)
}

fn bad_request(reason: impl Display) -> Problem {
    Problem::new(StatusCode::BAD_REQUEST, "bad-request", reason)
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.to_lower_hex_string()
}

/// The document that leads from a domain to its interface and its roots.
async fn well_known(State(app): App) -> Response {
    axum::Json(app.publisher.roots_json()).into_response()
}

async fn root(State(app): App) -> Response {
    let mut answer = app.publisher.roots_json();
    answer["limits"] = json!(app.publisher.config.limits);
    axum::Json(answer).into_response()
}

impl Publisher {
    fn roots_json(&self) -> Value {
        json!({
            "domain": self.config.domain,
            "interface": self.config.url,
            "network": network_name(self.roots.network),
            "paidRoot": self.roots.paid.as_ref().map(|root| hex(&root.contract_id())),
            "freeRoot": self.roots.free.as_ref().map(hex),
        })
    }
}

async fn status(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    app.read(peer, &headers)?;
    let Progress { block, known, waiting } = app.run(Publisher::progress).await?;
    let chain = if known { "known" } else { "unknown" };
    Ok(axum::Json(json!({ "block": block, "chain": chain, "waiting": waiting })).into_response())
}

async fn add_proof(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let limits = &app.publisher.config.limits;
    let (client, place, queued) = match app.admit(peer, &headers) {
        Ok(places) => places,
        Err(refused) => return Err(app.refuse(body, refused).await),
    };
    let body = app.body(&headers, body, limits.proof_bytes()).await?;
    let proof = spawn_blocking(move || Proof::from_json(&body)).await.map_err(|_| Problem::internal())?;
    let proof = proof.map_err(bad_request)?;
    // a free name needs no reading of the chain, so it does not wait behind those that do
    let permit: Option<OwnedSemaphorePermit> = match app.publisher.roots.free == Some(proof.root) {
        true => None,
        false => {
            let wait = timeout(limits.check_time(), app.checks.clone().acquire_owned()).await;
            Some(wait.map_err(|_| busy())?.map_err(|_| busy())?)
        }
    };
    let publisher = app.publisher.clone();
    // the check goes on after the time limit or without its client, and it keeps its places until it ends
    let check = spawn_blocking(move || {
        let _places = (place, queued, permit);
        publisher.add_proof(&proof, Some(client))
    });
    match timeout(limits.check_time(), check).await {
        Err(_) => {
            let why = "the check runs longer than the limit, and its result counts later".into();
            Err(Refused::Unknown { check: None, why }.into())
        }
        Ok(result) => answer(result.map_err(|_| Problem::internal())??),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Texts {
    texts: Vec<String>,
}

async fn add_texts(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let client = match app.count(&app.writes, peer, &headers) {
        Ok(client) => client,
        Err(refused) => return Err(app.refuse(body, refused).await),
    };
    let body = app.body(&headers, body, app.publisher.config.limits.text_bytes).await?;
    let Texts { texts } = serde_json::from_slice(&body).map_err(bad_request)?;
    if texts.is_empty() {
        return Err(bad_request("the upload has no text"));
    }
    let publisher = app.publisher.clone();
    let result = spawn_blocking(move || publisher.add_texts(&name, &texts, Some(client))).await;
    answer(result.map_err(|_| Problem::internal())??)
}

/// 200 if the publisher keeps every text. Else a wallet would show a record as published that nobody gets.
fn answer(accepted: Accepted) -> Result<Response, Problem> {
    let outcomes = || accepted.texts.iter().map(|report| report.outcome);
    let wait = outcomes().filter_map(|outcome| if let Outcome::TooOften(wait) = outcome { Some(wait) } else { None });
    let wait = wait.max();
    let refused = outcomes().any(|outcome| matches!(outcome, Outcome::Refused(_)));
    let (status, word) = match () {
        () if outcomes().all(|outcome| outcome == Outcome::Kept) => (StatusCode::OK, None),
        () if refused => (StatusCode::UNPROCESSABLE_ENTITY, Some("refused")),
        () if wait.is_some() => (StatusCode::TOO_MANY_REQUESTS, Some("too-many-texts")),
        () => (StatusCode::CONFLICT, Some("not-kept")),
    };
    let texts: Vec<_> = accepted.texts.iter().map(report_json).collect();
    let mut body = json!({ "texts": texts, "name": accepted.name.as_ref().map(name_json) });
    if let Some(word) = word {
        body["error"] = word.into();
        body["reason"] = "the publisher does not keep every text".into();
    }
    if refused {
        body["check"] = rgb_names_verify::check::RECORD.into();
    }
    Ok(Problem { status, body, wait: wait.filter(|_| status == StatusCode::TOO_MANY_REQUESTS) }.into_response())
}

fn report_json(report: &Report) -> Value {
    let reason = match report.outcome {
        Outcome::Kept => None,
        Outcome::Lower => Some("the publisher has a text of this signer that counts more".into()),
        Outcome::TooOften(wait) => Some(format!("the signer sent too many texts, the next one can come in {wait} s")),
        Outcome::Refused(fault) => Some(plain(&fault.to_string())),
    };
    let kept = report.outcome == Outcome::Kept;
    json!({ "digest": report.digest.as_ref().map(hex), "kept": kept, "reason": reason })
}

fn name_json(name: &Published) -> Value {
    let state = match name.good {
        Some(true) => "good",
        Some(false) => "not-good",
        None => "unknown",
    };
    let shown = name.shown.as_ref().map(|(uri, ttl, until)| json!({ "uri": uri, "ttl": ttl, "until": until }));
    json!({
        "name": name.name,
        "holder": name.holder,
        "state": state,
        "reason": name.why.as_deref().map(plain),
        "expiryHeight": name.expiry,
        "record": name.record.as_ref().map(hex),
        "zone": shown,
        "sent": name.sent,
    })
}

async fn name_status(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    app.read(peer, &headers)?;
    let name = app.run(move |publisher| publisher.published(&name)).await?.ok_or(Refused::NoName)?;
    Ok(axum::Json(name_json(&name)).into_response())
}

/// The complete proof of a name, which a wallet and a mirror check themselves.
async fn proof(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    app.read(peer, &headers)?;
    let known: Vec<String> = headers.get_all(header::IF_NONE_MATCH).iter().filter_map(tags).flatten().collect();
    let found = app.run(move |publisher| {
        let Some(tag) = publisher.proof_tag(&name)? else { return Ok(None) };
        let tag = format!("\"{}\"", hex(&tag));
        if known.iter().any(|known| *known == tag || known == "*") {
            return Ok(Some((tag, None)));
        }
        Ok(publisher.proof(&name)?.map(|proof| (tag, Some(proof.to_json()))))
    });
    let (tag, json) = found.await?.ok_or(Refused::NoName)?;
    let tag = [(header::ETAG, tag), (header::CACHE_CONTROL, "no-cache".into())];
    match json {
        None => Ok((StatusCode::NOT_MODIFIED, tag).into_response()),
        Some(json) => {
            let json = json.map_err(|_| Problem::internal())?;
            Ok((tag, [(header::CONTENT_TYPE, "application/json")], json).into_response())
        }
    }
}

/// The tags of one header line. The comparison is the weak one of HTTP.
fn tags(value: &HeaderValue) -> Option<Vec<String>> {
    let tags = value.to_str().ok()?.split(',').map(str::trim);
    Some(tags.map(|tag| tag.strip_prefix("W/").unwrap_or(tag).to_owned()).collect())
}

fn listed(app: &Interface) -> Result<(), Problem> {
    let off = || Problem::new(StatusCode::NOT_FOUND, "no-list", "the publisher does not list its names");
    app.publisher.config.lists.then_some(()).ok_or_else(off)
}

#[derive(Deserialize)]
struct After<T> {
    after: Option<T>,
}

async fn changes(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    after: Result<Query<After<u64>>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    app.read(peer, &headers)?;
    listed(&app)?;
    let after = after.map_err(bad_request)?.0.after.unwrap_or(0);
    let found = app.run(move |publisher| Ok((publisher.feed()?, publisher.changes(after, CHANGES)?)));
    let (feed, changes) = found.await?;
    let next = changes.last().map_or(after, |(place, _)| *place);
    let changes: Vec<_> = changes.iter().map(|(place, name)| json!({ "place": place, "name": name })).collect();
    Ok(axum::Json(json!({ "feed": feed, "changes": changes, "next": next })).into_response())
}

/// The directory of a root. Two publishers with the same proofs give the same bytes at the same block.
async fn directory(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(root): Path<String>,
    after: Result<Query<After<String>>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    app.read(peer, &headers)?;
    listed(&app)?;
    let after = after.map_err(bad_request)?.0.after.unwrap_or_default();
    let root = <[u8; 32]>::from_hex(&root).map_err(|_| bad_request("the root has no 64 hexadecimal digits"))?;
    let entries = app.run(move |publisher| publisher.directory(&root, &after, NAMES)).await?;
    let other = || Problem::new(StatusCode::NOT_FOUND, "no-root", "the publisher does not serve this root");
    let lines: String = entries.ok_or_else(other)?.iter().map(line).collect();
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=us-ascii")], lines).into_response())
}

/// `<name> <holder> <expiry height or -> <digest of the delegation or -> <digest of the record>` and a line feed.
fn line(entry: &Entry) -> String {
    let expiry = entry.expiry.map_or("-".into(), |expiry| expiry.to_string());
    let delegation = entry.delegation.as_ref().map_or("-".into(), hex);
    format!("{} {} {expiry} {delegation} {}\n", entry.name, entry.holder, hex(&entry.record))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::mpsc;

    use rgb_names_verify::verify_free;

    use super::*;
    use crate::chain::NotProved;
    use crate::test_parts::{FIRST, Holder, NETWORK, Running, answered, digest, outpoint, read, roots, spend, uri};

    #[test]
    fn a_free_name_from_the_upload_to_the_zone() {
        let running = Running::new(|_| {});
        let holder = Holder::free(7);
        let (path, record) = (format!("/v1/names/{}", holder.name), running.record(&holder, 2));
        assert_eq!(running.get(&path).0, 404);
        let (status, answer) = running.put(&holder, &[&record]);
        assert_eq!((status, &answer["texts"][0]["kept"]), (200, &json!(true)), "{answer}");
        assert_eq!(answer["name"]["record"], hex(&digest(&record)));
        running.until("the record is in the zone", |running| running.zone.uri(&holder.name) == Some(uri("a", None)));
        running.until("the status says so", |running| running.get(&format!("{path}/status")).1["sent"] == true);
        let shown = &running.get(&format!("{path}/status")).1["zone"];
        assert_eq!((&shown["uri"], &shown["ttl"]), (&json!(uri("a", None)), &json!(300)));

        // the proof goes through the parser and the check of a wallet
        let response = running.ask("GET", &path).call().unwrap();
        let tag = response.header("etag").unwrap().to_owned();
        let proof = Proof::from_json(response.into_string().unwrap().as_bytes()).unwrap();
        assert_eq!((proof.root, &proof.consignment), (roots().free.unwrap(), &None));
        let selected = verify_free(NETWORK, &proof.name, &proof.texts, running.now).unwrap();
        assert_eq!(selected.record.encode(), record);
        let again = |tags: &str| running.ask("GET", &path).set("If-None-Match", tags).call().unwrap().status();
        assert_eq!([tag.clone(), format!("\"x\", W/{tag}"), "\"x\"".into()].map(|tags| again(&tags)), [304, 304, 200]);

        // the lists
        let root = hex(&proof.root);
        let line = format!("{} {} - - {}\n", holder.name, holder.signer, hex(&digest(&record)));
        assert_eq!(running.get(&format!("/v1/directory/{root}")), (200, line.into()));
        assert_eq!(running.get(&format!("/v1/directory/{root}?after={}", holder.name)), (200, "".into()));
        let (_, changes) = running.get("/v1/changes");
        assert_eq!(changes["changes"][0]["name"], holder.name);
        let next = changes["next"].as_u64().unwrap();
        let end = json!({ "feed": changes["feed"], "changes": [], "next": next });
        assert_eq!(running.get(&format!("/v1/changes?after={next}")).1, end);

        // a text that counts less, a withdrawal and the lists behind it
        let (status, answer) = running.put(&holder, &[&running.record(&holder, 1)]);
        assert_eq!((status, &answer["error"]), (409, &json!("not-kept")));
        assert_eq!(answer["name"]["record"], hex(&digest(&record)));
        assert_eq!(running.put(&holder, &[&holder.record(3, 0, &uri("a", None))]).0, 200);
        running.until("the record has left the zone", |running| running.zone.uri(&holder.name).is_none());
        assert_eq!(running.get(&format!("/v1/directory/{root}")), (200, "".into()));
        assert_eq!(again(&tag), 200);
        assert!(running.get(&format!("/v1/changes?after={next}")).1["next"].as_u64().unwrap() > next);

        let (_, known) = running.get("/.well-known/rgb-names.json");
        let paid = hex(&roots().paid.unwrap().contract_id());
        let expected = json!({
            "domain": "names.example", "interface": "https://publisher.example", "network": "regtest",
            "paidRoot": paid, "freeRoot": root,
        });
        assert_eq!(known, expected);
        assert_eq!(running.get("/v1/root").1["limits"]["uriBytes"], 900);
    }

    #[test]
    fn a_proof_of_a_paid_name() {
        let running = Running::new(|config| config.limits.consignment_bytes = 1_000);
        let holder = Holder::paid("alice", 2);
        let record = running.record(&holder, 1);
        let mut proof = holder.proof(&[&record]);
        let prove = |result| running.chain.prove("alice", result);
        let wrong = "the file /private/tmp/x.rgb is no \u{1b}consignment";
        prove(Err(NotProved::Refused { check: 5, why: wrong.into() }));
        let (status, answer) = running.post(&proof);
        assert_eq!((status, &answer["check"]), (422, &json!(5)));
        assert_eq!(answer["reason"], "the file ... is no consignment");
        prove(Err(NotProved::Unknown { check: 3, why: "no connection to /private/tmp/socket".into() }));
        assert_eq!(
            running.post(&proof),
            (503, json!({ "error": "unknown", "reason": "no connection to ...", "check": 3 }))
        );
        assert_eq!(running.put(&holder, &[&record]).0, 404);
        assert!(running.zone.shown().records.is_empty());

        prove(Ok(holder.proved(FIRST + 100, running.chain.last())));
        assert_eq!(running.post(&proof).0, 200);
        running.until("the record is in the zone", |running| running.zone.uri("alice").is_some());
        let line = format!("alice {} {} - {}\n", holder.signer, FIRST + 100, hex(&digest(&record)));
        assert_eq!(running.get(&format!("/v1/directory/{}", hex(&proof.root))), (200, line.into()));
        // the same consignment needs no second check, and the texts still count
        running.until("no other read waits", |running| running.chain.reads().is_empty());
        assert_eq!(running.post(&proof).0, 200);
        let next = running.record(&holder, 2);
        assert_eq!(running.post(&holder.proof(&[&next])).0, 200);
        let (status, answer) = running.post(&holder.proof(&[&record]));
        assert_eq!((status, &answer["error"]), (409, &json!("not-kept")));
        let (status, answer) = running.post(&holder.proof(&[]));
        assert_eq!((status, &answer["check"]), (422, &json!(6)));
        assert!(running.chain.reads().is_empty());

        // the token moves away
        running.chain.set("alice", crate::chain::Fate::Gone { why: "spent".into(), tip: 0 });
        running.chain.add(vec![spend(outpoint(2), holder.script.clone())]);
        running.until("the record has left the zone", |running| running.zone.uri("alice").is_none());
        assert_eq!(running.get("/v1/names/alice").0, 404);
        assert_eq!(running.get("/v1/names/alice/status").1["state"], "not-good");

        proof.consignment = Some(vec![0; 1_001]);
        assert_eq!(running.post(&proof).0, 413);
    }

    #[test]
    fn requests_that_a_client_cannot_mean() {
        let running = Running::new(|config| {
            (config.limits.writes_per_minute, config.limits.reads_per_minute) = (10_000, 10_000);
            config.limits.check_seconds = 5;
        });
        let holder = Holder::free(7);
        let good = running.record(&holder, 1);
        let name = holder.name.as_str();
        let record = format!("/v1/names/{name}/record");
        let texts = |text: &str| json!({ "texts": [text] }).to_string();
        let other = Holder::free(8);
        let wrong_signature = good.replace("sig:", "sig:0").replace("seq:1", "seq:2");
        let checksum = format!("k1{}", "q".repeat(58));
        for (method, path, body, expected) in [
            ("GET", "/", String::new(), 404),
            ("GET", "/v1/names/", String::new(), 404),
            ("GET", "/v1/names/%ff%fe", String::new(), 400),
            ("GET", "/v1/names/..%2f..%2fetc%2fpasswd", String::new(), 404),
            ("GET", "/v1/names/%00", String::new(), 404),
            ("GET", "/v1/changes?after=-1", String::new(), 400),
            ("GET", "/v1/changes?after=18446744073709551615", String::new(), 200),
            ("GET", "/v1/directory/xyz", String::new(), 400),
            ("GET", &format!("/v1/directory/{}", "00".repeat(32)), String::new(), 404),
            ("DELETE", "/v1/names/alice", String::new(), 405),
            ("POST", "/v1/proofs", String::new(), 400),
            ("POST", "/v1/proofs", "[]".into(), 400),
            ("POST", "/v1/proofs", "[".repeat(100_000), 400),
            ("POST", "/v1/proofs", holder.proof(&[]).to_json().unwrap(), 422),
            ("PUT", &record, String::new(), 400),
            ("PUT", &record, "{\"texts\":[]}".into(), 400),
            ("PUT", &record, "{\"texts\":[1]}".into(), 400),
            ("PUT", &record, "{\"texts\":[],\"path\":\"/etc/passwd\"}".into(), 400),
            ("PUT", &record, texts(""), 422),
            ("PUT", &record, texts(&"\n".repeat(3_000)), 422),
            ("PUT", &record, texts(&wrong_signature), 422),
            ("PUT", &record, texts(&running.record(&other, 1)), 422),
            ("PUT", &record, "x".repeat(9_000), 413),
            ("PUT", "/v1/names/alice/record", texts(&good), 404),
            ("PUT", "/v1/names/Alice/record", texts(&good), 422),
            ("PUT", &format!("/v1/names/{checksum}/record"), texts(&good), 422),
        ] {
            let response = answered(running.ask(method, path).send_string(&body));
            let status = response.status();
            let text = response.into_string().unwrap();
            assert_eq!(status, expected, "{method} {path} {text}");
            assert!(!text.contains('/') && !text.contains("panic"), "{method} {path} {text}");
        }
        assert!(running.zone.shown().records.is_empty());

        // bytes that are no HTTP, and bodies that end too early
        for bytes in [
            &b"\x16\x03\x01\x00\xff"[..],
            b"GET /v1/status HTTP/9.9\r\n\r\n",
            b"POST /v1/proofs HTTP/1.1\r\nhost: a\r\ncontent-length: 99999999999999999999\r\n\r\n",
            b"POST /v1/proofs HTTP/1.1\r\nhost: a\r\ncontent-length: 10\r\n\r\nabc",
            b"PUT /v1/names/alice/record HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
        ] {
            let mut stream = TcpStream::connect(running.address).unwrap();
            stream.write_all(bytes).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            stream.read_to_end(&mut vec![]).ok();
        }
        assert_eq!(running.put(&holder, &[&good]).0, 200);
    }

    #[test]
    fn each_client_has_its_limits() {
        let running = Running::new(|config| {
            config.limits.writes_per_minute = 3;
            config.limits.new_aliases_per_day = 1;
            config.client_header = Some("x-forwarded-for".into());
        });
        let put = |byte: u8, header: &str| {
            let holder = Holder::free(byte);
            let request =
                running.ask("PUT", &format!("/v1/names/{}/record", holder.name)).set("x-forwarded-for", header);
            let (status, answer) = read(request.send_json(json!({ "texts": [running.record(&holder, 1)] })));
            (status, answer["error"].as_str().unwrap_or_default().to_owned())
        };
        let new = (429, "new-alias-limit".to_owned());
        let good = (200, String::new());
        assert_eq!([put(7, "192.0.2.1"), put(8, "192.0.2.1"), put(7, "192.0.2.1")], [good.clone(), new, good.clone()]);
        // the client can send any address in front of the one that the proxy adds
        assert_eq!(put(8, "198.51.100.1, 192.0.2.1"), (429, "too-many-requests".into()));
        assert_eq!(put(8, "192.0.2.1, 198.51.100.1"), good);
    }

    #[test]
    fn a_slow_check_holds_nobody_else() {
        let running = Running::new(|config| {
            config.limits.parallel_uploads = 1;
            config.limits.parallel_checks = 1;
            config.limits.check_seconds = 1;
        });
        let holder = Holder::paid("alice", 2);
        let proof = holder.proof(&[&running.record(&holder, 1)]);
        running.chain.prove("alice", Ok(holder.proved(FIRST + 100, running.chain.last())));
        let (release, wait) = mpsc::channel::<()>();
        running.chain.made().wait = Some(wait);
        let (status, answer) = running.post(&proof);
        assert_eq!((status, &answer["error"]), (503, &json!("unknown")));
        // the check still runs and keeps the place of its client
        let (status, answer) = running.post(&proof);
        assert_eq!((status, &answer["error"]), (429, &json!("too-many-uploads")));
        let free = Holder::free(7);
        assert_eq!(running.put(&free, &[&running.record(&free, 1)]).0, 200);
        drop(release);
        // the late result counts
        running.until("the record is in the zone", |running| running.zone.uri("alice").is_some());
        running.until("the place is free", |running| running.post(&proof).0 == 200);
    }

    #[test]
    fn a_refused_upload_gets_its_answer() {
        let running = Running::new(|config| config.limits.writes_per_minute = 1);
        // more than the buffers between the two ends take
        let body = vec![b' '; THROWN_AWAY - 1];
        for (method, path, status) in [
            ("PUT", "/v1/names/alice/record", 413),
            ("PUT", "/v1/names/alice/record", 429),
            ("POST", "/v1/proofs", 429),
        ] {
            let mut stream = TcpStream::connect(running.address).unwrap();
            let head = format!("{method} {path} HTTP/1.1\r\nhost: a\r\ncontent-length: {}\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body)).unwrap();
            let mut answer = [0; 12];
            stream.read_exact(&mut answer).unwrap();
            assert_eq!(answer, format!("HTTP/1.1 {status}").as_bytes()[..], "{method} {path}");
        }
    }

    #[test]
    fn silent_clients_lose_their_connections() {
        let running = Running::new(|config| {
            config.limits.connections_per_address = 3;
            config.limits.check_seconds = 1;
        });
        // the connections of the first questions are closed
        let open = || {
            let mut stream = TcpStream::connect(running.address).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            stream.write_all(b"GET /v1/status HTTP/1.1\r\n").unwrap();
            stream
        };
        let refused = |running: &Running| running.ask("GET", "/v1/status").call().is_err();
        let mut silent: Vec<TcpStream> = vec![];
        running.until("the limit", |running| {
            // one client keeps every place that it gets
            refused(running) || {
                std::mem::forget(open());
                false
            }
        });
        silent.push(open());
        running.until("the places are free again", |running| !refused(running));
        assert_eq!(silent[0].read(&mut [0; 1]).unwrap_or(0), 0);
    }

    #[test]
    fn the_lists_are_off_by_default() {
        let running = Running::new(|config| config.lists = false);
        assert_eq!(running.get("/v1/changes").1["error"], "no-list");
        assert_eq!(running.get(&format!("/v1/directory/{}", "00".repeat(32))).1["error"], "no-list");
    }
}
