//! The HTTP interface. Signatures authorize every upload, so it knows no accounts.
use std::fmt::Display;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Once};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use bitcoin::Txid;
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::audit_log::file;
use rgb_names::root::network_name;
use rgb_names_resolver::http::more_time;
use rgb_names_resolver::logs::{MAX_UPLOAD, OthersForm};
use rgb_names_verify::Proof;
use rgb_names_verify::log_files::OtherForm;
use rgbstd::ContractId;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use crate::log::note;
use crate::logs::{Follower, NotTaken};
use crate::nameserver::{Accepted, Nameserver, Progress, Published, Refused};
use crate::net::{Gate, NoPart, Parts, Peer, Times, site};
use crate::rate::{Place, Places, Rate, client};
use crate::store::{Entry, StoreError};
use crate::texts::{Outcome, Report};

const MINUTE: u64 = 60;
/// The most entries of one page.
const CHANGES: u64 = 100;
const NAMES: u64 = 1_000;
/// The time for the running requests after a stop.
const LAST_REQUESTS: Duration = Duration::from_secs(5);
/// The most bytes of a refused upload that the nameserver still reads.
const THROWN_AWAY: usize = 2 * MAX_UPLOAD;
/// A proof with a larger consignment takes one of the places for large proofs.
const SMALL: u64 = 64 << 10;
/// A part of a log with more operations takes one too.
const FEW_OPERATIONS: usize = 50;
/// The most characters of a reason.
const MAX_REASON: usize = 1_000;
const QUEUE: &str = "too many uploads wait for their check";
const TOO_LONG: &str = "the check runs longer than the limit, and its result counts later";

/// The state that the requests share.
struct Interface {
    nameserver: Arc<Nameserver>,
    reads: Rate,
    writes: Rate,
    /// The uploads of each client, and its refused uploads that still arrive.
    uploads: Places,
    refused: Places,
    /// The bytes of the uploads that arrive.
    receiving: Arc<Semaphore>,
    queue: Arc<Semaphore>,
    checks: Arc<Semaphore>,
    /// The proofs that the clients still read: of each client, and the large ones together.
    reading: Places,
    proofs: Arc<Semaphore>,
    /// The message about a request without the header that names its client.
    unnamed: Once,
}

type App = State<Arc<Interface>>;

/// What another part of a program answers at the same address.
#[derive(Default)]
pub struct More {
    /// They find the [`Peer`] of each connection.
    pub routes: Router,
    /// The longest time for one of its answers.
    pub time: Duration,
}

/// Serves the interface and the other routes until the nameserver stops.
pub async fn serve(nameserver: Arc<Nameserver>, more: More, listener: TcpListener) -> io::Result<()> {
    let limits = nameserver.config.limits.clone();
    // behind a proxy all connections have one address
    let for_each = match nameserver.config.client_header {
        Some(_) => u32::MAX,
        None => limits.connections_per_address,
    };
    // a connection is silent while its upload waits and while the check runs
    let idle = limits.check_time().saturating_mul(4).max(more.time);
    let gate = Gate::new(listener, limits.connections, for_each, Times::new(idle, limits.patience()));
    let interface = Interface {
        reads: Rate::new(MINUTE, limits.reads_per_minute),
        writes: Rate::new(MINUTE, limits.writes_per_minute),
        uploads: Places::default(),
        refused: Places::default(),
        receiving: Arc::new(Semaphore::new(limits.receiving_bytes)),
        queue: Arc::new(Semaphore::new(limits.queue.saturating_add(limits.parallel_checks))),
        checks: Arc::new(Semaphore::new(limits.parallel_checks)),
        reading: Places::default(),
        proofs: Arc::new(Semaphore::new(limits.proofs)),
        unnamed: Once::new(),
        nameserver: nameserver.clone(),
    };
    let service = router(interface).merge(more.routes).into_make_service_with_connect_info::<Peer>();
    let stopped = nameserver.clone();
    let server = axum::serve(gate, service).with_graceful_shutdown(async move { stopped.stopped().await });
    let last = async {
        nameserver.stopped().await;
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
        .route("/v1/root", get(root).post(add_others))
        .route("/v1/logs/{id}", get(log_part).post(add_log_part))
        .route("/v1/status", get(status))
        .route("/v1/names/{name}", get(proof).post(add_proof))
        .route("/v1/names/{name}/status", get(name_status))
        .route("/v1/names/{name}/record", put(add_texts))
        .route("/v1/changes", get(changes))
        .route("/v1/directory/{root}", get(directory))
        .fallback(async || Problem::new(StatusCode::NOT_FOUND, "not-found", "the nameserver has no such address"))
        .with_state(Arc::new(interface))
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
            Refused::TooLarge { .. } => Problem::new(StatusCode::PAYLOAD_TOO_LARGE, "too-large", text),
            Refused::Aliases => Problem::new(StatusCode::FORBIDDEN, "alias-limit", text),
            Refused::NewAliases { wait } => {
                Problem::later(StatusCode::TOO_MANY_REQUESTS, "new-alias-limit", text, wait)
            }
            Refused::Internal => Problem::internal(),
        }
    }
}

impl From<NotTaken> for Problem {
    fn from(why: NotTaken) -> Self {
        let text = why.to_string();
        match why {
            NotTaken::NoLog => no_log(),
            NotTaken::NoPlace(_) => Problem::new(StatusCode::CONFLICT, "no-place", text),
            NotTaken::Node(_) => Problem::new(StatusCode::CONFLICT, "refused-by-node", text),
            NotTaken::OtherLog | NotTaken::Refused(_) => Problem::new(StatusCode::CONFLICT, "refused", text),
            NotTaken::Full => busy(&text),
            NotTaken::NotRead | NotTaken::NoRoot | NotTaken::Unknown(_) | NotTaken::Stopped => {
                Problem::later(StatusCode::SERVICE_UNAVAILABLE, "unknown", text, MINUTE)
            }
            NotTaken::Store(e) => e.into(),
        }
    }
}

impl From<NoPart> for Problem {
    fn from(why: NoPart) -> Self {
        match why {
            NoPart::TooSlow => too_slow(),
            NoPart::Cut => bad_request("the body ends too early"),
        }
    }
}

/// Bytes that keep their places while they are in memory.
struct Kept<T> {
    bytes: Vec<u8>,
    places: T,
}

impl<T> AsRef<[u8]> for Kept<T> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Interface {
    /// The client of a request, for the limits.
    fn client(&self, peer: Peer, headers: &HeaderMap) -> IpAddr {
        let Some(name) = &self.nameserver.config.client_header else { return client(peer.0) };
        // the proxy adds its line or its address behind those that the client sends
        let last = headers.get_all(name).iter().next_back();
        let named = last.and_then(|value| value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
        client(named.unwrap_or_else(|| {
            let why = "gives no address, so the request counts for the address of its connection";
            self.unnamed
                .call_once(|| note(format_args!("the header {name} of a request {why}; this message comes once")));
            peer.0
        }))
    }

    fn count(&self, rate: &Rate, client: IpAddr) -> Result<(), Problem> {
        let many = |wait| Problem::later(StatusCode::TOO_MANY_REQUESTS, "too-many-requests", "too many requests", wait);
        rate.count(client).map_err(many)
    }

    /// The client of a request that changes nothing.
    fn read(&self, peer: Peer, headers: &HeaderMap) -> Result<IpAddr, Problem> {
        let client = self.client(peer, headers);
        self.count(&self.reads, client).map(|()| client)
    }

    /// Runs work on the database outside of the tasks of the connections.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Nameserver) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, Problem> {
        let nameserver = self.nameserver.clone();
        Ok(spawn_blocking(move || work(&nameserver)).await.map_err(|_| Problem::internal())??)
    }

    /// Asks the log outside of the tasks of the connections.
    async fn log<T: Send + 'static>(
        &self,
        ask: impl FnOnce(&Follower) -> Result<T, NotTaken> + Send + 'static,
    ) -> Result<T, Problem> {
        let nameserver = self.nameserver.clone();
        let answer = spawn_blocking(move || ask(nameserver.log.as_ref().ok_or(NotTaken::NoLog)?)).await;
        Ok(answer.map_err(|_| Problem::internal())??)
    }

    /// The place of an answer that its client reads.
    fn reader(&self, client: IpAddr) -> Result<Place, Problem> {
        let many = "too many proofs at one time";
        let many = || Problem::later(StatusCode::TOO_MANY_REQUESTS, "too-many-proofs", many, 1);
        self.reading.take(site(client), self.nameserver.config.limits.proofs_per_address).ok_or_else(many)
    }

    /// Waits for one of the places for large answers.
    async fn large_answer(&self) -> Result<OwnedSemaphorePermit, Problem> {
        let time = self.nameserver.config.limits.patience().saturating_mul(3);
        let busy = || busy("too many clients read a large proof");
        timeout(time, self.proofs.clone().acquire_owned()).await.map_err(|_| busy())?.map_err(|_| busy())
    }

    /// Waits for one of the places for checks that read the chain.
    async fn check_place(&self) -> Result<OwnedSemaphorePermit, Problem> {
        let wait = timeout(self.nameserver.config.limits.check_time(), self.checks.clone().acquire_owned()).await;
        wait.map_err(|_| busy(QUEUE))?.map_err(|_| busy(QUEUE))
    }

    fn parts(&self, body: Body) -> Parts {
        Parts::new(body, self.nameserver.config.limits.patience())
    }

    /// Counts the upload of a proof and gives its place, which is free again when the value is dropped.
    fn admit(&self, client: IpAddr) -> Result<Place, Problem> {
        self.count(&self.writes, client)?;
        let many = "too many uploads at one time";
        let many = || Problem::later(StatusCode::TOO_MANY_REQUESTS, "too-many-uploads", many, 1);
        self.uploads.take(site(client), self.nameserver.config.limits.parallel_uploads).ok_or_else(many)
    }

    /// Throws the rest of a refused upload away. The connection closes at the answer if a part of the body is left, and
    /// a client that still sends would lose the answer.
    async fn refuse(&self, client: IpAddr, mut parts: Parts, refused: Problem) -> Problem {
        let limits = &self.nameserver.config.limits;
        // else one client could keep every connection of a proxy with uploads that do not count
        let Some(_place) = self.refused.take(site(client), limits.parallel_uploads) else { return refused };
        let mut left = THROWN_AWAY;
        let rest = async {
            while let Ok(Some(part)) = parts.next().await {
                left = match left.checked_sub(part.len()) {
                    Some(left) => left,
                    None => return,
                };
            }
        };
        timeout(limits.check_time(), rest).await.ok();
        refused
    }

    /// Receives an upload within the limits of time and size. Only the bytes that have come take memory and places.
    async fn body(
        &self,
        client: IpAddr,
        headers: &HeaderMap,
        mut parts: Parts,
        limit: usize,
    ) -> Result<Kept<OwnedSemaphorePermit>, Problem> {
        let long = || {
            Problem::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too-large",
                format!("the limit of this nameserver is {limit} bytes"),
            )
        };
        let length = headers.get(header::CONTENT_LENGTH).and_then(|value| value.to_str().ok()?.parse::<usize>().ok());
        let receive = async {
            if length.is_some_and(|length| length > limit) {
                return Err(long());
            }
            let place = |count| {
                let count = u32::try_from(count).unwrap_or(u32::MAX);
                self.receiving.clone().try_acquire_many_owned(count).map_err(|_| busy("too many uploads arrive"))
            };
            let mut kept = Kept { bytes: vec![], places: place(0)? };
            while let Some(part) = parts.next().await? {
                if part.len() > limit.saturating_sub(kept.bytes.len()) {
                    return Err(long());
                }
                kept.places.merge(place(part.len())?);
                kept.bytes.extend_from_slice(&part);
            }
            Ok(kept)
        };
        let time = self.nameserver.config.limits.check_time().saturating_add(more_time(limit as u64));
        let received = timeout(time, receive).await;
        match received {
            Ok(Ok(kept)) => Ok(kept),
            Ok(Err(refused)) => Err(self.refuse(client, parts, refused).await),
            Err(_) => Err(too_slow()),
        }
    }
}

fn busy(reason: &str) -> Problem {
    Problem::later(StatusCode::SERVICE_UNAVAILABLE, "busy", reason, MINUTE)
}

fn too_slow() -> Problem {
    Problem::new(StatusCode::REQUEST_TIMEOUT, "too-slow", "the body did not arrive in time")
}

fn bad_request(reason: impl Display) -> Problem {
    Problem::new(StatusCode::BAD_REQUEST, "bad-request", reason)
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.to_lower_hex_string()
}

/// The document with the address of the interface, its roots and its limits.
async fn well_known(State(app): App) -> Response {
    axum::Json(app.nameserver.roots_json()).into_response()
}

/// The root of the log with what no part of a log shows.
async fn root(State(app): App, ConnectInfo(peer): ConnectInfo<Peer>, headers: HeaderMap) -> Result<Response, Problem> {
    app.read(peer, &headers)?;
    let answer = app.log(|log| log.root().ok_or(NotTaken::NoRoot)).await?;
    Ok(axum::Json(answer).into_response())
}

fn no_log() -> Problem {
    Problem::new(StatusCode::NOT_FOUND, "no-log", NotTaken::NoLog)
}

fn log_id(id: &str) -> Result<ContractId, Problem> {
    let id = <[u8; 32]>::from_hex(id).map_err(|_| bad_request("the ID of the log has no 64 hexadecimal digits"))?;
    Ok(ContractId::from(id))
}

/// A part of a log behind the transaction `after`, or from the first operation on.
async fn log_part(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<String>,
    after: Result<Query<After<String>>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let client = app.read(peer, &headers)?;
    let id = log_id(&id)?;
    let after = after.map_err(bad_request)?.0.after.map(|after| after.parse::<Txid>());
    let after = after.transpose().map_err(|_| bad_request("the transaction has no 64 hexadecimal digits"))?;
    let place = app.reader(client)?;
    let behind = app.log(move |log| if log.has_log(id) { Ok(log.behind(id, after)) } else { Err(NotTaken::NoLog) });
    let large = if behind.await? > FEW_OPERATIONS { Some(app.large_answer().await?) } else { None };
    let part = app.log(move |log| Ok(log.part(id, after).map(|part| file::save(&part)))).await?;
    let no_place = || Problem::new(StatusCode::NOT_FOUND, "no-place", "the log does not hold this transaction");
    let bytes = part.ok_or_else(no_place)?.map_err(|_| Problem::internal())?;
    let part = Kept { bytes, places: (place, large) };
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], Bytes::from_owner(part)).into_response())
}

/// Takes a part of a log with new operations.
async fn add_log_part(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let read = |id| {
        move |body: &[u8]| {
            let part = file::load(body, MAX_UPLOAD).map_err(bad_request)?;
            Ok(move |nameserver: &Nameserver| nameserver.add_log_part(id, &part))
        }
    };
    add_to_log(&app, peer, &headers, body, || log_id(&id).map(read)).await
}

/// Takes transactions that spent a log coin and that no log shows.
async fn add_others(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let read = |body: &[u8]| {
        let OthersForm { others } = serde_json::from_slice(body).map_err(bad_request)?;
        let others = others.iter().map(OtherForm::read).collect::<Option<Vec<_>>>();
        let others = others.ok_or_else(|| bad_request("a transaction or its block proof has a wrong form"))?;
        Ok(move |nameserver: &Nameserver| nameserver.add_others(&others))
    };
    add_to_log(&app, peer, &headers, body, || Ok(read)).await
}

/// Receives an upload for the log, reads it and lets the nameserver take it. `open` looks at the request before the body
/// comes.
async fn add_to_log<Read, Take>(
    app: &Interface,
    peer: Peer,
    headers: &HeaderMap,
    body: Body,
    open: impl FnOnce() -> Result<Read, Problem>,
) -> Result<Response, Problem>
where
    Read: FnOnce(&[u8]) -> Result<Take, Problem> + Send + 'static,
    Take: FnOnce(&Nameserver) -> Result<usize, NotTaken> + Send + 'static,
{
    let limits = &app.nameserver.config.limits;
    let (client, parts) = (app.client(peer, headers), app.parts(body));
    let admitted = app.admit(client).and_then(|place| {
        app.nameserver.log.as_ref().ok_or_else(no_log)?;
        Ok((place, open()?))
    });
    let (place, read) = match admitted {
        Ok(admitted) => admitted,
        Err(refused) => return Err(app.refuse(client, parts, refused).await),
    };
    let body = app.body(client, headers, parts, MAX_UPLOAD).await?;
    // only a complete upload takes a place that all clients share
    let queued = app.queue.clone().try_acquire_owned().map_err(|_| busy(QUEUE))?;
    let take = spawn_blocking(move || read(body.as_ref())).await.map_err(|_| Problem::internal())??;
    let permit = app.check_place().await?;
    let nameserver = app.nameserver.clone();
    // the check goes on after the time limit or without its client, and it keeps its places until it ends
    let check = spawn_blocking(move || {
        let _places = (place, queued, permit);
        take(&nameserver)
    });
    match timeout(limits.check_time(), check).await {
        Err(_) => Err(Problem::later(StatusCode::SERVICE_UNAVAILABLE, "unknown", TOO_LONG, MINUTE)),
        Ok(taken) => {
            let taken = taken.map_err(|_| Problem::internal())??;
            Ok(axum::Json(json!({ "taken": taken })).into_response())
        }
    }
}

impl Nameserver {
    fn roots_json(&self) -> Value {
        json!({
            "domain": self.config.domain,
            "interface": self.config.url,
            "network": network_name(self.roots.network),
            "root": self.roots.log_root().as_ref().map(hex),
            "freeRoot": self.roots.free.as_ref().map(hex),
            "limits": self.config.limits,
        })
    }
}

async fn status(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    app.read(peer, &headers)?;
    let Progress { block, known, plans, confirmations } = app.run(Nameserver::progress).await?;
    let (chain, plans) = (if known { "known" } else { "unknown" }, if plans { "good" } else { "failed" });
    let status = json!({ "block": block, "chain": chain, "plans": plans, "confirmations": confirmations });
    Ok(axum::Json(status).into_response())
}

async fn add_proof(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let limits = &app.nameserver.config.limits;
    let (client, parts) = (app.client(peer, &headers), app.parts(body));
    let place = match app.admit(client) {
        Ok(place) => place,
        Err(refused) => return Err(app.refuse(client, parts, refused).await),
    };
    let body = app.body(client, &headers, parts, limits.proof_bytes(false)).await?;
    // only a complete upload takes a place that all clients share
    let queued = app.queue.clone().try_acquire_owned().map_err(|_| busy(QUEUE))?;
    let proof = spawn_blocking(move || Proof::from_json(body.as_ref())).await.map_err(|_| Problem::internal())?;
    let proof = proof.map_err(bad_request)?;
    if name != proof.name {
        return Err(bad_request("the proof belongs to another name than the address"));
    }
    // a free name needs no reading of the chain, so it does not wait behind those that do
    let permit: Option<OwnedSemaphorePermit> = match app.nameserver.roots.free == Some(proof.root) {
        true => None,
        false => Some(app.check_place().await?),
    };
    let nameserver = app.nameserver.clone();
    // the check goes on after the time limit or without its client, and it keeps its places until it ends
    let check = spawn_blocking(move || {
        let _places = (place, queued, permit);
        nameserver.add_proof(&proof, Some(client))
    });
    match timeout(limits.check_time(), check).await {
        Err(_) => {
            let why = TOO_LONG.into();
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
    let (client, parts) = (app.client(peer, &headers), app.parts(body));
    if let Err(refused) = app.count(&app.writes, client) {
        return Err(app.refuse(client, parts, refused).await);
    }
    let body = app.body(client, &headers, parts, app.nameserver.config.limits.text_bytes).await?;
    let Texts { texts } = serde_json::from_slice(body.as_ref()).map_err(bad_request)?;
    drop(body);
    if texts.is_empty() {
        return Err(bad_request("the upload has no text"));
    }
    let nameserver = app.nameserver.clone();
    let result = spawn_blocking(move || nameserver.add_texts(&name, &texts, Some(client))).await;
    answer(result.map_err(|_| Problem::internal())??)
}

/// 200 if the nameserver keeps every text. Else a wallet would show a record as published that nobody gets.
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
        body["reason"] = "the nameserver does not keep every text".into();
    }
    if refused {
        body["check"] = rgb_names_verify::check::RECORD.into();
    }
    Ok(Problem { status, body, wait: wait.filter(|_| status == StatusCode::TOO_MANY_REQUESTS) }.into_response())
}

fn report_json(report: &Report) -> Value {
    let reason = match report.outcome {
        Outcome::Kept => None,
        Outcome::Lower => Some("the nameserver has a text of this signer that counts more".into()),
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
    let name = app.run(move |nameserver| nameserver.published(&name)).await?.ok_or(Refused::NoName)?;
    Ok(axum::Json(name_json(&name)).into_response())
}

/// The complete proof of a name, which a wallet and a mirror check themselves.
async fn proof(
    State(app): App,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let client = app.read(peer, &headers)?;
    let place = app.reader(client)?;
    let size = app.run({
        let name = name.clone();
        move |nameserver| nameserver.consignment_bytes(&name)
    });
    // a small proof waits for nobody, and a large one waits until clients that are too slow have lost their places
    let large = match size.await? > SMALL {
        false => None,
        true => Some(app.large_answer().await?),
    };
    let known: Vec<String> = headers.get_all(header::IF_NONE_MATCH).iter().filter_map(tags).flatten().collect();
    let found = app.run(move |nameserver| {
        let Some(tag) = nameserver.proof_tag(&name)? else { return Ok(None) };
        let tag = format!("\"{}\"", hex(&tag));
        if known.iter().any(|known| *known == tag || known == "*") {
            return Ok(Some((tag, None)));
        }
        Ok(nameserver.proof(&name)?.map(|proof| (tag, Some(proof.to_json()))))
    });
    let (tag, json) = found.await?.ok_or(Refused::NoName)?;
    let tag = [(header::ETAG, tag), (header::CACHE_CONTROL, "no-cache".into())];
    match json {
        None => Ok((StatusCode::NOT_MODIFIED, tag).into_response()),
        Some(json) => {
            let json = Kept { bytes: json.map_err(|_| Problem::internal())?.into_bytes(), places: (place, large) };
            Ok((tag, [(header::CONTENT_TYPE, "application/json")], Bytes::from_owner(json)).into_response())
        }
    }
}

/// The tags of one header line. The comparison is the weak one of HTTP.
fn tags(value: &HeaderValue) -> Option<Vec<String>> {
    let tags = value.to_str().ok()?.split(',').map(str::trim);
    Some(tags.map(|tag| tag.strip_prefix("W/").unwrap_or(tag).to_owned()).collect())
}

fn listed(app: &Interface) -> Result<(), Problem> {
    let off = || Problem::new(StatusCode::NOT_FOUND, "no-list", "the nameserver does not list its names");
    app.nameserver.config.lists.then_some(()).ok_or_else(off)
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
    let found = app.run(move |nameserver| Ok((nameserver.feed()?, nameserver.changes(after, CHANGES)?)));
    let (feed, changes) = found.await?;
    let next = changes.last().map_or(after, |(place, _)| *place);
    let changes: Vec<_> = changes.iter().map(|(place, name)| json!({ "place": place, "name": name })).collect();
    Ok(axum::Json(json!({ "feed": feed, "changes": changes, "next": next })).into_response())
}

/// The directory of a root. Two nameservers with the same proofs give the same bytes at the same block.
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
    let entries = app.run(move |nameserver| nameserver.directory(&root, &after, NAMES)).await?;
    let other = || Problem::new(StatusCode::NOT_FOUND, "no-root", "the nameserver does not serve this root");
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
    use std::collections::BTreeSet;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, mpsc};
    use std::thread;
    use std::time::Instant;

    use bitcoin::ScriptBuf;
    use rgb_names::audit_log::Tx;
    use rgb_names::text::MAX_SIGNED;
    use rgb_names_check::equal;
    use rgb_names_resolver::http::{Address, Client};
    use rgb_names_resolver::logs::{RootForm, id_text};
    use rgb_names_testkit::node::TestNode;
    use rgb_names_testkit::registrar::{Form, Takes};
    use rgb_names_testkit::{RULE_SET, Registrar, entry, regtest_rules, sale};
    use rgb_names_verify::log_files::LogFiles;
    use rgb_names_verify::{MAX_TEXTS, verify_free};
    use rgbstd::containers::{Transfer, WitnessBundle};
    use tempfile::TempDir;

    use super::*;
    use crate::clock::Clock;
    use crate::config::{Config, Limits, LogRoot, SourceConfig};
    use crate::dns::{MIN_TTL, REMOVAL_TIME};
    use crate::names::{NotProved, Reader};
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
        let expected = json!({
            "domain": "names.example", "interface": "https://nameserver.example", "network": "regtest",
            "root": hex(&roots().log_root().unwrap()), "freeRoot": root, "limits": known["limits"],
        });
        assert_eq!((known["limits"]["uriBytes"].as_u64(), &known), (Some(900), &expected));
    }

    #[test]
    fn a_proof_of_a_readable_name() {
        let running = Running::new(|config| config.limits.consignment_bytes = 1_000);
        let holder = Holder::sold("alice", 2);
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
        running.chain.checks();
        assert_eq!(running.post(&proof).0, 200);
        let next = running.record(&holder, 2);
        assert_eq!(running.post(&holder.proof(&[&next])).0, 200);
        let (status, answer) = running.post(&holder.proof(&[&record]));
        assert_eq!((status, &answer["error"]), (409, &json!("not-kept")));
        let (status, answer) = running.post(&holder.proof(&[]));
        assert_eq!((status, &answer["check"]), (422, &json!(6)));
        // the address has the name of the proof
        for (path, status) in [("/v1/names/bob", 400), ("/v1/names/alice", 409)] {
            assert_eq!(read(running.ask("POST", path).send_string(&proof.to_json().unwrap())).0, status, "{path}");
        }
        assert_eq!(read(running.ask("POST", "/v1/names").call()).0, 404);
        assert!(running.chain.checks().is_empty());

        // the token moves away
        running.chain.add(vec![spend(outpoint(2))]);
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
        let (own, record) = (format!("/v1/names/{name}"), format!("/v1/names/{name}/record"));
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
            ("POST", &own, String::new(), 400),
            ("POST", &own, "[]".into(), 400),
            ("POST", &own, "[".repeat(100_000), 400),
            ("POST", &own, holder.proof(&[]).to_json().unwrap(), 422),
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
            b"POST /v1/names/alice HTTP/1.1\r\nhost: a\r\ncontent-length: 99999999999999999999\r\n\r\n",
            b"POST /v1/names/alice HTTP/1.1\r\nhost: a\r\ncontent-length: 10\r\n\r\nabc",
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

        // the same with a line of its own, which the proxy adds behind the line of the client
        let lines = |addresses: [&str; 2]| {
            let [first, second] = addresses;
            let head = format!("GET /v1/status HTTP/1.1\r\nhost: a\r\nX-Forwarded-For: {first}\r\n");
            let mut stream = connect(&running);
            write!(stream, "{head}X-Forwarded-For: {second}\r\nconnection: close\r\n\r\n").unwrap();
            status_of(&mut stream)
        };
        for _ in 0..running.nameserver.config.limits.reads_per_minute {
            assert_eq!(lines(["198.51.100.2", "192.0.2.3"]), 200);
        }
        let last = ["192.0.2.3", "192.0.2.4"].map(|last| lines(["198.51.100.2", last]));
        assert_eq!(last, [429, 200]);
    }

    fn connect(running: &Running) -> TcpStream {
        let stream = TcpStream::connect(running.address).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        stream
    }

    /// The status of the next answer.
    fn status_of(stream: &mut TcpStream) -> u16 {
        let mut start = [0; 12];
        stream.read_exact(&mut start).unwrap();
        std::str::from_utf8(&start).unwrap().strip_prefix("HTTP/1.1 ").unwrap().parse().unwrap()
    }

    #[test]
    fn a_slow_check_holds_nobody_else() {
        let running = clients(|config| config.limits.check_seconds = 1);
        let limits = running.nameserver.config.limits.clone();
        let proof = |name: &str, byte: u8| {
            let holder = Holder::sold(name, byte);
            running.chain.prove(name, Ok(holder.proved(FIRST + 100, running.chain.last())));
            holder.proof(&[&running.record(&holder, 1)])
        };
        let (alice, bob) = (proof("alice", 2), proof("bob", 3));
        let post = |client: &str, proof: &Proof| {
            let (status, answer) = post_as(&running, client, &proof.to_json().unwrap());
            (status, answer["error"].as_str().unwrap_or_default().to_owned())
        };
        let mut checks = vec![];
        for _ in 0..limits.parallel_uploads {
            let (release, wait) = mpsc::channel::<()>();
            checks.push(release);
            running.chain.made().waits.push(wait);
            assert_eq!(post("192.0.2.1", &alice), (503, "unknown".into()));
        }
        // the checks still run and keep the places of their client
        assert_eq!(post("192.0.2.1", &alice), (429, "too-many-uploads".into()));
        assert_eq!(post("192.0.2.2", &bob), (200, String::new()));
        let free = Holder::free(7);
        assert_eq!(running.put(&free, &[&running.record(&free, 1)]).0, 200);
        assert!(running.zone.uri("alice").is_none());
        drop(checks);
        // the late result counts
        running.until("the record is in the zone", |running| running.zone.uri("alice").is_some());
        running.until("the places are free", |_| post("192.0.2.1", &alice).0 == 200);
    }

    /// A nameserver that takes the client from a header.
    fn clients(change: impl FnOnce(&mut Config)) -> Running {
        Running::new(|config| {
            config.client_header = Some("x-client".into());
            change(config);
        })
    }

    /// Bytes that are no proof go to the address of `alice`.
    fn post_as(running: &Running, client: &str, proof: &str) -> (u16, Value) {
        let name = Proof::from_json(proof.as_bytes()).map_or("alice".into(), |proof| proof.name);
        read(running.ask("POST", &format!("/v1/names/{name}")).set("x-client", client).send_string(proof))
    }

    #[test]
    fn the_queue_has_an_end() {
        let running = clients(|config| {
            (config.limits.parallel_checks, config.limits.parallel_uploads, config.limits.queue) = (2, 1, 0);
            config.limits.check_seconds = 1;
        });
        let (alice, free) = (Holder::sold("alice", 2), Holder::free(7));
        let alice = alice.proof(&[&running.record(&alice, 1)]).to_json().unwrap();
        let free = free.proof(&[&running.record(&free, 1)]).to_json().unwrap();
        let mut checks = vec![];
        for client in ["192.0.2.1", "192.0.2.2"] {
            let (release, wait) = mpsc::channel::<()>();
            checks.push(release);
            running.chain.made().waits.push(wait);
            assert_eq!(post_as(&running, client, &alice).1["error"], "unknown");
        }
        let (status, answer) = post_as(&running, "192.0.2.3", &free);
        assert_eq!((status, &answer["error"]), (503, &json!("busy")));
        drop(checks);
        running.until("a place is free", |running| post_as(running, "192.0.2.3", &free).0 == 200);
    }

    /// Starts the upload of a proof of `alice` with so many bytes, of which the first part comes.
    fn upload(running: &Running, client: &str, length: usize, part: &str) -> TcpStream {
        let mut stream = connect(running);
        let head =
            format!("POST /v1/names/alice HTTP/1.1\r\nhost: a\r\nx-client: {client}\r\ncontent-length: {length}");
        write!(stream, "{head}\r\n\r\n{part}").unwrap();
        stream
    }

    /// The proof of a free name.
    fn free_proof(running: &Running, byte: u8) -> String {
        let holder = Holder::free(byte);
        holder.proof(&[&running.record(&holder, 1)]).to_json().unwrap()
    }

    #[test]
    fn silent_uploads_stop_nobody_else() {
        let running = clients(|config| config.limits.check_seconds = 5);
        let limits = running.nameserver.config.limits.clone();
        let (proof, count) = (free_proof(&running, 7), limits.queue + limits.parallel_checks);
        let start = Instant::now();
        let mut silent: Vec<_> = (0..count)
            .map(|number| upload(&running, &format!("192.0.2.{}", number / 2), limits.proof_bytes(false), "{"))
            .collect();
        thread::sleep(Duration::from_secs(1));
        assert_eq!(post_as(&running, "198.51.100.1", &proof).0, 200);
        assert!(silent.iter_mut().all(|stream| {
            stream.set_nonblocking(true).unwrap();
            let waits = stream.peek(&mut [0; 1]).is_err();
            stream.set_nonblocking(false).unwrap();
            waits
        }));
        // they end long before the largest proof would
        assert!(silent.iter_mut().all(|stream| status_of(stream) == 408));
        assert!(start.elapsed() < limits.check_time() + more_time(limits.proof_bytes(false) as u64) / 2);
    }

    #[test]
    fn the_uploads_of_a_network_of_56_bits_count_together() {
        let running = clients(|config| config.limits.writes_per_minute = 10_000);
        let proof = free_proof(&running, 7);
        running.until("the uploads arrive before the next one", |running| {
            let post = |client: &str| post_as(running, client, &proof).1["error"].clone();
            let _silent = [1, 2].map(|part| upload(running, &format!("2001:db8:0:1{part:02x}::1"), 100, "{"));
            (post("2001:db8:0:1ff::1"), post("2001:db8:0:200::1")) == ("too-many-uploads".into(), Value::Null)
        });
    }

    #[test]
    fn the_uploads_that_arrive_have_a_limit_for_their_bytes() {
        let running = clients(|config| {
            let limits = &mut config.limits;
            (limits.writes_per_minute, limits.consignment_bytes) = (10_000, 30_000);
            limits.receiving_bytes = limits.proof_bytes(false);
        });
        let most = running.nameserver.config.limits.receiving_bytes;
        let post = |body: &str| post_as(&running, "192.0.2.9", body).1["error"].clone();
        let large = " ".repeat(most / 2);
        running.until("the bytes arrive before the next upload", |running| {
            // so many bytes that only the small proof has a place beside them
            let _first = upload(running, "192.0.2.1", most, &" ".repeat(most * 3 / 4));
            (post(&large), post(&free_proof(running, 7))) == ("busy".into(), Value::Null)
        });
        running.until("the bytes are free", |_| post(&large) == "bad-request");
    }

    #[test]
    fn a_slow_line_brings_a_proof_through() {
        let running = clients(|config| config.limits.check_seconds = 1);
        let holder = Holder::sold("alice", 2);
        let proof = Proof { consignment: Some(vec![7; 45_000]), ..holder.proof(&[&running.record(&holder, 1)]) };
        running.chain.prove("alice", Ok(holder.proved(FIRST + 100, running.chain.last())));
        let json = proof.to_json().unwrap();
        let start = Instant::now();
        let mut stream = upload(&running, "192.0.2.1", json.len(), "");
        for part in json.as_bytes().chunks(2_000) {
            thread::sleep(Duration::from_millis(100));
            stream.write_all(part).unwrap();
        }
        assert_eq!(status_of(&mut stream), 200);
        assert!(start.elapsed() > running.nameserver.config.limits.patience() * 2);
    }

    #[test]
    fn refused_uploads_keep_few_connections() {
        let running = clients(|config| (config.limits.writes_per_minute, config.limits.check_seconds) = (0, 3_600));
        let mut uploads: Vec<_> = (0..=running.nameserver.config.limits.parallel_uploads)
            .map(|number| {
                // one network of 56 bits
                let stream = upload(&running, &format!("2001:db8:0:10{number}::1"), 100, "{");
                stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                let answered = stream.peek(&mut [0; 1]).is_ok();
                (answered, stream)
            })
            .collect();
        // the first ones wait for the rest of the body, so that a client that sends it gets the answer
        let answered: Vec<_> = uploads.iter().map(|(answered, _)| *answered).collect();
        assert_eq!(answered, [false, false, true]);
        let (_, first) = &mut uploads[0];
        first.write_all(&[b' '; 99]).unwrap();
        assert_eq!(status_of(first), 429);
    }

    #[test]
    fn each_client_has_its_reads() {
        let running = clients(|_| {});
        let get = |client: &str| read(running.ask("GET", "/v1/status").set("x-client", client).call());
        for _ in 0..running.nameserver.config.limits.reads_per_minute {
            assert_eq!(get("192.0.2.1").0, 200);
        }
        let (status, answer) = get("192.0.2.1");
        assert_eq!((status, &answer["error"]), (429, &json!("too-many-requests")));
        assert_eq!(get("192.0.2.2").0, 200);
    }

    /// A nameserver with one name whose proof is larger than the buffers between the two ends take.
    fn with_large_proof(change: impl FnOnce(&mut Config)) -> (Running, Proof) {
        let running = clients(change);
        let holder = Holder::sold("alice", 2);
        let consignment = Some(vec![7; running.nameserver.config.limits.consignment_bytes]);
        let proof = Proof { consignment, ..holder.proof(&[&running.record(&holder, 1)]) };
        running.chain.prove("alice", Ok(holder.proved(FIRST + 100, running.chain.last())));
        assert_eq!(running.post(&proof).0, 200);
        (running, proof)
    }

    /// The answer to a client that asks for the large proof and has read nothing of it.
    fn large(running: &Running, client: &str) -> ureq::Response {
        answered(running.ask("GET", "/v1/names/alice").set("x-client", client).call())
    }

    #[test]
    fn a_proof_keeps_its_place_until_the_client_has_read_it() {
        let (running, proof) =
            with_large_proof(|config| (config.limits.proofs, config.limits.proofs_per_address) = (2, 1));
        let first = large(&running, "2001:db8:0:100::1");
        // the same network of 56 bits
        let (status, answer) = read(Ok(large(&running, "2001:db8:0:1ff::1")));
        assert_eq!((first.status(), status, &answer["error"]), (200, 429, &json!("too-many-proofs")));
        let second = large(&running, "192.0.2.2");
        let third = thread::scope(|scope| {
            let third = scope.spawn(|| large(&running, "192.0.2.3").status());
            // a client that goes away gives its place to the one that waits, as one that reads to the end
            thread::sleep(Duration::from_millis(500));
            assert!(second.status() == 200 && !third.is_finished());
            drop(second);
            third.join().unwrap()
        });
        assert_eq!(third, 200);
        let mut json = String::new();
        first.into_reader().read_to_string(&mut json).unwrap();
        assert_eq!(Proof::from_json(json.as_bytes()).unwrap(), proof);
        running.until("the places are free", |running| {
            ["2001:db8:0:1ff::1", "192.0.2.4"].map(|client| large(running, client).status()) == [200; 2]
        });
    }

    /// Sets the flag at its end, also after a failed check. The threads of a scope then end.
    struct End<'a>(&'a AtomicBool);

    impl Drop for End<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn slow_readers_stop_nobody_else() {
        let (running, proof) = with_large_proof(|config| {
            (config.limits.check_seconds, config.limits.reads_per_minute) = (3, 100_000);
            (config.limits.proofs, config.limits.proofs_per_address) = (20, 2);
        });
        let limits = running.nameserver.config.limits.clone();
        let free = Holder::free(7);
        assert_eq!(running.put(&free, &[&running.record(&free, 1)]).0, 200);
        let ends = AtomicBool::new(false);
        let kept = limits.patience() * 2;
        let clients = limits.proofs / limits.proofs_per_address as usize;
        thread::scope(|scope| {
            let _end = End(&ends);
            // each client has twice as many readers as places, so a place that one loses goes to the next one
            for number in 0..2 * limits.proofs {
                let (running, ends) = (&running, &ends);
                let client = format!("192.0.2.{}", number % clients);
                scope.spawn(move || {
                    while !ends.load(Ordering::Relaxed) {
                        let start = Instant::now();
                        let answer = large(running, &client);
                        if answer.status() != 200 {
                            thread::sleep(Duration::from_millis(50));
                            continue;
                        }
                        let mut reader = answer.into_reader();
                        let reads = || !ends.load(Ordering::Relaxed) && start.elapsed() < kept;
                        while reads() && reader.read(&mut [0; 100]).is_ok_and(|count| count > 0) {
                            thread::sleep(Duration::from_millis(100));
                        }
                    }
                });
            }
            running.until("the readers have every place", |running| {
                (0..clients).all(|client| large(running, &format!("192.0.2.{client}")).status() == 429)
            });
            let start = Instant::now();
            let small = running.ask("GET", &format!("/v1/names/{}", free.name)).call().map(|answer| answer.status());
            let first = start.elapsed();
            let mut json = String::new();
            let answer = large(&running, "198.51.100.1");
            let status = answer.status();
            answer.into_reader().read_to_string(&mut json).ok();
            let second = start.elapsed();
            assert!(small.is_ok_and(|status| status == 200) && first < Duration::from_secs(1), "{first:?}");
            assert!(status == 200 && Proof::from_json(json.as_bytes()).unwrap() == proof, "{status} {second:?}");
        });
    }

    #[test]
    fn many_answers_on_one_connection_are_refused() {
        let running = clients(|_| {});
        let mut stream = connect(&running);
        // the start of HTTP/2 with its settings, which the server would answer
        stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0").unwrap();
        assert_eq!(stream.read(&mut [0; 100]).unwrap_or(0), 0);
        assert_eq!(running.get("/v1/status").0, 200);
    }

    #[test]
    fn the_limits_of_texts_hold_for_each_way_in() {
        let running = Running::new(|config| config.limits.writes_per_minute = 1_000);
        let (alice, free) = (Holder::sold("alice", 2), Holder::free(7));
        running.chain.prove("alice", Ok(alice.proved(FIRST + 100, running.chain.last())));
        let limits = running.nameserver.config.limits.clone();
        for holder in [&alice, &free] {
            let good = running.record(holder, 1);
            // each of these texts would cost the check of a signature
            let wrong = good.replace("seq:1", "seq:2");
            let long = format!("{good}{}", " ".repeat(limits.text_bytes / 2));
            for (texts, what) in [
                (vec![&wrong; limits.texts + 1], format!("{} texts", limits.texts)),
                (vec![&long; 2], format!("{} bytes of texts", limits.text_bytes)),
            ] {
                let (status, answer) = running.post(&holder.proof(&texts));
                assert_eq!((status, &answer["error"]), (413, &json!("too-large")), "{what}");
                assert_eq!(answer["reason"], format!("the limit of this nameserver is {what}"));
                let texts: Vec<String> = texts.into_iter().cloned().collect();
                let refused = running.nameserver.add_texts(&holder.name, &texts, None);
                assert!(matches!(refused, Err(Refused::TooLarge { .. })), "{what} {refused:?}");
            }
            assert!(running.chain.checks().is_empty());
            assert_eq!(running.get(&format!("/v1/names/{}/status", holder.name)).0, 404);
            let most = vec![&good; limits.texts];
            assert_eq!(running.post(&holder.proof(&most)).0, 200);
            assert_eq!(running.put(holder, &most).0, 200);
            running.chain.checks();
        }
        let texts = [running.record(&free, 2)];
        let more = vec![&texts[0]; limits.texts + 1];
        assert_eq!(running.put(&free, &more).0, 413);
    }

    #[test]
    fn an_answer_is_good_only_if_every_text_is_kept() {
        let running = Running::new(|config| config.limits.text_seconds = 60);
        let holder = Holder::free(7);
        let [low, first, next] = [1, 2, 3].map(|seq| running.record(&holder, seq));
        let delegation = holder.delegation(1, running.now + 10_000, 20);
        let put = |texts: &[&String]| {
            let (status, answer) = running.put(&holder, texts);
            let kept: Vec<_> = answer["texts"].as_array().unwrap().iter().map(|text| text["kept"] == true).collect();
            (status, kept)
        };
        assert_eq!(put(&[&first]), (200, vec![true]));
        assert_eq!(put(&[&first, &low]), (409, vec![true, false]));
        assert_eq!(put(&[&first, &next]), (429, vec![true, false]));
        assert_eq!(put(&[&first, &"no text".into()]), (422, vec![true, false]));
        assert_eq!(put(&[&first, &delegation]), (200, vec![true; 2]));
    }

    #[test]
    fn a_removal_is_in_time_during_the_largest_uploads() {
        let most = Limits { texts: MAX_TEXTS, text_bytes: MAX_TEXTS * MAX_SIGNED, ..Limits::default() };
        let running = clients(|config| config.limits = most);
        let limits = &running.nameserver.config.limits;
        let (victim, holder) = (Holder::free(8), Holder::free(7));
        // the record leaves after a few seconds
        let end = running.now + u64::from(MIN_TTL) + REMOVAL_TIME + 6;
        assert_eq!(running.put(&victim, &[&victim.record(1, end, &uri("a", None))]).0, 200);
        let good = running.record(&holder, 1);
        assert_eq!(running.put(&holder, &[&good]).0, 200);
        // every text after the first one costs the check of a signature
        let texts: Vec<_> = (1..=MAX_TEXTS).map(|seq| good.replace("seq:1", &format!("seq:{seq}"))).collect();
        let body = holder.proof(&texts.iter().collect::<Vec<_>>()).to_json().unwrap();
        let until = running.get(&format!("/v1/names/{}/status", victim.name)).1["zone"]["until"].as_u64().unwrap();
        let (ends, statuses) = (AtomicBool::new(false), Mutex::new(BTreeSet::new()));
        thread::scope(|scope| {
            for thread in 0..40 {
                let (body, ends, statuses) = (&body, &ends, &statuses);
                let url = format!("http://{}/v1/names/{}", running.address, holder.name);
                let agent = ureq::Agent::new();
                scope.spawn(move || {
                    for number in 0.. {
                        // a new address when the uploads of the last one are used up
                        let client = format!("10.{thread}.{}.1", number / limits.writes_per_minute % 256);
                        let answer = agent.post(&url).set("x-client", &client).send_string(body);
                        statuses.lock().unwrap().insert(answered(answer).status());
                        if ends.load(Ordering::Relaxed) {
                            return;
                        }
                    }
                });
            }
            let left = || running.zone.uri(&victim.name).is_none();
            let (clock, mut longest) = (Clock::default(), Duration::ZERO);
            while !left() && clock.now() < until + REMOVAL_TIME {
                let start = Instant::now();
                drop(running.nameserver.shared.lock());
                longest = longest.max(start.elapsed());
                thread::sleep(Duration::from_millis(20));
            }
            let late = clock.now().saturating_sub(until);
            ends.store(true, Ordering::Relaxed);
            assert!(left() && late < REMOVAL_TIME / 3, "{late} s late");
            // the task of the zone waits for the store like this thread
            assert!(longest < Duration::from_millis(500), "the store is locked for {longest:?}");
        });
        assert_eq!(statuses.into_inner().unwrap(), BTreeSet::from([422]));
    }

    #[test]
    fn a_refused_upload_gets_its_answer() {
        let running = Running::new(|config| config.limits.writes_per_minute = 1);
        // more than the buffers between the two ends take
        let body = vec![b' '; THROWN_AWAY - 1];
        for (method, path, status) in [
            ("PUT", "/v1/names/alice/record", 413),
            ("PUT", "/v1/names/alice/record", 429),
            ("POST", "/v1/names/alice", 429),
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
    fn an_upload_has_a_time_limit() {
        let length = 30_000;
        let running = Running::new(|config| (config.limits.text_bytes, config.limits.check_seconds) = (length, 2));
        // the largest proof needs more time than the texts of a name
        for (method, path, status) in [("PUT", "/v1/names/alice/record", 408), ("POST", "/v1/names/alice", 400)] {
            let mut stream = connect(&running);
            write!(stream, "{method} {path} HTTP/1.1\r\nhost: a\r\ncontent-length: {length}\r\n\r\n").unwrap();
            // the client keeps the pace
            for _ in 0..9 {
                stream.write_all(&vec![b' '; length / 10]).unwrap();
                thread::sleep(Duration::from_millis(200));
            }
            if status == 400 {
                thread::sleep(Duration::from_millis(700));
                stream.write_all(&vec![b' '; length / 10]).unwrap();
            }
            assert_eq!(status_of(&mut stream), status, "{method} {path}");
        }
    }

    #[test]
    fn an_upload_that_drips_ends() {
        let running = Running::new(|config| config.limits.check_seconds = 2);
        let (mut stream, start) = (upload(&running, "192.0.2.1", 30_000, "{"), Instant::now());
        stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        while stream.peek(&mut [0; 1]).is_err() {
            assert!(start.elapsed() < Duration::from_secs(10));
            stream.write_all(b" ").unwrap();
        }
        assert_eq!(status_of(&mut stream), 408);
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

    /// A nameserver of the log of a new registrar, and its node.
    fn with_log(change: impl FnOnce(&mut Config)) -> (Running, Registrar, TestNode, TempDir) {
        let (registrar, node) = (Registrar::new(regtest_rules(2), 100), TestNode::new(100));
        node.fund(&[registrar.log().log_coin, registrar.log().link_coin]);
        let folder = tempfile::tempdir().unwrap();
        let login_file = folder.path().join("login");
        std::fs::write(&login_file, "user:password").unwrap();
        let running = Running::new(|config| {
            config.log_root = Some(LogRoot { id: id_text(registrar.root()), file: None });
            config.source = Some(SourceConfig::Core { url: node.url.clone(), login_file });
            change(config);
        });
        running.until("the nameserver has read the last block", |running| running.get("/v1/root").0 == 200);
        (running, registrar, node, folder)
    }

    fn append(registrar: &mut Registrar, name: &str) -> Txid {
        registrar.write(&[entry(&[sale(name, 1, 150)])], &Form::default()).compute_txid()
    }

    /// The file of the last log from this operation on.
    fn log_file(registrar: &Registrar, from: usize) -> Vec<u8> {
        let log = registrar.log();
        file::save(&file::assemble(&log.genesis, log.bundles[from..].to_vec()).unwrap()).unwrap()
    }

    fn post_log(running: &Running, id: &str, bytes: &[u8]) -> (u16, Value) {
        read(running.ask("POST", &format!("/v1/logs/{id}")).send_bytes(bytes))
    }

    fn get_log(running: &Running, id: &str) -> Transfer {
        let mut bytes = vec![];
        answered(running.ask("GET", &format!("/v1/logs/{id}")).call()).into_reader().read_to_end(&mut bytes).unwrap();
        file::load(&bytes, file::MAX_FILE).unwrap()
    }

    #[test]
    fn a_log_from_the_upload_to_the_answer() {
        let (running, mut registrar, node, _folder) = with_log(|_| {});
        let id = id_text(registrar.root());
        let error = |(status, answer): (u16, Value)| (status, answer["error"].as_str().unwrap_or_default().to_owned());
        let root = |running: &Running| serde_json::from_value::<RootForm>(running.get("/v1/root").1).unwrap();
        assert!(root(&running).logs.is_empty() && root(&running).root == id);
        assert_eq!(error(running.get(&format!("/v1/logs/{id}"))), (404, "no-log".into()));

        let (alice, bob) = (append(&mut registrar, "alice"), append(&mut registrar, "bob"));
        let whole = log_file(&registrar, 0);
        assert_eq!(error(post_log(&running, &id, &whole)), (409, "refused-by-node".into()));
        node.send(&registrar.log().bundles[0].tx);
        assert_eq!(post_log(&running, &id, &whole), (200, json!({ "taken": 1 })));
        assert_eq!(post_log(&running, &id, &whole), (200, json!({ "taken": 0 })));
        assert_eq!(root(&running).logs, std::slice::from_ref(&id));
        let txs: Vec<_> = get_log(&running, &id).bundles.iter().map(|witness| witness.tx.compute_txid()).collect();
        assert_eq!(txs, [alice, bob]);
        assert_eq!(get_log(&running, &format!("{id}?after={alice}")).bundles.len(), 1);
        assert_eq!(get_log(&running, &format!("{id}?after={bob}")).bundles.len(), 0);
        node.mine(&[&registrar.log().bundles[0].tx]);
        let has_proof = |running: &Running| get_log(running, &id).bundles[0].spv_proof.is_some();
        running.until("the append has a block", has_proof);
        assert_eq!(root(&running).tip.height, 101);

        // what a client cannot mean, and the reasons of the node and of RGB
        for (path, expected) in [
            (format!("{id}?after={}", "0".repeat(64)), (404, "no-place")),
            (format!("{id}?after=1"), (400, "bad-request")),
            ("1".into(), (400, "bad-request")),
            ("1".repeat(64), (404, "no-log")),
        ] {
            let (status, word) = error(running.get(&format!("/v1/logs/{path}")));
            assert_eq!((status, word.as_str()), expected, "{path}");
        }
        node.send(&registrar.log().bundles[1].tx);
        append(&mut registrar, "carol");
        append(&mut registrar, "dave");
        node.send(&registrar.log().bundles[2].tx);
        for (id, bytes, expected) in [
            (&id, log_file(&registrar, 3), (409, "no-place")),
            (&id, b"a text".to_vec(), (400, "bad-request")),
            (&id, vec![0; MAX_UPLOAD + 1], (413, "too-large")),
            (&"1".repeat(64), log_file(&registrar, 2), (404, "no-log")),
            (&"1".into(), log_file(&registrar, 2), (400, "bad-request")),
        ] {
            let (status, word) = error(post_log(&running, id, &bytes));
            assert_eq!((status, word.as_str()), expected);
        }
        node.made().refuses = Some("a reason of the node".into());
        node.made().fails = true;
        let (status, answer) = post_log(&running, &id, &log_file(&registrar, 2));
        assert_eq!((status, &answer["error"]), (503, &json!("unknown")));
        node.made().fails = false;
        running.nameserver.log.as_ref().unwrap().follow(&running.nameserver.shared).unwrap();
        assert_eq!(post_log(&running, &id, &log_file(&registrar, 2)).0, 409);
        assert_eq!(get_log(&running, &id).bundles.len(), 3);
        assert_eq!(post_log(&running, &id, &log_file(&registrar, 3)).1["reason"], "a reason of the node");
        assert!(running.end());
    }

    #[test]
    fn a_client_brings_the_log_to_a_new_nameserver() {
        let (running, mut registrar, node, _folder) = with_log(|_| {});
        // the nameserver does not know the log yet, so it does not look at these blocks
        let alice = registrar.write(&[entry(&[sale("alice", 1, 150)])], &Form::default());
        let coin = registrar.log().log_coin;
        let wrong = registrar.pay(&[coin], &ScriptBuf::new());
        let next = registrar.new_log(&regtest_rules(2));
        node.fund(&[next.log_coin, next.link_coin]);
        let link = registrar.write_link(next, Takes::Nothing, &Form::default());
        for block in [&alice, &wrong, &link] {
            node.mine(&[block]);
        }
        node.mine_empty(1);
        let client = Client::default();
        let nothing = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
        let mut files = nothing.clone();
        for log in &registrar.logs {
            let proven = |witness: &WitnessBundle| WitnessBundle {
                spv_proof: node.proof(&witness.tx.compute_txid()),
                ..witness.clone()
            };
            let part = file::assemble(&log.genesis, log.bundles.iter().map(proven).collect()).unwrap();
            files.add_part(&part).unwrap();
        }
        files.add_other(Tx::new(wrong.clone(), node.proof(&wrong.compute_txid()))).unwrap();
        let address: Address = format!("http://{}", running.address).parse().unwrap();
        running.until("the nameserver has read the blocks", |running| {
            running.get("/v1/root").1["tip"]["height"] == node.height()
        });
        let end = Instant::now() + Duration::from_secs(60);
        let lacking = files.beyond(&nothing, node.height());
        let filled = client.fill(&address, &files, &lacking, node.height(), end);
        assert!(filled.left.is_none(), "{:?}", filled.left);
        let found = client.fetch_logs(&address, &nothing).unwrap();
        let content = |files: &LogFiles| {
            let logs: Vec<_> = files.chain().iter().map(|log| files.file(*log).unwrap().bundles.to_vec()).collect();
            (logs, files.copy().others.clone())
        };
        let fact = format!("a client brought {} transactions, and the nameserver shows both logs", filled.taken);
        equal("REQ-146", "nameserver-shows-the-log-of-a-client", content(&found), content(&files), fact);
        assert_eq!(filled.taken, 3);

        // what a client cannot mean
        let other = serde_json::to_value(OtherForm::from(&files.copy().others[0])).unwrap();
        let mut wrong_proof = other.clone();
        wrong_proof["proof"]["merkle"] = json!(["0"]);
        for (body, expected) in [
            (json!({ "others": [other] }).to_string(), (200, Value::Null)),
            (json!({ "others": [] }).to_string(), (200, Value::Null)),
            (json!({ "others": [{ "tx": "00", "proof": null }] }).to_string(), (400, json!("bad-request"))),
            (json!({ "others": [wrong_proof] }).to_string(), (400, json!("bad-request"))),
            (json!({ "others": [], "more": 1 }).to_string(), (400, json!("bad-request"))),
            ("a text".into(), (400, json!("bad-request"))),
            (" ".repeat(MAX_UPLOAD + 1), (413, json!("too-large"))),
        ] {
            let (status, answer) = read(running.ask("POST", "/v1/root").send_string(&body));
            assert_eq!((status, answer["error"].clone()), expected, "{}", &body[..body.len().min(200)]);
            assert!(status != 200 || answer["taken"] == 0);
        }
        assert!(running.end());
    }

    #[test]
    fn a_nameserver_without_a_log() {
        let running = Running::new(|_| {});
        assert_eq!(read(running.ask("POST", "/v1/root").send_string(r#"{"others":[]}"#)).1["error"], "no-log");
        let id = "1".repeat(64);
        assert_eq!(running.get("/v1/root").1["error"], "no-log");
        assert_eq!(running.get(&format!("/v1/logs/{id}")).1["error"], "no-log");
        assert_eq!(post_log(&running, &id, b"").1["error"], "no-log");
    }

    #[test]
    fn a_slow_node_stops_nobody_else() {
        let (running, mut registrar, node, _folder) = with_log(|config| {
            config.client_header = Some("x-client".into());
            config.limits.check_seconds = 1;
        });
        let id = id_text(registrar.root());
        append(&mut registrar, "alice");
        node.made().delay = Duration::from_millis(800);
        let bytes = log_file(&registrar, 0);
        let start = Instant::now();
        thread::scope(|scope| {
            for n in 1..=3 {
                let (running, id, bytes) = (&running, &id, &bytes);
                let post = running.ask("POST", &format!("/v1/logs/{id}")).set("x-client", &format!("192.0.2.{n}"));
                scope.spawn(move || assert_eq!(read(post.send_bytes(bytes)).1["error"], "unknown"));
            }
            while start.elapsed() < Duration::from_millis(900) {
                let asked = Instant::now();
                assert_eq!(running.get("/v1/root").0, 200);
                assert!(asked.elapsed() < Duration::from_millis(500), "{:?}", asked.elapsed());
                thread::sleep(Duration::from_millis(50));
            }
        });
        node.made().delay = Duration::ZERO;
        // the late result counts
        running.until("the log has the append", |running| running.get("/v1/root").1["logs"][0] == json!(id));
        running.until("the append is there", |running| get_log(running, &id).bundles.len() == 1);
    }

    #[test]
    fn an_upload_of_a_log_has_the_limits_of_a_client() {
        let (running, mut registrar, _node, _folder) = with_log(|config| config.limits.writes_per_minute = 2);
        let id = id_text(registrar.root());
        append(&mut registrar, "alice");
        assert_eq!(post_log(&running, &id, &log_file(&registrar, 0)).0, 200);
        assert_eq!(post_log(&running, &id, b"a text").0, 400);
        let (status, answer) = post_log(&running, &id, &log_file(&registrar, 0));
        assert_eq!((status, &answer["error"]), (429, &json!("too-many-requests")));
    }
}
