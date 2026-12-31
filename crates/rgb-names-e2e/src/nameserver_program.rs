//! The program `rgb-names nameserver` beside the scenario, with a folder and a clock of its own.
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{RData, RecordType};
use rgb_names::audit_log::file;
use rgb_names_nameserver::dns::{Served, Zone};
use rgb_names_resolver::http::{Address, Client};
use rgb_names_resolver::logs::{FetchError, id_text};
use rgb_names_verify::Proof;
use rgb_names_verify::log_files::LogFiles;
use rgbstd::ContractId;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::dns_proxy::ask;
use crate::program;
use crate::stack::{Node, PASSWORD, Stack, USER, now, reaches, wait};
use crate::test_dns::{TestDns, tsig};

const TIME_LIMIT: Duration = Duration::from_secs(60);
const CONFIG: &str = "nameserver.json";
/// The file with the seconds that the program adds to its clock.
const CLOCK: &str = "clock";

pub struct NameserverProgram {
    /// The domain in Knot DNS and the server of its zone.
    zone: Option<(&'static str, SocketAddr, Zone)>,
    address: SocketAddr,
    client: Client,
    folder: TempDir,
    process: Option<Child>,
}

/// A text record as the server of the zone gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    /// The strings of the record.
    pub parts: Vec<String>,
    pub ttl: u32,
}

impl Text {
    pub fn uri(&self) -> String {
        self.parts.concat()
    }
}

/// Takes the fields of `more` in the place of the ones of `config`.
fn extend(config: &mut Value, more: &Value) {
    let more = more.as_object().expect("an object").clone();
    config.as_object_mut().expect("an object").extend(more);
}

impl NameserverProgram {
    /// Writes the files of a nameserver of this log and of free names. `more` replaces fields of the configuration.
    pub fn new(
        stack: &Stack,
        node: &Node,
        root: ContractId,
        zone: Option<(&TestDns, &'static str)>,
        more: &Value,
    ) -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, stack.port()));
        let mut config = json!({
            "network": "regtest", "url": format!("http://{address}"), "listen": address, "database": "store",
            "logRoot": { "id": id_text(root) }, "freeRoot": true,
            "source": { "core": { "url": node.core_url(), "loginFile": "login" } },
            "pollSeconds": 1, "lists": true,
            "limits": { "writesPerMinute": 1_000, "readsPerMinute": 10_000, "textSeconds": 0 },
        });
        if let Some((dns, domain)) = zone {
            fs::write(folder.path().join("zone-key"), tsig(domain)).expect("the key of the zone");
            extend(&mut config, &json!({ "domain": domain, "dns": { "server": dns.server, "keyFile": "zone-key" } }));
        }
        extend(&mut config, more);
        fs::write(folder.path().join("login"), format!("{USER}:{PASSWORD}")).expect("the login file");
        let file = folder.path().join(CONFIG);
        fs::write(&file, config.to_string()).expect("the configuration");
        let checked = program::run(&["nameserver", "check", "--config", file.to_str().expect("a path in UTF-8")]);
        assert_eq!(checked, Ok("the configuration is good".into()));
        let zone = zone.map(|(dns, domain)| (domain, dns.server, dns.zone(domain)));
        NameserverProgram { zone, address, client: Client::new(TIME_LIMIT), folder, process: None }
    }

    /// Starts the program and waits until it serves its interface.
    pub fn start(&mut self) {
        assert!(self.process.is_none(), "the nameserver runs");
        let mut command = Command::new(program::path());
        command.args(["nameserver", "run", "--config", CONFIG, "--test-clock", CLOCK]);
        command.current_dir(self.folder.path()).stdin(Stdio::null()).stdout(Stdio::piped());
        let process = self.process.insert(command.spawn().expect("the program: use scripts/e2e.sh"));
        let mut line = String::new();
        let output = process.stdout.take().expect("the output");
        BufReader::new(output).read_line(&mut line).expect("a line of the program");
        assert_eq!(line.trim_end(), format!("listening on {}", self.address));
    }

    /// Asks the program to end, as a service manager does, and waits for its end.
    pub fn stop(&mut self) {
        let mut process = self.process.take().expect("the nameserver runs");
        let sent = Command::new("kill").args(["-TERM", &process.id().to_string()]).status();
        assert!(sent.expect("the command kill").success());
        let mut end = None;
        wait("the nameserver stops", || {
            end = process.try_wait().expect("the state of the program");
            end.is_some()
        });
        assert!(end.is_some_and(|status| status.success()), "the nameserver ends with {end:?}");
    }

    /// Ends the program without a warning, as a loss of power does.
    pub fn kill(&mut self) {
        let mut process = self.process.take().expect("the nameserver runs");
        process.kill().and_then(|()| process.wait()).expect("the end of the program");
    }

    /// Moves the clock of the program to this distance from the clock of the computer.
    pub fn move_clock(&self, seconds: i64) {
        let (new, file) = (self.folder.path().join("clock.new"), self.folder.path().join(CLOCK));
        fs::write(&new, seconds.to_string()).and_then(|()| fs::rename(new, file)).expect("the clock of the program");
    }

    /// The address of the HTTP interface.
    pub fn address(&self) -> Address {
        self.url("").parse().expect("an address")
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    /// The domain of the zone.
    pub fn domain(&self) -> &'static str {
        self.zone().0
    }

    fn zone(&self) -> &(&'static str, SocketAddr, Zone) {
        self.zone.as_ref().expect("a nameserver with a zone")
    }

    pub fn get(&self, path: &str) -> (u16, Value) {
        self.send("GET", path, "")
    }

    /// Uploads a proof with its texts.
    pub fn add_proof(&self, proof: &Proof) -> (u16, Value) {
        self.send("POST", &format!("/v1/names/{}", proof.name), &proof.to_json().expect("the JSON form"))
    }

    /// Uploads texts for a name that the nameserver knows, or for a free name.
    pub fn add_texts(&self, name: &str, texts: &[String]) -> (u16, Value) {
        self.send("PUT", &format!("/v1/names/{name}/record"), &json!({ "texts": texts }).to_string())
    }

    /// The status and the JSON value of the answer.
    fn send(&self, method: &str, path: &str, body: &str) -> (u16, Value) {
        let request = ureq::request(method, &self.url(path)).timeout(TIME_LIMIT);
        let response = match if body.is_empty() { request.call() } else { request.send_string(body) } {
            Ok(response) | Err(ureq::Error::Status(_, response)) => response,
            Err(e) => panic!("{method} {path}: {e}"),
        };
        let (status, text) = (response.status(), response.into_string().expect("text"));
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    /// Uploads the logs in the order of their links. Gives the number of new operations.
    pub fn add_logs(&self, files: &LogFiles) -> u32 {
        let add = |log| {
            let bytes = file::save(files.file(log).expect("a log of the list")).expect("a file");
            self.client.add_log_part(&self.address(), log, &bytes).unwrap_or_else(|e| panic!("{e}"))
        };
        files.chain().into_iter().map(add).sum()
    }

    /// The logs, as a client without a log gets them. Nothing while the nameserver does not have the log.
    pub fn logs(&self, empty: &LogFiles) -> LogFiles {
        match self.client.fetch_logs(&self.address(), empty) {
            Err(FetchError::NoLog) => empty.clone(),
            logs => logs.unwrap_or_else(|e| panic!("{e}")),
        }
    }

    /// Waits until the program has read the newest block of the node.
    pub fn follow(&self, node: &Node) {
        wait("the nameserver reaches the node", || {
            let tip = self.get("/v1/root").1["tip"]["hash"] == node.best_hash().to_string();
            tip && self.get("/v1/status").1["chain"] == "known"
        });
    }

    /// The text records of the name at the server of the zone.
    pub fn texts(&self, name: &str) -> Vec<Text> {
        let (domain, server, _) = self.zone();
        let answer = ask(*server, &format!("{name}.user._bitcoin-payment.{domain}"), RecordType::TXT);
        let answer = Message::from_vec(&answer).expect("an answer");
        let code = answer.metadata.response_code;
        assert!(matches!(code, ResponseCode::NoError | ResponseCode::NXDomain), "{name}@{domain}: {code}");
        let texts = answer.answers.into_iter().filter_map(|record| {
            let RData::TXT(text) = record.data else { return None };
            let parts = text.txt_data.iter().map(|part| String::from_utf8(part.to_vec()).expect("text"));
            Some(Text { parts: parts.collect(), ttl: record.ttl })
        });
        texts.collect()
    }

    /// The URI of the name in the zone. A second record is a fault.
    pub fn uri(&self, name: &str) -> Option<String> {
        let texts = self.texts(name);
        assert!(texts.len() < 2, "{name} has {} records", texts.len());
        texts.first().map(Text::uri)
    }

    /// Every name in the zone, in the order of the alphabet.
    pub fn names(&self) -> Vec<String> {
        let served = self.zone().2.read().expect("the zone");
        let mut names: Vec<_> = served.into_iter().map(|Served { name, .. }| name).collect();
        names.sort();
        names
    }

    pub fn wait_uri(&self, name: &str, uri: &str) {
        wait(&format!("{name}@{} has its record", self.domain()), || self.uri(name).as_deref() == Some(uri));
    }

    /// Waits until the zone has no record of the name. False if it has one after the time limit.
    pub fn loses(&self, name: &str) -> bool {
        reaches(|| self.uri(name).is_none())
    }

    /// The lines of the directory of a root.
    pub fn directory(&self, root: &str) -> String {
        match self.get(&format!("/v1/directory/{root}")) {
            (200, Value::String(lines)) => lines,
            other => panic!("no directory: {other:?}"),
        }
    }

    /// What the nameserver says about a name: the state, the reason and the last height of its term.
    pub fn state(&self, name: &str) -> (String, String, Option<u64>) {
        let (_, status) = self.get(&format!("/v1/names/{name}/status"));
        let text = |field: &str| status[field].as_str().unwrap_or_default().to_owned();
        (text("state"), text("reason"), status["expiryHeight"].as_u64())
    }
}

impl Drop for NameserverProgram {
    fn drop(&mut self) {
        if let Some(mut process) = self.process.take() {
            process.kill().and_then(|()| process.wait()).ok();
        }
    }
}

/// The distance from the clock of the computer to this time.
pub fn distance(time: u64) -> i64 {
    time as i64 - now() as i64
}
