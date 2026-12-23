//! The program `rgb-names publisher` beside the scenario, with a folder and a clock of its own.
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{RData, RecordType};
use rgb_names_publisher::dns::{Served, Zone};
use rgb_names_verify::Proof;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::dns_proxy::ask;
use crate::stack::{PASSWORD, Stack, USER, now, reaches, wait};
use crate::test_dns::{DOMAINS, TestDns};
use crate::{TestRoot, program};

const TIME_LIMIT: Duration = Duration::from_secs(60);

pub struct TestPublisher {
    pub domain: &'static str,
    /// The domain of the publisher in Knot DNS, with its key.
    pub zone: Zone,
    address: SocketAddr,
    dns: SocketAddr,
    folder: TempDir,
    process: Option<Child>,
}

/// A text record as the server of the zone gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    /// The strings of the record, which have at most 255 bytes.
    pub parts: Vec<String>,
    pub ttl: u32,
}

impl Text {
    pub fn uri(&self) -> String {
        self.parts.concat()
    }
}

/// The node as the source of a publisher.
pub fn core_source(server: &str) -> Value {
    json!({ "core": { "url": format!("http://{server}"), "loginFile": "login" } })
}

/// An Electrum server that the publisher trusts.
pub fn electrum_source(server: &str) -> Value {
    json!({ "electrum": { "address": server, "trusted": true } })
}

impl TestPublisher {
    /// Writes the files of the publisher. `more` replaces fields of the configuration.
    pub fn new(
        (stack, dns): (&Stack, &TestDns),
        domain: &'static str,
        root: &TestRoot,
        root_file: &[u8],
        source: Value,
        more: Value,
    ) -> Self {
        let folder = TempDir::new().expect("a folder");
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, stack.port()));
        let (_, key) = DOMAINS.iter().find(|(name, _)| *name == domain).expect("the domain of a publisher");
        let mut config = json!({
            "network": "regtest",
            "domain": domain,
            "url": format!("http://{address}"),
            "listen": address,
            "database": "publisher.sqlite",
            "paidRoot": { "file": "root.rgb", "id": hex(&root.contract_id) },
            "freeRoot": true,
            "source": source,
            "dns": { "server": dns.server, "keyFile": "zone-key" },
            "pollSeconds": 1,
            "lists": true,
            "limits": { "writesPerMinute": 1_000, "readsPerMinute": 10_000, "textSeconds": 0 },
        });
        let fields = config.as_object_mut().expect("an object");
        fields.extend(more.as_object().expect("an object").clone());
        let login = format!("{USER}:{PASSWORD}");
        let config = config.to_string();
        for (name, content) in [
            ("publisher.json", config.as_bytes()),
            ("root.rgb", root_file),
            ("zone-key", key.as_bytes()),
            ("login", login.as_bytes()),
        ] {
            fs::write(folder.path().join(name), content).expect("a file");
        }
        let config = folder.path().join("publisher.json");
        let checked = program::run(&["publisher", "check", "--config", config.to_str().expect("a path in UTF-8")]);
        assert_eq!(checked, Ok("the configuration is good".into()));
        TestPublisher { domain, zone: dns.zone(domain), address, dns: dns.server, folder, process: None }
    }

    /// Starts the program and waits until it serves its interface.
    pub fn start(&mut self) {
        assert!(self.process.is_none(), "the publisher runs");
        let mut command = Command::new(program::path());
        command.args(["publisher", "run", "--config", "publisher.json", "--test-clock", "clock"]);
        command.current_dir(self.folder.path()).stdin(Stdio::null()).stdout(Stdio::piped());
        let process = self.process.insert(command.spawn().expect("the program: use scripts/e2e.sh"));
        let mut line = String::new();
        let output = process.stdout.take().expect("the output");
        BufReader::new(output).read_line(&mut line).expect("a line of the program");
        assert_eq!(line.trim_end(), format!("listening on {}", self.address));
    }

    /// Asks the program to end, as a service manager does, and waits for its end.
    pub fn stop(&mut self) {
        let mut process = self.process.take().expect("the publisher runs");
        let sent = Command::new("kill").args(["-TERM", &process.id().to_string()]).status();
        assert!(sent.expect("the command kill").success());
        let mut end = None;
        wait("the publisher stops", || {
            end = process.try_wait().expect("the state of the program");
            end.is_some()
        });
        assert!(end.is_some_and(|status| status.success()), "the publisher ends with {end:?}");
    }

    /// Ends the program without a warning, as a loss of power does.
    pub fn kill(&mut self) {
        let mut process = self.process.take().expect("the publisher runs");
        process.kill().and_then(|()| process.wait()).expect("the end of the program");
    }

    /// Moves the clock of the program to this distance from the clock of the computer.
    pub fn move_clock(&self, seconds: i64) {
        let (new, file) = (self.folder.path().join("clock.new"), self.folder.path().join("clock"));
        fs::write(&new, seconds.to_string()).and_then(|()| fs::rename(new, file)).expect("the clock of the program");
    }

    /// Replaces fields of the configuration for the next start. Gives the whole configuration before.
    pub fn configure(&self, more: &Value) -> Value {
        let file = self.folder.path().join("publisher.json");
        let before: Value = serde_json::from_slice(&fs::read(&file).expect("the configuration")).expect("a JSON value");
        let mut config = before.clone();
        config.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
        fs::write(file, config.to_string()).expect("the configuration");
        before
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    pub fn get(&self, path: &str) -> (u16, Value) {
        self.send("GET", path, "")
    }

    /// Uploads a proof with its texts.
    pub fn add_proof(&self, proof: &Proof) -> (u16, Value) {
        self.send("POST", "/v1/proofs", &proof.to_json().expect("the JSON form"))
    }

    /// Uploads texts for a name that the publisher knows, or for a free name.
    pub fn add_texts(&self, name: &str, texts: &[String]) -> (u16, Value) {
        self.send("PUT", &format!("/v1/names/{name}/record"), &json!({ "texts": texts }).to_string())
    }

    /// The status and the JSON value of the answer.
    pub fn send(&self, method: &str, path: &str, body: &str) -> (u16, Value) {
        let request = ureq::request(method, &self.url(path)).timeout(TIME_LIMIT);
        let response = match if body.is_empty() { request.call() } else { request.send_string(body) } {
            Ok(response) | Err(ureq::Error::Status(_, response)) => response,
            Err(e) => panic!("{method} {path}: {e}"),
        };
        let (status, text) = (response.status(), response.into_string().expect("text"));
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    /// Waits until the program has read the state of every name at the tip of the node.
    pub fn follow(&self, stack: &Stack) {
        let expected = json!({ "block": stack.height(), "chain": "known", "waiting": 0, "plans": "good" });
        wait("the publisher reaches the node", || self.get("/v1/status").1 == expected);
    }

    /// The text records of the name at the server of the zone.
    pub fn texts(&self, name: &str) -> Vec<Text> {
        let answer = ask(self.dns, &format!("{name}.user._bitcoin-payment.{}", self.domain), RecordType::TXT);
        let answer = Message::from_vec(&answer).expect("an answer");
        let code = answer.metadata.response_code;
        assert!(matches!(code, ResponseCode::NoError | ResponseCode::NXDomain), "{name}@{}: {code}", self.domain);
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
        let served = self.zone.read().expect("the zone");
        let mut names: Vec<_> = served.into_iter().map(|Served { name, .. }| name).collect();
        names.sort();
        names
    }

    pub fn wait_uri(&self, name: &str, uri: &str) {
        wait(&format!("{name}@{} has its record", self.domain), || self.uri(name).as_deref() == Some(uri));
    }

    /// Waits until the zone has no record of the name. False if it has one after the time limit.
    pub fn loses(&self, name: &str) -> bool {
        reaches(|| self.uri(name).is_none())
    }

    /// The lines of the directory of a root.
    pub fn directory(&self, root: &[u8; 32]) -> String {
        match self.get(&format!("/v1/directory/{}", hex(root))) {
            (200, Value::String(lines)) => lines,
            other => panic!("no directory: {other:?}"),
        }
    }

    /// The state of the name and the reason, as the publisher gives them.
    pub fn state(&self, name: &str) -> (String, String) {
        let (_, status) = self.get(&format!("/v1/names/{name}/status"));
        let text = |field: &str| status[field].as_str().unwrap_or_default().to_owned();
        (text("state"), text("reason"))
    }
}

impl Drop for TestPublisher {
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

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
