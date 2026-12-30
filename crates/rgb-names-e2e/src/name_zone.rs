//! The names of a [`World`] in the DNS: the real program `rgb-names nameserver` with its zone in Knot DNS, wallets that
//! send their records to it, and payers that ask a recursive server.
use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rgb_names::audit_log::file;
use rgb_names::select::parse_all;
use rgb_names::text::{Body, Signed};
use rgb_names_resolver::http::{Address, Client, HttpError};
use rgb_names_resolver::logs::id_text;
use rgb_names_verify::Proof;
use serde_json::{Value, json};

use crate::stack::{PASSWORD, USER, wait};
use crate::test_dns::{DOMAINS, TestDns};
use crate::test_service::{Buyer, World};
use crate::{DnsProxy, DnsReply, program};

const TIME_LIMIT: Duration = Duration::from_secs(60);

pub struct NameZone {
    pub domain: &'static str,
    /// The interface of the nameserver.
    pub nameserver: Address,
    client: Client,
    dns: TestDns,
    recursive: DnsProxy,
    child: Child,
}

impl Drop for NameZone {
    fn drop(&mut self) {
        self.child.kill().and_then(|()| self.child.wait()).expect("the end of the nameserver");
    }
}

impl NameZone {
    /// Starts the nameserver of the first domain with the log of the registrar and with the free names.
    pub fn new(world: &World) -> Self {
        let (dns, [(domain, key), _]) = (TestDns::from_env(), DOMAINS);
        let listen = format!("127.0.0.1:{}", world.stack.port());
        let config = json!({
            "network": "regtest", "domain": domain, "url": format!("http://{listen}"), "listen": listen,
            "database": "store", "logRoot": { "id": id_text(world.registrar.root()), "file": "log.rgb" },
            "source": { "core": { "url": world.stack.core_url(), "loginFile": "login" } },
            "dns": { "server": dns.server, "keyFile": "zone-key" },
            "pollSeconds": 1, "limits": { "writesPerMinute": 1_000, "readsPerMinute": 10_000, "textSeconds": 0 },
        });
        let folder = world.folder.path().join("nameserver");
        fs::create_dir(&folder).expect("a folder");
        for (name, content) in [
            ("nameserver.json", config.to_string().into_bytes()),
            ("log.rgb", log(world)),
            ("zone-key", key.into()),
            ("login", format!("{USER}:{PASSWORD}").into()),
        ] {
            fs::write(folder.join(name), content).expect("a file");
        }
        let file = folder.join("nameserver.json");
        let checked = program::run(&["nameserver", "check", "--config", file.to_str().expect("a path in UTF-8")]);
        assert_eq!(checked.as_deref(), Ok("the configuration is good"));
        let mut command = Command::new(program::path());
        command.args(["nameserver", "run", "--config"]).arg(file).stdout(Stdio::piped());
        let mut child = command.spawn().expect("the nameserver starts");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("a pipe")).read_line(&mut line).expect("a line");
        assert_eq!(line.trim_end(), format!("listening on {listen}"));
        NameZone {
            domain,
            nameserver: format!("http://{listen}").parse().expect("an address"),
            client: Client::new(TIME_LIMIT),
            recursive: DnsProxy::recursive(world.stack.port(), dns.server),
            dns,
            child,
        }
    }

    /// Gives the nameserver the log, and waits until it has read the newest block.
    pub fn follow(&self, world: &World) {
        let (root, tip) = (world.registrar.root(), world.stack.best_hash().to_string());
        self.client.add_log_part(&self.nameserver, root, &log(world)).expect("the nameserver takes the log");
        wait("the nameserver reaches the node", || {
            self.client.root(&self.nameserver).is_ok_and(|root| root.tip.hash == tip)
        });
    }

    /// A new wallet of the program with bitcoin. It sends its records to the nameserver and knows the domain.
    pub fn wallet(&self, world: &World, name: &str) -> Buyer {
        let buyer = Buyer { folder: world.folder.path().join(name), electrum: world.stack.electrs().to_owned() };
        let nameserver = ["--nameserver", &self.nameserver.to_string(), "--domain", self.domain].map(str::to_owned);
        buyer.ok(&[vec!["create".to_owned()], world.settings(), nameserver.to_vec()].concat());
        buyer.fund(&world.stack);
        buyer
    }

    pub fn send(&self, proof: &Proof) -> Result<(), HttpError> {
        self.client.add_proof(&self.nameserver, &proof.name, &proof.to_json().expect("a short proof"))
    }

    /// The proof that the nameserver gives to everybody.
    pub fn proof(&self, name: &str) -> Proof {
        let json = self.client.get(&self.nameserver, &format!("/v1/names/{name}"), 1 << 20).expect("a proof");
        Proof::from_json(&json).expect("a proof")
    }

    /// Waits until the zone has this URI for the name.
    pub fn wait_uri(&self, name: &str, uri: &str) {
        wait("the zone has the record", || {
            let status = self.client.get(&self.nameserver, &format!("/v1/names/{name}/status"), 1 << 20);
            let status = status.ok().and_then(|json| serde_json::from_slice::<Value>(&json).ok()).unwrap_or_default();
            status["zone"]["uri"] == *uri && status["sent"] == true
        });
    }

    /// The wallet publishes a record for any asset. Gives what it printed and the record, which the zone has then.
    pub fn record(&self, wallet: &Buyer, name: &str) -> (String, Signed) {
        let printed = wallet.ok(&["record", "publish", name]);
        let record = record_of(&wallet.proof(name));
        self.wait_uri(name, uri(&record));
        (printed, record)
    }

    pub fn name(&self, name: &str) -> String {
        format!("{name}@{}", self.domain)
    }

    /// Runs `resolve` or `pay` for a name with the recursive server.
    pub fn ask(&self, command: &str, name: &str, more: &[&str]) -> Result<String, String> {
        let (server, anchor) = (self.recursive.address().to_string(), self.dns.anchor.to_string());
        let first = [command, &self.name(name), "--server", &server, "--anchor", &anchor];
        program::run(&[&first, more].concat())
    }

    /// The same for a payer who names no DNS server.
    pub fn ask_no_dns(&self, command: &str, name: &str, more: &[&str]) -> Result<String, String> {
        program::run(&[&[command, &self.name(name)], more].concat())
    }

    /// The recursive server ends each connection without an answer from now on, and its count starts again.
    pub fn break_dns(&self) {
        self.recursive.change(|_, _| DnsReply::Cut(vec![]));
    }

    /// The questions to the recursive server since then.
    pub fn questions(&self) -> usize {
        self.recursive.count().1
    }
}

/// The first log of the registrar with its block proofs.
fn log(world: &World) -> Vec<u8> {
    let files = &world.registrar.files;
    file::save(files.file(files.root()).expect("a log")).expect("a short log")
}

/// The only record of a proof.
pub fn record_of(proof: &Proof) -> Signed {
    let mut texts = parse_all(&proof.texts);
    texts.retain(|text| text.statement().is_record());
    assert_eq!(texts.len(), 1, "{:?}", proof.texts);
    texts.remove(0)
}

/// The URI of a record.
pub fn uri(record: &Signed) -> &str {
    let Body::Record { uri } = &record.statement().body else { panic!("no record") };
    uri
}
