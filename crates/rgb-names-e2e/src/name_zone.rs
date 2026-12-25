//! The names of a [`World`] in the DNS: the real program `rgb-names publisher` with its zone in Knot DNS, wallets that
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
use crate::{DnsProxy, program};

const TIME_LIMIT: Duration = Duration::from_secs(60);

pub struct NameZone {
    pub domain: &'static str,
    /// The interface of the publisher.
    pub publisher: Address,
    client: Client,
    dns: TestDns,
    recursive: DnsProxy,
    child: Child,
}

impl Drop for NameZone {
    fn drop(&mut self) {
        self.child.kill().and_then(|()| self.child.wait()).expect("the end of the publisher");
    }
}

impl NameZone {
    /// Starts the publisher of the first domain with the log of the operator and with the free names.
    pub fn new(world: &World) -> Self {
        let (dns, [(domain, key), _]) = (TestDns::from_env(), DOMAINS);
        let listen = format!("127.0.0.1:{}", world.stack.port());
        let config = json!({
            "network": "regtest", "domain": domain, "url": format!("http://{listen}"), "listen": listen,
            "database": "store", "logRoot": { "id": id_text(world.operator.root()), "file": "log.rgb" },
            "source": { "core": { "url": world.stack.core_url(), "loginFile": "login" } },
            "dns": { "server": dns.server, "keyFile": "zone-key" },
            "pollSeconds": 1, "limits": { "writesPerMinute": 1_000, "readsPerMinute": 10_000, "textSeconds": 0 },
        });
        let folder = world.folder.path().join("publisher");
        fs::create_dir(&folder).expect("a folder");
        for (name, content) in [
            ("publisher.json", config.to_string().into_bytes()),
            ("log.rgb", log(world)),
            ("zone-key", key.into()),
            ("login", format!("{USER}:{PASSWORD}").into()),
        ] {
            fs::write(folder.join(name), content).expect("a file");
        }
        let file = folder.join("publisher.json");
        let checked = program::run(&["publisher", "check", "--config", file.to_str().expect("a path in UTF-8")]);
        assert_eq!(checked.as_deref(), Ok("the configuration is good"));
        let mut command = Command::new(program::path());
        command.args(["publisher", "run", "--config"]).arg(file).stdout(Stdio::piped());
        let mut child = command.spawn().expect("the publisher starts");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("a pipe")).read_line(&mut line).expect("a line");
        assert_eq!(line.trim_end(), format!("listening on {listen}"));
        NameZone {
            domain,
            publisher: format!("http://{listen}").parse().expect("an address"),
            client: Client::new(TIME_LIMIT),
            recursive: DnsProxy::recursive(world.stack.port(), dns.server),
            dns,
            child,
        }
    }

    /// Gives the publisher the log, and waits until it has read the newest block.
    pub fn follow(&self, world: &World) {
        let (root, tip) = (world.operator.root(), world.stack.best_hash().to_string());
        self.client.add_log_part(&self.publisher, root, &log(world)).expect("the publisher takes the log");
        wait("the publisher reaches the node", || {
            self.client.root(&self.publisher).is_ok_and(|root| root.tip.hash == tip)
        });
    }

    /// A new wallet of the program with bitcoin, which sends its records to the publisher.
    pub fn wallet(&self, world: &World, name: &str) -> Buyer {
        let buyer = Buyer { folder: world.folder.path().join(name), electrum: world.stack.electrs().to_owned() };
        let publisher = ["--publisher".to_owned(), self.publisher.to_string()];
        buyer.ok(&[vec!["create".to_owned()], world.settings(), publisher.to_vec()].concat());
        world.fund(&buyer);
        buyer
    }

    pub fn send(&self, proof: &Proof) -> Result<(), HttpError> {
        self.client.add_proof(&self.publisher, &proof.to_json().expect("a short proof"))
    }

    /// The proof that the publisher gives to everybody.
    pub fn proof(&self, name: &str) -> Proof {
        let json = self.client.get(&self.publisher, &format!("/v1/names/{name}"), 1 << 20).expect("a proof");
        Proof::from_json(&json).expect("a proof")
    }

    /// Waits until the zone has this URI for the name.
    pub fn wait_uri(&self, name: &str, uri: &str) {
        wait("the zone has the record", || {
            let status = self.client.get(&self.publisher, &format!("/v1/names/{name}/status"), 1 << 20);
            let status = status.ok().and_then(|json| serde_json::from_slice::<Value>(&json).ok()).unwrap_or_default();
            status["zone"]["uri"] == *uri && status["sent"] == true
        });
    }

    /// The wallet publishes a record for any asset. Gives what it printed and the record, which the zone has then.
    pub fn record(&self, world: &World, wallet: &Buyer, name: &str) -> (String, Signed) {
        let printed = wallet.ok(&["record", "publish", name]);
        let record = record_of(&proof_of(world, wallet, name));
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
}

/// The first log of the operator with its block proofs.
fn log(world: &World) -> Vec<u8> {
    let files = &world.operator.files;
    file::save(files.file(files.root()).expect("a log")).expect("a short log")
}

/// The proof that a wallet writes for a name, with its signed texts.
pub fn proof_of(world: &World, wallet: &Buyer, name: &str) -> Proof {
    let file = world.path("proof.json");
    wallet.ok(&["name", "proof", name, "--out", &file]);
    Proof::from_json(&fs::read(file).expect("a proof")).expect("a proof")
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
