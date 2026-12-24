//! A user with the program `rgb-names`, who has an own local file about the domains and an own source.
use std::fs;
use std::net::SocketAddr;

use rgb_names::root::PaidRoot;
use rgb_names_resolver::Anchor;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::Home;
use crate::program;
use crate::stack::{PASSWORD, USER};
use crate::test_publisher::hex;

pub struct TestUser {
    folder: TempDir,
    server: SocketAddr,
    anchor: Anchor,
}

impl TestUser {
    /// The server answers the DNS questions, and the anchor is the key of its root.
    pub fn new(server: SocketAddr, anchor: &Anchor) -> Self {
        let user = TestUser { folder: TempDir::new().expect("a folder"), server, anchor: anchor.clone() };
        user.write("login", format!("{USER}:{PASSWORD}").as_bytes());
        user
    }

    fn path(&self, name: &str) -> String {
        self.folder.path().join(name).to_str().expect("a path in UTF-8").to_owned()
    }

    fn write(&self, name: &str, content: &[u8]) {
        fs::write(self.path(name), content).expect("a file");
    }

    /// The entry of a paid root in the local file, with the file of the root beside it.
    pub fn root(&self, root: &PaidRoot, file: &[u8]) -> Value {
        let id = hex(&root.contract_id());
        let name = format!("{id}.rgb");
        self.write(&name, file);
        json!({ "id": id, "file": name })
    }

    /// Writes the local file about the domains.
    pub fn domains(&self, domains: Value) {
        self.write("domains.json", json!({ "domains": domains }).to_string().as_bytes());
    }

    /// The options for an own node.
    pub fn core(&self, server: &str) -> Vec<String> {
        vec!["--core".into(), format!("http://{server}"), "--core-login".into(), self.path("login")]
    }

    /// What the program prints in the light mode, or its error.
    pub fn light(&self, name: &str) -> Result<String, String> {
        self.resolve(name, &[])
    }

    /// What the program prints in the full mode with these options of the source, or its error.
    pub fn full(&self, name: &str, source: &[String]) -> Result<String, String> {
        self.resolve(name, &self.full_mode(source))
    }

    /// The options of the full mode with these options of the source.
    pub fn full_mode(&self, source: &[String]) -> Vec<String> {
        [&["--full".to_owned(), self.path("domains.json")], source].concat()
    }

    /// What the program prints when it pays units of an asset to the name from the wallet, or its error.
    pub fn pay(&self, name: &str, from: &Home, payment: (&str, u64), more: &[String]) -> Result<String, String> {
        let result = run(&[self.payment(name, from, payment), more.to_vec()].concat());
        let (Ok(printed) | Err(printed)) = &result;
        println!("  pay {name} printed: {}", printed.replace('\n', "\n    "));
        result
    }

    /// The arguments of the program for the same payment.
    pub fn payment(&self, name: &str, from: &Home, (asset, units): (&str, u64)) -> Vec<String> {
        let (folder, units) = (from.folder(), units.to_string());
        let folder = folder.to_str().expect("a path in UTF-8");
        let payment = ["pay", name, "--wallet", folder, "--asset", asset, "--amount", &units, "--fee-rate", "2"];
        [&payment.map(str::to_owned)[..], &self.dns()].concat()
    }

    fn resolve(&self, name: &str, more: &[String]) -> Result<String, String> {
        let command = ["resolve", name, "--network", "regtest"].map(str::to_owned);
        run(&[&command[..], &self.dns(), more].concat())
    }

    fn dns(&self) -> [String; 4] {
        ["--server".into(), self.server.to_string(), "--anchor".into(), self.anchor.to_string()]
    }
}

fn run(arguments: &[String]) -> Result<String, String> {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    program::run(&arguments).map_err(|e| e.trim_start_matches("error: ").to_owned())
}

/// The options for an Electrum server that the user trusts.
pub fn electrum(server: &str) -> Vec<String> {
    vec!["--electrum".into(), server.into(), "--trust-electrum".into()]
}
