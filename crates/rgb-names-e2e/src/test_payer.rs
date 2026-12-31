//! A program that pays names: it knows the key of the DNS root and the root ID, and has an own node.
use std::fs;

use bitcoin::Network;
use rgb_names_chain::{Limits, Source, SourceError};
use rgb_names_resolver::logs::id_text;
use rgb_names_resolver::{Domains, Entry, Full, FullAnswer, Resolver};
use rgb_names_testkit::NETWORK;
use rgbstd::ContractId;
use tempfile::TempDir;

use crate::stack::{PASSWORD, USER, core_at, now};
use crate::{DnsProxy, NameserverProgram, Stack, TestDns, program};

const LOGIN: &str = "login";

pub struct TestPayer {
    dns: DnsProxy,
    /// The key of the DNS root.
    anchor: String,
    pub resolver: Resolver,
    root: ContractId,
    /// The RPC interface of the own node.
    node: String,
    /// Has the login file for the node.
    folder: TempDir,
}

impl TestPayer {
    pub fn new(stack: &Stack, dns: &TestDns, root: ContractId) -> Self {
        let proxy = DnsProxy::recursive(stack.port(), dns.server);
        let resolver = Resolver::new(proxy.address()).with_anchors(vec![dns.anchor.clone()]);
        let folder = tempfile::tempdir().expect("a folder");
        fs::write(folder.path().join(LOGIN), format!("{USER}:{PASSWORD}")).expect("a file");
        TestPayer { dns: proxy, anchor: dns.anchor.to_string(), resolver, root, node: stack.core_url().into(), folder }
    }

    /// A resolver that asks the same server.
    pub fn new_resolver(&self) -> Resolver {
        Resolver::new(self.dns.address())
    }

    /// Checks a name of the zone of one nameserver with the logs and the proof that another one, or the same, gives.
    pub fn full(&self, name: &str, zone: &NameserverProgram, from: &NameserverProgram) -> Result<FullAnswer, String> {
        let entry = Entry { root: Some(self.root.to_byte_array()), nameservers: vec![from.address()] };
        let full = Full::new(Domains::One(entry)).with_dns(self.resolver.clone());
        let open = || -> Result<Box<dyn Source>, SourceError> {
            Ok(Box::new(core_at(&self.node, Network::Regtest, Limits::default())))
        };
        let name = format!("{name}@{}", zone.domain());
        full.resolve(&name, false, NETWORK, Some(&open), now).map_err(|e| e.to_string())
    }

    /// The same with the program `rgb-names`.
    pub fn program(&self, name: &str, zone: &NameserverProgram, from: &NameserverProgram) -> Result<String, String> {
        let from = from.address().to_string();
        self.full_with(&["resolve", "--network", "regtest", "--nameserver", &from], name, zone.domain())
    }

    /// Runs a command of the program for a name of this domain in the full mode. Without a nameserver among the words the
    /// DNS has to name one.
    pub fn full_with(&self, words: &[&str], name: &str, domain: &str) -> Result<String, String> {
        self.with_root(words, |words| self.light_with(words, name, domain))
    }

    /// The same without the DNS.
    pub fn full_alone(&self, words: &[&str], name: &str, domain: &str) -> Result<String, String> {
        let name = format!("{name}@{domain}");
        self.with_root(words, |words| program::run(&[words, &[&name]].concat()))
    }

    /// Runs a command with the DNS alone.
    pub fn light_with(&self, words: &[&str], name: &str, domain: &str) -> Result<String, String> {
        let (name, server) = (format!("{name}@{domain}"), self.dns.address().to_string());
        program::run(&[words, &[&name, "--server", &server, "--anchor", &self.anchor]].concat())
    }

    /// Adds what the full mode needs.
    fn with_root<T>(&self, words: &[&str], run: impl FnOnce(&[&str]) -> T) -> T {
        let (root, login) = (id_text(self.root), self.folder.path().join(LOGIN));
        let login = login.to_str().expect("a path in UTF-8");
        run(&[words, &["--root-id", &root, "--core", &self.node, "--core-login", login]].concat())
    }
}
