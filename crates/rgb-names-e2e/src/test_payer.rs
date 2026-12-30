//! A program that pays names: it knows the key of the DNS root and the root ID, and has an own node.
use std::fs;

use bitcoin::Network;
use rgb_names_chain::{Limits, Source, SourceError};
use rgb_names_resolver::logs::id_text;
use rgb_names_resolver::{Domains, Entry, Full, FullAnswer, Resolver};
use rgb_names_testkit::NETWORK;
use rgbstd::ContractId;

use crate::stack::{PASSWORD, USER, core_at, now};
use crate::{DnsProxy, NameserverProgram, Stack, TestDns, program};

pub struct TestPayer {
    dns: DnsProxy,
    /// The key of the DNS root.
    anchor: String,
    pub resolver: Resolver,
    root: ContractId,
    /// The RPC interface of the own node.
    node: String,
}

impl TestPayer {
    pub fn new(stack: &Stack, dns: &TestDns, root: ContractId) -> Self {
        let proxy = DnsProxy::recursive(stack.port(), dns.server);
        let resolver = Resolver::new(proxy.address()).with_anchors(vec![dns.anchor.clone()]);
        TestPayer { dns: proxy, anchor: dns.anchor.to_string(), resolver, root, node: stack.core_url().into() }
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
        let folder = tempfile::tempdir().expect("a folder");
        let login = folder.path().join("login");
        fs::write(&login, format!("{USER}:{PASSWORD}")).expect("a file");
        let (name, server) = (format!("{name}@{}", zone.domain()), self.dns.address().to_string());
        let words = ["resolve", &name, "--network", "regtest", "--server", &server, "--anchor", &self.anchor];
        let (root, from, login) =
            (id_text(self.root), from.address().to_string(), login.to_str().expect("a path in UTF-8"));
        let full = ["--root-id", &root, "--nameserver", &from, "--core", &self.node, "--core-login", login];
        program::run(&[&words[..], &full].concat())
    }
}
