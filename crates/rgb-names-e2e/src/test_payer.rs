//! A program that pays names: it knows the key of the DNS root and the root ID, and has an own node.
use bitcoin::Network;
use rgb_names_chain::{Limits, Source, SourceError};
use rgb_names_resolver::{Domains, Entry, Full, FullAnswer, Resolver};
use rgb_names_testkit::NETWORK;
use rgbstd::ContractId;

use crate::stack::{core_at, now};
use crate::{DnsProxy, PublisherProgram, Stack, TestDns};

pub struct TestPayer {
    dns: DnsProxy,
    pub resolver: Resolver,
    root: ContractId,
    /// The RPC interface of the own node.
    node: String,
}

impl TestPayer {
    pub fn new(stack: &Stack, dns: &TestDns, root: ContractId) -> Self {
        let proxy = DnsProxy::recursive(stack.port(), dns.server);
        let resolver = Resolver::new(proxy.address()).with_anchors(vec![dns.anchor.clone()]);
        TestPayer { dns: proxy, resolver, root, node: stack.core_url().into() }
    }

    /// A resolver that asks the same server.
    pub fn new_resolver(&self) -> Resolver {
        Resolver::new(self.dns.address())
    }

    /// Checks a name of the zone of one publisher with the logs and the proof that another one, or the same, gives.
    pub fn full(&self, name: &str, zone: &PublisherProgram, from: &PublisherProgram) -> Result<FullAnswer, String> {
        let entry = Entry { root: Some(self.root.to_byte_array()), publishers: vec![from.address()] };
        let full = Full::new(self.resolver.clone(), Domains::One(entry));
        let open = || -> Result<Box<dyn Source>, SourceError> {
            Ok(Box::new(core_at(&self.node, Network::Regtest, Limits::default())))
        };
        let name = format!("{name}@{}", zone.domain());
        full.resolve(&name, false, NETWORK, Some(&open), now).map_err(|e| e.to_string())
    }
}
