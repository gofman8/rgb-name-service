//! Knot DNS with the zones of `tests/knot`, and the keys of the test that change two of them.
use std::env;
use std::net::{Ipv4Addr, SocketAddr};

use rgb_names::uri;
use rgb_names_nameserver::dns::{Key, Zone};
use rgb_names_resolver::Anchor;

/// The zones of two nameservers, each with the TSIG key of `tests/knot/test-keys.conf`.
pub const DOMAINS: [(&str, &str); 2] = [
    ("names.example", "hmac-sha256:names:bmFtZXMuZXhhbXBsZSB0ZXN0IGtleSwgMzIgYnl0ZXM="),
    ("other.example", "hmac-sha256:other:b3RoZXIuZXhhbXBsZSB0ZXN0IGtleSwgMzIgYnl0ZXM="),
];

pub struct TestDns {
    /// The primary server of all zones.
    pub server: SocketAddr,
    /// The key of the root of the test.
    pub anchor: Anchor,
}

impl TestDns {
    /// Takes the variables that `scripts/stack.sh env` prints.
    pub fn from_env() -> Self {
        let value =
            |name: &str| env::var(name).unwrap_or_else(|_| panic!("{name} is not set: use scripts/e2e.sh with dns"));
        let port: u16 = value("RNS_KNOT_PORT").parse().expect("a port");
        let anchor = value("RNS_DNS_ANCHOR").parse().expect("the key of the root");
        TestDns { server: (Ipv4Addr::LOCALHOST, port).into(), anchor }
    }

    /// The zone of a nameserver with its key.
    pub fn zone(&self, domain: &str) -> Zone {
        Zone::new(self.server, domain, &key(domain)).expect("a domain")
    }
}

pub fn key(domain: &str) -> Key {
    tsig(domain).parse().expect("a key")
}

/// The text of the TSIG key of a zone.
pub fn tsig(domain: &str) -> &'static str {
    DOMAINS.iter().find(|(name, _)| *name == domain).expect("the domain of a nameserver").1
}

/// An invoice for regtest that leaves asset and amount open, with the name of a proxy server of this length.
pub fn invoice(expiry: u64, proxy: usize) -> String {
    let key = "3776db34bebb2f17b4fee15c140b1c926eadb5efe2f9fea501d9f80fca281292";
    format!(
        "rgb:~/~/~/bcrt:wvout:BfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg\
         ?expiry={expiry}&pk={key}&endpoints=rpcs://{}.example/json-rpc",
        "p".repeat(proxy)
    )
}

/// The URI of such an invoice.
pub fn invoice_uri(expiry: u64, proxy: usize) -> String {
    uri::from_invoice(&invoice(expiry, proxy)).expect("a URI")
}
