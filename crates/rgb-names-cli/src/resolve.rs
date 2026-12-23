//! `rgb-names resolve`: the payment instruction of a name, checked in light mode.
use std::io::{Write, stdout};
use std::net::SocketAddr;
use std::time::SystemTime;

use bitcoin::hex::DisplayHex;
use clap::Args;
use rgb_names::root::{ChainNet, network_name};
use rgb_names_resolver::{Anchor, Resolver};

use crate::Outcome;
use crate::root::network;

#[derive(Args)]
pub struct Resolve {
    /// The readable name or the alias with its domain
    #[arg(value_name = "NAME@DOMAIN")]
    name: String,
    /// Address and port of a recursive DNS server that answers over TCP
    #[arg(long, value_name = "IP:PORT")]
    server: SocketAddr,
    /// Key of the DNS root as key tag, algorithm, digest type and digest; without it the keys of the public root count
    #[arg(long = "anchor", value_name = "DS")]
    anchors: Vec<Anchor>,
    /// Network that the invoice must belong to
    #[arg(long, value_name = "NAME", value_parser = network, default_value = "mainnet")]
    network: ChainNet,
    /// The user has compared a name that is nearly an alias
    #[arg(long)]
    confirmed: bool,
}

impl Resolve {
    pub fn run(self) -> Outcome {
        let mut resolver = Resolver::new(self.server);
        if !self.anchors.is_empty() {
            resolver = resolver.with_anchors(self.anchors);
        }
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
        let answer = resolver.resolve(&self.name, self.confirmed, self.network, now)?;
        let mut out = stdout().lock();
        writeln!(out, "name: {}@{}", answer.input.name.text(), answer.input.domain)?;
        writeln!(out, "URI: {}", answer.uri)?;
        // the text comes from the network and can hold characters that control a terminal
        writeln!(out, "invoice: {}", answer.invoice.text.escape_debug())?;
        writeln!(out, "network: {}", network_name(answer.invoice.network).unwrap_or("unknown"))?;
        let expiry = answer.invoice.expiry.map_or("none".into(), |expiry| expiry.to_string());
        writeln!(out, "invoice expiry: {expiry}")?;
        writeln!(out, "cache until: {}", answer.cache_until)?;
        writeln!(out, "DNSSEC proof: {}", answer.proof.as_hex())?;
        writeln!(out, "checked: only the DNS, not the root and the holder of the name")?;
        Ok(())
    }
}
