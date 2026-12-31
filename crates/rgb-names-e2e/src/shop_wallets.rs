//! What a [`TestShop`] does with wallets of the real program `rgb-names`, and its names in the DNS.
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use bitcoin::{Network, OutPoint, Transaction, Txid};
use rgb_lib::Assignment;
use rgb_names::spec::RULE_SET;
use rgb_names_registrar::offers::{Deal, Shelf};
use rgb_names_registrar::service::open_wallet;
use rgb_names_registrar::settings::{RegistrarForm, network_of};
use rgb_names_resolver::logs::id_text;
use rgb_names_testkit::NETWORK;
use rgb_names_verify::logs::Known;
use rgb_names_verify::readable::{Logs, Verified, holder, verify};
use rgb_names_verify::{Proof, Refusal};
use serde_json::{Value, json};

use crate::asset_wallet::endpoint;
use crate::servers::Servers;
use crate::stack::{PASSWORD, USER, now, wait};
use crate::test_dns::DOMAINS;
use crate::test_service::Buyer;
use crate::test_shop::{CONFIRMATIONS, DEPTH, paying_to};
use crate::{NameserverProgram, TestDns, TestPayer, TestShop};

/// The fee rate of the wallets. The node has no estimate.
const FEE_RATE: &str = "5";

/// The wallet sends an order to `buy` or `renew` a name. Gives what it printed.
pub fn trade(wallet: &Buyer, order: &str, name: &str, currency: &str) -> String {
    wallet.ok(&Buyer::order(order, name, currency, &["--fee-rate", FEE_RATE]))
}

/// The payment that the registrar has accepted.
pub fn accepted(output: &str) -> Txid {
    let (_, id) = output.split_once("accepted the payment ").unwrap_or_else(|| panic!("no yes: {output}"));
    id.lines().next().unwrap_or_default().parse().expect("an ID")
}

/// The file of the newest order for a name.
pub fn order_file(wallet: &Buyer, name: &str) -> Option<PathBuf> {
    let files = fs::read_dir(wallet.folder.join("orders")).into_iter().flatten().flatten().map(|file| file.path());
    let ending = format!("-{name}.json");
    files.filter(|path| path.to_string_lossy().ends_with(&ending)).max()
}

/// The last thing that the file of the order has.
pub fn stage(wallet: &Buyer, name: &str) -> &'static str {
    let Some(file) = order_file(wallet, name) else { return "nothing" };
    let order: Value = serde_json::from_slice(&fs::read(file).expect("a file")).expect("a whole file");
    let fields = ["end", "answer", "payment", "offer", "question"];
    fields.into_iter().find(|field| !order[*field].is_null()).unwrap_or("order")
}

impl TestShop {
    /// A new wallet of the program with this registrar and more settings. It takes the log from the registrar if they name
    /// no nameserver. The next block has its bitcoin.
    pub fn wallet(&self, name: &str, more: &[&str]) -> Buyer {
        let servers = Servers::of(&self.stack);
        let login = self.path("login");
        fs::write(&login, format!("{USER}:{PASSWORD}")).expect("a file");
        let (root, login) = (id_text(self.root), login.to_str().expect("a path in UTF-8"));
        let words = ["create", "--network", "regtest", "--root-id", &root, "--electrum", &servers.electrum];
        let node = ["--core", self.stack.core_url(), "--core-login", login, "--registrar", &self.doors.service];
        let others = ["--rgb-proxy", &endpoint(&servers)];
        let wallet = Buyer { folder: self.path(name), electrum: servers.electrum.clone() };
        wallet.ok(&[&words[..], &node, &others, more].concat());
        wallet.fund(&self.stack);
        wallet
    }

    /// The payment that the registrar accepted for an order to `buy` or `renew` a name. It waits for a block.
    pub fn pay(&self, wallet: &Buyer, order: &str, name: &str, currency: &str) -> Transaction {
        let id = accepted(&trade(wallet, order, name, currency));
        // the registrar sends the append of a renewal behind its answer
        wait("the payment waits for a block", || self.stack.mempool().contains(&id));
        self.stack.transaction(&id)
    }

    /// A whole purchase for bitcoin or units, or a whole renewal. The append has the confirmation depth.
    pub fn sell(&self, wallet: &Buyer, order: &str, name: &str, currency: &str) {
        self.pay(wallet, order, name, currency);
        self.mine(CONFIRMATIONS + DEPTH);
        let output = wallet.advance();
        let end = self.end_of(name).expect("the log has the name");
        assert!(output.contains(&format!("the name works until height {end}")), "{output}");
    }

    /// The offers for a name on the disk of the registrar.
    pub fn deals(&self, name: &str) -> Vec<Arc<Deal>> {
        let shelf = Shelf::open(&self.home(), None, Network::Regtest).expect("the offers");
        shelf.all().into_iter().filter(|deal| deal.offer().label == name).collect()
    }

    /// The payments for the offers of a name behind this height and in the mempool.
    pub fn payments(&self, start: u64, name: &str) -> Vec<Txid> {
        self.deals(name).iter().flat_map(|deal| paying_to(&self.stack, start, &deal.script)).collect()
    }

    /// The wallet gets units of the asset that pays through the RGB proxy.
    pub fn give(&mut self, wallet: &Buyer, units: u64) {
        let invoice = wallet.ok(&["receive", "--fee-rate", FEE_RATE]);
        self.mine(1);
        self.issuer.send(&self.asset, Assignment::Fungible(units), &invoice);
        wallet.advance();
        self.issuer.refresh();
        self.mine(CONFIRMATIONS);
        wallet.advance();
        self.issuer.refresh();
        assert_eq!(wallet.units(&self.asset).0, units);
    }

    /// The settled units in the wallet of the registrar, which does not run meanwhile.
    pub fn registrar_units(&mut self) -> u64 {
        let mut units = 0;
        self.restart(|shop| {
            let form = RegistrarForm::load(&shop.home()).expect("the settings");
            let (chain, _) = network_of(&form.log.network).expect("a network");
            let sales = form.sales.expect("the part for the sale");
            let mut rgb = open_wallet(&shop.home(), &sales, chain).expect("the wallet of the registrar");
            rgb.follow().expect("the wallet follows");
            units = rgb.units(&shop.asset).expect("a balance").0;
        });
        self.settle();
        units
    }

    /// What a payer with an own node gets for the proof of a name.
    pub fn verify(&self, proof: &Proof) -> Result<Verified, Refusal> {
        self.with_logs(|logs| verify(&self.stack.core(), logs, proof, now()))
    }

    /// The output with the token of a name, as somebody with an own node finds it.
    pub fn holder(&self, proof: &Proof) -> Result<OutPoint, Refusal> {
        self.with_logs(|logs| Ok(holder(&self.stack.core(), logs, proof, now())?.output.outpoint))
    }

    fn with_logs<T>(&self, check: impl FnOnce(&Logs) -> T) -> T {
        let (files, known) = (self.published(1), Known::default());
        check(&Logs { network: NETWORK, root: files.root(), rule_set: &RULE_SET, copy: files.copy(), known: &known })
    }

    /// One more nameserver of the registrar, which has a zone in the DNS, and a payer that asks for its names.
    pub fn zone(&mut self) -> (NameserverProgram, TestPayer) {
        let (dns, [(domain, _), _]) = (TestDns::from_env(), DOMAINS);
        let mut zone = NameserverProgram::new(&self.stack, &self.stack, self.root, Some((&dns, domain)), &json!({}));
        zone.start();
        let address = zone.address().to_string();
        self.restart(|shop| {
            shop.change(|settings| settings["log"]["nameservers"].as_array_mut().expect("a list").push(address.into()));
        });
        self.settle();
        (zone, TestPayer::new(&self.stack, &dns, self.root))
    }

    /// The registrar does everything alone from now on: its program is the only nameserver, and it writes into the zone of
    /// this domain. The payer asks for the names there.
    pub fn alone(&mut self) -> (&'static str, TestPayer) {
        let (dns, [(domain, key), _]) = (TestDns::from_env(), DOMAINS);
        self.serve_alone(domain, dns.server, key);
        (domain, TestPayer::new(&self.stack, &dns, self.root))
    }
}
