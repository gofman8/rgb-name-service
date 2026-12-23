//! A payer with the program `rgb-names` who knows a name, and in the full mode also holds the file of the root. The
//! program checks the name and pays the invoice of its record.
use bitcoin::Txid;
use rgb_lib::Assignment::Fungible;
use rgb_names::numbers::Numbers;
use rgb_names::uri;
use rgb_names_check::equal;
use rgb_names_e2e::program::field;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_dns::{DOMAINS, invoice, invoice_uri};
use rgb_names_e2e::test_publisher::core_source;
use rgb_names_e2e::trade::{last_uri, record};
use rgb_names_e2e::{AssetWallet, DnsProxy, Home, IssuedRoot, Servers, Stack, TestDns, TestPublisher, TestUser};
use rgb_names_publisher::dns::MAX_TTL;
use rgb_names_resolver::{ProofError, ResolveError};
use rgb_names_wallet::WalletError;
use serde_json::json;

const FUNDS: u64 = 40_000;
const DAY: u64 = 24 * 60 * 60;
/// The readable name of the shop.
const LABEL: &str = "shop";
/// The units of the asset in one transfer to a payer.
const TAKEN: u64 = 100;
/// What an invoice asks for that has an amount.
const ASKED: u64 = 5;
/// An alias of the test vectors.
const ALIAS: &str = "k1k9jf2xmkdvrs9fm6v77ha4t0qzf8k0zsjdmwpck45fqf4q6rx2msrk7teu";

/// The error of the program, whether a connection to the DNS server came, and the name of the first query.
type Tried = (String, bool, Option<String>);

struct Scenario {
    stack: Stack,
    dns: TestDns,
    /// The recursive server of the payer.
    recursive: DnsProxy,
    root: IssuedRoot,
    servers: Servers,
    other: AssetWallet,
    asset: String,
    publisher: TestPublisher,
    user: TestUser,
    /// The receiver, who publishes the records of its names.
    shop: Home,
    payer: Home,
}

fn main() {
    let (stack, dns) = (Stack::from_env(), TestDns::from_env());
    let (root, servers) = (
        IssuedRoot::new(Numbers { start_height: 100, term_unit: 400, max_ahead: 900, ..Numbers::regtest() }),
        Servers::of(&stack),
    );
    let mut other = AssetWallet::new(&stack, &servers);
    let asset = other.issue(&[TAKEN; 10]);
    let [(domain, _), _] = DOMAINS;
    let core = servers.core.clone().expect("a node");
    let source = core_source(&core);
    let mut publisher = TestPublisher::new((&stack, &dns), domain, &root.test, &root.contract, source, json!({}));
    publisher.start();
    let shop = Home::created(&root, &servers, &[publisher.url("")]);
    let payer = Home::created::<&str>(&root, &servers, &[]);
    for home in [&shop, &payer] {
        home.fund(&stack, 3, FUNDS);
    }
    for _ in 0..2 {
        payer.receive(&stack, &mut other, &asset, Fungible(TAKEN));
    }
    let recursive = DnsProxy::recursive(stack.port(), dns.server);
    let user = TestUser::new(recursive.address(), &dns.anchor);
    let entry = json!({ "paidRoot": user.root(&root.root, &root.contract), "publisher": publisher.url("") });
    user.domains(json!({ domain: entry }));
    let mut s = Scenario { stack, dns, recursive, root, servers, other, asset, publisher, user, shop, payer };

    s.shop.register(&s.stack, LABEL);
    let node = s.user.full_mode(&s.user.core(&core));
    let alias = s.shop.open().alias(0).expect("a name");
    for name in [LABEL, &alias] {
        let printed = s.shop.call("record publish", &[name]).expect("a record");
        assert!(printed.contains(&format!("{name}: published the record 1, ")), "{printed}");
        s.publisher.wait_uri(name, &last_uri(&record(&s.shop, name)));
    }
    // each output of the payer holds units, and a payment needs a free one for the rest
    let full = s.user.pay(&s.name(LABEL), &s.payer, (&s.asset, 3), &[]).expect_err("no free output");
    assert_eq!(full, WalletError::NoFreeOutput.to_string());
    // the program has created one, which the next block confirms
    s.stack.mine(1);
    s.stack.wait_electrs();
    let shown = s.publisher.get(&format!("/v1/names/{LABEL}/status")).1["record"].clone();
    let first = s.paid("paid-after-dns-check", LABEL, 3, &[]);
    let second = s.paid("second-payment-on-same-record", LABEL, 4, &[]);
    assert_eq!(field(&first, "URI"), field(&second, "URI"));
    assert_eq!(s.publisher.get(&format!("/v1/names/{LABEL}/status")).1["record"], shown);
    let checked = s.paid("paid-after-full-check", LABEL, 5, &node);
    let what = "the DNS, and the proof of the name against the local root file";
    assert_eq!(field(&checked, "checked"), Some(what));
    let checked = s.paid("paid-free-name", &alias, 6, &s.user.full_mode(&[]));
    assert_eq!(field(&checked, "checked"), Some("the DNS, and the record against the key in the alias"));

    near_aliases(&s);
    dishonest_zone(&s, &node);
    refused_payments(&mut s);
    s.publisher.stop();
}

impl Scenario {
    fn name(&self, name: &str) -> String {
        format!("{name}@{}", self.publisher.domain)
    }

    /// The settled units of the asset, as the program prints them for the wallet.
    fn balance(&self, home: &Home) -> u64 {
        let assets = home.call("assets", &[]).expect("the assets");
        let line = assets.lines().find(|line| line.starts_with(&self.asset));
        let settled = line.and_then(|line| line.split(", settled ").nth(1)?.split(',').next());
        settled.map_or(0, |settled| settled.parse().expect("a number"))
    }

    /// Both wallets do what their program does by itself with `run`: the shop accepts the transfer, the payer sends the
    /// transaction, and both see the next block.
    fn complete(&self, txid: &Txid) {
        self.shop.call("advance", &[]).expect("the shop accepts the transfer");
        self.payer.call("advance", &[]).expect("the payer sends the transaction");
        assert!(self.stack.mempool().contains(txid), "{txid} is not in the mempool");
        self.stack.mine(1);
        self.stack.wait_electrs();
        for home in [&self.shop, &self.payer] {
            home.call("advance", &[]).expect("the wallet sees the block");
        }
    }

    /// Pays the name and reports what arrived. Gives what the program printed.
    fn paid(&self, case: &str, name: &str, units: u64, mode: &[String]) -> String {
        println!("{case}");
        let (name, before) = (self.name(name), self.balance(&self.shop));
        let printed = self.user.pay(&name, &self.payer, (&self.asset, units), mode).expect("a payment");
        assert!(printed.contains("on its way") && printed.contains("`rgb-names wallet advance`"), "{printed}");
        let txid: Txid = field(&printed, "transaction").expect("a transaction").parse().expect("an ID");
        // nothing is in the network before the receiver has accepted the transfer
        assert!(!self.stack.mempool().contains(&txid));
        self.complete(&txid);
        let value = |what: &str| field(&printed, what).unwrap_or_default().to_owned();
        let after = self.balance(&self.shop);
        let fact = format!(
            "{} units of {} to {name} with {txid}, the balance of the receiver goes from {before} to {after}",
            value("amount"),
            value("asset")
        );
        let found = (value("amount"), value("asset"), self.stack.confirmations(&txid), after);
        equal("RUN-05", case, found, (units.to_string(), self.asset.clone(), 1, before + units), fact);
        printed
    }

    /// What the wallet has: its open work, its assets and its bitcoin.
    fn content(&self, home: &Home) -> [String; 3] {
        ["advance", "assets", "balance"].map(|command| home.call(command, &[]).expect("the content of the wallet"))
    }

    /// Expects that the program pays nothing and gives this reason.
    fn unpaid(&self, name: &str, from: &Home, (asset, units): (&str, u64), mode: &[String], reason: &str) {
        let (before, mempool) = (self.content(from), self.stack.mempool());
        let refusal = self.user.pay(name, from, (asset, units), mode).expect_err("a refusal");
        assert!(refusal.contains(reason), "{refusal}\nexpected: {reason}");
        assert_eq!((self.content(from), self.stack.mempool()), (before, mempool));
    }
}

/// The program sends no DNS query for a name that is nearly an alias before the user confirms it, and pays it then.
fn near_aliases(s: &Scenario) {
    println!("names that are nearly an alias");
    let letters = |count: usize| "a".repeat(count);
    let parts = [57, 59].map(|count| ALIAS[..count].to_owned());
    let longer = ["q", "qqq"].map(|more| format!("{ALIAS}{more}"));
    let names = [&parts[..], &longer, &[57, 59, 60, 61, 63].map(letters)].concat();
    let (none, ask) = (ResolveError::NoRecord.to_string(), ResolveError::AskFirst.to_string());
    let pay = |name: &str, more: &[String]| {
        s.recursive.honest();
        let name = s.name(name);
        let result = s.user.pay(&name, &s.payer, (&s.asset, 1), more).expect_err("a name without a record");
        let queries = s.recursive.queries();
        (result, s.recursive.count().0 > 0, queries.first().map(|query| query.name().to_ascii()))
    };
    let confirmed = ["--confirmed".to_owned()];
    let found: Vec<_> = names.iter().map(|name| (name.len(), pay(name, &[]), pay(name, &confirmed))).collect();
    let asked = |name: &str| Some(format!("{name}.user._bitcoin-payment.{}.", s.publisher.domain));
    let expected: Vec<_> =
        names.iter().map(|name| (name.len(), (ask.clone(), false, None), (none.clone(), true, asked(name)))).collect();
    let row = |(length, first, second): &(usize, Tried, Tried)| {
        format!("{length} characters: query {}, with the confirmation {}", first.1, second.1)
    };
    let fact = format!("{ask}; {}", found.iter().map(row).collect::<Vec<_>>().join("; "));
    equal("REQ-66", "near-alias-asks-first", found, expected, fact);
    // a shorter name needs no confirmation
    let short = letters(56);
    assert_eq!(pay(&short, &[]), (none, true, asked(&short)));

    let (name, right) = (names.last().expect("a name"), last_uri(&record(&s.shop, LABEL)));
    let [_, (domain, _)] = DOMAINS;
    s.dns.zone(domain).set(name, &right, MAX_TTL).expect("a change of the zone");
    let (before, name) = (s.balance(&s.shop), format!("{name}@{domain}"));
    let printed = s.user.pay(&name, &s.payer, (&s.asset, 2), &confirmed).expect("a payment");
    s.complete(&field(&printed, "transaction").expect("a transaction").parse().expect("an ID"));
    assert_eq!(s.balance(&s.shop), before + 2);
}

/// The operator of the zone puts an own invoice under the name. The DNS signs what the zone has.
fn dishonest_zone(s: &Scenario, node: &[String]) {
    println!("a zone with the invoice of a stranger");
    let (right, wrong) = (last_uri(&record(&s.shop, LABEL)), invoice_uri(now() + DAY, 20));
    s.publisher.zone.set(LABEL, &wrong, MAX_TTL).expect("a change of the zone");
    let reason = format!("the DNS gives {wrong} and the record that the holder signed gives {right}");
    s.unpaid(&s.name(LABEL), &s.payer, (&s.asset, 1), node, &reason);
    s.publisher.zone.set(LABEL, &right, MAX_TTL).expect("a change of the zone");
}

/// Payments that cannot arrive, or that the user did not mean. Nothing leaves the wallet.
fn refused_payments(s: &mut Scenario) {
    println!("payments that the program refuses");
    let [_, (domain, _)] = DOMAINS;
    let zone = s.dns.zone(domain);
    let mainnet = uri::from_invoice(&invoice(now() + DAY, 20).replace("bcrt:", "bc:")).expect("a URI");
    let fixed = uri::from_invoice(&s.other.invoice_for(&s.asset, ASKED, DAY)).expect("a URI");
    let good = last_uri(&record(&s.shop, LABEL));
    let another = s.other.issue(&[TAKEN]);
    s.payer.receive(&s.stack, &mut s.other, &another, Fungible(TAKEN));

    let (asset, held) = (s.asset.as_str(), s.balance(&s.payer));
    for (what, uri, from, payment, reason) in [
        ("ended", &invoice_uri(now() - 1, 20), &s.payer, (asset, 1), ProofError::InvoiceExpired.to_string()),
        ("ends-soon", &invoice_uri(now() + 15 * 60, 20), &s.payer, (asset, 1), WalletError::InvoiceTime.to_string()),
        ("mainnet", &mainnet, &s.payer, (asset, 1), ProofError::OtherNetwork.to_string()),
        ("fixed", &fixed, &s.payer, (asset, ASKED + 1), WalletError::OtherAmount(ASKED).to_string()),
        ("fixed", &fixed, &s.payer, (&another, ASKED), WalletError::OtherAsset(asset.into()).to_string()),
        (
            "open",
            &good,
            &s.payer,
            (asset, held + 1),
            format!("rgb-lib: Insufficient total assignments for asset: {asset}"),
        ),
        ("open", &good, &s.shop, (&another, 1), format!("rgb-lib: Asset with id {another} not found")),
    ] {
        zone.set(what, uri, MAX_TTL).expect("a change of the zone");
        s.unpaid(&format!("{what}@{domain}"), from, payment, &[], &reason);
    }

    // a wallet with the asset and without bitcoin
    let poor = Home::created::<&str>(&s.root, &s.servers, &[]);
    poor.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let refusal = s.user.pay(&format!("open@{domain}"), &poor, (&s.asset, 1), &[]).expect_err("no bitcoin");
    let missing = "sat are needed, and 0 sat are confirmed and free";
    assert!(refusal.starts_with(&WalletError::NoFreeOutput.to_string()) && refusal.ends_with(missing), "{refusal}");
    assert_eq!((s.balance(&poor), s.stack.mempool()), (TAKEN, vec![]));

    // the same payment without the fault
    let printed = s.user.pay(&format!("fixed@{domain}"), &s.payer, (&s.asset, ASKED), &[]).expect("a payment");
    let txid = field(&printed, "transaction").expect("a transaction").parse().expect("an ID");
    let before = s.other.balance(&s.asset);
    s.payer.finish(&s.stack, &mut s.other, &txid);
    assert_eq!(s.other.balance(&s.asset), before + ASKED);
}
