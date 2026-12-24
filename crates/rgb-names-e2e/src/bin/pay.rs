//! A payer with the program `rgb-names` who knows a name, and in the full mode also holds the file of the root. The
//! program checks the name and pays the invoice of its record.
use std::io::{BufRead, BufReader};
use std::process::Stdio;

use bitcoin::Txid;
use rgb_lib::Assignment::Fungible;
use rgb_names::numbers::Numbers;
use rgb_names::uri;
use rgb_names_check::equal;
use rgb_names_e2e::home::program;
use rgb_names_e2e::hostile::stop_when;
use rgb_names_e2e::program::field;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_dns::{DOMAINS, invoice, invoice_uri};
use rgb_names_e2e::test_publisher::core_source;
use rgb_names_e2e::trade::{last_uri, record};
use rgb_names_e2e::{
    AssetWallet, DnsProxy, Gate, Home, IssuedRoot, Mode, Servers, Stack, TestDns, TestPublisher, TestUser,
};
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
    // the rate for the output that the wallet creates when the units arrive
    payer.call("receive", &["--fee-rate", "2"]).expect("an invoice");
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

    waiting_units(&s);
    readers_that_end(&s);
    stopped(&s);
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
        self.units(home, "settled")
    }

    fn units(&self, home: &Home, which: &str) -> u64 {
        let assets = home.call("assets", &[]).expect("the assets");
        let line = assets.lines().find(|line| line.starts_with(&self.asset));
        let units = line.and_then(|line| line.split(&format!(", {which} ")).nth(1)?.split(',').next());
        units.map_or(0, |units| units.parse().expect("a number"))
    }

    /// Pays while the reader of the output ends after the line with this start, or at once. Says whether the program
    /// ends well, and gives its errors.
    fn cut(&self, units: u64, last: Option<&str>) -> (bool, String) {
        let arguments = self.user.payment(&self.name(LABEL), &self.payer, (&self.asset, units));
        let mut call = program().args(arguments).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("a call");
        let mut output = BufReader::new(call.stdout.take().expect("an output")).lines();
        assert!(last.is_none_or(|last| output.any(|line| line.expect("a line").starts_with(last))));
        drop(output);
        let ended = call.wait_with_output().expect("the end of the program");
        (ended.status.success(), String::from_utf8(ended.stderr).expect("a text"))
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

/// The program says how many units can be sent while the others wait, and what helps.
fn waiting_units(s: &Scenario) {
    println!("units that wait for a confirmation");
    let (name, held) = (s.name(LABEL), s.balance(&s.payer));
    let refused = |sent: bool| {
        let free = s.units(&s.payer, "spendable");
        let refusal = s.user.pay(&name, &s.payer, (&s.asset, held - 1), &[]).expect_err("too few units");
        assert_eq!(refusal, WalletError::Units { free, waiting: held - 1 - free, sent }.to_string());
        assert!(free > 0 && free < held - 1 && refusal.contains(&format!("only {free} units")), "{refusal}");
    };
    let printed = s.user.pay(&name, &s.payer, (&s.asset, 1), &[]).expect("a payment");
    refused(false);
    for home in [&s.shop, &s.payer] {
        home.call("advance", &[]).expect("the transfer goes on");
    }
    refused(true);
    s.stack.mine(1);
    s.stack.wait_electrs();
    for home in [&s.shop, &s.payer] {
        home.call("advance", &[]).expect("the wallet sees the block");
    }
    let txid = field(&printed, "transaction").expect("a transaction").parse().expect("an ID");
    let paid = s.stack.rpc("getrawtransaction", json!([txid, 2]))["fee"].as_f64().expect("a fee");
    assert_eq!(s.stack.confirmations(&txid), 1);
    assert_eq!(field(&printed, "fee"), Some(format!("{} sat", (paid * 1e8).round()).as_str()));
}

/// The reader of the output ends, as `head` does. Before the payment the program pays nothing, and after it the program
/// ends well, so that nobody pays twice.
fn readers_that_end(s: &Scenario) {
    println!("readers that end before and during a payment");
    let before = (s.content(&s.payer), s.balance(&s.shop));
    let (good, error) = s.cut(6, None);
    println!("  {error}");
    assert_eq!((good, (s.content(&s.payer), s.balance(&s.shop)), s.stack.mempool()), (false, before.clone(), vec![]));
    let (good, error) = s.cut(6, Some("asset: "));
    println!("  {error}");
    let txid = error.strip_prefix("the transaction ").and_then(|error| error.split(' ').next());
    let txid = txid.unwrap_or_else(|| panic!("{error}")).parse().expect("an ID");
    s.complete(&txid);
    assert_eq!((good, s.balance(&s.shop)), (true, before.1 + 6));
}

/// The program stops while the RGB proxy of the receiver keeps it waiting, and the receiver sends the transaction.
fn stopped(s: &Scenario) {
    println!("a stop during a payment");
    let gate = Gate::new(&s.stack, &s.servers.rgb_proxy);
    let receiver = Home::new(&s.root, &Servers { rgb_proxy: gate.address(), ..Servers::of(&s.stack) });
    gate.set(Mode::Mute);
    let invoice = receiver.call("receive", &["--hours", "240"]).expect("an invoice");
    let [_, (domain, _)] = DOMAINS;
    let uri = uri::from_invoice(invoice.trim()).expect("a URI");
    s.dns.zone(domain).set("halted", &uri, MAX_TTL).expect("a change of the zone");
    let before = s.balance(&s.payer);
    let arguments = s.user.payment(&format!("halted@{domain}"), &s.payer, (&s.asset, 2));
    stop_when(program().args(arguments), || {
        receiver.call("advance", &[]).expect("the receiver accepts the transfer");
        !s.stack.mempool().is_empty()
    });
    s.payer.call("advance", &[]).expect("the wallet goes on with the transfer");
    s.stack.mine(1);
    s.stack.wait_electrs();
    for home in [&receiver, &s.payer] {
        home.call("advance", &[]).expect("the wallet sees the block");
    }
    assert_eq!((s.balance(&receiver), s.balance(&s.payer)), (2, before - 2));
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
            WalletError::Units { free: held, waiting: 0, sent: true }.to_string(),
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
    let missing = " sat, and 0 sat are confirmed and free";
    assert!(refusal.starts_with(&WalletError::NoFreeOutput.to_string()) && refusal.ends_with(missing), "{refusal}");
    assert_eq!((s.balance(&poor), s.stack.mempool()), (TAKEN, vec![]));

    // the same payment without the fault
    let printed = s.user.pay(&format!("fixed@{domain}"), &s.payer, (&s.asset, ASKED), &[]).expect("a payment");
    let txid = field(&printed, "transaction").expect("a transaction").parse().expect("an ID");
    let before = s.other.balance(&s.asset);
    s.payer.finish(&s.stack, &mut s.other, &txid);
    assert_eq!(s.other.balance(&s.asset), before + ASKED);
}
