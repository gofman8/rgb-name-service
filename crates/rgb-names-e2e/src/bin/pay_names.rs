//! A payer who knows only a name, and in the full mode also the root ID, pays an RGB asset with the real program. The
//! receiver has a readable name and a free name, and a real nameserver keeps both in the DNS.
use std::fs;

use bitcoin::Txid;
use rgb_lib::Assignment::Fungible;
use rgb_names_check::equal;
use rgb_names_e2e::NameZone;
use rgb_names_e2e::name_zone::uri;
use rgb_names_e2e::program::field;
use rgb_names_e2e::stack::{PASSWORD, USER};
use rgb_names_e2e::test_service::world::{BITCOIN, STOCK};
use rgb_names_e2e::test_service::{Buyer, World};
use rgb_names_resolver::logs::id_text;
use serde_json::json;

const LABEL: &str = "shop";

struct Scenario {
    world: World,
    zone: NameZone,
    shop: Buyer,
    payer: Buyer,
}

/// How a payer asks for a name.
type Ask = fn(&NameZone, &str, &str, &[&str]) -> Result<String, String>;

/// The settled units of the asset. A wallet does not know the asset before the first payment.
fn units(wallet: &Buyer, asset: &str) -> u64 {
    if wallet.ok(&["assets"]).lines().any(|line| line.starts_with(asset)) { wallet.units(asset).0 } else { 0 }
}

impl Scenario {
    /// Pays the name and reports what arrived. Gives what the program printed.
    fn paid(&mut self, (id, case): (&str, &str), ask: Ask, name: &str, amount: u64, mode: &[&str]) -> String {
        let Scenario { world, zone, shop, payer } = self;
        let (asset, amount_text) = (world.asset.clone(), amount.to_string());
        let payer_folder = payer.folder.to_str().expect("a path in UTF-8");
        let payment = ["--asset", &asset, "--amount", &amount_text, "--wallet", payer_folder, "--fee-rate", "2"];
        let before = units(shop, &asset);
        let printed = ask(zone, "pay", name, &[&payment, mode].concat()).expect("a payment");
        let txid: Txid = field(&printed, "transaction").and_then(|text| text.parse().ok()).expect("a transaction");
        // nothing is in the network before the receiver has accepted the transfer
        assert!(!world.stack.mempool().contains(&txid));
        shop.advance();
        payer.advance();
        assert!(world.stack.mempool().contains(&txid), "{txid} is not in the mempool");
        world.blocks(1);
        shop.advance();
        payer.advance();
        let after = units(shop, &asset);
        let [sent, of] = ["amount", "asset"].map(|what| field(&printed, what).unwrap_or_default());
        let fact = format!(
            "{sent} units of {of} to {} with {txid}, the balance of the receiver goes from {before} to {after}",
            zone.name(name)
        );
        let found = (sent, of, world.stack.confirmations(&txid), after);
        equal(id, case, found, (&*amount_text, &*asset, 1, before + amount), fact);
        printed
    }
}

fn main() {
    let mut world = World::new();
    let zone = NameZone::new(&world);
    let [shop, payer] = ["shop", "payer"].map(|name| zone.wallet(&world, name));
    world.blocks(1);
    let asset = world.asset.clone();
    world.give(&payer, &asset, Fungible(STOCK));
    let alias = shop.ok(&["alias"]).lines().next().expect("a free name").to_owned();
    world.sell(&shop, LABEL, BITCOIN);
    let append = world.registrar.log().txs().last().expect("the entry of the name").id();
    zone.follow(&world);
    let [free, record] = [&*alias, LABEL].map(|name| zone.record(&shop, name).1);
    let mut s = Scenario { world, zone, shop, payer };

    let printed = s.paid(("RUN-11", "paid-free-name"), NameZone::ask, &alias, 6, &[]);
    assert_eq!([field(&printed, "mode"), field(&printed, "URI")], [Some("light"), Some(uri(&free))]);

    let printed = s.paid(("RUN-11", "paid-after-dns-check"), NameZone::ask, LABEL, 3, &["--light"]);
    assert_eq!([field(&printed, "mode"), field(&printed, "URI")], [Some("light"), Some(uri(&record))]);

    // the payer has the root ID in a local file, and an own node
    let entry = json!({ "root": id_text(s.world.registrar.root()), "nameservers": [s.zone.nameserver.to_string()] });
    let [file, login] = ["domains.json", "login-of-payer"].map(|name| s.world.path(name));
    fs::write(&file, json!({ "domains": { s.zone.domain: entry } }).to_string()).expect("a file");
    fs::write(&login, format!("{USER}:{PASSWORD}")).expect("a file");
    let node = s.world.stack.core_url().to_owned();
    let mode = ["--full", &file, "--core", &node, "--core-login", &login];
    let printed = s.paid(("RUN-11", "paid-after-full-check"), NameZone::ask, LABEL, 5, &mode);
    assert_eq!([field(&printed, "mode"), field(&printed, "URI")], [Some("full"), Some(uri(&record))]);
    assert!(field(&printed, "trust").is_some_and(|trust| trust.starts_with("only your own node")), "{printed}");

    // the same answer over an Electrum server, but only if the payer trusts it
    let server = s.world.stack.electrs().to_owned();
    let over = |trust: &[&str]| {
        s.zone.ask(
            "resolve",
            LABEL,
            &[&["--network", "regtest", "--full", &file, "--electrum", &server], trust].concat(),
        )
    };
    let printed = over(&["--trust-electrum"]).expect("an answer");
    let trust = field(&printed, "trust").unwrap_or_default();
    let found = (field(&printed, "mode"), field(&printed, "URI"), trust.contains(&server));
    let fact = format!("the full mode over the Electrum server {server} gives the URI of the holder");
    equal("REQ-51", "same-answer-as-the-own-node", found, (Some("full"), Some(uri(&record)), true), fact);
    let refusal = over(&[]).expect_err("a server without trust");
    assert!(refusal.contains("is \"unknown\""), "{refusal}");

    // the payer asks for as many confirmations as the entry has, for one more, and again behind the next block
    let ask = |s: &Scenario, number: u64| {
        let wanted = ["--network", "regtest", "--confirmations", &number.to_string()].map(str::to_owned);
        let words = wanted.iter().map(String::as_str).chain(mode).collect::<Vec<_>>();
        s.zone.ask("resolve", LABEL, &words)
    };
    let has = s.world.stack.confirmations(&append);
    let is_answer = |answer: &Result<String, String>| {
        answer.as_ref().is_ok_and(|printed| field(printed, "URI") == Some(uri(&record)))
    };
    let answers = [has, has + 1].map(|number| ask(&s, number));
    s.world.blocks(1);
    let later = ask(&s, has + 1);
    let refusal = answers[1].as_ref().err().cloned().unwrap_or_default();
    assert!(refusal.contains("is \"pending\""), "{refusal}");
    let found = [&answers[0], &answers[1], &later].map(is_answer);
    let fact = format!("the entry has {has} confirmations; {has} are enough, and one more only a block later");
    equal("REQ-132", "payer-waits-for-the-own-depth", found, [true, false, true], fact);

    // without an argument the root, the nameservers and the node of the wallet count
    let printed = s.paid(("RUN-11", "second-payment-on-same-record"), NameZone::ask, LABEL, 4, &[]);
    assert!(field(&printed, "mode").is_some_and(|mode| mode.starts_with("full, with the root of the wallet")));
    assert_eq!(field(&printed, "URI"), Some(uri(&record)));
    let texts = s.zone.proof(LABEL).texts;
    assert!(texts.contains(&record.encode()), "{texts:?}");

    // the DNS of the domain gives no answer any more, which stops only a payer who asks it
    s.zone.break_dns();
    let error = s.zone.ask("resolve", LABEL, &[&["--network", "regtest"], &mode[..]].concat()).expect_err("no answer");
    assert!(error.contains("DNS server") && s.zone.questions() > 0, "{error}");
    s.zone.break_dns();
    let printed = s.paid(("REQ-140", "paid-while-the-dns-is-broken"), NameZone::ask_no_dns, LABEL, 2, &[]);
    let mode = field(&printed, "mode").unwrap_or_default();
    assert!(mode.starts_with("full without the DNS, with the root of the wallet"), "{printed}");
    assert_eq!((field(&printed, "URI"), s.zone.questions()), (Some(uri(&record)), 0));
}
