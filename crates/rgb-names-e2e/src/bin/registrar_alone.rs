//! One program of the registrar with one address is enough, and no other nameserver runs. It sells a name, shows the log,
//! takes the record of the holder and writes it into the DNS. A payer knows the domain and the root ID and finds the rest.
//! In the end the registrar is gone, and a copy that somebody made gives the same answers.
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::name_zone::{record_of, uri};
use rgb_names_e2e::program::field;
use rgb_names_e2e::shop_wallets::{accepted, trade};
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, UNIT};
use rgb_names_e2e::{NameserverProgram, TestPayer, TestShop};
use serde_json::json;

const NAME: &str = "vera";
/// The units of the payer at the start.
const STOCK: u64 = 100;
/// The units that the payer sends to the name.
const AMOUNT: u64 = 7;
const RESOLVE: [&str; 3] = ["resolve", "--network", "regtest"];

fn main() {
    let mut shop = TestShop::new(|settings| {
        settings["sales"]["exchange"] =
            json!({ "openOrders": 3, "openOrdersPerClient": 3, "payBlocks": 8, "largestTerm": 5 * UNIT });
        // a copy reads the names from this list
        settings["names"]["lists"] = json!(true);
    });
    let (domain, payer) = shop.alone();
    let [holder, sender] =
        [("holder", &["--domain", domain][..]), ("sender", &[])].map(|(name, more)| shop.wallet(name, more));
    shop.mine(1);
    shop.give(&sender, STOCK);
    bought(&shop, &holder);
    let record = published(&payer, &holder, domain);
    found(&shop, &payer, domain, &record);
    paid(&shop, &payer, domain, [&holder, &sender]);

    // somebody makes a copy as long as the registrar is there
    let from = json!({ "mirrorOf": { "url": shop.doors.service, "pollSeconds": 1 } });
    let mut copy = NameserverProgram::new(&shop.stack, shop.stack.second(), shop.root, None, &from);
    copy.start();
    wait("the copy has the name", || copy.get(&format!("/v1/names/{NAME}")).0 == 200);
    shop.service = None;
    gone(&payer, domain, &record);
    copied(&payer, &holder, domain, &record, &copy, &shop.doors.service);
}

/// The wallet knows only the address of the registrar. It pays in the transaction that brings the name.
fn bought(shop: &TestShop, holder: &Buyer) {
    trade(holder, "exchange", NAME, BITCOIN);
    shop.settle();
    holder.advance();
    shop.mine(2 * DEPTH);
    let payment = accepted(&holder.advance());
    shop.mine(CONFIRMATIONS);
    holder.advance();
    let (line, end) = (holder.name(NAME), shop.end_of(NAME).expect("the log has the name"));
    let known = holder.ok(&["nameservers", "show"]);
    let is_alone =
        known.lines().filter(|line| line.contains("http")).count() == 1 && known.contains(&shop.doors.service);
    let is_holder = line.starts_with(&format!("{NAME}: until height {end}, final"));
    let fact = format!("{line}, paid with {payment}; the nameservers of the wallet: {}", known.replace('\n', " | "));
    holds("RUN-20", "bought-from-one-address", is_alone && is_holder, fact);
}

fn light(payer: &TestPayer, domain: &str) -> Result<String, String> {
    payer.light_with(&RESOLVE, NAME, domain)
}

/// The holder says where to pay. Gives the URI.
fn published(payer: &TestPayer, holder: &Buyer, domain: &str) -> String {
    holder.ok(&["record", "publish", NAME]);
    let record = uri(&record_of(&holder.proof(NAME))).to_owned();
    let mut answer = String::new();
    wait("the DNS has the record", || {
        answer = light(payer, domain).unwrap_or_default();
        field(&answer, "URI") == Some(&*record)
    });
    let found = (field(&answer, "mode"), field(&answer, "URI"));
    let fact = format!("the DNS says {record} for {NAME}@{domain}");
    equal("RUN-20", "registrar-writes-the-dns", found, (Some("light"), Some(&*record)), fact);
    record
}

/// The payer names no nameserver.
fn found(shop: &TestShop, payer: &TestPayer, domain: &str, record: &str) {
    let answer = payer.full_with(&RESOLVE, NAME, domain).expect("an answer");
    let from = field(&answer, "proof from").unwrap_or_default();
    let found = (field(&answer, "mode"), field(&answer, "URI"), from.contains(&shop.doors.service));
    let fact = format!("a payer with the domain, the root ID and an own node gets the log and the proof from {from}");
    equal("RUN-20", "payer-finds-the-log-over-the-dns", found, (Some("full"), Some(record), true), fact);
}

fn paid(shop: &TestShop, payer: &TestPayer, domain: &str, [holder, sender]: [&Buyer; 2]) {
    let amount = AMOUNT.to_string();
    let folder = sender.folder.to_str().expect("a path in UTF-8");
    let words = ["pay", "--asset", &shop.asset, "--amount", &amount, "--wallet", folder, "--fee-rate", "2"];
    let printed = payer.full_with(&words, NAME, domain).expect("a payment");
    let id = field(&printed, "transaction").expect("a transaction").to_owned();
    [holder, sender].iter().for_each(|wallet| _ = wallet.advance());
    shop.mine(1);
    [holder, sender].iter().for_each(|wallet| _ = wallet.advance());
    let units = [holder, sender].map(|wallet| wallet.units(&shop.asset).0);
    let fact = format!("{id} brought {AMOUNT} units to {NAME}@{domain}; the holder and the payer have {units:?}");
    equal("RUN-20", "paid-by-name", units, [AMOUNT, STOCK - AMOUNT], fact);
}

/// Nobody can prove the name any more. Only a payer who trusts the DNS still gets an answer.
fn gone(payer: &TestPayer, domain: &str, record: &str) {
    let answer = payer.full_with(&RESOLVE, NAME, domain);
    refused("RUN-20", "nobody-is-paid-without-the-log", answer, "nameserver");
    let answer = light(payer, domain).expect("an answer of the DNS");
    assert_eq!(field(&answer, "URI"), Some(record));
}

/// The payer and the holder name the copy. The holder takes the address of the registrar out, because a new record would
/// wait for it.
fn copied(payer: &TestPayer, holder: &Buyer, domain: &str, record: &str, copy: &NameserverProgram, gone: &str) {
    let address = copy.address().to_string();
    let words = [&RESOLVE[..], &["--nameserver", &address]].concat();
    let answer = payer.full_with(&words, NAME, domain).expect("an answer");
    let found = (field(&answer, "mode"), field(&answer, "URI"));
    let fact = format!("without the registrar the copy at {address} gives the log and the proof");
    equal("RUN-20", "copy-answers-without-the-registrar", found, (Some("full"), Some(record)), fact);

    holder.ok(&["nameservers", "add", &address]);
    holder.ok(&["nameservers", "remove", gone]);
    holder.ok(&["record", "publish", NAME]);
    holder.advance();
    let next = uri(&record_of(&holder.proof(NAME))).to_owned();
    // no DNS has the next record, so the payer takes the word of the holder alone
    let printed = payer.full_alone(&words, NAME, domain).expect("an answer");
    let fact = format!("the next record of the holder goes to the copy: {next}");
    let is_next = next != record && field(&printed, "URI") == Some(&*next);
    holds("RUN-20", "next-record-goes-to-the-copy", is_next, fact);
}
