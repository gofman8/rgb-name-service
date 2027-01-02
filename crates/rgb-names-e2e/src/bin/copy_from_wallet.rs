//! Nobody has made a copy of the log when the registrar stops for good. A nameserver starts without the log, and the
//! wallets of two holders bring it back: the line of the first log, the payment of a thief, the link to the next log and
//! its line. Then a payer pays a name again.
use bitcoin::{Amount, ScriptBuf, Txid};
use rgb_names::audit_log::{Leaf, Tx};
use rgb_names::spec::RULE_SET;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::name_zone::{record_of, uri};
use rgb_names_e2e::program::field;
use rgb_names_e2e::shop_wallets::accepted;
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, SATOSHIS, UNIT};
use rgb_names_e2e::{NameserverProgram, TestPayer, TestShop};
use rgb_names_testkit::NETWORK;
use rgb_names_verify::log_files::LogFiles;
use serde_json::json;

/// A name of the first log, and one of the next log.
const NAMES: [&str; 2] = ["vera", "nora"];
/// The units of a term with time for a link and for both names.
const TERM: u32 = 5;
/// The fee of the thief.
const FEE: Amount = Amount::from_sat(10_000);
/// The units of the payer at the start.
const STOCK: u64 = 100;
/// The units that the payer sends to the first name.
const AMOUNT: u64 = 7;

fn main() {
    let mut shop = TestShop::new(|_| {});
    shop.next_log(1);
    let (domain, payer) = shop.alone();
    let [vera, nora] = NAMES.map(|name| shop.wallet(name, &["--domain", domain]));
    let sender = shop.wallet("sender", &[]);
    shop.mine(1);
    shop.give(&sender, STOCK);
    sell(&shop, &vera, NAMES[0]);
    let record = published(&payer, &vera, NAMES[0], domain);
    let stolen = next_log(&mut shop);
    // the last look of this wallet: it never sees the name in the next log
    vera.advance();
    sell(&shop, &nora, NAMES[1]);
    let other = published(&payer, &nora, NAMES[1], domain);
    let whole = shop.published(0);
    assert_eq!((content(&whole).0.len(), content(&whole).1), (2, vec![stolen]));

    shop.service = None;
    shop.signers = [None, None];
    let node = shop.stack.second();
    let mut copy = NameserverProgram::new(&shop.stack, node, shop.root, None, &json!({}));
    // the node writes its outputs to the disk and holds none of them in memory any more
    node.rpc("gettxoutsetinfo", json!([]));
    copy.start();
    copy.follow(node);
    let address = copy.address().to_string();
    let words = ["resolve", "--network", "regtest", "--nameserver", &address];
    let why = "the nameserver does not have the log of its root yet";
    refused("RUN-21", "nobody-has-the-log", payer.full_with(&words, NAMES[0], domain), why);

    let said = gives(&vera, &address, 3);
    let answer = payer.full_with(&words, NAMES[0], domain).expect("an answer");
    let found = (field(&answer, "mode"), field(&answer, "URI"));
    let fact = format!("the wallet of {} {said}, and a payer checks the name there", NAMES[0]);
    equal("RUN-21", "wallet-brings-the-log-back", found, (Some("full"), Some(&*record)), fact);

    let missing = payer.full_with(&words, NAMES[1], domain).expect_err("nobody shows the newest line");
    let said = gives(&nora, &address, 1);
    let empty = LogFiles::new(NETWORK, RULE_SET, shop.root, 1);
    let answer = payer.full_with(&words, NAMES[1], domain).expect("an answer");
    let found = (content(&copy.logs(&empty)), field(&answer, "URI"));
    let fact = format!("before: {missing}; then the wallet of {} {said}, and the log is the one from before", NAMES[1]);
    equal("RUN-21", "next-wallet-brings-the-newest-line", found, (content(&whole), Some(&*other)), fact);
    paid(&shop, &payer, domain, &address, [&vera, &sender]);
}

/// The transactions of each log, each one with a block proof, and the others.
fn content(files: &LogFiles) -> (Vec<Vec<Txid>>, Vec<Txid>) {
    let proven = |tx: &Tx| tx.proof.is_some().then(|| tx.id()).expect("a block proof");
    let txs = |log| files.log(log).expect("a log of the list").txs().iter().map(proven).collect();
    (files.chain().into_iter().map(txs).collect(), files.copy().others.iter().map(Tx::id).collect())
}

/// A whole purchase for bitcoin. The append has the confirmation depth.
fn sell(shop: &TestShop, wallet: &Buyer, name: &str) {
    let (term, price) = ((TERM * UNIT).to_string(), (u64::from(TERM) * SATOSHIS).to_string());
    let words = ["--term", &term, "--at-most", &price, "--fee-rate", "5"];
    let id = accepted(&wallet.ok(&Buyer::order("buy", name, BITCOIN, &words)));
    wait("the payment waits for a block", || shop.stack.mempool().contains(&id));
    shop.mine(CONFIRMATIONS + DEPTH);
    wallet.advance();
    assert!(shop.end_of(name).is_some(), "the log has the name {name}");
}

/// The holder says where to pay. Gives the URI.
fn published(payer: &TestPayer, holder: &Buyer, name: &str, domain: &str) -> String {
    holder.ok(&["record", "publish", name]);
    let record = uri(&record_of(&holder.proof(name))).to_owned();
    wait("the DNS has the record", || {
        let answer = payer.light_with(&["resolve", "--network", "regtest"], name, domain).unwrap_or_default();
        field(&answer, "URI") == Some(&*record)
    });
    record
}

/// A thief spends the last coin of the log, and two offline keys end it with a link to the next one. Gives the
/// transaction of the thief.
fn next_log(shop: &mut TestShop) -> Txid {
    let coin = shop.log().append_coin().expect("a log coin");
    let stolen = shop.spend(coin, &ScriptBuf::new_op_return([]), FEE, Leaf::Daily);
    shop.stack.block(&[&stolen]);
    shop.settle();
    assert!(shop.service.as_ref().is_some_and(|service| service.says("ALARM")), "a stranger spent the log coin");
    shop.link();
    shop.use_signers_of(1);
    shop.mine(DEPTH);
    stolen.compute_txid()
}

/// The holder names the new nameserver, and the wallet gives it so many transactions, and nothing the next time. Gives
/// what the wallet said.
fn gives(holder: &Buyer, address: &str, count: usize) -> String {
    let said = holder.ok(&["nameservers", "add", address]);
    let word = if count == 1 { "transaction" } else { "transactions" };
    let gave = format!("gave the nameserver {address} the part of the log that it lacked: {count} {word}");
    assert!(said.lines().any(|line| line.ends_with(&gave)), "{said}");
    let again = holder.advance();
    assert!(!again.contains("the part of the log"), "{again}");
    gave
}

fn paid(shop: &TestShop, payer: &TestPayer, domain: &str, address: &str, [holder, sender]: [&Buyer; 2]) {
    let amount = AMOUNT.to_string();
    let folder = sender.folder.to_str().expect("a path in UTF-8");
    let words = ["pay", "--asset", &shop.asset, "--amount", &amount, "--wallet", folder, "--fee-rate", "2"];
    let words = [&words[..], &["--nameserver", address]].concat();
    let printed = payer.full_with(&words, NAMES[0], domain).expect("a payment");
    let id = field(&printed, "transaction").expect("a transaction").to_owned();
    [holder, sender].iter().for_each(|wallet| _ = wallet.advance());
    shop.stack.mine(1);
    shop.stack.wait_electrs();
    [holder, sender].iter().for_each(|wallet| _ = wallet.advance());
    let units = [holder, sender].map(|wallet| wallet.units(&shop.asset).0);
    let fact = format!("{id} brought {AMOUNT} units to {}@{domain} without the registrar", NAMES[0]);
    holds("RUN-21", "paid-by-name-without-the-registrar", units == [AMOUNT, STOCK - AMOUNT], fact);
}
