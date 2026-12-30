//! A registrar that says yes without a good signature, or nothing at all. The wallet needs no answer: it gets its money
//! back or the name.
mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use bitcoin::Transaction;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hex::DisplayHex;
use common::person::{Person, confirm, give_units, spent, step, units};
use common::stand::{PRICE, Stand, TERM, UNITS, ask, wait};
use rgb_names::clock::now;
use rgb_names::offer::{Currency, SignedOffer};
use rgb_names::spec::RULE_SET;
use rgb_names_check::holds;
use rgb_names_testkit::{NETWORK, TestNameserver, server};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_wallet::service::NoAnswer;
use rgb_names_wallet::{End, Kind, News, OrderRequest, Wait, Wallet};
use rgbstd::ContractId;
use serde_json::{Value, json};

/// The units of the buyer.
const STOCK: u64 = 500;
/// The blocks of each name, and the price of the same number of units.
const BLOCKS: u32 = 3 * TERM;

/// What this registrar does with a payment.
#[derive(Clone, Copy, PartialEq)]
enum Lie {
    None,
    /// It says yes, and one byte stands in the place of its signature.
    FalseYes,
    Silent,
}

/// The real program answers behind it.
struct Liar {
    url: String,
    /// The name of each offer, by its digest.
    names: Mutex<BTreeMap<String, String>>,
    lies: BTreeMap<&'static str, Lie>,
    /// The payment for each name.
    payments: Mutex<BTreeMap<String, Transaction>>,
}

impl Liar {
    /// Gives its URL too.
    fn start(url: String, lies: &[(&'static str, Lie)]) -> (Arc<Self>, String) {
        let liar = Arc::new(Liar {
            url,
            names: Mutex::default(),
            lies: lies.iter().copied().collect(),
            payments: Mutex::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (own, url) = (liar.clone(), format!("http://{}", listener.local_addr().unwrap()));
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let own = own.clone();
                thread::spawn(move || own.serve(stream));
            }
        });
        (liar, url)
    }

    fn serve(&self, stream: TcpStream) -> Option<()> {
        let mut stream = BufReader::new(stream);
        let mut head = String::new();
        stream.read_line(&mut head).ok()?;
        let question = server::question(&mut stream)?;
        let (status, body) = match self.answer(head.split(' ').nth(1)?.strip_prefix("/v1/")?, &question)? {
            Ok(answer) => (200, answer.to_string()),
            Err(status) => (status, "{}".into()),
        };
        let head = format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
        stream.get_mut().write_all((head + &body).as_bytes()).ok()
    }

    /// None: the connection ends without an answer.
    fn answer(&self, path: &str, question: &Value) -> Option<Result<Value, u16>> {
        if path == "payment" {
            let name = self.names.lock().unwrap()[question["offer"].as_str()?].clone();
            let mut tx: Transaction = deserialize_hex(question["transaction"].as_str()?).unwrap();
            self.payments.lock().unwrap().insert(name.clone(), tx.clone());
            match self.lies[&*name] {
                Lie::None => {}
                Lie::Silent => return None,
                Lie::FalseYes => {
                    let own = tx.input.iter_mut().filter(|input| input.witness.is_empty());
                    own.for_each(|input| input.witness.push([0]));
                    return Some(Ok(json!({ "yes": true, "transaction": serialize_hex(&tx) })));
                }
            }
        }
        let answer = ask(&self.url, path, question);
        if let Some(text) = answer.as_ref().ok().and_then(|answer| answer["offer"].as_str()) {
            let signed = SignedOffer::parse(text).unwrap();
            let digest = signed.offer().digest().to_lower_hex_string();
            self.names.lock().unwrap().insert(digest, signed.offer().label.clone());
        }
        Some(answer)
    }
}

/// The nameservers of the buyer have the log of the registrar, with its block proofs.
fn sync(stand: &Stand, root: ContractId, nameservers: &[TestNameserver]) {
    let mut files = LogFiles::new(NETWORK, RULE_SET, root, 1);
    files.add_log(&stand.office.lab.logs[0].genesis).unwrap();
    if let Some(mut file) = stand.office.nameservers[0].file(root) {
        for witness in file.bundles.iter_mut() {
            let id = witness.tx.compute_txid();
            witness.spv_proof = stand.core().place(&id).map(|height| stand.office.lab.proof(id, height));
        }
        files.add_part(&file).unwrap();
    }
    nameservers.iter().for_each(|nameserver| *nameserver.files() = files.clone());
}

#[test]
fn the_wallet_needs_no_answer() {
    let (mut stand, mut payer) = Stand::with_asset_and(|settings| {
        settings["sales"]["exchange"] =
            json!({ "openOrders": 4, "openOrdersPerClient": 4, "payBlocks": 20, "largestTerm": BLOCKS });
    });
    confirm(stand.core());
    let (root, asset) = (stand.office.lab.logs[0].id(), payer.asset().parse::<ContractId>().unwrap());
    let in_units = Currency::Asset(asset.to_byte_array());
    let names = [
        ("bakery", Lie::FalseYes, Currency::Bitcoin),
        ("flowers", Lie::Silent, in_units),
        ("hotel", Lie::Silent, in_units),
        ("museum", Lie::None, Currency::Bitcoin),
    ];
    let (liar, url) = Liar::start(stand.url(), &names.map(|(name, lie, _)| (name, lie)));
    let served = [(); 2].map(|()| TestNameserver::new(LogFiles::new(NETWORK, RULE_SET, root, 1), 1_000));
    let addresses = served.iter().map(|nameserver| nameserver.address.clone()).collect();
    let ben = Person::new(stand.core(), root, Some(url), addresses);
    give_units(stand.core(), &mut payer, &[&ben], &[STOCK / 2; 2]);
    let mut wallet = ben.wallet();
    let before = wallet.balance().unwrap();
    for (name, _, currency) in names {
        let request =
            OrderRequest { name, term: BLOCKS, currency, kind: Kind::Exchange, fee_rate: Some(3), at_most: u64::MAX };
        wait("the order", || {
            sync(&stand, root, &served);
            wallet.order(&request, now()).ok()
        });
    }

    let question = json!({
        "root": stand.office.lab.root(), "name": "museum", "term": BLOCKS, "currency": "bitcoin", "exchange": true,
    });
    let next = |wallet: &mut Wallet| {
        // the program has read the newest block when it answers an order
        wait("the newest block", || stand.ask("order", &question).ok());
        sync(&stand, root, &served);
        step(wallet)
    };
    let mut asked = vec![];
    while liar.payments.lock().unwrap().len() < names.len() {
        assert!(asked.len() < 200, "the wallet does not pay: {asked:?}");
        asked.extend(next(&mut wallet));
        stand.core().mine();
    }
    let mut last = 0;
    for news in next(&mut wallet) {
        if let News::Waits(Wait::Answer { until, .. }) = news {
            last = last.max(until);
        }
        asked.push(news);
    }
    let is_open = |news: &News| matches!(news, News::Waits(Wait::Answer { why: NoAnswer::Transaction(_), .. }));
    let is_doubted = asked.iter().any(is_open);
    // the payment for the museum has its confirmations before the last block of the others
    confirm(stand.core());
    next(&mut wallet);
    stand.core().mine_to(last);
    let taken = next(&mut wallet);
    stand.stop();

    // the registrar signs behind the last block of the wallet
    let (core, payments) = (stand.core(), liar.payments.lock().unwrap());
    let back = core.waiting();
    let late = |name: &str| stand.wallet().sign_exchange(&payments[name], &spent(core, &payments[name])).unwrap();
    let late = ["bakery", "flowers", "hotel"].map(late);
    let refused = late.each_ref().map(|tx| core.send(tx));
    let is_refused = back.len() == 3 && refused.iter().all(Result::is_err);
    // but a miner can take a payment that the other nodes refuse
    core.mine_these(&late[2..]);
    let mut news = step(&mut wallet);
    for _ in 0..3 {
        confirm(core);
        news.extend(step(&mut wallet));
    }
    let after = wallet.balance().unwrap();
    let has_ended = |name: &str| news.contains(&News::Ended(End::Free(payments[name].compute_txid())));
    let holds_name = wallet.status(now()).unwrap().into_iter().filter(|status| status.own.is_some());
    let holds_name: Vec<String> = holds_name.map(|status| status.label).collect();
    let fact = format!(
        "{asked:?}; {taken:?}; {} transactions take the money back, and the network says {refused:?}; {news:?}; the \
         wallet holds {holds_name:?}, units {:?}, {before:?}, {after:?}",
        back.len(),
        units(&wallet)
    );
    // the museum and the hotel are paid
    let price = u64::from(BLOCKS / TERM) * PRICE;
    let is_kept = before.confirmed - after.confirmed < price + price / 2;
    let is_good = is_doubted && is_refused && has_ended("bakery") && is_kept;
    holds("REQ-138", "false-yes-money-comes-back", is_good, &fact);
    let rest = STOCK - u64::from(BLOCKS / TERM) * UNITS;
    let is_good = is_refused && has_ended("flowers") && units(&wallet) == (rest, rest);
    holds("REQ-138", "silent-registrar-money-comes-back", is_good, &fact);
    let is_good = holds_name == ["hotel", "museum"] && wallet.state().sends.is_empty();
    holds("REQ-138", "late-signature-of-the-registrar-gives-the-name", is_good, &fact);
}
