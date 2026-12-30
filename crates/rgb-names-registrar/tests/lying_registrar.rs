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
use common::person::{Person, confirm, give_units, spent, step, transaction, units};
use common::stand::{PRICE, Stand, TERM, UNITS, ask, wait};
use rgb_names::clock::now;
use rgb_names::offer::{Currency, SignedOffer};
use rgb_names::spec::RULE_SET;
use rgb_names_check::holds;
use rgb_names_testkit::{NETWORK, TestNameserver, server};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_wallet::rgb::sale::transaction_of;
use rgb_names_wallet::service::NoAnswer;
use rgb_names_wallet::transactions::Coin;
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

/// A registrar behind a liar, two nameservers, and the wallet of a buyer with units.
struct Shop {
    stand: Stand,
    root: ContractId,
    units: Currency,
    liar: Arc<Liar>,
    nameservers: [TestNameserver; 2],
    wallet: Wallet,
    _buyer: Person,
}

impl Shop {
    fn new(lies: &[(&'static str, Lie)]) -> Self {
        let (stand, mut payer) = Stand::with_asset_and(|settings| {
            settings["sales"]["exchange"] =
                json!({ "openOrders": 4, "openOrdersPerClient": 4, "payBlocks": 20, "largestTerm": BLOCKS });
        });
        confirm(stand.core());
        let (root, asset) = (stand.office.lab.logs[0].id(), payer.asset().parse::<ContractId>().unwrap());
        let (liar, url) = Liar::start(stand.url(), lies);
        let nameservers = [(); 2].map(|()| TestNameserver::new(LogFiles::new(NETWORK, RULE_SET, root, 1), 1_000));
        let addresses = nameservers.iter().map(|nameserver| nameserver.address.clone()).collect();
        let buyer = Person::new(stand.core(), root, Some(url), addresses);
        give_units(stand.core(), &mut payer, &[&buyer], &[STOCK / 2; 2]);
        let (units, wallet) = (Currency::Asset(asset.to_byte_array()), buyer.wallet());
        Shop { stand, root, units, liar, nameservers, wallet, _buyer: buyer }
    }

    /// The nameservers of the buyer have the log of the registrar, with its block proofs.
    fn sync(&self) {
        let mut files = LogFiles::new(NETWORK, RULE_SET, self.root, 1);
        let (office, core) = (&self.stand.office, self.stand.core());
        files.add_log(&office.lab.logs[0].genesis).unwrap();
        if let Some(mut file) = office.nameservers[0].file(self.root) {
            for witness in file.bundles.iter_mut() {
                let id = witness.tx.compute_txid();
                witness.spv_proof = core.place(&id).map(|height| office.lab.proof(id, height));
            }
            files.add_part(&file).unwrap();
        }
        self.nameservers.iter().for_each(|nameserver| *nameserver.files() = files.clone());
    }

    fn order(&mut self, name: &str, currency: Currency) {
        let request =
            OrderRequest { name, term: BLOCKS, currency, kind: Kind::Exchange, fee_rate: Some(3), at_most: u64::MAX };
        wait("the order", || {
            self.sync();
            self.wallet.order(&request, now()).ok()
        });
    }

    /// A step of the wallet when the registrar knows the newest block.
    fn next(&mut self) -> Vec<News> {
        let question = json!({
            "root": self.stand.office.lab.root(), "name": "museum", "term": BLOCKS, "currency": "bitcoin",
            "exchange": true,
        });
        // the program has read the newest block when it answers an order
        wait("the newest block", || self.stand.ask("order", &question).ok());
        self.sync();
        step(&mut self.wallet)
    }

    /// The registrar gets a payment for each name.
    fn pay(&mut self) -> Vec<News> {
        let mut asked = self.next();
        // the registrar repeats a step by the clock, and the blocks of a test come faster
        wait("the first entry", || self.stand.office.nameservers[0].file(self.root));
        while self.liar.payments.lock().unwrap().len() < self.liar.lies.len() {
            assert!(asked.len() < 200, "the wallet does not pay: {asked:?}");
            self.stand.core().mine();
            asked.extend(self.next());
        }
        asked
    }
}

#[test]
fn the_wallet_needs_no_answer() {
    let lies = [("bakery", Lie::FalseYes), ("flowers", Lie::Silent), ("hotel", Lie::Silent), ("museum", Lie::None)];
    let mut shop = Shop::new(&lies);
    let before = shop.wallet.balance().unwrap();
    let in_units = shop.units;
    let currencies = [Currency::Bitcoin, in_units, in_units, Currency::Bitcoin];
    lies.iter().zip(currencies).for_each(|((name, _), currency)| shop.order(name, currency));
    let mut asked = shop.pay();
    shop.stand.core().mine();
    let mut last = 0;
    for news in shop.next() {
        if let News::Waits(Wait::Answer { until, .. }) = news {
            last = last.max(until);
        }
        asked.push(news);
    }
    let is_open = |news: &News| matches!(news, News::Waits(Wait::Answer { why: NoAnswer::Transaction(_), .. }));
    let is_doubted = asked.iter().any(is_open);
    // the payment for the museum has its confirmations before the last block of the others
    confirm(shop.stand.core());
    shop.next();
    shop.stand.core().mine_to(last);
    let taken = shop.next();
    shop.stand.stop();

    // the registrar signs behind the last block of the wallet
    let Shop { stand, liar, mut wallet, .. } = shop;
    let (core, payments) = (stand.core(), liar.payments.lock().unwrap());
    let back = core.waiting();
    let late = |name: &str| stand.wallet().sign_exchange(&payments[name], &spent(core, &payments[name])).unwrap();
    let late = ["bakery", "flowers", "hotel"].map(late);
    let refused = late.each_ref().map(|tx| core.send(tx));
    let is_refused = back.len() == 3 && refused.iter().all(Result::is_err);
    // but a miner can take a payment that the other nodes refuse, also into a chain that replaces a block
    let height = core.mine_these(&back);
    let mut news = step(&mut wallet);
    core.replace(height, vec![late[2..].to_vec()]);
    news.extend(step(&mut wallet));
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

/// The payment has a block, and the buyer sees it. Then the block leaves the chain, and the registrar has moved the
/// token.
#[test]
fn a_purchase_ends_when_the_registrar_moves_the_token() {
    let mut shop = Shop::new(&[("bakery", Lie::None)]);
    let before = (shop.wallet.balance().unwrap(), units(&shop.wallet));
    shop.order("bakery", shop.units);
    let mut early = shop.pay();
    shop.stand.stop();
    let height = shop.stand.core().mine();
    early.extend(step(&mut shop.wallet));
    let paid = units(&shop.wallet);

    let Shop { stand, liar, mut wallet, .. } = shop;
    let (core, payment) = (stand.core(), liar.payments.lock().unwrap()["bakery"].clone());
    let token = payment.input.iter().find(|input| input.witness.is_empty()).unwrap().previous_output;
    let token = Coin::of(&transaction(core, &token.txid).unwrap(), token.vout).unwrap();
    let to = token.output.script_pubkey.clone();
    let moved = transaction_of(&stand.wallet().send_on(&[token], &to, 2).unwrap().unwrap()).unwrap();
    let txid = payment.compute_txid();
    let had_block = core.place(&txid) == Some(height);
    core.replace(height, vec![vec![], vec![moved]]);
    let mut news = step(&mut wallet);
    // the exchange can still count, so it keeps its units
    let held = units(&wallet);
    for _ in 0..2 {
        confirm(core);
        news.extend(step(&mut wallet));
    }
    let after = (wallet.balance().unwrap(), units(&wallet));
    let is_back = held.1 == paid.1 && (after.0.confirmed, after.1) == (before.0.confirmed, before.1);
    let is_good = had_block && is_back && news.contains(&News::Ended(End::Free(txid)));
    let fact = format!("{early:?}, units {paid:?}, then {held:?}; {news:?}; before {before:?}, after {after:?}");
    holds("REQ-138", "moved-token-money-comes-back", is_good, fact);
}
