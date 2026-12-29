//! The program of a registrar that follows a script and signs with the test offer key. It writes no log and sends no
//! transaction: the scenario does this itself, between two commands of the wallet.
use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Transaction, Txid};
use rgb_names::audit_log::FirstCoin;
use rgb_names::offer::{Currency, Offer};
use rgb_names::token::sold_token_id;
use rgb_names_chain::Core;
use rgb_names_testkit::registrar::key_pair;
use rgb_names_testkit::{NETWORK, OFFER_KEY};
use serde_json::{Value, json};

use crate::proxy::read_http;

pub mod world;

pub use world::{Buyer, World};

pub const PRICE: &str = "/v1/price";
pub const ORDER: &str = "/v1/order";
pub const PAYMENT: &str = "/v1/payment";

/// The answer to a payment.
#[derive(Clone, Copy, Debug)]
pub enum Word {
    Yes,
    No(&'static str),
    /// The status 503.
    Busy,
    /// The end of the connection.
    Nothing,
}

/// What the program answers. The scenario changes it between two commands of the wallet.
pub struct Script {
    /// The price of every term, by the text of the currency.
    pub prices: BTreeMap<String, u64>,
    /// The address or the invoice of the next offer, by the text of the currency.
    pub pay_to: BTreeMap<String, String>,
    /// The end of the name before a renewal.
    pub old_end: u32,
    /// The blocks from the newest one to the last payment block and to the last append block of an offer.
    pub pay_for: u32,
    pub append_for: u32,
    /// Changes each new offer before the signature.
    pub fault: Box<dyn Fn(&mut Offer) + Send>,
    /// The number of the offer key.
    pub key: u8,
    /// The refusal of each price and of each order.
    pub refusal: Option<&'static str>,
    pub word: Word,
    /// The append beside a yes, with its part of the log.
    pub append: Option<(Txid, Vec<u8>)>,
    /// The refund, with its transfer file if it is in an asset.
    pub refund: Option<(Txid, Option<Vec<u8>>)>,
    /// The answers to this path wait for [`TestService::go_on`].
    pub held: Option<&'static str>,
}

/// A question of a wallet.
#[derive(Clone, Debug)]
pub struct Asked {
    pub path: String,
    pub body: Value,
    /// The node had the transaction of a payment before the answer.
    pub is_sent: bool,
}

impl Asked {
    pub fn transaction(&self) -> Transaction {
        deserialize_hex(self.body["transaction"].as_str().expect("a payment")).expect("a transaction")
    }

    /// The transfer file of a payment in an asset.
    pub fn consignment(&self) -> Vec<u8> {
        STANDARD.decode(self.body["consignment"].as_str().expect("a transfer file")).expect("base64")
    }

    /// The first coin, the time and the random number of an order.
    pub fn first(&self) -> FirstCoin {
        let first = &self.body["first"];
        let coin = format!("{}:{}", first["txid"].as_str().expect("an ID"), first["vout"]);
        FirstCoin {
            first_coin: coin.parse().expect("an output"),
            time: first["time"].as_i64().expect("a time"),
            random_number: first["random"].as_str().and_then(|text| text.parse().ok()).expect("a number"),
        }
    }
}

struct Shared {
    script: Script,
    asked: Vec<Asked>,
    /// The last question for an offer and its offer.
    last: Option<(Value, Offer)>,
}

pub struct TestService {
    /// `http://host:port`.
    pub address: String,
    shared: Arc<(Mutex<Shared>, Condvar)>,
}

impl TestService {
    /// Starts it. The node gives the newest block.
    pub fn new(node: Core) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = format!("http://{}", listener.local_addr().expect("an address"));
        let script = Script {
            prices: BTreeMap::new(),
            pay_to: BTreeMap::new(),
            old_end: 0,
            pay_for: 6,
            append_for: 12,
            fault: Box::new(|_| {}),
            key: OFFER_KEY,
            refusal: None,
            word: Word::Yes,
            append: None,
            refund: None,
            held: None,
        };
        let shared = Arc::new((Mutex::new(Shared { script, asked: vec![], last: None }), Condvar::new()));
        let (for_threads, node) = (shared.clone(), Arc::new(node));
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (shared, node) = (for_threads.clone(), node.clone());
                // the wallet can close its connection at any time
                thread::spawn(move || serve(stream, &shared, &node).ok());
            }
        });
        TestService { address, shared }
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        lock(&self.shared.0)
    }

    /// Changes what it answers from now on.
    pub fn change(&self, change: impl FnOnce(&mut Script)) {
        change(&mut self.lock().script);
    }

    /// Gives the answers that wait.
    pub fn go_on(&self) {
        self.change(|script| script.held = None);
        self.shared.1.notify_all();
    }

    /// The questions to this path since the last [`TestService::forget`].
    pub fn asked(&self, path: &str) -> Vec<Asked> {
        self.lock().asked.iter().filter(|asked| asked.path == path).cloned().collect()
    }

    pub fn forget(&self) {
        self.lock().asked.clear();
    }

    /// The last offer.
    pub fn offer(&self) -> Offer {
        self.lock().last.as_ref().expect("an offer").1.clone()
    }
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn serve(stream: TcpStream, (shared, go_on): &(Mutex<Shared>, Condvar), node: &Core) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    let (head, body) = read_http(&mut stream)?;
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    let body: Value = serde_json::from_slice(&body)?;
    let mut asked = Asked { path, body, is_sent: false };
    if asked.path == PAYMENT {
        let txid = asked.transaction().compute_txid();
        asked.is_sent = node.call::<Value>("getrawtransaction", json!([txid, 1])).is_ok();
    }
    let newest: u32 = node.call("getblockcount", json!([])).map_err(std::io::Error::other)?;
    let mut shared = lock(shared);
    let answer = shared.answer(&asked, newest);
    shared.asked.push(asked.clone());
    while shared.script.held.is_some_and(|held| held == asked.path) {
        shared = go_on.wait(shared).unwrap_or_else(PoisonError::into_inner);
    }
    drop(shared);
    let (status, answer) = answer?;
    let answer = answer.to_string();
    let head = format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", answer.len());
    stream.get_mut().write_all(&[head, answer].concat().into_bytes())
}

impl Shared {
    /// A status and a body, or an error for the end of the connection.
    fn answer(&mut self, asked: &Asked, newest: u32) -> std::io::Result<(u16, Value)> {
        Ok((
            200,
            match (asked.path.as_str(), self.script.refusal) {
                (PRICE | ORDER, Some(why)) => json!({ "no": why }),
                (PRICE, None) => {
                    let amounts = self.script.prices.iter().map(|(currency, amount)| (currency, amount.to_string()));
                    json!({ "amounts": amounts.collect::<BTreeMap<_, _>>() })
                }
                (ORDER, None) => {
                    let known =
                        self.last.as_ref().filter(|(body, offer)| *body == asked.body && newest < offer.pay_until);
                    let offer = known.map_or_else(|| self.script.offer(asked, newest), |(_, offer)| offer.clone());
                    self.last = Some((asked.body.clone(), offer.clone()));
                    json!({ "offer": offer.sign(&key_pair(self.script.key)).expect("a good offer").write() })
                }
                (PAYMENT, _) => match self.script.payment() {
                    Some(answer) => answer,
                    None if matches!(self.script.word, Word::Busy) => {
                        return Ok((503, json!({ "error": "busy", "reason": "a test" })));
                    }
                    None => return Err(std::io::ErrorKind::ConnectionAborted.into()),
                },
                _ => return Ok((404, json!({ "error": "no-path", "reason": "a test" }))),
            },
        ))
    }
}

impl Script {
    fn offer(&self, asked: &Asked, newest: u32) -> Offer {
        let text = |field: &str| asked.body[field].as_str().expect("a text").to_owned();
        let id = |field: &str| <[u8; 32]>::from_hex(&text(field)).expect("an ID");
        let (root, label, term) = (id("root"), text("name"), asked.body["term"].as_u64().expect("a term") as u32);
        let (token, start) = match asked.body.get("token") {
            Some(_) => (id("token"), self.old_end),
            None => {
                let token = sold_token_id(&root, NETWORK, &label, &asked.first()).expect("a token");
                (token, newest + 1)
            }
        };
        let currency = text("currency");
        let mut offer = Offer {
            root,
            label,
            token,
            end: start + term,
            currency: Currency::parse(&currency).expect("a currency"),
            amount: self.prices[&currency],
            pay_to: self.pay_to[&currency].clone(),
            refund: Some(text("refund")),
            pay_until: newest + self.pay_for,
            append_until: newest + self.append_for,
            promise: None,
        };
        (self.fault)(&mut offer);
        offer
    }

    fn payment(&self) -> Option<Value> {
        let mut answer = match self.word {
            Word::Yes => json!({ "yes": true }),
            Word::No(why) => json!({ "no": why }),
            Word::Busy | Word::Nothing => return None,
        };
        if let (Some((txid, file)), Word::Yes) = (&self.append, self.word) {
            answer["append"] = json!({ "txid": txid, "file": STANDARD.encode(file) });
        }
        if let Some((txid, file)) = &self.refund {
            answer["refund"] = json!({ "txid": txid });
            if let Some(file) = file {
                answer["refund"]["consignment"] = json!(STANDARD.encode(file));
            }
        }
        Some(answer)
    }
}

/// The text of an asset ID in the messages of a registrar.
pub fn currency_of(asset_id: &str) -> String {
    let id: rgbstd::ContractId = asset_id.parse().expect("a contract ID");
    id.to_byte_array().to_lower_hex_string()
}
