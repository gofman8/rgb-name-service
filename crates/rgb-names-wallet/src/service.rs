//! The questions of the wallet to the program that sells names. Every answer comes from a stranger.
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::hex::DisplayHex;
use bitcoin::{Transaction, Txid, consensus};
use rgb_names::offer::{Currency, SignedOffer};
use rgb_names::token::Sale;
use rgb_names_resolver::http::{Address, Client, HttpError, plain};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The time for one answer. The registrar checks the history of an asset before it answers a payment.
const ANSWER: Duration = Duration::from_secs(60);
/// The most bytes of an answer about a price or an offer.
const MAX_TEXT: u64 = 64 << 10;
/// The most bytes of an answer about a payment, which can hold a part of a log and a transfer file.
const MAX_FILES: u64 = 16 << 20;

/// Why the registrar gave no clear answer. It says nothing about the order.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoAnswer {
    #[error("{0}")]
    Http(String),
    #[error("the answer has a wrong form")]
    Form,
}

impl From<HttpError> for NoAnswer {
    fn from(e: HttpError) -> Self {
        NoAnswer::Http(match e {
            HttpError::Status { status, .. } => format!("the registrar program answers with the status {status}"),
            HttpError::Connection(why) => format!("no connection to the registrar program: {why}"),
            HttpError::TimeLimit => "the registrar program does not answer in time".into(),
            HttpError::TooLong(most) => format!("the answer of the registrar program has more than {most} bytes"),
            other => other.to_string(),
        })
    }
}

/// The reason of a refusal, without anything that a terminal takes as a command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub struct Reason(String);

impl Reason {
    /// The same order can be good later.
    pub fn is_for_now(&self) -> bool {
        matches!(self.0.as_str(), "log-coin" | "stopped" | "first-coin")
    }
}

impl From<String> for Reason {
    fn from(text: String) -> Self {
        Reason(plain(&text))
    }
}

impl From<Reason> for String {
    fn from(reason: Reason) -> Self {
        reason.0
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a wallet orders.
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    pub root: &'a [u8; 32],
    pub name: &'a str,
    pub term: u32,
}

/// The token of an order.
#[derive(Clone, Copy, Debug)]
pub enum Token<'a> {
    /// A sale to a new token.
    New(&'a Sale),
    /// A renewal of the name of this token.
    Named(&'a [u8; 32]),
}

/// What the registrar says about a payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    /// The refusal, or None for a yes.
    pub no: Option<Reason>,
    pub append: Option<Written>,
    pub refund: Option<Refund>,
}

/// The append with the line of the offer, as the registrar shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub txid: Txid,
    /// A part of the log.
    pub file: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refund {
    pub txid: Txid,
    /// The transfer file, only for an asset.
    pub consignment: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct No {
    no: Reason,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prices {
    amounts: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offered {
    offer: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaidForm {
    yes: Option<bool>,
    no: Option<Reason>,
    append: Option<WrittenForm>,
    refund: Option<RefundForm>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenForm {
    txid: Txid,
    file: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefundForm {
    txid: Txid,
    consignment: Option<String>,
}

/// The program of one registrar.
pub struct Service {
    address: Address,
    client: Client,
}

impl Service {
    pub fn new(address: Address) -> Self {
        Service { address, client: Client::new(ANSWER) }
    }

    fn ask(&self, path: &str, question: &Value, limit: u64) -> Result<Vec<u8>, NoAnswer> {
        Ok(self.client.post(&self.address, path, &question.to_string(), limit)?)
    }

    /// The price of a name in each currency of the registrar.
    pub fn price(
        &self,
        question: Question,
        renewal: bool,
    ) -> Result<Result<BTreeMap<String, String>, Reason>, NoAnswer> {
        let Question { root, name, term } = question;
        let question = json!({ "root": root.to_lower_hex_string(), "name": name, "term": term, "renewal": renewal });
        let answer = self.ask("/v1/price", &question, MAX_TEXT)?;
        or_no(&answer, |Prices { amounts }| Ok(amounts))
    }

    /// Orders a name and gives the offer.
    pub fn order(
        &self,
        question: Question,
        currency: Currency,
        refund: &str,
        token: Token,
    ) -> Result<Result<SignedOffer, Reason>, NoAnswer> {
        let Question { root, name, term } = question;
        let (root, currency) = (root.to_lower_hex_string(), currency.to_string());
        let mut question = json!({ "root": root, "name": name, "term": term, "currency": currency, "refund": refund });
        let (field, token) = match token {
            Token::New(Sale { first_coin, time, random_number }) => {
                let (txid, vout, random) = (first_coin.txid, first_coin.vout, random_number.to_string());
                ("first", json!({ "txid": txid, "vout": vout, "time": time, "random": random }))
            }
            Token::Named(id) => ("token", json!(id.to_lower_hex_string())),
        };
        question[field] = token;
        let answer = self.ask("/v1/order", &question, MAX_TEXT)?;
        or_no(&answer, |Offered { offer }| SignedOffer::parse(&offer).map_err(|_| NoAnswer::Form))
    }

    /// Hands a payment in, or asks for news about it.
    pub fn pay(
        &self,
        offer: &[u8; 32],
        transaction: &Transaction,
        consignment: Option<&[u8]>,
    ) -> Result<Said, NoAnswer> {
        let transaction = consensus::encode::serialize_hex(transaction);
        let mut question = json!({ "offer": offer.to_lower_hex_string(), "transaction": transaction });
        if let Some(file) = consignment {
            question["consignment"] = json!(STANDARD.encode(file));
        }
        read_said(&self.ask("/v1/payment", &question, MAX_FILES)?)
    }
}

fn read<T: DeserializeOwned>(answer: &[u8]) -> Result<T, NoAnswer> {
    serde_json::from_slice(answer).map_err(|_| NoAnswer::Form)
}

/// The answer in its form, or a refusal.
fn or_no<F: DeserializeOwned, T>(
    answer: &[u8],
    take: impl FnOnce(F) -> Result<T, NoAnswer>,
) -> Result<Result<T, Reason>, NoAnswer> {
    match read::<No>(answer) {
        Ok(No { no }) => Ok(Err(no)),
        Err(_) => take(read(answer)?).map(Ok),
    }
}

fn read_said(answer: &[u8]) -> Result<Said, NoAnswer> {
    let SaidForm { yes, no, append, refund } = read(answer)?;
    let bytes = |text: String| STANDARD.decode(text).map_err(|_| NoAnswer::Form);
    match (yes, &no) {
        (Some(true), None) => {}
        // an append stands only beside a yes
        (None, Some(_)) if append.is_none() => {}
        _ => return Err(NoAnswer::Form),
    }
    let append = append.map(|WrittenForm { txid, file }| bytes(file).map(|file| Written { txid, file })).transpose()?;
    let refund = refund.map(|RefundForm { txid, consignment }| {
        consignment.map(bytes).transpose().map(|consignment| Refund { txid, consignment })
    });
    Ok(Said { no, append, refund: refund.transpose()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answers of the examples to this request.
    fn answers(request: &str) -> Vec<Vec<u8>> {
        let file: Value = serde_json::from_str(include_str!("../../../spec/messages.json")).unwrap();
        let messages = file["messages"].as_array().unwrap();
        let answers = messages.iter().filter(|message| message["request"] == request);
        answers
            .flat_map(|message| message["answers"].as_array().unwrap())
            .map(|a| a["body"].to_string().into())
            .collect()
    }

    #[test]
    fn the_answers_of_the_examples_are_read() {
        let said: Vec<_> = answers("POST /v1/payment").iter().map(|answer| read_said(answer).unwrap()).collect();
        let parts = |said: &Said| {
            let no = said.no.as_ref().map(Reason::to_string);
            (no, said.append.is_some(), said.refund.as_ref().map(|refund| refund.consignment.is_some()))
        };
        let no = |reason: &str| Some(reason.to_owned());
        let bitcoin = [
            (None, false, None),
            (None, true, None),
            (None, false, Some(false)),
            (no("late"), false, None),
            (no("late"), false, Some(false)),
        ];
        assert_eq!(said[..5].iter().map(parts).collect::<Vec<_>>(), bitcoin);
        assert_eq!(said[5..].iter().map(parts).filter(|(_, _, refund)| *refund == Some(true)).count(), 2);
        let prices = answers("POST /v1/price");
        let price = |answer: &[u8]| or_no(answer, |Prices { amounts }| Ok(amounts)).unwrap();
        assert_eq!(price(&prices[0]).unwrap()["bitcoin"], "20000");
        assert_eq!(price(&prices[1]), Err(Reason::from("taken".to_owned())));
        for answer in answers("POST /v1/order") {
            let offer = or_no(&answer, |Offered { offer }| SignedOffer::parse(&offer).map_err(|_| NoAnswer::Form));
            assert!(offer.is_ok());
        }
    }

    #[test]
    fn an_unclear_answer_is_no_answer() {
        for wrong in [
            "",
            "{}",
            "null",
            r#"{"yes":false}"#,
            r#"{"yes":true,"no":"late"}"#,
            r#"{"yes":true,"more":1}"#,
            r#"{"yes":true,"append":{"txid":"00","file":""}}"#,
            r#"{"yes":true,"refund":{"txid":"cb080b827c705ea65ea2c901f887c1ded47eeef2421bb7ab7da6ad1ae6d8d1d4","consignment":"?"}}"#,
            r#"{"no":"late","append":{"txid":"cb080b827c705ea65ea2c901f887c1ded47eeef2421bb7ab7da6ad1ae6d8d1d4","file":""}}"#,
        ] {
            assert_eq!(read_said(wrong.as_bytes()), Err(NoAnswer::Form), "{wrong}");
        }
        let said = read_said("{\"no\":\"a\\u001b[2Jb\"}".as_bytes()).unwrap();
        assert!(!said.no.unwrap().to_string().contains('\u{1b}'));
    }
}
