//! `spec/messages.json` belongs to `spec/messages.md`, and its examples belong together.
use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::address::{Address, NetworkUnchecked};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL};
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::taproot::TaprootBuilder;
use bitcoin::{Network, OutPoint, ScriptBuf, Transaction, XOnlyPublicKey};
use rgb_names::offer::{Currency, Promise, SignedOffer};
use rgb_names::text::{Signed, Signer};
use rgb_names::token::{Sale, sold_token_id};
use rgb_names::uri::{self, InvoiceState};
use rgbcore::ChainNet;
use serde_json::Value;

const RULES: &str = include_str!("../../../spec/messages.md");

fn golden() -> Value {
    serde_json::from_str(include_str!("../../../spec/messages.json")).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_else(|| panic!("no text {key} in {value}"))
}

fn id(hex: &str) -> [u8; 32] {
    FromHex::from_hex(hex).unwrap()
}

/// The questions of one request with their answers.
fn examples<'a>(golden: &'a Value, request: &str) -> Vec<&'a Value> {
    golden["messages"].as_array().unwrap().iter().filter(|m| m["request"] == request).collect()
}

/// The fields of each different answer to a request.
fn answers(golden: &Value, request: &str) -> BTreeSet<String> {
    let all = examples(golden, request);
    let answers = all.iter().flat_map(|m| m["answers"].as_array().unwrap());
    let fields = |body: &Value| match body.as_object() {
        Some(fields) => fields.keys().cloned().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(" "),
        None => "file".into(),
    };
    answers.map(|a| format!("{} {}", a["status"], fields(&a["body"]))).collect()
}

/// `multi_a(2, ...)` of a descriptor.
fn two_of(keys: &[XOnlyPublicKey]) -> ScriptBuf {
    let start = Builder::new().push_x_only_key(&keys[0]).push_opcode(OP_CHECKSIG);
    let all = keys[1..].iter().fold(start, |script, key| script.push_x_only_key(key).push_opcode(OP_CHECKSIGADD));
    all.push_int(2).push_opcode(OP_NUMEQUAL).into_script()
}

#[test]
fn the_keys_and_the_two_addresses() {
    let golden = golden();
    let secp = Secp256k1::new();
    let keys = |who: &str| -> Vec<XOnlyPublicKey> {
        let read = |key: &Value| {
            let pair = Keypair::from_seckey_str(&secp, text(key, "secret")).unwrap();
            assert_eq!(pair.x_only_public_key().0.to_string(), text(key, "public"));
            pair.x_only_public_key().0
        };
        golden["keys"][who].as_array().unwrap().iter().map(read).collect()
    };
    let (daily, offline) = (keys("daily"), keys("offline"));
    assert_eq!((daily.len(), offline.len(), keys("offer").len()), (3, 3, 1));

    let no_key = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    assert!(RULES.contains(no_key));
    let script = |leaves: Vec<(u8, ScriptBuf)>| {
        let tree = TaprootBuilder::with_huffman_tree(leaves.into_iter().map(|(weight, leaf)| (weight.into(), leaf)));
        let spend = tree.unwrap().finalize(&secp, no_key.parse().unwrap()).unwrap();
        ScriptBuf::new_p2tr_tweaked(spend.output_key()).to_hex_string()
    };
    let scripts = &golden["scripts"];
    assert_eq!(script(vec![(1, two_of(&daily)), (1, two_of(&offline))]), text(scripts, "log"));
    assert_eq!(script(vec![(1, two_of(&offline))]), text(scripts, "link"));
    assert_eq!(text(scripts, "log"), "51204ffb8e597e450e38a09355dd63f8ea4d58ddb93754fa19ee86b2826b95a00165");
    assert_eq!(text(scripts, "link"), "5120c54ed98bf9d152f2ccef56e76988aaf657a59217c40be7d982eda8f72ec91615");
}

#[test]
fn each_request_has_an_example_of_each_answer() {
    let golden = golden();
    let in_rules: BTreeSet<&str> =
        RULES.split('`').filter(|word| ["GET /v1/", "POST /v1/"].iter().any(|start| word.starts_with(start))).collect();
    let messages = golden["messages"].as_array().unwrap();
    assert_eq!(messages.iter().map(|m| text(m, "request")).collect::<BTreeSet<_>>(), in_rules);

    for (request, expected) in [
        ("POST /v1/price", vec!["200 amounts", "200 amounts feeRate", "200 no"]),
        ("POST /v1/order", vec!["200 no", "200 offer"]),
        (
            "POST /v1/payment",
            vec!["200 append yes", "200 no", "200 no refund", "200 refund yes", "200 transaction yes", "200 yes"],
        ),
        ("POST /v1/sign", vec!["200 later", "200 no", "200 signatures"]),
        ("GET /v1/root", vec!["200 logs network others root tip"]),
        ("POST /v1/root", vec!["200 taken", "404 error reason"]),
        ("GET /v1/logs/{id}?after={txid}", vec!["200 file", "404 error reason"]),
        ("POST /v1/logs/{id}", vec!["200 taken", "404 error reason", "409 error reason"]),
        ("GET /v1/names/{name}", vec!["200 consignment name root texts"]),
        ("POST /v1/names/{name}", vec!["200 name texts", "409 error name reason texts", "422 check error reason"]),
    ] {
        assert_eq!(answers(&golden, request), expected.into_iter().map(str::to_owned).collect(), "{request}");
    }
    // the body that a nameserver takes is a part of the answer that it gives
    let [shown, given] = ["GET /v1/root", "POST /v1/root"].map(|request| examples(&golden, request)[0]);
    assert_eq!(given["question"]["others"], shown["answers"][0]["body"]["others"]);
    // each reason and each word of a refusal stands in the document
    for answer in messages.iter().flat_map(|m| m["answers"].as_array().unwrap()) {
        let word = answer["body"]["no"].as_str().or(answer["body"]["error"].as_str());
        assert!(word.is_none_or(|word| RULES.contains(&format!("`{word}`"))), "{word:?}");
    }
}

#[test]
fn the_messages_of_a_sale_and_of_a_renewal() {
    let golden = golden();
    let key = id(text(&golden["keys"]["offer"][0], "public"));
    let (prices, orders) = (examples(&golden, "POST /v1/price"), examples(&golden, "POST /v1/order"));
    let payments = examples(&golden, "POST /v1/payment");
    assert_eq!((orders.len(), payments.len()), (3, 4));
    for i in 0..2 {
        let (order, payment) = (&orders[i]["question"], &payments[i]["question"]);
        let signed = SignedOffer::parse(text(&orders[i]["answers"][0]["body"], "offer")).unwrap();
        assert_eq!(signed.verify(&key), Ok(()));
        let offer = signed.offer();
        let entry = &golden["offers"][i];
        assert_eq!(signed.write(), format!("{}\nsig:{}", text(entry, "text"), text(entry, "signature")));
        assert_eq!((offer.root, &offer.label[..]), (id(text(order, "root")), text(order, "name")));
        assert_eq!(
            (offer.currency.to_string(), offer.refund.as_deref().unwrap()),
            (text(order, "currency").into(), text(order, "refund"))
        );
        let price = &prices[0]["answers"][0]["body"]["amounts"][text(order, "currency")];
        assert_eq!(price.as_str(), Some(&offer.amount.to_string()[..]));
        assert_eq!(text(payment, "offer"), offer.digest().to_lower_hex_string());

        let transaction = Vec::from_hex(text(payment, "transaction")).unwrap();
        let transaction: Transaction = bitcoin::consensus::deserialize(&transaction).unwrap();
        assert!(!transaction.input[0].witness.is_empty());
        if offer.currency == Currency::Bitcoin {
            let first = &order["first"];
            let sale = Sale {
                first_coin: OutPoint::from_str(&format!("{}:{}", text(first, "txid"), first["vout"])).unwrap(),
                time: first["time"].as_i64().unwrap(),
                random_number: text(first, "random").parse().unwrap(),
            };
            let token = sold_token_id(&offer.root, ChainNet::BitcoinRegtest, &offer.label, &sale).unwrap();
            assert_eq!(offer.token, token);
            let script = |address: &str| {
                let address: Address<NetworkUnchecked> = address.parse().unwrap();
                address.require_network(Network::Regtest).unwrap().script_pubkey()
            };
            let pays = |output: &&bitcoin::TxOut| output.script_pubkey == script(&offer.pay_to);
            let paid: Vec<_> = transaction.output.iter().filter(pays).map(|output| output.value.to_sat()).collect();
            assert_eq!(paid, [offer.amount]);
            assert_ne!(script(&offer.pay_to), script(offer.refund.as_ref().unwrap()));
            assert!(payment.get("consignment").is_none());
        } else {
            assert_eq!(text(order, "token"), offer.token.to_lower_hex_string());
            let read = |invoice: &str| uri::invoice(&uri::from_invoice(invoice).unwrap()).unwrap();
            let (pay_to, refund) = (read(&offer.pay_to), read(offer.refund.as_ref().unwrap()));
            for invoice in [&pay_to, &refund] {
                let asset = Currency::Asset(invoice.asset.unwrap().to_byte_array());
                assert_eq!((invoice.network, asset), (ChainNet::BitcoinRegtest, offer.currency));
                assert!(invoice.text.contains(":wvout:") && !invoice.text.contains("endpoints="));
            }
            let Some(InvoiceState::Amount(units)) = pay_to.amount else { panic!("no amount") };
            assert_eq!((units.value(), refund.amount), (offer.amount, None));
            assert!(payment["consignment"].is_string());
        }
    }
    // the record that a nameserver gives is one of the first holder of this token
    let name = &examples(&golden, "GET /v1/names/{name}")[0]["answers"][0]["body"];
    let record = Signed::parse(name["texts"][0].as_str().unwrap()).unwrap();
    let first = &orders[0]["question"]["first"];
    let Signer::Output(holder) = record.statement().signer else { panic!("no output") };
    assert_eq!(holder.to_string(), format!("{}:{}", text(first, "txid"), first["vout"]));
    assert_eq!((record.statement().root, &record.statement().name[..]), (id(text(name, "root")), text(name, "name")));
}

#[test]
fn the_messages_of_an_exchange() {
    let golden = golden();
    let (prices, orders) = (examples(&golden, "POST /v1/price"), examples(&golden, "POST /v1/order"));
    let (order, payment) = (orders[2], examples(&golden, "POST /v1/payment")[2]);
    let entry = &golden["offers"][2];
    let signed = SignedOffer::parse(text(&order["answers"][0]["body"], "offer")).unwrap();
    assert_eq!(signed.write(), format!("{}\nsig:{}", text(entry, "text"), text(entry, "signature")));
    assert_eq!(signed.verify(&id(text(&golden["keys"]["offer"][0], "public"))), Ok(()));
    let offer = signed.offer();
    assert!(offer.is_exchange() && offer.pay_until > offer.append_until);
    assert_eq!(offer.promise, Some(Promise { term: 55, amount: 20, until: 256 }));
    for question in [&prices[1]["question"], &order["question"]] {
        assert_eq!((&question["exchange"], &question["term"]), (&true.into(), &55.into()));
    }
    for field in ["refund", "first", "token"] {
        assert!(order["question"].get(field).is_none(), "{field}");
    }

    let read = |hex: &str| -> Transaction { bitcoin::consensus::encode::deserialize_hex(hex).unwrap() };
    let (asked, done) = (&payment["question"], &payment["answers"][0]["body"]);
    assert_eq!(text(asked, "offer"), offer.digest().to_lower_hex_string());
    let (asked, done) = (read(text(asked, "transaction")), read(text(done, "transaction")));
    let first = &orders[0]["question"]["first"];
    let coin = OutPoint::from_str(&format!("{}:{}", text(first, "txid"), first["vout"])).unwrap();
    assert_eq!((asked.input[0].previous_output, asked.compute_txid()), (coin, done.compute_txid()));
    let signed = |tx: &Transaction| tx.input.iter().map(|input| !input.witness.is_empty()).collect::<Vec<_>>();
    assert_eq!((signed(&asked), signed(&done)), (vec![false, true], vec![true, true]));
}

/// The renewal of the second offer, whose payment stands in the next append of the log.
#[test]
fn the_messages_of_a_renewal_inside_its_append() {
    let golden = golden();
    let payment = examples(&golden, "POST /v1/payment")[3];
    let (question, written) = (&payment["question"], &payment["answers"][1]["body"]["append"]);
    let offer = SignedOffer::parse(&format!(
        "{}\nsig:{}",
        text(&golden["offers"][1], "text"),
        text(&golden["offers"][1], "signature")
    ));
    let signed = offer.unwrap();
    let offer = signed.offer();
    assert_eq!(text(question, "offer"), offer.digest().to_lower_hex_string());
    assert!(question["consignment"].is_string() && question["append"].is_string());
    let price = examples(&golden, "POST /v1/price")[2];
    assert_eq!([&price["question"]["renewal"], &price["question"]["append"]], [&Value::from(true); 2]);
    let amount = &price["answers"][0]["body"]["amounts"][offer.currency.to_string()];
    assert_eq!(amount.as_str(), Some(&offer.amount.to_string()[..]));

    let tx: Transaction = bitcoin::consensus::encode::deserialize_hex(text(question, "transaction")).unwrap();
    assert_eq!(text(written, "txid"), tx.compute_txid().to_string());
    // the payer has signed its own input, and the log coin waits for the signers
    assert_eq!(tx.input.iter().map(|input| !input.witness.is_empty()).collect::<Vec<_>>(), [false, true]);
    let keys = question["keys"].as_array().unwrap().iter().map(|key| XOnlyPublicKey::from_str(key.as_str().unwrap()));
    assert_eq!(keys.filter(Result::is_ok).count(), tx.input.len() - 1);
    assert!(tx.output[0].script_pubkey.is_op_return() && tx.output[0].value == bitcoin::Amount::ZERO);
    assert_eq!(tx.output[1].script_pubkey.to_hex_string(), text(&golden["scripts"], "log"));
    let invoice = uri::invoice(&uri::from_invoice(&offer.pay_to).unwrap()).unwrap();
    assert!(invoice.text.contains(":wvout:"));
    assert!(tx.lock_time.to_consensus_u32() < offer.pay_until);
}
