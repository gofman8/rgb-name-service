//! The writer and the real nameservers: an append that holds its payment can give way, and its payer can change its own
//! signature. Neither stops the log.
mod common;

use std::net::TcpListener;
use std::{fs, thread};

use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::Signature;
use bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut, Witness};
use common::office::{Office, TestSales};
use common::{PAYER, pays, renewal, secret_file};
use rgb_names::audit_log::Id;
use rgb_names_check::{equal, holds};
use rgb_names_nameserver::Nameserver;
use rgb_names_nameserver::clock::Clock;
use rgb_names_nameserver::config::Config;
use rgb_names_nameserver::http::{self, More};
use rgb_names_registrar::journal::Built;
use rgb_names_registrar::writer::{Step, Writer};
use rgb_names_testkit::{TestPayer, sale};
use rgbstd::containers::WitnessBundle;
use serde_json::{Value, json};

/// The coin of a payer, what the registrar gets, and the fee.
const MONEY: u64 = 40_000;
const PRICE: u64 = 10_000;
const FEE: u64 = 1_000;
/// A nameserver keeps no more appends without a block than this for one log.
const KEPT: usize = 100;

/// The registrar has sold the name alice, the sale has a block, and two real nameservers show the log at these addresses.
fn office() -> (Office, TestSales, Vec<String>) {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.pay(sale("alice", 1, 120), 1_000);
    office.sent(&mut sales);
    office.lab.core.mine();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    office.sync();
    let urls = [0, 1].map(|n| start_nameserver(&office, n)).to_vec();
    change_nameservers(&office, &urls);
    (office, sales, urls)
}

/// Starts the program on the node of the test. Gives its address.
fn start_nameserver(office: &Office, number: usize) -> String {
    let folder = office.lab.path(&format!("nameserver-{number}"));
    fs::create_dir_all(&folder).unwrap();
    secret_file(&folder.join("login"), "user:word");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let config = json!({
        "network": "regtest", "url": format!("http://{address}"), "listen": address,
        "database": folder.join("store"), "logRoot": { "id": office.lab.root() }, "freeRoot": false, "pollSeconds": 1,
        "source": { "core": { "url": office.lab.core.url, "loginFile": folder.join("login") } },
        "limits": { "writesPerMinute": 1_000_000, "readsPerMinute": 1_000_000 },
    });
    let config: Config = serde_json::from_value(config).unwrap();
    let nameserver = Nameserver::open(config, Clock::default()).unwrap();
    thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap().block_on(async {
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let _tasks = nameserver.start().unwrap();
            http::serve(nameserver.clone(), More::default(), listener).await.unwrap();
        });
    });
    format!("http://{address}")
}

fn change_nameservers(office: &Office, urls: &[String]) {
    let path = office.folder.join("settings.json");
    let mut settings: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    settings["log"]["nameservers"] = json!(urls);
    fs::write(path, settings.to_string()).unwrap();
}

/// A payer hands in the renewal of alice with this coin.
fn renew(office: &Office, sales: &mut TestSales, coin: OutPoint) -> (Id, WitnessBundle) {
    let line = renewal(&office.lab, "alice", 1, 140);
    let change = pays(&TestPayer::new(PAYER).script(), MONEY - PRICE - FEE);
    let new = office.lab.paid(line.clone(), &[coin], &[pays(&ScriptBuf::new_op_return([9; 32]), PRICE), change]);
    (sales.pay_inside(line, 1_000, office.lab.log().part(&new)), new)
}

/// The nameservers have each append, and then the payer spends its coin in another transaction with a higher fee.
fn in_and_out(office: &Office, sales: &mut TestSales, writer: &mut Writer, count: usize) {
    let payer = TestPayer::new(PAYER);
    let coins = office.lab.core.pay(&vec![pays(&payer.script(), MONEY); count]);
    for coin in (0..count as u32).map(|n| OutPoint::new(coins, n)) {
        let (offer, new) = renew(office, sales, coin);
        let sent = writer.step(sales).unwrap();
        assert!(matches!(sent, Step::Sent { tx, .. } if tx == new.tx.compute_txid()), "{sent:?}");
        let elsewhere = payer.spend(coin, &office.lab.output(coin), vec![pays(&payer.script(), MONEY - 2 * FEE)]);
        office.lab.core.send(&elsewhere).unwrap();
        let step = writer.step(sales).unwrap();
        assert!(matches!(&step, Step::GaveWay { offer: own, .. } if *own == offer), "{step:?}");
    }
}

#[test]
fn appends_that_gave_way_leave_room_for_the_next_line() {
    let (office, mut sales, _) = office();
    let mut writer = office.writer();
    in_and_out(&office, &mut sales, &mut writer, KEPT);
    sales.sell("other", 1);
    let step = writer.step(&mut sales).unwrap();
    let is_sent = matches!(step, Step::Sent { .. });
    holds("REQ-142", "room-behind-appends-that-gave-way", is_sent, format!("behind {KEPT} of them: {step:?}"));
}

/// The same append with another good signature of the payer, so it has the same ID.
fn signed_again(office: &Office, signed: &Transaction) -> Transaction {
    let mut other = signed.clone();
    let spent: Vec<_> = other.input.iter().map(|input| office.lab.output(input.previous_output)).collect();
    let secp = Secp256k1::new();
    let key = Keypair::from_seckey_slice(&secp, &[PAYER; 32]).unwrap().tap_tweak(&secp, None).to_keypair();
    let sighash_type = TapSighashType::All;
    let hash = SighashCache::new(&other).taproot_key_spend_signature_hash(1, &Prevouts::All(&spent), sighash_type);
    let signature = secp.sign_schnorr_no_aux_rand(&Message::from(hash.unwrap()), &key);
    other.input[1].witness = Witness::p2tr_key_spend(&Signature { signature, sighash_type });
    assert_eq!(other.compute_txid(), signed.compute_txid());
    assert_ne!(other.compute_wtxid(), signed.compute_wtxid());
    other
}

/// The payer has the append from the first nameserver before the program sends it, and the network has it with another
/// signature of the payer. The second nameserver takes this version from its node, so the next line does not wait for a
/// block.
#[test]
fn another_signature_of_the_payer_stops_nothing() {
    let (office, mut sales, urls) = office();
    change_nameservers(&office, &urls[..1]);
    let coin = office.lab.payer_coin(MONEY);
    let (offer, new) = renew(&office, &mut sales, coin);
    sales.is_broken = true;
    assert!(office.step(&mut sales).unwrap_err().contains("the disk is full"));
    sales.is_broken = false;
    let signed = office.journal().last().unwrap().tx().clone();
    assert_eq!(signed.compute_txid(), new.tx.compute_txid());
    office.lab.core.send(&signed_again(&office, &signed)).unwrap();
    change_nameservers(&office, &urls);
    sales.sell("other", 1);
    let mut writer = office.writer();
    let steps: Vec<_> = (0..3).map(|_| writer.step(&mut sales).unwrap()).collect();
    let next = steps.iter().find_map(|step| match step {
        Step::Sent { tx, .. } if *tx != new.tx.compute_txid() => Some(*tx),
        _ => None,
    });
    let is_good = next.is_some() && sales.answer_of(&offer) == Some(new.tx.compute_txid());
    holds("REQ-142", "other-signature-of-the-payer-stops-nothing", is_good, format!("{steps:?}"));
}

/// The payer spends the coin of its append elsewhere, gives it back behind the next line, and spends it once more. The log
/// goes on each time without a block.
#[test]
fn a_payment_that_comes_back_stops_nothing() {
    let (office, mut sales, _) = office();
    let (payer, core) = (TestPayer::new(PAYER), &office.lab.core);
    let coins = core.pay(&vec![pays(&payer.script(), MONEY); 2]);
    let [own, other] = [0, 1].map(|n| (OutPoint::new(coins, n), pays(&payer.script(), MONEY)));
    let mut writer = office.writer();
    let mut sent = |sales: &mut TestSales| {
        let steps: Vec<_> = (0..4).map(|_| writer.step(sales).unwrap()).take_while(|step| step.goes_on()).collect();
        let last = steps.iter().rev().find_map(|step| if let Step::Sent { tx, .. } = step { Some(*tx) } else { None });
        (last, steps)
    };
    let away = |coins: &[(OutPoint, TxOut)], fee: u64| {
        let rest = MONEY * coins.len() as u64 - fee;
        core.send(&payer.spend_all(coins, vec![pays(&payer.script(), rest)])).unwrap();
    };

    let (offer, new) = renew(&office, &mut sales, own.0);
    let (first, paid) = (sent(&mut sales).0, new.tx.compute_txid());
    assert_eq!(first, Some(paid));
    let signed = core.waiting().into_iter().find(|tx| tx.compute_txid() == paid).unwrap();
    away(&[own.clone(), other.clone()], 3 * FEE);
    sales.sell("other", 1);
    let line = sent(&mut sales);
    // the coin is free again, and the append comes back in place of the line
    away(std::slice::from_ref(&other), 6 * FEE);
    core.send(&signed).unwrap();
    sales.sell("next", 1);
    let behind = sent(&mut sales);
    away(std::slice::from_ref(&own), 20 * FEE);
    let again = sent(&mut sales);
    core.mine();
    let in_block = office.journal().into_iter().filter(|built| core.place(&built.id()).is_some());
    let label = |built: Built| Some(String::from_utf8(built.line()?.label()?.into()).unwrap());
    let labels: Vec<_> = in_block.filter_map(label).collect();
    let is_void = sales.voided.iter().any(|(own, _)| *own == offer);
    let fact = format!("{:?}, then {:?}, then {:?}", line.1, behind.1, again.1);
    let found = (labels.join(" "), is_void);
    equal("REQ-142", "payment-that-comes-back-stops-nothing", found, ("alice other0 next0".into(), true), fact);
}
