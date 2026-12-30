//! How a renewal ends whose payment stands in an append, when this append or its log coin does not stay in the chain.
mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{OutPoint, Txid, Witness};
use common::door::Pass;
use common::person::{COIN, confirm, step};
use common::renewer::{
    BLOCKS, Case, NAME, RATE, State, TRIES, did, is_accepted, is_moved, is_overtaken, is_sent, sell, takes_back,
};
use common::stand::{CONFIRMATIONS, Paying, TERM, UNITS, address, ask, script, wait};
use common::{PAYER, pays, secret_file};
use rgb_names::audit_log::Line;
use rgb_names::clock::now;
use rgb_names_chain::Limits;
use rgb_names_check::holds;
use rgb_names_testkit::{TestPayer, entry, sale, server};
use rgb_names_wallet::{Deed, End, Kind, News, OrderRequest, RestoreOrder, Settings, Wallet};
use rgbstd::containers::WitnessBundle;
use serde_json::{Value, json};

/// Both fees of a transaction that takes a payment back are far below this.
const LITTLE: u64 = 10_000;
/// A step that waits for the registrar comes this often.
const POLL: Duration = Duration::from_millis(50);
const PATIENCE: Duration = Duration::from_secs(30);

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

impl Case {
    /// One step of the wallet, which can also fail.
    fn try_step(&mut self) -> Vec<News> {
        self.publish();
        let news = step(self.wallet());
        self.news.extend(news.clone());
        news
    }

    /// Steps until the condition holds, with a new block in front of each step.
    fn steps_until(&mut self, is_it: impl Fn(&Self) -> bool) -> bool {
        let start = Instant::now();
        while !is_it(self) && start.elapsed() < PATIENCE {
            self.stand.core().mine();
            self.try_step();
            thread::sleep(POLL);
        }
        is_it(self)
    }

    /// The order ends soon behind its last append block, with a step of the wallet in each block.
    fn ends(&mut self, number: u32) -> bool {
        let last = self.offer(number).append_until + 6 * CONFIRMATIONS;
        while self.file(number)["end"].is_null() && self.stand.core().height() < last {
            self.stand.core().mine();
            self.try_step();
        }
        !self.file(number)["end"].is_null()
    }

    /// The order has ended without a payment, and the wallet can use everything again. It paid at most a way back.
    fn ends_for_nothing(&mut self, number: u32, case: &str, before: &State) {
        let has_ended = self.ends(number);
        let (after, held, sends) = (self.state(), self.held(), self.wallet().state().sends.len());
        let is_back = after.units == before.units && after.bitcoin + LITTLE > before.bitcoin;
        let is_free = is_back && held == (vec![], 0) && sends == 0;
        let last: Vec<_> = self.news.iter().rev().take(3).map(News::to_string).collect();
        let (height, until) = (self.stand.core().height(), self.offer(number).append_until);
        let fact = format!(
            "ended {has_ended} in block {height}, last append block {until}; {before:?} then {after:?}, held {held:?}, \
             {sends} open; {last:?}"
        );
        holds("REQ-143", &self.name(case), has_ended && is_free, fact);
    }

    /// The order of a renewal for another name of the wallet. Gives its file.
    fn order_other(&mut self, name: &str, token: [u8; 32]) -> PathBuf {
        let kind = Kind::Renewal { token: Some(token), pay_first: false };
        let (currency, at_most) = (self.currency, u64::MAX);
        let order = OrderRequest { name, term: TERM, currency, kind, fee_rate: Some(RATE), at_most };
        let number = self.wallet().order(&order, now()).unwrap();
        self.person.path().join("orders").join(format!("{number:04}-{name}.json"))
    }

    /// The wallet, which has no own node, trusts this server.
    fn trust(&mut self, server: &str) {
        self.wallet = None;
        let path = self.person.path().join("settings.json");
        let mut settings = read(&path);
        (settings["core"], settings["trustElectrum"], settings["electrum"]) = (Value::Null, true.into(), server.into());
        fs::write(&path, settings.to_string()).unwrap();
        self.wallet = Some(self.person.wallet());
    }

    /// Another payer renews its own name with a payment inside the append. Gives the append and the coin that paid.
    fn other_payer(&mut self, token: [u8; 32]) -> (WitnessBundle, OutPoint) {
        let (root, token) = (self.stand.office.lab.root(), token.to_lower_hex_string());
        let offer = self.stand.offer(&json!({
            "root": root, "name": "other", "term": TERM, "currency": "bitcoin", "refund": address(1), "token": token,
        }));
        let own = offer.offer();
        let line = Line::Renewal { label: own.label.clone().into(), token: own.token, end: own.end };
        let coin = self.stand.office.lab.payer_coin(60_000);
        self.stand.office.sync();
        let change = pays(&TestPayer::new(PAYER).script(), 60_000 - own.amount - 1_000);
        let append = self.stand.office.lab.paid(line, &[coin], &[pays(&script(&own.pay_to), own.amount), change]);
        let (part, keys) = (self.stand.office.lab.log().part(&append), vec![TestPayer::new(PAYER).key()]);
        let paying = Paying { append: Some(part), keys, ..append.tx.clone().into() };
        assert_eq!(self.stand.pay(&offer, &paying)["yes"], true);
        let is_it = |id: Txid| id == append.tx.compute_txid();
        wait("the other append", || {
            self.stand.core().waiting().iter().any(|tx| is_it(tx.compute_txid())).then_some(())
        });
        (append, coin)
    }
}

/// The append of the wallet waits behind the one of another payer, who spends the coin elsewhere for a higher fee.
fn its_log_coin_never_comes(in_units: bool) {
    let mut case = Case::new(in_units);
    let other = sell(&case.stand, "other", BLOCKS).token;
    confirm(case.stand.core());
    let before = case.state();
    let (first, coin) = case.other_payer(other);
    let number = case.order();
    case.until("the append", is_sent);
    let payment = case.payments(number).pop().unwrap().tx;
    assert_eq!(payment.input[0].previous_output, OutPoint::new(first.tx.compute_txid(), 1));
    let payer = TestPayer::new(PAYER);
    let elsewhere = payer.spend(coin, &case.stand.office.lab.output(coin), vec![pays(&payer.script(), 30_000)]);
    case.stand.core().send(&elsewhere).unwrap();
    assert_eq!(case.stand.core().waiting(), [elsewhere]);
    case.ends_for_nothing(number, "log-coin-that-never-comes", &before);
}

#[test]
fn a_log_coin_that_never_comes_in_bitcoin() {
    its_log_coin_never_comes(false);
}

#[test]
fn a_log_coin_that_never_comes_in_units() {
    its_log_coin_never_comes(true);
}

/// The network drops the append and asks for a higher fee than this has. So nobody can send it again.
fn is_dropped_for_good(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let number = case.order();
    case.until("the append", is_sent);
    let question = case.door.questions().pop().unwrap();
    case.stand.core().forget();
    case.stand.core().ask_rate(RATE + 5);
    case.mine(TRIES + 1);
    let url = case.stand.url();
    wait("a no", || ask(&url, "payment", &question).ok()?["no"].is_string().then_some(()));
    case.ends_for_nothing(number, "append-that-the-network-drops-for-good", &before);
}

#[test]
fn an_append_that_the_network_drops_for_good_in_bitcoin() {
    is_dropped_for_good(false);
}

#[test]
fn an_append_that_the_network_drops_for_good_in_units() {
    is_dropped_for_good(true);
}

/// A server in front of the real one. It shows a transaction with another text, if there is one.
fn server_with(real: String, other: Arc<Mutex<Option<(Txid, String)>>>) -> String {
    server::electrum(move |method, params| {
        if method == "blockchain.transaction.get"
            && let Some((txid, text)) = &*other.lock().unwrap()
            && params[0] == txid.to_string()
            && params[1] != true
        {
            return Ok(text.clone().into());
        }
        let mut stream = TcpStream::connect(&real).unwrap();
        writeln!(stream, "{}", json!({ "id": 0, "method": method, "params": params })).unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let mut answer: Value = serde_json::from_str(&line).unwrap();
        if answer["error"].is_null() { Ok(answer["result"].take()) } else { Err(answer["error"].take()) }
    })
}

/// A server shows the append once with a signature that is none. The registrar still gets the payment.
fn a_server_invents_a_signature(in_units: bool) {
    let mut case = Case::new(in_units);
    let shown = Arc::new(Mutex::new(None));
    case.trust(&server_with(case.stand.core().electrum(), shown.clone()));
    let before = case.state();
    let number = case.pay_unheard();
    let mut wrong = case.payments(number).pop().unwrap().tx;
    wrong.input[0].witness = Witness::from_slice(&[[1; 64]]);
    *shown.lock().unwrap() = Some((wrong.compute_txid(), serialize_hex(&wrong)));
    let first = case.try_step();
    *shown.lock().unwrap() = None;
    case.door.set(&[Pass::Open]);
    // a wallet that believes the server sees its payment in the network
    let is_paid = case.comes(is_sent) && !case.stand.core().waiting().is_empty() && {
        case.finish();
        case.is_paid_once(number, &before, 0)
    };
    holds("REQ-143", &case.name("server-that-invents-a-signature"), is_paid, format!("behind it {first:?}"));
}

#[test]
fn an_invented_signature_in_bitcoin() {
    a_server_invents_a_signature(false);
}

#[test]
fn an_invented_signature_in_units() {
    a_server_invents_a_signature(true);
}

/// The backup has the first payment, and the lost wallet paid with the second one. So the restored wallet must not say
/// that the renewal cost nothing.
#[test]
fn a_restored_order_does_not_say_that_nothing_was_paid() {
    let mut case = Case::new(false);
    let before = case.state();
    let number = case.pay_unheard();
    let folder = tempfile::tempdir().unwrap();
    let (file, password, new) =
        (folder.path().join("backup"), folder.path().join("password"), folder.path().join("new"));
    secret_file(&password, "a long word");
    case.wallet().backup(&file, &password).unwrap();
    case.other_line();
    case.door.set(&[Pass::Open]);
    case.until("the next payment", is_moved);
    case.until("the append", is_sent);
    case.finish();
    assert!(case.payments(number).len() == 2 && case.is_paid_once(number, &before, 0));
    case.wallet = None;
    let old = case.person.path();
    let settings: Settings = serde_json::from_value(read(&old.join("settings.json"))).unwrap();
    Wallet::restore(&new, &settings, &RestoreOrder { seed: &old.join("seed"), backup: Some((&file, &password)) })
        .unwrap();
    let mut wallet = Wallet::open(&new, Limits::default()).unwrap();
    let mut news = vec![];
    for _ in 0..2 * CONFIRMATIONS {
        news.extend(step(&mut wallet));
        case.stand.core().mine();
    }
    let has_ended = news.contains(&News::Ended(End::OldOrder));
    let is_wrong = |news: &News| {
        did(news, |deed| matches!(deed, Deed::Over { .. } | Deed::Refused { .. }))
            || news.to_string().contains("nothing was paid")
    };
    let said: Vec<_> = news.iter().map(News::to_string).collect();
    let is_true = has_ended && !news.iter().any(is_wrong);
    holds("REQ-143", "restored-order-with-an-old-payment", is_true, format!("{said:?}"));
}

/// The registrar says yes, and the line never comes.
#[test]
fn an_accepted_payment_without_a_line_had_an_answer() {
    let mut case = Case::new(false);
    case.door.set(&[Pass::Says(json!({ "yes": true }))]);
    let number = case.order();
    case.until("a yes", is_accepted);
    case.mine(case.offer(number).append_until + 1 - case.stand.core().height());
    case.until("the way back", takes_back);
    let state = case.wallet().orders()[0].state.clone();
    let is_true = !state.contains("no answer");
    holds("REQ-143", "state-of-an-accepted-payment-without-a-line", is_true, state);
}

/// Two names of the wallet get their renewals at the same time, both on the same log coin at first.
fn renews_two(in_units: bool) {
    let mut case = Case::new(in_units);
    let second = sell(&case.stand, "second", BLOCKS).token;
    confirm(case.stand.core());
    let before = case.state();
    let number = case.order();
    let path = case.order_other("second", second);
    let has_line = |order: &Value| order["answer"] == "yes" && order["append"].is_string();
    let are_written = case.steps_until(|case| has_line(&case.file(number)) && has_line(&read(&path)));
    case.other_line();
    confirm(case.stand.core());
    let has_ended = |order: &Value| order["end"].is_string();
    let have_ended = case.steps_until(|case| has_ended(&case.file(number)) && has_ended(&read(&path)));
    let (after, held) = (case.state(), case.held());
    let units = if in_units { 2 * UNITS } else { 0 };
    let is_good = are_written && have_ended && held == (vec![], 0) && after.units.0 == before.units.0 - units;
    let ends = [&case.file(number)["end"], &read(&path)["end"]].map(Value::to_string);
    holds(
        "REQ-143",
        &case.name("two-names-at-once"),
        is_good,
        format!("{ends:?}; {before:?} then {after:?}, {held:?}"),
    );
}

#[test]
fn two_names_in_bitcoin() {
    renews_two(false);
}

#[test]
fn two_names_in_units() {
    renews_two(true);
}

/// The registrar does not answer for the first name, and the wallet still pays for the second one.
fn pays_for_the_second(in_units: bool) {
    let mut case = Case::new(in_units);
    let second = sell(&case.stand, "second", BLOCKS).token;
    confirm(case.stand.core());
    let number = case.pay_unheard();
    let path = case.order_other("second", second);
    let news: Vec<_> = (0..3).flat_map(|_| case.step()).collect();
    let [first, second] = [case.file(number), read(&path)].map(|order| !order["payment"].is_null());
    let fact = format!("{first} {second}, {news:?}");
    holds("REQ-143", &case.name("second-payment-on-one-log-coin"), first && second, fact);
}

#[test]
fn a_second_payment_on_one_log_coin_in_bitcoin() {
    pays_for_the_second(false);
}

#[test]
fn a_second_payment_on_one_log_coin_in_units() {
    pays_for_the_second(true);
}

/// The wallet has seen its append in a block. Then this leaves the chain, and another line takes the log coin. `behind`:
/// the append in front of it is another one then too, so its log coin never exists. `anew`: the wallet starts again.
fn its_block_leaves(in_units: bool, behind: bool, anew: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    if behind {
        case.other_line();
    }
    let number = case.order();
    case.until("the append", is_sent);
    let height = case.stand.core().mine();
    for _ in 0..2 {
        case.step();
        case.wallet().balance().unwrap();
    }
    if anew {
        case.wallet = None;
        case.wallet = Some(case.person.wallet());
    }
    case.stand.stop();
    case.stand.office.sync();
    let lost = case.stand.office.lab.logs[0].bundles.pop().unwrap();
    assert_eq!(lost.tx, case.payments(number)[0].tx);
    if behind {
        case.stand.office.lab.logs[0].bundles.pop().unwrap();
    }
    case.stand.core().replace(height, vec![vec![], vec![]]);
    case.goes_on_with_another_line();
    let name = match (behind, anew) {
        (true, _) => "block-with-two-appends-leaves",
        (_, true) => "block-with-the-append-leaves-and-the-wallet-starts-again",
        _ => "block-with-the-append-leaves",
    };
    case.ends_for_nothing(number, name, &before);
}

#[test]
fn a_block_with_the_append_leaves_in_bitcoin() {
    its_block_leaves(false, false, false);
}

#[test]
fn a_block_with_the_append_leaves_in_units() {
    its_block_leaves(true, false, false);
}

#[test]
fn a_block_with_the_append_leaves_and_the_wallet_starts_again() {
    its_block_leaves(true, false, true);
}

#[test]
fn a_block_with_two_appends_leaves_in_bitcoin() {
    its_block_leaves(false, true, false);
}

#[test]
fn a_block_with_two_appends_leaves_in_units() {
    its_block_leaves(true, true, false);
}

/// Another line takes the log coin in a block. This leaves the chain, and the append of the wallet has one in its place.
fn wins_after_all(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let number = case.order();
    case.until("the append", is_sent);
    case.stand.stop();
    case.stand.office.sync();
    let first = case.stand.office.lab.logs[0].bundles.pop().unwrap();
    assert_eq!(first.tx, case.payments(number)[0].tx);
    case.goes_on_with_another_line();
    let height = case.stand.core().height();
    case.until("the other line", is_overtaken);
    case.stand.office.lab.logs[0].bundles.pop().unwrap();
    case.hidden.pop().unwrap();
    case.stand.office.lab.logs[0].bundles.push(first.clone());
    case.hidden.push(first.clone());
    case.stand.core().replace(height, vec![vec![first.tx], vec![]]);
    for _ in 0..CONFIRMATIONS {
        case.try_step();
        case.stand.core().mine();
    }
    case.goes_on_with_another_line();
    let has_ended = case.steps_until(|case| case.file(number)["end"].is_string());
    let is_paid = has_ended && case.is_paid_once(number, &before, 0);
    let end = case.file(number)["end"].to_string();
    holds("REQ-143", &case.name("append-that-wins-after-all"), is_paid, end);
}

#[test]
fn an_append_that_wins_after_all_in_bitcoin() {
    wins_after_all(false);
}

#[test]
fn an_append_that_wins_after_all_in_units() {
    wins_after_all(true);
}

/// The coin of the payment comes from somebody who spends the money again in another chain.
#[test]
fn a_payment_ends_when_its_coin_never_existed() {
    let mut case = Case::new(false);
    case.wallet = None;
    let (payer, value) = (TestPayer::new(PAYER), 20 * COIN);
    let coin = case.stand.office.lab.payer_coin(value);
    let output = case.stand.office.lab.output(coin);
    let to = script(&case.person.rgb().address().unwrap());
    let [gift, other] = [to, payer.script()].map(|to| payer.spend(coin, &output, vec![pays(&to, value - 1_000)]));
    let height = case.stand.core().mine_these(std::slice::from_ref(&gift));
    confirm(case.stand.core());
    case.wallet = Some(case.person.wallet());
    let number = case.pay_unheard();
    let payment = case.payments(number).pop().unwrap().tx;
    let coins: Vec<_> = payment.input.iter().skip(1).map(|input| input.previous_output.txid).collect();
    assert_eq!(coins, [gift.compute_txid()]);
    let mut chain = vec![vec![]; (case.stand.core().height() - height + 2) as usize];
    chain[0].push(other);
    case.stand.core().replace(height, chain);
    let has_ended = case.steps_until(|case| case.file(number)["end"].is_string());
    let (is_early, end) =
        (case.stand.core().height() <= case.offer(number).append_until, case.file(number)["end"].take());
    holds("REQ-143", "coin-that-never-existed", has_ended && is_early, format!("{is_early}, {end}"));
}

/// An append with a low fee waits on the log coin, and no block takes it. The registrar could still replace it with the
/// payment.
#[test]
fn a_line_that_waits_for_ever_does_not_hold_the_money() {
    let mut case = Case::new(false);
    let before = case.state();
    let number = case.pay_unheard();
    let payment = case.payments(number).pop().unwrap();
    case.stand.stop();
    case.stand.office.sync();
    let lab = &case.stand.office.lab;
    let other = lab.sign_with_test_keys(lab.append(&[entry(&[sale("next", 99, BLOCKS)])], &[], 250));
    case.stand.core().send(&other.tx).unwrap();
    case.is_quiet = true;
    case.ends_for_nothing(number, "line-that-waits-for-ever", &before);
    let late = case.sign_late(payment);
    let refused = case.stand.core().send(&late.tx);
    holds("REQ-143", "payment-behind-the-way-back", refused.is_err(), format!("{refused:?}"));
}

/// The network asks for a higher fee when the wallet takes its money back, and once more while this waits.
#[test]
fn the_way_back_pays_what_the_network_asks_for() {
    let mut case = Case::new(false);
    let number = case.pay_unheard();
    case.wallet().give_up(NAME, now()).unwrap();
    case.stand.core().ask_rate(50);
    case.until("the way back", takes_back);
    let back = case.wallet().state().sends[0].txid();
    let is_first = case.stand.core().waiting().iter().any(|tx| tx.compute_txid() == back);
    case.stand.core().forget();
    case.stand.core().ask_rate(90);
    let news = case.try_step();
    let raised = case.wallet().take_back(&back, Some(100), now()).unwrap().txid();
    let is_raised = case.stand.core().waiting().iter().any(|tx| tx.compute_txid() == raised);
    let has_ended = case.ends(number);
    let fact = format!("{is_first}, then {news:?}, {is_raised} {has_ended}");
    holds("REQ-143", "way-back-pays-what-the-network-asks-for", is_first && is_raised && has_ended, fact);
}
