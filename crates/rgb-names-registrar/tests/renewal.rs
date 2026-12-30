//! The renewal of a name whose payment stands in the append with its line: the real wallet against the real program of
//! the registrar, which can also be a cheater.
mod common;

use std::sync::atomic::Ordering;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{OutPoint, Transaction};
use common::door::{Door, Pass};
use common::office::DEPTH;
use common::person::{COIN, confirm, spent, step};
use common::renewer::{
    BLOCKS, Case, MOST_COINS, NAME, NEXT, RATE, TRIES, did, has_no_answer, is_accepted, is_final, is_free, is_lost,
    is_moved, is_overtaken, is_sent, sell, sum, takes_back, works,
};
use common::stand::{CONFIRMATIONS, PRICE, Paying, TERM, UNITS, address, ask, script, wait};
use common::{OneLog, PAYER, VALUE, pays};
use rgb_names::audit_log::Line;
use rgb_names::clock::now;
use rgb_names::offer::Currency;
use rgb_names_check::holds;
use rgb_names_testkit::TestPayer;
use rgb_names_wallet::transactions::ASSET_VALUE;
use rgb_names_wallet::{Deed, End, News, Wait, WalletError};
use rgbstd::containers::WitnessBundle;
use serde_json::{Value, json};

/// The coin of another payer and the fee that it pays.
const MONEY: u64 = 60_000;
const FEE: u64 = 1_000;

/// The payment and the line stand in one transaction, whose fee and amount are exact.
fn renews(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let newest_block = case.stand.core().height();
    let number = case.order();
    case.until("the append", is_sent);
    let payments = case.payments(number);
    let tx = &payments[0].tx;
    // the log counts the line from this height on
    assert_eq!(tx.lock_time.to_consensus_u32(), newest_block);
    let coins = spent(case.stand.core(), tx);
    let (offer, fee) = (case.offer(number), sum(&coins) - sum(&tx.output));
    // rgb-lib counts a few bytes more for each input
    let is_exact = (0..=coins.len() as u64).contains(&(fee - tx.vsize() as u64 * RATE));
    let paid = &tx.output[2];
    let is_right = match in_units {
        true => paid.value.to_sat() == ASSET_VALUE,
        false => (paid.value.to_sat(), &paid.script_pubkey) == (PRICE, &script(&offer.pay_to)),
    };
    let log_coin = tx.output[1] == coins[0] && case.stand.office.lab.core.fee(&tx.compute_txid()).is_some();
    case.finish();
    let questions = case.door.questions();
    let is_same = |question: &&Value| {
        question["append"].is_string()
            && deserialize_hex::<Transaction>(question["transaction"].as_str().unwrap()).is_ok()
    };
    let is_asked = !questions.is_empty() && questions.iter().filter(is_same).count() == questions.len();
    let is_paid = payments.len() == 1 && case.is_paid_once(number, &before, 0);
    let is_good = is_exact && is_right && log_coin && is_asked && is_paid;
    let fact = format!("{fee} sat for {} vB, {is_exact} {is_right} {log_coin} {is_asked} {is_paid}", tx.vsize());
    holds("REQ-143", &case.name("payment-and-line-in-one-transaction"), is_good, fact);

    let proved = case.proved(number);
    let is_proved = proved.txid == tx.compute_txid() && proved.offer == offer;
    holds("REQ-143", &case.name("payment-proof-of-an-append"), is_proved, format!("{:?}", proved.promise));
    if in_units {
        // its program takes them at one of its next turns
        case.stand.told("the wallet has the units of the payment");
        case.stand.stop();
        let Currency::Asset(id) = case.currency else { panic!("units") };
        let mut own = case.stand.wallet();
        own.refresh().unwrap();
        let units = own.units(&rgb_names_wallet::rgb::check::asset_id(&id)).unwrap();
        holds("REQ-143", "registrar-has-the-units-of-an-append", units == (UNITS, UNITS), format!("{units:?}"));
    }
}

#[test]
fn a_renewal_in_bitcoin() {
    renews(false);
}

#[test]
fn a_renewal_in_units() {
    renews(true);
}

/// Lines can wait behind the append, so the registrar names the least fee rate for it. It is higher than the one of the
/// user first, and then higher than the estimate of the server.
fn pays_the_least_fee_rate(in_units: bool) {
    const LEAST: u64 = RATE + 3;
    let mut case = Case::with(in_units, |settings| settings["log"]["feeRate"] = LEAST.into());
    let before = case.state();
    case.order();
    case.until("the end of the order", |news| *news == News::Ended(End::FeeRate(LEAST)));
    let is_unpaid = case.is_unpaid(&before, 0) && case.door.questions().is_empty();
    case.fee_rate = None;
    let number = case.order();
    case.until("the append", is_sent);
    let id = case.payments(number).pop().unwrap().tx.compute_txid();
    let (fee, size) = case.stand.core().fee(&id).unwrap();
    case.finish();
    let is_paid = case.is_paid_once(number, &before, 0);
    // rgb-lib counts a few bytes more for each input
    let is_good = is_unpaid && is_paid && (LEAST * size..=LEAST * size + 5).contains(&fee);
    let fact = format!("{fee} sat for {size} vB, {is_unpaid} {is_paid}");
    holds("REQ-143", &case.name("least-fee-rate-of-the-registrar"), is_good, fact);
}

#[test]
fn the_least_fee_rate_in_bitcoin() {
    pays_the_least_fee_rate(false);
}

#[test]
fn the_least_fee_rate_in_units() {
    pays_the_least_fee_rate(true);
}

/// Two other lines take the log coin before the registrar gets the payment. The wallet builds it again for the same
/// offer, and each one spends the bitcoin of the one before.
fn moves_on(in_units: bool) {
    let mut case = Case::new(in_units);
    let mut before = case.state();
    let number = case.pay_unheard();
    // a new payment would need only this larger coin
    let own = script(&case.wallet().address().unwrap());
    case.stand.core().pay(&[pays(&own, 2 * COIN)]);
    before.bitcoin += 2 * COIN;
    for _ in 0..2 {
        case.other_line();
        // the registrar refuses the old payment and does not hear of the next one
        case.door.set(&[Pass::Open, Pass::Shut]);
        case.until("the next payment", is_moved);
    }
    case.door.set(&[Pass::Open]);
    case.until("the append", is_sent);
    let payments = case.payments(number);
    let coins = |witness: &WitnessBundle| {
        witness.tx.input.iter().skip(1).map(|input| input.previous_output).collect::<Vec<OutPoint>>()
    };
    let is_shared = |pair: &[WitnessBundle]| {
        let (old, new) = (coins(&pair[0]), coins(&pair[1]));
        old.iter().filter(|coin| new.contains(coin)).count() >= if in_units { 1 } else { old.len() }
    };
    let is_new = |pair: &[WitnessBundle]| pair[0].tx.input[0].previous_output != pair[1].tx.input[0].previous_output;
    let is_linked = payments.windows(2).all(|pair| is_shared(pair) && is_new(pair));
    let offers = case.news.iter().filter(|news| did(news, |deed| matches!(deed, Deed::Offer { .. }))).count();
    case.finish();
    let is_paid = case.is_paid_once(number, &before, 0);
    let is_good = payments.len() == 3 && is_linked && offers == 1 && is_paid;
    let fact = format!("{} payments, {offers} offer, {is_linked} {is_paid}", payments.len());
    holds("REQ-143", &case.name("built-again-on-the-next-log-coin"), is_good, fact);
}

#[test]
fn a_renewal_in_bitcoin_behind_other_lines() {
    moves_on(false);
}

#[test]
fn a_renewal_in_units_behind_other_lines() {
    moves_on(true);
}

impl Case {
    /// The registrar says yes, and its signers do not answer, so the append gives way.
    fn gives_way(&mut self) -> u32 {
        self.signers.iter().for_each(|signer| signer.set(&[Pass::Shut]));
        let asked = |signers: &[Door]| signers.iter().map(|signer| signer.questions().len()).sum::<usize>();
        let before = asked(&self.signers);
        let number = self.order();
        self.until("a yes", is_accepted);
        let question = self.door.questions().pop().unwrap();
        // the registrar counts the blocks from its first try
        wait("a try", || (asked(&self.signers) > before).then_some(()));
        self.mine(TRIES);
        let url = self.stand.url();
        wait("a no", || (ask(&url, "payment", &question).ok()? == json!({ "no": "void" })).then_some(()));
        self.signers.iter().for_each(|signer| signer.set(&[Pass::Open]));
        number
    }

    /// The wallet takes the money of the last payment back. Gives the fee.
    fn takes_back(&mut self) -> u64 {
        self.takes_back_from(&[])
    }

    /// The same, and the registrar signs these payments too late.
    fn takes_back_from(&mut self, late: &[WitnessBundle]) -> u64 {
        self.until("the way back", takes_back);
        let fee = self.fees_of_the_way_back();
        for witness in late {
            let late = self.sign_late(witness.clone());
            assert!(self.stand.core().send(&late.tx).is_err(), "the network takes {}", late.tx.compute_txid());
        }
        self.until_free();
        fee
    }

    /// Another transaction gets its confirmations, and the order ends without a payment.
    fn until_free(&mut self) {
        let most = self.stand.core().height() + 2 * CONFIRMATIONS;
        while !self.has_news(is_free) {
            assert!(self.stand.core().height() < most, "the order does not end: {:#?}", self.news);
            // the wallet counts the blocks that it sees
            self.stand.core().mine();
            self.step();
        }
        self.step();
        assert!(!self.has_news(is_lost), "the end of the order says all: {:#?}", self.news);
    }
}

/// The registrar accepts a payment and gives it up. Nothing is paid, and the next order renews the name.
fn gives_way(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    case.gives_way();
    let fee = case.takes_back();
    let is_void = |deed: &Deed| matches!(deed, Deed::Over { why, .. } if why.contains("void"));
    let is_good = case.has_news(|news| did(news, is_void)) && case.is_unpaid(&before, fee);
    holds("REQ-143", &case.name("refused-append-costs-nothing"), is_good, format!("the way back costs {fee} sat"));
    let number = case.order();
    case.until("the append", is_sent);
    case.finish();
    let is_paid = case.is_paid_once(number, &before, fee);
    holds("REQ-143", &case.name("next-order-after-a-refused-append"), is_paid, "one payment");
}

#[test]
fn an_append_in_bitcoin_gives_way() {
    gives_way(false);
}

#[test]
fn an_append_in_units_gives_way() {
    gives_way(true);
}

/// The registrar gives an accepted payment up and writes another line. The payment can never count, so the wallet has
/// nothing to take back.
fn is_overtaken_at_once(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    case.gives_way();
    case.other_line();
    case.until("the other line", is_overtaken);
    let is_calm = case.wallet().state().sends.is_empty();
    case.until_free();
    let is_good = is_calm && !case.has_news(takes_back) && case.is_unpaid(&before, 0);
    holds("REQ-143", &case.name("nothing-to-take-back-behind-another-line"), is_good, "no transaction");
}

#[test]
fn another_line_ends_an_append_in_bitcoin() {
    is_overtaken_at_once(false);
}

#[test]
fn another_line_ends_an_append_in_units() {
    is_overtaken_at_once(true);
}

/// How a cheater keeps a payment.
#[derive(Clone, Copy)]
enum Keeps {
    /// It says yes and writes no line.
    Promises,
    /// It does not answer.
    Silent,
}

/// The wallet waits up to the block of the offer and not longer. Then it takes its money back.
fn keeps(in_units: bool, how: Keeps) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let (name, until) = match how {
        Keeps::Promises => {
            case.door.set(&[Pass::Says(json!({ "yes": true }))]);
            let number = case.order();
            case.until("a yes", is_accepted);
            ("promised-line-that-never-comes", case.offer(number).append_until + 1)
        }
        Keeps::Silent => {
            let number = case.pay_unheard();
            ("registrar-that-never-answers", case.offer(number).pay_until)
        }
    };
    let core = case.stand.core();
    core.mine_to(until - 1);
    case.step();
    let is_patient = case.wallet().state().sends.is_empty() && !case.has_news(takes_back);
    case.mine(1);
    let fee = case.takes_back();
    let is_good = is_patient && case.is_unpaid(&before, fee);
    holds("REQ-143", &case.name(name), is_good, format!("up to block {until}, the way back costs {fee} sat"));
}

#[test]
fn a_registrar_promises_a_line_in_bitcoin() {
    keeps(false, Keeps::Promises);
}

#[test]
fn a_registrar_promises_a_line_in_units() {
    keeps(true, Keeps::Promises);
}

#[test]
fn a_registrar_does_not_answer_in_bitcoin() {
    keeps(false, Keeps::Silent);
}

#[test]
fn a_registrar_does_not_answer_in_units() {
    keeps(true, Keeps::Silent);
}

/// The user gives a payment up and orders again. The second order waits until the first payment can never count.
fn orders_again(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let first = case.pay_unheard();
    let is_running = matches!(case.try_order(false), Err(WalletError::OrderRuns(number)) if number == first);
    let is_open = !case.wallet().give_up(NAME, now()).unwrap();
    let second = case.order();
    case.door.set(&[Pass::Open]);
    case.until("the way back", takes_back);
    let fee = case.fees_of_the_way_back();
    let waits = |news: &News| matches!(news, News::Waits(Wait::Earlier(_)));
    let has_waited = case.has_news(waits) && case.file(second)["offer"].is_null();
    // the way back gets its block, and the first payment has not ended before the confirmation depth
    case.stand.core().mine();
    case.step();
    let is_patient = case.file(second)["offer"].is_null() && case.file(first)["end"].is_null();
    confirm(case.stand.core());
    case.until("the append", is_sent);
    case.finish();
    let is_good = is_running && is_open && has_waited && is_patient && case.is_paid_once(second, &before, fee);
    let fact = format!("{is_running} {is_open} {has_waited} {is_patient}");
    holds("REQ-143", &case.name("second-order-waits-for-the-first-payment"), is_good, fact);
}

#[test]
fn a_second_order_in_bitcoin() {
    orders_again(false);
}

#[test]
fn a_second_order_in_units() {
    orders_again(true);
}

/// The user gives a payment up, and a miner takes it for the registrar before the way back. Then the renewal counts, and
/// the second order ends without a payment. `is_away`: the wallet runs again only when the line is final.
fn comes_late(in_units: bool, is_away: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let first = case.pay_unheard();
    case.wallet().give_up(NAME, now()).unwrap();
    let second = case.order();
    case.until("the way back", takes_back);
    let late = case.sign_late(case.payments(first).pop().unwrap());
    let refused = case.stand.core().send(&late.tx).unwrap_err();
    case.stand.stop();
    case.stand.office.sync();
    case.goes_on(late.clone());
    if !is_away {
        case.until("the payment", is_accepted);
        case.mine(DEPTH.into());
        case.until("the line", works);
    }
    case.goes_on_with_another_line();
    case.mine(DEPTH.into());
    case.until("the final line", is_final);
    let is_ended = |news: &News| matches!(news, News::Ended(End::Earlier(txid)) if *txid == late.tx.compute_txid());
    let has_ended = case.has_news(is_ended) && case.file(second)["end"].is_string();
    let is_paid = case.is_paid_once(first, &before, 0);
    let name = if is_away { "late-append-is-final-already" } else { "late-append-counts-and-is-paid-once" };
    holds("REQ-143", &case.name(name), has_ended && is_paid, format!("{has_ended} {is_paid}, {refused}"));
}

#[test]
fn a_late_append_in_bitcoin() {
    comes_late(false, false);
}

#[test]
fn a_late_append_in_units() {
    comes_late(true, false);
}

#[test]
fn a_late_append_in_bitcoin_behind_the_back_of_the_wallet() {
    comes_late(false, true);
}

#[test]
fn a_late_append_in_units_behind_the_back_of_the_wallet() {
    comes_late(true, true);
}

/// The wallet sees that a payment counts which it has given up, and the program stops where it writes the end of the second
/// order. This order still gets no payment.
#[test]
fn a_stop_while_a_late_append_counts() {
    let mut case = Case::new(false);
    let before = case.state();
    let first = case.pay_unheard();
    case.wallet().give_up(NAME, now()).unwrap();
    let second = case.order();
    case.until("the way back", takes_back);
    let late = case.sign_late(case.payments(first).pop().unwrap());
    case.stand.stop();
    case.stand.office.sync();
    case.goes_on(late);
    case.stop_at_write(second);
    case.mine(DEPTH.into());
    case.until("the line", works);
    case.goes_on_with_another_line();
    case.mine(DEPTH.into());
    case.until("the final line", is_final);
    let has_ended = case.file(second)["end"].is_string();
    let is_paid = case.is_paid_once(first, &before, 0);
    holds("REQ-143", "stop-while-a-late-append-counts", has_ended && is_paid, format!("{has_ended} {is_paid}"));
}

/// Another line takes the log coin, and the wallet builds its payment again. Then the first payment gets a block in place
/// of the other line. The renewal counts with it, and the units of the next payment are free.
fn comes_back(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let number = case.pay_unheard();
    case.other_line();
    case.door.set(&[Pass::Open, Pass::Shut]);
    case.until("the next payment", is_moved);
    case.until("the next payment", has_no_answer);
    let payments = case.payments(number);
    let first = case.sign_late(payments[0].clone());
    case.stand.stop();
    case.stand.office.sync();
    case.stand.office.lab.logs[0].bundles.pop().unwrap();
    case.goes_on(first.clone());
    case.until("the first payment", is_accepted);
    case.goes_on_with_another_line();
    case.mine(DEPTH.into());
    case.until("the final line", is_final);
    let txids = case.payments(number).iter().map(|payment| payment.tx.compute_txid()).collect::<Vec<_>>();
    let is_first = txids == [payments[1].tx.compute_txid(), first.tx.compute_txid()];
    let is_proved = case.proved(number).txid == txids[1];
    let is_paid = case.is_paid_once(number, &before, 0);
    let fact = format!("{is_first} {is_proved} {is_paid}");
    holds("REQ-143", &case.name("first-payment-counts-after-all"), is_first && is_proved && is_paid, fact);
}

#[test]
fn a_first_payment_in_bitcoin_comes_back() {
    comes_back(false);
}

#[test]
fn a_first_payment_in_units_comes_back() {
    comes_back(true);
}

/// Somebody else has the signatures of the log for a renewal and takes the money back before the block. No other line
/// comes, and the nameservers show the dead append for ever. The program of the registrar sees it at the next block.
#[test]
fn a_dead_append_stops_no_renewal() {
    let mut case = Case::new(false);
    let (token, payer) = (sell(&case.stand, "thief", BLOCKS).token, TestPayer::new(PAYER));
    confirm(case.stand.core());
    let before = case.state();
    let stand = &mut case.stand;
    let coin = stand.office.lab.payer_coin(MONEY);
    let question = json!({
        "root": stand.office.lab.root(), "name": "thief", "term": TERM, "currency": "bitcoin", "refund": address(1),
        "token": token.to_lower_hex_string(),
    });
    let offer = stand.offer(&question);
    let (bill, back) = (offer.offer(), |fee| vec![pays(&payer.script(), fee)]);
    let line = Line::Renewal { label: bill.label.clone().into(), token, end: bill.end };
    let outputs = [vec![pays(&script(&bill.pay_to), bill.amount)], back(MONEY - bill.amount - FEE)].concat();
    stand.office.sync();
    let mut dead = stand.office.lab.paid(line, &[coin], &outputs);
    let append = Some(stand.office.lab.log().part(&dead));
    let paying = Paying { append, keys: vec![payer.key()], ..dead.tx.clone().into() };
    assert_eq!(stand.pay(&offer, &paying), json!({ "yes": true }));
    let id = paying.txid();
    dead.tx = wait("the append", || stand.core().waiting().into_iter().find(|tx| tx.compute_txid() == id));
    // the program looks at a sent append once more, and before that it answers one question at most
    (0..2).for_each(|_| _ = stand.ask("order", &question));
    let elsewhere = payer.spend(coin, &stand.office.lab.output(coin), back(MONEY - 20 * FEE));
    stand.core().send(&elsewhere).unwrap();

    let coin = dead.tx.input[0].previous_output;
    case.hidden = vec![dead];
    let number = case.order();
    let is_early = case.comes(is_moved);
    case.mine(1);
    let is_paid = is_early && case.comes(is_sent) && {
        case.hidden.clear();
        case.finish();
        case.is_paid_once(number, &before, 0)
    };
    let payments = case.payments(number);
    let is_same = payments.len() == 1 && payments[0].tx.input[0].previous_output == coin;
    let fact = format!("{is_early} {is_paid} {is_same}, with one payment on the log coin of the dead append {id}");
    holds("REQ-143", "dead-append-stops-no-renewal", is_paid && is_same, fact);
}

/// The wallet hears that another line took the log coin, and then its payment gets a block all the same. The wallet goes on
/// with this payment and never calls it over.
#[test]
fn a_moved_payment_that_counts() {
    let mut case = Case::new(false);
    let before = case.state();
    case.door.set(&[Pass::Says(json!({"no": "log-moved"}))]);
    let number = case.order();
    case.until("the news", is_moved);
    let payment = case.sign_late(case.payments(number)[0].clone());
    case.stand.stop();
    case.stand.office.sync();
    case.goes_on(payment);
    case.until("the payment", is_accepted);
    let is_over = case.has_news(|news| did(news, |deed| matches!(deed, Deed::Over { .. })));
    case.goes_on_with_another_line();
    case.mine(DEPTH.into());
    case.until("the final line", is_final);
    let is_paid = case.payments(number).len() == 1 && case.is_paid_once(number, &before, 0);
    holds("REQ-143", "moved-payment-that-counts", !is_over && is_paid, format!("{is_over} {is_paid}"));
}

/// The registrar sends a payment that the wallet has given up, and the network drops it. rgb-lib has counted it.
fn is_dropped(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let number = case.pay_unheard();
    let late = case.sign_late(case.payments(number)[0].clone());
    case.stand.core().send(&late.tx).unwrap();
    case.wallet().balance().unwrap();
    case.stand.core().forget();
    case.wallet().give_up(NAME, now()).unwrap();
    let back = case.takes_back();
    let is_good = case.is_unpaid(&before, back);
    holds("REQ-143", &case.name("way-back-of-a-dropped-payment"), is_good, format!("it costs {back} sat"));
}

#[test]
fn a_dropped_payment_in_bitcoin() {
    is_dropped(false);
}

#[test]
fn a_dropped_payment_in_units() {
    is_dropped(true);
}

/// The way back spends a coin of every payment and gives a higher fee than each, so a node that has it refuses them.
fn takes_all_back(in_units: bool) {
    let mut case = Case::new(in_units);
    let mut before = case.state();
    let number = case.pay_unheard();
    // the first payment does not have the coin that the next one needs for its fee
    let own = script(&case.wallet().address().unwrap());
    case.stand.core().pay(&[pays(&own, 2 * COIN)]);
    before.bitcoin += 2 * COIN;
    case.other_line();
    case.stop_before(number, |order| order["feeRate"] = 300.into());
    case.door.set(&[Pass::Open, Pass::Shut]);
    case.until("the next payment", is_moved);
    let payments = case.payments(number);
    let fees = payments.iter().map(|payment| {
        let all = sum(&spent(case.stand.core(), &payment.tx));
        all - sum(&payment.tx.output)
    });
    let (fees, coins): (Vec<u64>, _) = (fees.collect(), payments[1].tx.input.len());
    case.wallet().give_up(NAME, now()).unwrap();
    let back = case.takes_back_from(&payments);
    let is_higher = fees.len() == 2 && fees[1] > fees[0] && back > fees[1];
    let has_more = coins == payments[0].tx.input.len() + 1;
    let is_good = is_higher && has_more && case.is_unpaid(&before, back);
    let fact = format!("{fees:?} and {back} sat, {has_more}");
    holds("REQ-143", &case.name("way-back-gives-more-than-each-payment"), is_good, fact);
}

#[test]
fn the_way_back_of_two_payments_in_bitcoin() {
    takes_all_back(false);
}

#[test]
fn the_way_back_of_two_payments_in_units() {
    takes_all_back(true);
}

/// The answer of the registrar is lost, and the append is in the network. So the user cannot give the order up.
fn is_faster(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    case.door.set(&[Pass::Lost]);
    let number = case.order();
    case.until("a payment", has_no_answer);
    let sent = case.payments(number).pop().unwrap().tx.compute_txid();
    wait("the append", || case.stand.core().fee(&sent));
    let refused = case.wallet().give_up(NAME, now());
    case.until("the append", is_sent);
    case.door.set(&[Pass::Open]);
    let is_calm = case.wallet().state().sends.is_empty() && !case.has_news(takes_back);
    case.finish();
    let is_good = refused == Err(WalletError::OrderRuns(number)) && is_calm && case.is_paid_once(number, &before, 0);
    holds("REQ-143", &case.name("lost-answer-and-a-given-up-order"), is_good, format!("{refused:?}, {is_calm}"));
}

#[test]
fn a_lost_answer_in_bitcoin() {
    is_faster(false);
}

#[test]
fn a_lost_answer_in_units() {
    is_faster(true);
}

/// The append waits in the mempool, and another one takes its log coin in a block. The wallet has everything again.
fn is_replaced(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let number = case.order();
    case.until("the append", is_sent);
    // the wallet looks at its transfers and at its bitcoin while the append waits
    (0..2).for_each(|_| _ = case.step());
    case.wallet().balance().unwrap();
    let is_whole = matches!(case.wallet().give_up(NAME, now()), Err(WalletError::OrderRuns(own)) if own == number);
    case.stand.stop();
    case.stand.office.sync();
    let lost = case.stand.office.lab.logs[0].bundles.pop().unwrap();
    case.goes_on_with_another_line();
    let is_gone = case.stand.core().waiting().is_empty() && lost.tx == case.payments(number)[0].tx;
    case.until("the other line", is_overtaken);
    case.until_free();
    let (is_calm, is_unpaid) = (!case.has_news(takes_back), case.is_unpaid(&before, 0));
    let fact = format!("{is_whole} {is_gone} {is_calm} {is_unpaid}");
    let is_good = is_whole && is_gone && is_calm && is_unpaid;
    holds("REQ-143", &case.name("append-that-lost-its-log-coin"), is_good, fact);
}

#[test]
fn an_append_in_bitcoin_loses_its_log_coin() {
    is_replaced(false);
}

#[test]
fn an_append_in_units_loses_its_log_coin() {
    is_replaced(true);
}

/// The append gets its block just in time, and no nameserver shows it for a while. The registrar has kept its promise.
#[test]
fn an_append_that_no_nameserver_shows() {
    let mut case = Case::new(false);
    let before = case.state();
    let number = case.order();
    case.is_quiet = true;
    case.until("the append", is_sent);
    let until = case.offer(number).append_until;
    case.mine(until - 1 - case.stand.core().height());
    case.stand.core().mine();
    let is_in_time = case.stand.core().waiting().is_empty();
    // the line is final, and the last append block has passed
    case.mine(DEPTH.into());
    let news = case.step();
    let is_unshown = news.iter().any(|news| matches!(news, News::Waits(Wait::Unshown(_))));
    let is_good = is_in_time && is_unshown && case.stand.core().height() > until;
    holds("REQ-143", "line-in-time-that-no-nameserver-shows", is_good, format!("{news:?}"));
    // the nameservers have the line from the wallet now
    case.stand.prove(&case.served);
    let news = case.step();
    holds("REQ-143", "wallet-shows-a-line-that-nobody-shows", news.iter().any(works), format!("{news:?}"));
    case.is_quiet = false;
    case.finish();
    assert!(case.is_paid_once(number, &before, 0));
}

/// The Electrum server of rgb-lib is behind the own node. The order ends when the change of the units is free.
#[test]
fn a_server_that_is_late() {
    let mut case = Case::new(true);
    let before = case.state();
    let number = case.order();
    case.until("the append", is_sent);
    case.person.fault.stands_at.store(case.stand.core().height(), Ordering::SeqCst);
    confirm(case.stand.core());
    case.until("the line", works);
    case.other_line();
    confirm(case.stand.core());
    let is_early = (0..3).any(|_| case.step().iter().any(is_final));
    let runs = case.file(number)["end"].is_null();
    case.person.fault.stands_at.store(0, Ordering::SeqCst);
    case.until("the final line", is_final);
    let is_paid = case.is_paid_once(number, &before, 0);
    let fact = format!("{is_early} {runs} {is_paid}");
    holds("REQ-143", "change-of-units-before-the-end-of-the-order", !is_early && runs && is_paid, fact);
}

/// The registrar links its log to the next one, whose signers have other keys.
fn link(case: &mut Case, next: &OneLog) {
    let office = &case.stand.office;
    let request = office.lab.path("link").to_str().unwrap().to_owned();
    office.run("link", &["--out", &request]).unwrap();
    let [first, second] = office.sign_offline(&request);
    office.run("finish", &["--request", &request, "--signatures", &first, &second]).unwrap();
    case.stand.office.lab.logs.push(next.clone());
}

/// A link takes the log coin of a payment that the registrar has not got. The wallet builds it on the next log.
#[test]
fn a_renewal_on_the_next_log() {
    let mut case = Case::new(false);
    let before = case.state();
    let number = case.pay_unheard();
    let next = case.stand.office.next_log(NEXT, [VALUE / 2, 4 * VALUE]);
    link(&mut case, &next);
    confirm(case.stand.core());
    case.stand.stop();
    let lab = &mut case.stand.office.lab;
    lab.start_signer(3, NEXT[0]);
    lab.start_signer(4, NEXT[1]);
    let urls: Vec<_> = lab.signers[2..].iter().map(|signer| signer.url.clone()).collect();
    case.stand.change(|settings| settings["log"]["signers"] = json!(urls));
    case.stand.start();
    case.door.moved(&case.stand.url());
    case.door.set(&[Pass::Open]);
    case.until("the append", is_sent);
    let payments = case.payments(number);
    let is_next = payments[1].tx.input[0].previous_output == next.read().append_coin().unwrap();
    case.finish();
    let is_good = payments.len() == 2 && is_next && case.is_paid_once(number, &before, 0);
    holds("REQ-143", "built-again-on-the-next-log", is_good, format!("{} payments", payments.len()));
}

/// The program of the wallet stops at each place where its file is behind what it did.
fn stops(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let number = case.pay_unheard();
    let held = if in_units { (vec![], 1) } else { (vec![case.payments(number)[0].tx.compute_txid()], 0) };
    let is_held = case.held() == held;
    // no file names a payment whose coins rgb-lib holds
    case.stop_before(number, |order| order["payment"] = Value::Null);
    case.until("a payment", has_no_answer);
    let first = case.payments(number);
    case.other_line();
    case.door.set(&[Pass::Open, Pass::Shut]);
    case.until("the next payment", is_moved);
    let second = case.payments(number);
    case.stop_before(number, |order| {
        order["payment"] = order["moved"][0].clone();
        order.as_object_mut().unwrap().remove("moved");
        order["answer"] = json!({ "no": "log-moved" });
    });
    case.until("the next payment", has_no_answer);
    let third = case.payments(number);
    case.door.set(&[Pass::Open]);
    case.until("a yes", is_accepted);
    case.stop_before(number, |order| order["answer"] = Value::Null);
    let unsigned = case.file(number)["payment"]["transaction"].clone();
    case.until("the append", is_sent);
    case.stop_before(number, |order| order["payment"]["transaction"] = unsigned);
    case.until("the append", is_sent);
    case.finish();
    case.stop_before(number, |order| order["end"] = Value::Null);
    case.until("the final line", is_final);
    let is_known = first.len() == 1 && second.len() == 2 && third.len() == 2 && third[0] == first[0];
    let is_paid = case.is_paid_once(number, &before, 0);
    let fact = format!("{is_held} {is_known} {is_paid}");
    holds("REQ-143", &case.name("stop-of-the-wallet-at-each-place"), is_held && is_known && is_paid, fact);
}

#[test]
fn a_stopped_wallet_goes_on_in_bitcoin() {
    stops(false);
}

#[test]
fn a_stopped_wallet_goes_on_in_units() {
    stops(true);
}

/// The wallet can still pay before the registrar writes the line.
fn pays_first(in_units: bool) {
    let mut case = Case::new(in_units);
    let before = case.state();
    let number = case.try_order(true).unwrap();
    case.until("a yes", is_accepted);
    let order = case.file(number);
    let tx: Transaction = deserialize_hex(order["payment"]["transaction"].as_str().unwrap()).unwrap();
    case.until("the payment", |news| matches!(news, News::Waits(Wait::Entry { .. })));
    confirm(case.stand.core());
    case.until("the append", is_sent);
    case.finish();
    let after = case.state();
    let paid = case
        .stand
        .paying_to(&tx.output.iter().find(|output| in_units || output.value.to_sat() == PRICE).unwrap().script_pubkey);
    let units = if in_units { UNITS } else { 0 };
    let is_line = order["way"] == "renewal" && after.end == before.end + TERM;
    let is_good = is_line && after.units.0 == before.units.0 - units && (in_units || paid == [tx.compute_txid()]);
    let has_append = case.door.questions().iter().any(|question| question.get("append").is_some());
    holds("REQ-143", &case.name("payment-before-the-line"), is_good && !has_append, format!("{after:?} {paid:?}"));
}

#[test]
fn a_payment_in_bitcoin_before_the_line() {
    pays_first(false);
}

#[test]
fn a_payment_in_units_before_the_line() {
    pays_first(true);
}

/// A wallet whose payment needs all its coins: four large ones and some of 10,000 sat.
fn with_coins(count: u64) -> (Case, u32) {
    const SMALL: u64 = 10_000;
    let small = count - 4;
    let mut case = Case::with(false, |settings| settings["sales"]["bitcoin"] = (377_000 + small * SMALL).into());
    case.wallet = None;
    let mut rgb = case.person.rgb();
    for _ in 0..small {
        case.stand.core().pay(&[pays(&script(&rgb.address().unwrap()), SMALL)]);
    }
    drop(rgb);
    confirm(case.stand.core());
    case.wallet = Some(case.person.wallet());
    let number = case.order();
    (case, number)
}

/// The file of the log has room for a few coins of a payer. The wallet and the registrar count them in the same way.
#[test]
fn a_payment_with_many_coins() {
    let (mut most, number) = with_coins(MOST_COINS);
    most.until("the append", is_sent);
    let inputs = most.payments(number)[0].tx.input.len() as u64;
    drop(most);
    let (mut case, number) = with_coins(MOST_COINS + 1);
    case.publish();
    let news = step(case.wallet());
    let refused = news.iter().find_map(|news| match news {
        News::Failed(WalletError::ManyCoins { size, most }) => Some(format!("{size} bytes of {most}")),
        _ => None,
    });
    let is_unpaid = case.file(number)["payment"].is_null() && case.door.questions().is_empty();
    // the user joins the coins, and the same order goes on
    let own = case.wallet().address().unwrap();
    case.wallet().send(&own, 350_000, Some(RATE), now()).unwrap();
    confirm(case.stand.core());
    case.until("the append", is_sent);
    let is_good = inputs == MOST_COINS + 1 && refused.is_some() && is_unpaid && case.payments(number).len() == 1;
    holds("REQ-143", "payment-with-too-many-coins", is_good, format!("{inputs} inputs fit, one more has {refused:?}"));
}
