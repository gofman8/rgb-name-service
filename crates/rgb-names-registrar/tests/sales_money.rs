//! A wrong payment, a server with a fault or many questions never cost the registrar or a buyer money. The real program
//! sells on a made-up chain.
mod common;

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use bitcoin::{OutPoint, Transaction};
use common::pays;
use common::stand::{CONFIRMATIONS, PRICE, Part, Payer, Stand, TERM, UNITS, address, ask, script, wait};
use rgb_names::offer::SignedOffer;
use rgb_names_testkit::bitcoin_core::TestCore;
use rgb_names_wallet::rgb::check::SaleInvoice;
use serde_json::{Value, json};

/// Longer than the program waits before it tries something again.
const RETRY: Duration = Duration::from_secs(7);

fn asset_sale(stand: &Stand, name: &str, payer: &mut Payer) -> SignedOffer {
    let mut order = stand.sale(name, &payer.invoice());
    order["currency"] = payer.id().into();
    stand.offer(&order)
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap().map(Result::unwrap) {
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

/// The questions to the Electrum server since the last call.
fn questions(core: &TestCore) -> usize {
    core.calls().iter().filter(|call| call.starts_with("electrum")).count()
}

/// The wallet makes outputs for refunds in an asset, and its change stands at the address of an offer for bitcoin. Gives
/// this offer and the transaction. The folder `old` has the wallet without the transaction.
fn change_at_an_offer(stand: &mut Stand) -> (SignedOffer, Transaction) {
    let payer = Payer::new(stand.core());
    stand.start();
    let offer = stand.offer(&stand.sale("alice", &address(1)));
    stand.stop();
    stand.fund(1_000_000);
    copy(&stand.office.folder.join("wallet"), &stand.office.lab.path("old"));
    stand.change(|settings| {
        settings["sales"]["assets"] = payer.sold();
    });
    stand.start();
    let to = script(&offer.offer().pay_to);
    let pays_offer = |tx: &Transaction| tx.output.iter().any(|output| output.script_pubkey == to);
    let own = wait("the change", || stand.core().waiting().into_iter().find(pays_offer));
    (offer, own)
}

#[test]
fn a_transaction_of_the_wallet_is_no_payment() {
    let mut stand = Stand::new(|_| {});
    let (offer, own) = change_at_an_offer(&mut stand);
    let own = own.into();
    assert_eq!(stand.pay(&offer, &own), json!({ "no": "coin" }));
    assert_eq!(stand.entry(&offer).get("payment"), None);
    stand.confirm(&own);
    thread::sleep(RETRY);
    assert_eq!(stand.pay(&offer, &own), json!({ "no": "coin" }));
    assert_eq!(stand.paying_to(&script(&address(1))), []);
}

#[test]
fn a_wallet_from_an_older_backup_gives_back_none_of_its_own() {
    let mut stand = Stand::new(|_| {});
    let (offer, own) = change_at_an_offer(&mut stand);
    stand.stop();
    let own = own.into();
    fs::remove_dir_all(stand.office.folder.join("wallet")).unwrap();
    copy(&stand.office.lab.path("old"), &stand.office.folder.join("wallet"));
    stand.change(|settings| settings["sales"]["assets"] = json!([]));
    stand.start();
    assert_eq!(stand.pay(&offer, &own), json!({ "no": "amount" }));
    stand.confirm(&own);
    stand.told("is a transaction of the wallet itself, so nothing goes back");
    assert_eq!(stand.entry(&offer).get("payment"), None);
    assert_eq!(stand.paying_to(&script(&address(1))), []);
}

#[test]
fn a_payment_too_small_for_a_refund_costs_nothing_more() {
    const OFFERS: usize = 10;
    let stand = Stand::started();
    let mut order = stand.sale("name", &address(1));
    let offers = (0..OFFERS).map(|n| {
        order["name"] = format!("name{n}").into();
        stand.offer(&order)
    });
    let offers: Vec<_> = offers.collect();
    let dust: Vec<_> = offers.iter().map(|offer| pays(&script(&offer.offer().pay_to), 330)).collect();
    let paying = stand.transaction(stand.core().pay_waiting(&dust)).into();
    for offer in &offers {
        assert_eq!(stand.pay(offer, &paying), json!({ "no": "amount" }));
    }
    stand.confirm(&paying);
    let told = || stand.lines().iter().filter(|line| line.contains("too small for a refund")).count();
    wait("a line for each payment", || (told() == OFFERS).then_some(()));
    questions(stand.core());
    thread::sleep(RETRY);
    assert_eq!((questions(stand.core()), told()), (0, OFFERS));
    // another payment does not bring them up again before the next block
    order["name"] = "another".into();
    let another = stand.offer(&order);
    stand.pay(&another, &stand.bitcoin(&another, 330));
    thread::sleep(Duration::from_secs(2));
    assert!(!stand.core().calls().contains(&"getrawtransaction".into()));
    stand.core().mine_these(&[]);
    thread::sleep(RETRY);
    assert_eq!(told(), OFFERS);
}

/// Neither the many addresses of free offers nor a wallet that does not know them any more make a refund harder.
#[test]
fn a_refund_needs_only_its_payment() {
    const OFFERS: usize = 60;
    let mut stand = Stand::new(|_| {});
    copy(&stand.office.folder.join("wallet"), &stand.office.lab.path("old"));
    stand.start();
    let mut order = stand.sale("name", &address(1));
    for n in 0..OFFERS {
        order["name"] = format!("name{n}").into();
        stand.offer(&order);
    }
    let mut wrong = |name: &str| {
        order["name"] = name.into();
        let offer = stand.offer(&order);
        let paying = stand.bitcoin(&offer, PRICE - 1);
        assert_eq!(stand.pay(&offer, &paying), json!({ "no": "amount" }));
        (offer, paying)
    };
    let [(first, paying), (second, later)] = ["alice", "bob"].map(&mut wrong);
    questions(stand.core());
    stand.confirm(&paying);
    let refund = stand.refund(&first, &paying);
    let asked = questions(stand.core());
    assert!(asked < OFFERS / 2, "{asked} questions to the Electrum server");
    let fee = stand.core().fee(&refund.compute_txid()).unwrap().0;
    assert_eq!(refund.output, [pays(&script(&address(1)), PRICE - 1 - fee)]);
    stand.stop();
    fs::remove_dir_all(stand.office.folder.join("wallet")).unwrap();
    copy(&stand.office.lab.path("old"), &stand.office.folder.join("wallet"));
    stand.start();
    stand.confirm(&later);
    assert_eq!(stand.refund(&second, &later).input[0].previous_output.txid, later.txid());
}

#[test]
fn a_stranger_cannot_take_a_refund_away() {
    let stand = Stand::started();
    let mut order = stand.sale("alice", &address(1));
    let honest = stand.offer(&order);
    (order["name"], order["refund"]) = ("mallory".into(), address(2).into());
    let stranger = stand.offer(&order);
    let to = script(&honest.offer().pay_to);
    // a payment in two outputs goes back with both
    let id = stand.core().pay_waiting(&[pays(&to, PRICE - 1), pays(&script(&address(3)), 5_000), pays(&to, 700)]);
    let paying = stand.transaction(id).into();
    assert_eq!(stand.pay(&honest, &paying), json!({ "no": "amount" }));
    for more in [0, 100, 200] {
        stand.bitcoin(&stranger, PRICE + more);
    }
    stand.confirm(&paying);
    let refund = stand.refund(&honest, &paying);
    let spent: Vec<_> = refund.input.iter().map(|input| input.previous_output).collect();
    assert_eq!(spent, [0, 2].map(|vout| OutPoint::new(paying.txid(), vout)));
    assert!(refund.output.iter().all(|output| output.script_pubkey == script(&address(1))));
}

#[test]
fn a_refund_that_the_node_refuses_is_told_and_made_again_once() {
    let mut stand = Stand::started();
    let offer = stand.offer(&stand.sale("alice", &address(1)));
    let paying = stand.bitcoin(&offer, PRICE - 1);
    assert_eq!(stand.pay(&offer, &paying), json!({ "no": "amount" }));
    stand.core().ask_rate(5);
    stand.confirm(&paying);
    stand.told("the node refuses the refund");
    assert_eq!(stand.pay(&offer, &paying), json!({ "no": "amount" }));
    // the same refund goes out as soon as the node takes it, and again if the network loses it
    stand.core().ask_rate(1);
    stand.core().mine_these(&[]);
    let first = stand.refund(&offer, &paying);
    stand.core().forget();
    stand.core().mine_these(&[]);
    wait("the refund again", || stand.core().waiting().contains(&first).then_some(()));
    // with a higher fee rate a new one takes the place of one that the node refuses
    stand.stop();
    stand.core().forget();
    stand.core().ask_rate(5);
    stand.change(|settings| settings["log"]["feeRate"] = 6.into());
    stand.start();
    let second = || stand.refund(&offer, &paying);
    wait("another refund", || (second() != first).then_some(()));
    assert_eq!(second().input[0].previous_output, first.input[0].previous_output);
    stand.core().mine();
    assert_eq!(stand.paying_to(&script(&address(1))), [second().compute_txid()]);
}

#[test]
fn units_in_two_outputs_are_no_payment() {
    let (stand, mut payer) = Stand::with_asset();
    let offer = asset_sale(&stand, "alice", &mut payer);
    let half = || Part::new(&offer, UNITS / 2);
    let paying = payer.give(&[half(), Part { is_other: true, ..half() }]);
    for _ in 0..2 {
        assert_eq!(stand.pay(&offer, &paying), json!({ "no": "amount" }));
    }
    assert_eq!(stand.core().waiting(), []);
    stand.confirm(&paying);
    stand.told("does not give the units to this offer alone, in one allocation");
}

#[test]
fn a_yes_needs_the_units_in_the_wallet() {
    let (mut stand, mut payer) = Stand::with_asset();
    let offer = asset_sale(&stand, "alice", &mut payer);
    let other = payer.give(&[Part::new(&offer, 1)]);
    stand.stop();
    let receive = stand.entry(&offer)["receive"].as_i64().unwrap() as i32;
    stand.wallet().take_transfer(other.file.as_ref().unwrap(), receive).unwrap();
    let paying = payer.give(&[Part::new(&offer, UNITS)]);
    stand.start();
    assert_eq!(stand.pay(&offer, &paying), json!({ "no": "consignment" }));
    assert!(!stand.core().waiting().contains(&paying.transaction));
}

#[test]
fn a_payment_pays_one_offer() {
    let (stand, mut payer) = Stand::with_asset();
    let [first, second] = ["alice", "bob"].map(|name| asset_sale(&stand, name, &mut payer));
    let wrong = payer.give(&[Part::new(&first, UNITS - 5)]);
    assert_eq!(stand.pay(&first, &wrong), json!({ "no": "amount" }));
    let paying = payer.give(&[Part::new(&second, UNITS), Part::new(&first, 1)]);
    assert_eq!(stand.pay(&second, &paying), json!({ "no": "consignment" }));
    assert_eq!(stand.core().waiting(), []);
    stand.core().mine_these(std::slice::from_ref(&paying.transaction));
    stand.confirm(&wrong);
    let refund = stand.refund(&first, &wrong);
    // the units go back from the payment that brought them
    assert!(refund.input.iter().any(|input| input.previous_output.txid == wrong.txid()));
    // the other receive is no longer open, so the file does no harm any more
    stand.core().mine_these(&[]);
    let refund = stand.refund(&second, &paying);
    assert!(refund.input.iter().any(|input| input.previous_output.txid == paying.txid()));
}

/// A buyer can also pay bitcoin to the script of an invoice, and take it back as long as it has no block.
#[test]
fn a_refund_in_an_asset_waits_for_the_block_of_each_output() {
    let (mut stand, mut payer) = Stand::with_asset();
    let [offer, other] = ["alice", "bob"].map(|name| asset_sale(&stand, name, &mut payer));
    let mut wrong = |stand: &Stand, offer: &SignedOffer| {
        let paying = payer.give(&[Part::new(offer, UNITS - 1)]);
        assert_eq!(stand.pay(offer, &paying), json!({ "no": "amount" }));
        paying
    };
    let first = wrong(&stand, &other);
    stand.confirm(&first);
    stand.refund(&other, &first);
    stand.core().mine();
    let paying = wrong(&stand, &offer);
    stand.stop();
    let to = SaleInvoice::parse(&other.offer().pay_to).unwrap().script.unwrap();
    let bitcoin = stand.transaction(stand.core().pay_waiting(&[pays(&to, 50_000)]));
    stand.start();
    stand.confirm(&paying);
    stand.told("the refund waits, because an output of the wallet has no block yet");
    assert_eq!(stand.pay(&offer, &paying), json!({ "no": "amount" }));
    assert_eq!(stand.core().waiting(), [bitcoin]);
    stand.core().mine();
    stand.refund(&offer, &paying);
}

#[test]
fn a_renewal_sells_the_blocks_behind_the_present_end() {
    let mut stand = Stand::new(|settings| {
        (settings["sales"]["payBlocks"], settings["sales"]["appendBlocks"]) = (30.into(), 40.into());
    });
    stand.start();
    let sale = stand.offer(&stand.sale("alice", &address(1)));
    let paying = stand.bitcoin(&sale, PRICE);
    assert_eq!(stand.pay(&sale, &paying), json!({ "yes": true }));
    stand.confirm(&paying);
    stand.append(&sale, &paying);
    stand.core().mine();
    let renewal = |terms: u32| {
        let order = json!({
            "root": stand.office.lab.root(), "name": "alice", "term": terms * TERM, "currency": "bitcoin",
            "refund": address(1), "token": stand.entry(&sale)["offer"].as_array().unwrap().iter()
                .find_map(|line| line.as_str()?.strip_prefix("token:")).unwrap(),
        });
        let offer = stand.offer(&order);
        assert_eq!(offer.offer().end, sale.offer().end + terms * TERM);
        offer
    };
    let [first, second] = [1, 2].map(renewal);
    let paying = stand.bitcoin(&first, PRICE);
    assert_eq!(stand.pay(&first, &paying), json!({ "yes": true }));
    stand.confirm(&paying);
    stand.append(&first, &paying);
    stand.core().mine();
    let paying = stand.bitcoin(&second, 2 * PRICE);
    let answer: Value = stand.pay(&second, &paying);
    assert_eq!(answer, json!({ "no": "line" }));
}

#[test]
fn many_questions_never_hold_up_the_work() {
    let stand = Stand::started();
    let offer = stand.offer(&stand.sale("alice", &address(1)));
    let paying = stand.bitcoin(&offer, PRICE);
    assert_eq!(stand.pay(&offer, &paying), json!({ "yes": true }));
    let (order, url, stop) = (stand.sale("bob", "no address"), stand.url(), AtomicBool::new(false));
    thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    let _ = ask(&url, "order", &order);
                }
            });
        }
        stand.confirm(&paying);
        let has_append = || (stand.core().waiting().len() == 1).then_some(());
        let start = std::time::Instant::now();
        let found = loop {
            if has_append().is_some() || start.elapsed() > 3 * RETRY {
                break has_append();
            }
            thread::sleep(Duration::from_millis(100));
        };
        stop.store(true, Ordering::SeqCst);
        assert_eq!(found, Some(()), "the append does not come");
    });
}

#[test]
fn an_electrum_server_that_stands_still_stops_the_payments() {
    let stand = Stand::started();
    let offer = stand.offer(&stand.sale("alice", &address(1)));
    let paying = stand.bitcoin(&offer, PRICE);
    stand.fault.stands_at.store(stand.core().height(), Ordering::SeqCst);
    let ask_payment = || stand.answer(&offer, &paying);
    stand.core().mine_these(&[]);
    assert_eq!(ask_payment(), Err(503));
    let behind = "the Electrum server does not have the newest block";
    stand.told(&format!("{behind} of the node: no payment gets a yes"));
    assert_eq!(ask_payment(), Err(503));
    thread::sleep(RETRY);
    assert_eq!(stand.lines().iter().filter(|line| line.starts_with(behind)).count(), 1);
    stand.fault.stands_at.store(0, Ordering::SeqCst);
    assert_eq!(stand.pay(&offer, &paying), json!({ "yes": true }));
    // an answer that stands on the disk needs no server
    stand.fault.refuses.store(true, Ordering::SeqCst);
    stand.core().mine_these(&[]);
    stand.told("the Electrum server: ");
    assert_eq!(ask_payment(), Ok(json!({ "yes": true })));
    assert!(!stand.lines().iter().any(|line| line.starts_with("the node: ")));
}

/// The program ended between the sending of a payment and its answer.
#[test]
fn a_payment_in_the_chain_keeps_its_yes() {
    let mut stand = Stand::started();
    let offer = stand.offer(&stand.sale("alice", &address(1)));
    let paying = stand.bitcoin(&offer, PRICE);
    assert_eq!(stand.pay(&offer, &paying), json!({ "yes": true }));
    stand.stop();
    let mut entry = stand.entry(&offer);
    entry["payment"]["answer"] = "yesNotSent".into();
    fs::write(stand.entry_path(&offer), entry.to_string()).unwrap();
    stand.core().mine_these(std::slice::from_ref(&paying.transaction));
    stand.core().mine_to(offer.offer().pay_until);
    assert!(stand.core().height() > stand.core().place(&paying.txid()).unwrap() + CONFIRMATIONS);
    stand.start();
    stand.told("the payment is in the network");
    stand.core().mine_these(&[]);
    stand.append(&offer, &paying);
}
