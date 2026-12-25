//! Stops the service once behind each of its writes and outside calls and starts it again: a sale and two refunds.
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use bitcoin::Txid;
use rgb_names::offer::Currency;
use rgb_names_check::equal;
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_buyer::FEE_RATE;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, UNIT, old_coin, paying_to};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_operator::offers::script_of;
use rgb_names_operator::service;
use rgb_names_operator::service_http::{Limits, serve};
use rgb_names_operator::settings::OperatorForm;
use rgb_names_wallet::rgb::check::SaleInvoice;
use serde_json::{Value, json};

/// The calls behind which the service has stopped in this part of the scenario.
#[derive(Clone, Default)]
struct Stops(Arc<Mutex<Vec<&'static str>>>);

impl Stops {
    /// True for the first call with this name.
    fn stop(&self, name: &'static str) -> bool {
        let mut stops = self.0.lock().expect("the list");
        let is_new = !stops.contains(&name);
        if is_new {
            stops.push(name);
        }
        is_new
    }

    /// The list of this part. The next part begins with an empty one.
    fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.0.lock().expect("the list"))
    }
}

/// Runs the service in this process, again and again.
fn run(home: PathBuf, stops: Stops) {
    thread::spawn(move || {
        loop {
            let own = stops.clone();
            let (front, worker) =
                service::open(&home, Box::new(move |name| own.stop(name))).expect("the service opens");
            let form = OperatorForm::load(&home).expect("the settings").sales.expect("the part for the sale");
            let runtime = tokio::runtime::Runtime::new().expect("threads");
            let listener = runtime.block_on(tokio::net::TcpListener::bind(form.listen)).expect("the address is free");
            runtime.spawn(serve(front, Limits::of(&form).expect("the limits"), listener));
            worker.run();
        }
    });
}

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 2], &[60; 3]);
    shop.service = None;
    let stops = Stops::default();
    run(shop.home(), stops.clone());

    sale(&shop, &mut buyer, &stops);
    let refunds = [true, false].map(|is_asset| {
        let sent = refund(&shop, &mut buyer, is_asset);
        (sent, stops.take())
    });
    let [(asset, of_asset), (bitcoin, of_bitcoin)] = refunds;
    for (name, list) in [("a refund in an asset", &of_asset), ("a refund in bitcoin", &of_bitcoin)] {
        for end in [" begins", " goes to the network"] {
            assert!(list.iter().any(|stop| *stop == format!("{name}{end}")), "a stop behind: {name}{end}");
        }
        assert!(list.contains(&"a signed refund") && list.contains(&"a sent refund"));
    }
    let text = format!(
        "{} for an asset with {} stops ({}), and {} for bitcoin with {} ({})",
        asset.0,
        of_asset.len(),
        of_asset.join(", "),
        bitcoin.0,
        of_bitcoin.len(),
        of_bitcoin.join(", ")
    );
    let sent = [&asset, &bitcoin].map(|(_, sent)| sent.clone());
    let expected = [vec![asset.0], vec![bitcoin.0]];
    equal("REQ-83", "refund-sent-once", sent.clone(), expected.clone(), text);
    let text = format!("{} and {} stops, and one transaction for each refund", of_asset.len(), of_bitcoin.len());
    equal("RUN-06", "stopped-around-a-refund", sent, expected, text);
}

/// Each part of a sale with a stop behind each of its writes and calls.
fn sale(shop: &TestShop, buyer: &mut TestBuyer, stops: &Stops) {
    let taken = |what: &str, needed: &[&'static str]| {
        let found = stops.take();
        needed.iter().for_each(|name| assert!(found.contains(name), "{what}: a stop behind: {name}"));
        format!("{} stops ({})", found.len(), found.join(", "))
    };
    let start = shop.stack.height();
    let order = buyer.order_with("stopped", UNIT, true, &old_coin(&shop.stack));
    let first = shop.until("order", &order).expect("an offer");
    let again = shop.until("order", &order);
    let text =
        format!("the same order has the same offer behind {}", taken("the offer", &["a new invoice", "a new offer"]));
    equal("RUN-06", "stopped-around-the-offer", again.as_ref(), Ok(&first), text);

    let offer = shop.offer(&order).expect("an offer");
    let paying = buyer.pay(&offer);
    let yes = shop.until("payment", &paying.question());
    let to = SaleInvoice::parse(&offer.offer().pay_to).expect("an invoice").script.expect("a script");
    let needed = ["the answer to a payment", "the wallet takes a payment", "a backup of the wallet"];
    let needed = [&needed[..], &["a payment goes to the network", "the answer to a sent payment"]].concat();
    let sent = paying_to(&shop.stack, start, &to);
    let text = format!("one payment {} behind {}", paying.txid(), taken("the yes", &needed));
    equal("RUN-06", "stopped-around-the-yes", (yes, sent), (Ok(json!({ "yes": true })), vec![paying.txid()]), text);

    shop.stack.mine(CONFIRMATIONS.into());
    wait("the append", || !shop.stack.mempool().is_empty());
    shop.settle();
    shop.mine(CONFIRMATIONS);
    let answer = shop.until("payment", &paying.question()).expect("an answer");
    let appends: Vec<_> = shop.log().appends().iter().map(|append| append.tx).collect();
    let found = (shop.sales_of("stopped").len(), appends.len(), &answer["append"]["txid"]);
    let text = format!("one line in {:?} behind {}", appends, taken("the append", &["the append for the buyer"]));
    equal("RUN-06", "stopped-around-the-append", found, (1, 1, &json!(appends[0])), text);
}

/// A payment behind a no goes back. Gives the refund of the answer, and the transactions of other people than the buyer
/// that pay the address or the invoice for it.
fn refund(shop: &TestShop, buyer: &mut TestBuyer, is_asset: bool) -> (Txid, Vec<Txid>) {
    let start = shop.stack.height();
    let order = buyer.order_with(&format!("back-{is_asset}"), UNIT, is_asset, &old_coin(&shop.stack));
    shop.until("order", &order).expect("an offer");
    let offer = shop.offer(&order).expect("an offer");
    let less = offer.offer().amount - 1;
    let paying = buyer.pay_to(&offer, &offer.offer().pay_to.clone(), less, FEE_RATE);
    assert_eq!(shop.until("payment", &paying.question()), Err("amount".into()));
    shop.stack.send(&paying.transaction);
    shop.stack.mine(CONFIRMATIONS.into());
    let mut refund = Value::Null;
    wait("the refund", || {
        refund = shop.ask_as("192.0.2.1", "payment", &paying.question()).1["refund"].take();
        refund["txid"].is_string()
    });
    assert_eq!(refund["consignment"].is_string(), is_asset, "only a refund in an asset has a transfer file");
    shop.settle();
    shop.mine(CONFIRMATIONS);
    let currency = if is_asset { offer.offer().currency } else { Currency::Bitcoin };
    let script = script_of(&currency, &offer.offer().refund, bitcoin::Network::Regtest).expect("a script");
    let mut found = paying_to(&shop.stack, start, &script);
    // the change of the payment can go to the same address
    found.retain(|id| *id != paying.txid());
    (refund["txid"].as_str().expect("an ID").parse().expect("an ID"), found)
}
