//! Kills the program of the operator at random moments during sales and a refund, and lets it go on from the copy of its
//! folder.
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use rand::Rng;
use rgb_names_check::equal;
use rgb_names_e2e::test_buyer::{FEE_RATE, Paying};
use rgb_names_e2e::test_shop::{CONFIRMATIONS, Running, SATOSHIS, UNIT, UNITS, old_coin, paying_to, serve};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_operator::offers::script_of;
use serde_json::{Value, json};

/// The program is killed at least so often, and each time after at most so many milliseconds.
const KILLS: usize = 20;
const LONGEST: u64 = 2_500;
/// The files that a person has beside the copy.
const OWN: [&str; 6] = ["settings.json", "login", "offer.key", "seed", "password", "terms.txt"];

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 5], &[60; 5]);
    killed(&mut shop, &mut buyer);
    from_copy(&mut shop, &mut buyer);
}

/// Kills and starts the program until the scenario has enough. Gives the number of kills and the running program.
fn kill(home: PathBuf, mut running: Running, is_enough: Arc<AtomicBool>) -> thread::JoinHandle<(usize, Running)> {
    thread::spawn(move || {
        let mut kills = 0;
        while kills < KILLS || !is_enough.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(rand::rng().random_range(0..LONGEST)));
            drop(running);
            kills += 1;
            running = serve(&home);
        }
        (kills, running)
    })
}

fn pay(shop: &TestShop, buyer: &mut TestBuyer, name: &str, is_asset: bool, less: u64) -> Paying {
    let order = buyer.order_with(name, UNIT, is_asset, &old_coin(&shop.stack));
    shop.until("order", &order).expect("an offer");
    let mut found = shop.offer(&order);
    while found.is_err() {
        shop.until("order", &order).expect("the same offer");
        found = shop.offer(&order);
    }
    let offer = found.expect("an offer");
    let to = offer.offer().pay_to.clone();
    buyer.pay_to(&offer, &to, offer.offer().amount - less, FEE_RATE)
}

fn yes() -> Result<Value, String> {
    Ok(json!({ "yes": true }))
}

/// The transactions that pay the receiver of this offer.
fn received(shop: &TestShop, start: u64, paying: &Paying) -> usize {
    let offer = paying.offer.offer();
    let script = script_of(&offer.currency, &offer.pay_to, bitcoin::Network::Regtest).expect("a script");
    paying_to(&shop.stack, start, &script).len()
}

fn killed(shop: &mut TestShop, buyer: &mut TestBuyer) {
    let start = shop.stack.height();
    let is_enough = Arc::<AtomicBool>::default();
    let program = kill(shop.home(), shop.service.take().expect("the service runs"), is_enough.clone());
    let mut payments = vec![];
    for (name, is_asset) in [("kill0", true), ("kill1", false), ("kill2", true), ("kill3", false)] {
        let paying = pay(shop, buyer, name, is_asset, 0);
        assert_eq!(shop.until("payment", &paying.question()), yes(), "{name}");
        payments.push((name, paying));
        shop.stack.mine(1);
    }
    let refused = pay(shop, buyer, "refused", true, 1);
    assert_eq!(shop.until("payment", &refused.question()), Err("amount".into()));
    shop.stack.send(&refused.transaction);
    shop.stack.mine(CONFIRMATIONS.into());
    is_enough.store(true, Ordering::Relaxed);
    let (kills, running) = program.join().expect("the program runs again");
    shop.service = Some(running);
    shop.settle();
    shop.mine(CONFIRMATIONS);

    let found: Vec<_> = payments
        .iter()
        .map(|(name, paying)| (shop.sales_of(name).len(), received(shop, start, paying), paying.offer.offer().amount))
        .collect();
    let answer = shop.until("payment", &refused.question()).err();
    let refund = shop.ask_as("192.0.2.1", "payment", &refused.question()).1["refund"]["txid"].is_string();
    let refund_to = &refused.offer.offer().refund;
    let script = script_of(&refused.offer.offer().currency, refund_to, bitcoin::Network::Regtest).expect("a script");
    let refunds = paying_to(&shop.stack, start, &script).len();
    let appends = shop.log().appends().len();
    let text = format!("{kills} kills, {appends} appends for {} sales, and {refunds} refund", payments.len());
    let expected = [UNITS, SATOSHIS, UNITS, SATOSHIS].map(|amount| (1, 1, amount)).to_vec();
    let found = (found, appends, refunds, refund, kills >= KILLS);
    assert_eq!(answer.as_deref(), Some("amount"));
    equal("RUN-06", "killed-at-random-moments", found, (expected, payments.len(), 1, true, true), text);
}

/// The folder is lost between the yes and the append.
fn from_copy(shop: &mut TestShop, buyer: &mut TestBuyer) {
    let start = shop.stack.height();
    // the backup of the wallet behind each yes knows the invoices before it
    let refused = pay(shop, buyer, "copy2", true, 1);
    assert_eq!(shop.hand_in(&refused), Err("amount".into()));
    shop.stack.send(&refused.transaction);
    let names = ["copy0", "copy1"];
    let payments = [(names[0], true), (names[1], false)].map(|(name, is_asset)| {
        let paying = pay(shop, buyer, name, is_asset, 0);
        assert_eq!(shop.hand_in(&paying), yes());
        paying
    });
    let before = shop.log().appends().len();
    shop.restart(|shop| {
        let (home, lost) = (shop.home(), shop.path("lost"));
        fs::rename(&home, &lost).expect("the folder is gone");
        fs::create_dir(&home).expect("a folder");
        for name in OWN {
            fs::copy(lost.join(name), home.join(name)).expect("a file");
        }
        fs::remove_dir_all(&lost).expect("the folder is gone");
        println!("{}", shop.run("take-copy", &[]).expect("the copy is good"));
        assert!(shop.run("take-copy", &[]).is_err(), "a folder with a journal takes no copy");
    });
    shop.settle();
    shop.mine(2 * CONFIRMATIONS);
    let sales = names.map(|name| shop.sales_of(name).len());
    let sent = payments.each_ref().map(|paying| received(shop, start, paying));
    let answers =
        payments.each_ref().map(|paying| shop.hand_in(paying).expect("an answer")["append"]["txid"].is_string());
    let refund = shop.ask_as("192.0.2.1", "payment", &refused.question()).1["refund"]["txid"].is_string();
    // the wallet of the copy sells on
    let next = pay(shop, buyer, "copy3", false, 0);
    assert_eq!(shop.hand_in(&next), yes());
    shop.mine(CONFIRMATIONS + 1);
    let appends = shop.log().appends().len() - before;
    let text =
        format!("{appends} appends for two paid sales and a new one, a refund, and the answers name the appends");
    let found = (sales, sent, answers, refund, shop.sales_of("copy3").len(), appends);
    equal("RUN-06", "goes-on-from-the-copy", found, ([1; 2], [1; 2], [true; 2], true, 1, 3), text);
}
