//! Kills the program of the registrar at random moments during sales and two refunds, and lets it go on from the copy
//! of its folder.
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use bitcoin::Network;
use rand::Rng;
use rgb_names_check::equal;
use rgb_names_e2e::shop_stops::{Back, Received, back, received};
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_buyer::{FEE_RATE, Paying};
use rgb_names_e2e::test_shop::{CONFIRMATIONS, Running, SATOSHIS, UNIT, UNITS, old_coin, paying_to, serve};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_registrar::offers::script_of;
use serde_json::{Value, json};

/// The program is killed at least so often, and each time after at most so many milliseconds.
const KILLS: usize = 20;
const LONGEST: u64 = 2_500;
/// The files that a person has beside the copy.
const OWN: [&str; 6] = ["settings.json", "login", "offer.key", "seed", "password", "terms.txt"];

fn main() {
    let mut shop = TestShop::with_nameservers();
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 6], &[60; 5]);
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

/// A payment that the registrar refuses gets into the chain, and goes back.
fn refused(shop: &TestShop, buyer: &mut TestBuyer, name: &str, is_asset: bool) -> Paying {
    let paying = pay(shop, buyer, name, is_asset, 1);
    assert_eq!(shop.until("payment", &paying.question()), Err("amount".into()));
    shop.stack.send(&paying.transaction);
    paying
}

/// Waits until a transaction pays the place for the refund.
fn wait_refund(shop: &TestShop, start: u64, paying: &Paying) {
    let offer = paying.offer.offer();
    let script =
        script_of(&offer.currency, offer.refund.as_deref().unwrap_or_default(), Network::Regtest).expect("a script");
    // the change of the payment can go to the same address
    wait("a refund", || paying_to(&shop.stack, start, &script).iter().any(|id| *id != paying.txid()));
}

/// What each sale brought, by the chain or by the wallet of the registrar: one payment with the price.
fn exact(payments: &[&Paying]) -> Vec<Received> {
    let one = |paying: &&Paying| Received { payments: vec![paying.txid()], amount: paying.offer.offer().amount };
    payments.iter().map(one).collect()
}

/// The number of refunds, and what came back with the fee.
fn whole(back: &Back) -> (usize, bool, u64) {
    (back.refunds.len(), back.named.is_some_and(|id| back.refunds == [id]), back.amount + back.fee)
}

fn killed(shop: &mut TestShop, buyer: &mut TestBuyer) {
    let start = shop.stack.height();
    let is_enough = Arc::<AtomicBool>::default();
    let program = kill(shop.home(), shop.service.take().expect("the service runs"), is_enough.clone());
    let names = ["kill0", "kill1", "kill2", "kill3"];
    let payments =
        [(names[0], true), (names[1], false), (names[2], true), (names[3], false)].map(|(name, is_asset)| {
            let paying = pay(shop, buyer, name, is_asset, 0);
            assert_eq!(shop.until("payment", &paying.question()), yes(), "{name}");
            shop.stack.mine(1);
            paying
        });
    let refused =
        [("refused0", true), ("refused1", false)].map(|(name, is_asset)| refused(shop, buyer, name, is_asset));
    shop.stack.mine(CONFIRMATIONS.into());
    refused.iter().for_each(|paying| wait_refund(shop, start, paying));
    shop.stack.mine(1);
    // both refunds have a block
    is_enough.store(true, Ordering::Relaxed);
    let (kills, running) = program.join().expect("the program runs again");
    shop.service = Some(running);
    shop.settle();
    shop.mine(CONFIRMATIONS);

    let sales = names.map(|name| shop.sales_of(name).len());
    let appends = shop.log().appends().len();
    let backs = refused.each_ref().map(|paying| back(shop, buyer, start, paying));
    let paid = payments.each_ref();
    let (got, units) = received(shop, start, &paid);
    let amounts: Vec<_> = got.iter().map(|got| got.amount).collect();
    let text = format!(
        "{kills} kills, {appends} appends, {amounts:?} units and satoshis arrived, {units} units are in the wallet, and \
         {} units and {} sat with a fee of {} sat came back",
        backs[0].amount, backs[1].amount, backs[1].fee
    );
    assert_eq!(amounts, [UNITS, SATOSHIS, UNITS, SATOSHIS]);
    let found = (sales, appends, got, units, backs.each_ref().map(whole), backs[1].fee > 0, kills >= KILLS);
    let whole = [(1, true, UNITS - 1), (1, true, SATOSHIS - 1)];
    equal("RUN-06", "killed-at-random-moments", found, ([1; 4], 4, exact(&paid), 2 * UNITS, whole, true, true), text);
}

/// The folder is lost between the yes and the append.
fn from_copy(shop: &mut TestShop, buyer: &mut TestBuyer) {
    let start = shop.stack.height();
    // the backup of the wallet behind each yes knows the invoices before it
    let refused = refused(shop, buyer, "copy2", true);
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
    let answers =
        payments.each_ref().map(|paying| shop.hand_in(paying).expect("an answer")["append"]["txid"].is_string());
    let back = back(shop, buyer, start, &refused);
    // the wallet of the copy sells on
    let next = pay(shop, buyer, "copy3", false, 0);
    assert_eq!(shop.hand_in(&next), yes());
    shop.mine(CONFIRMATIONS + 1);
    let appends = shop.log().appends().len() - before;
    let paid = [&payments[0], &payments[1], &next];
    let (got, units) = received(shop, start, &paid);
    let amounts: Vec<_> = got.iter().map(|got| got.amount).collect();
    let text = format!(
        "{appends} appends for two paid sales and a new one, {amounts:?} units and satoshis arrived, {units} units are \
         in the wallet, {} units came back, and the answers name the appends",
        back.amount
    );
    let found = (sales, answers, shop.sales_of("copy3").len(), appends, got, units, whole(&back));
    let expected = ([1; 2], [true; 2], 1, 3, exact(&paid), 3 * UNITS, (1, true, UNITS - 1));
    equal("RUN-06", "goes-on-from-the-copy", found, expected, text);
}
