//! A thief with two offline keys ends the log. A payment goes back only if its line can never count again.
mod common;

use bitcoin::{Amount, Transaction};
use common::office::{DEPTH, Office, TestSales};
use common::{OFFLINE, OneLog, VALUE, rules};
use rgb_names::audit_log::Leaf;
use rgb_names::audit_log::writer::link;
use rgb_names_registrar::writer::Step;
use rgb_names_testkit::TestKeys;

/// The log has one sale with a block, and one that waits.
fn two_sales() -> (Office, TestSales) {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    office.sent(&mut sales);
    office.lab.core.mine();
    office.sent(&mut sales);
    office.sync();
    (office, sales)
}

/// The thief spends only the link coin, and a block takes nothing but this.
fn steal_link_coin(office: &Office) {
    let coin = office.lab.log().read().link_coin().unwrap();
    let to = TestKeys::new([71, 72, 73], OFFLINE).public().log_address();
    let link = office.steal_coin(coin, office.lab.output(coin), &to, Leaf::Link);
    office.lab.core.mine_these(&[link]);
    office.lab.core.mine_to(office.lab.core.height() + u32::from(DEPTH) - 1);
}

/// The names of both sales, as the last step read them.
fn held(office: &Office, sales: &mut TestSales) -> [String; 2] {
    let mut writer = office.writer();
    writer.step(sales).unwrap();
    let names = writer.board().status().names.clone().unwrap();
    ["name0", "name1"].map(|name| names.says(name.as_bytes()).to_string())
}

fn is_ended(step: &Result<Step, String>) -> bool {
    matches!(step, Ok(Step::Ended(_)))
}

#[test]
fn a_waiting_append_still_counts() {
    let (office, mut sales) = two_sales();
    let waiting = office.lab.core.waiting();
    steal_link_coin(&office);
    assert_eq!(office.lab.core.waiting(), waiting);
    // a sale without an append goes back, and the waiting one does not
    sales.sell("late", 1);
    assert!(matches!(office.step(&mut sales), Ok(Step::GaveBack { offer, .. }) if offer == sales.paid[2].offer));
    assert!(is_ended(&office.step(&mut sales)));

    // the network loses it, and a nameserver still shows it to everybody
    office.lab.core.forget();
    assert_eq!(office.sent(&mut sales), waiting[0].compute_txid());
    assert!(is_ended(&office.step(&mut sales)));
    office.lab.core.mine_to(office.lab.core.height() + 1);
    office.lab.core.mine();
    office.lab.core.mine();
    assert_eq!((held(&office, &mut sales), sales.returned.len()), (["held"; 2].map(str::to_owned), 1));
}

/// A payment takes the coin of the waiting append. Its sale goes back when the payment has the depth, and not before.
#[test]
fn a_lost_append_goes_back_at_the_depth() {
    let (office, mut sales) = two_sales();
    let waiting = office.lab.core.waiting();
    steal_link_coin(&office);
    let coin = waiting[0].input[0].previous_output;
    office.lab.core.forget();
    let elsewhere = TestKeys::new([71, 72, 73], OFFLINE).public().log_address();
    let payment = office.steal_coin(coin, office.lab.output(coin), &elsewhere, Leaf::Daily);
    office.lab.core.mine_these(&[payment]);
    for _ in 1..DEPTH {
        assert!(is_ended(&office.step(&mut sales)));
        office.lab.core.mine();
    }
    // the payment takes the log coin of the first sale too, so nothing makes it count any more
    let returned: Vec<_> = (0..2).map(|_| office.step(&mut sales)).collect();
    assert!(returned.iter().all(|step| matches!(step, Ok(Step::GaveBack { .. }))), "{returned:?}");
    assert!(is_ended(&office.step(&mut sales)));
    assert_eq!(held(&office, &mut sales), ["not proven", "not proven"]);
    assert_eq!(sales.returned.len(), 2);
}

/// The link of the thief drops the newest append, which has a block.
#[test]
fn a_dropped_append_goes_back() {
    let (mut office, mut sales) = two_sales();
    office.lab.core.mine();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    office.sync();
    let next = OneLog::new(&office.lab.core, TestKeys::new([61, 62, 63], [64, 65, 66]), &rules(DEPTH), [VALUE; 2]);
    let theft = drop_newest(&office, &next);
    office.lab.core.send(&theft).unwrap();
    office.lab.core.mine();
    for _ in 1..DEPTH {
        assert!(matches!(office.step(&mut sales), Ok(Step::Alarm(_))));
        assert_eq!(sales.returned, []);
        office.lab.core.mine();
    }
    assert!(matches!(office.step(&mut sales), Ok(Step::GaveBack { offer, .. }) if offer == sales.paid[1].offer));
    assert!(is_ended(&office.step(&mut sales)));
    assert_eq!(held(&office, &mut sales), ["held", "not proven"]);
    assert_eq!(sales.returned.len(), 1);
}

/// The transaction of a link that spends the last log coin without the append right.
fn drop_newest(office: &Office, next: &OneLog) -> Transaction {
    let log = office.lab.log().read();
    let coins = [log.link_coin().unwrap(), log.append_coin().unwrap()];
    let spent = coins.map(|coin| office.lab.output(coin));
    let value = spent.iter().map(|output| output.value).sum::<Amount>() - Amount::from_sat(2_000);
    let mut witness = link(&log, next.id(), false, &coins[1..], next.read().address(), value).unwrap();
    let (secp, keys) = (bitcoin::secp256k1::Secp256k1::new(), &office.lab.log().keys);
    keys.sign(&secp, &mut witness.tx, &spent, 0, Leaf::Link);
    keys.sign(&secp, &mut witness.tx, &spent, 1, Leaf::Offline);
    witness.tx
}
