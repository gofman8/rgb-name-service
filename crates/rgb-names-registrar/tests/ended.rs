//! A thief with two offline keys ends the log. A payment goes back only if its line can never count again.
mod common;

use bitcoin::{ScriptBuf, Txid};
use common::office::{DEPTH, Office, TestSales};
use common::{OFFLINE, OneLog, PAYER, VALUE, pays, renewal, rules};
use rgb_names::audit_log::{Id, Leaf};
use rgb_names_registrar::writer::Step;
use rgb_names_testkit::{TestKeys, TestPayer};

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
    let next = OneLog::new(
        &office.lab.core,
        Some(office.lab.log().id()),
        TestKeys::new([61, 62, 63], [64, 65, 66]),
        &rules(DEPTH),
        [VALUE; 2],
    );
    let theft = office.drop_newest(&next);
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

/// A payer hands in the renewal of the first name. The append on the last log coin holds the payment.
fn renew(office: &mut Office, sales: &mut TestSales) -> (Id, Txid) {
    let coin = office.lab.payer_coin(20_000);
    office.sync();
    let line = renewal(&office.lab, "name0", 1, 155);
    let change = pays(&TestPayer::new(PAYER).script(), 9_000);
    let new = office.lab.paid(line.clone(), &[coin], &[pays(&ScriptBuf::new_op_return([9; 32]), 10_000), change]);
    (sales.pay_inside(line, 1_000, office.lab.log().part(&new)), new.tx.compute_txid())
}

/// The block has the payment, and the line never counts. This is the only way in which the money has to go back.
#[test]
fn a_dropped_append_with_its_payment_goes_back() {
    let (mut office, mut sales) = two_sales();
    let (offer, tx) = renew(&mut office, &mut sales);
    assert_eq!(office.sent(&mut sales), tx);
    let height = office.lab.core.mine();
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    office.sync();
    let before = Some(office.lab.log().id());
    let next =
        OneLog::new(&office.lab.core, before, TestKeys::new([61, 62, 63], [64, 65, 66]), &rules(DEPTH), [VALUE; 2]);
    office.lab.core.send(&office.drop_newest(&next)).unwrap();
    office.lab.core.mine();
    for _ in 1..DEPTH {
        assert!(matches!(office.step(&mut sales), Ok(Step::Alarm(_))));
        assert_eq!(sales.returned, []);
        office.lab.core.mine();
    }
    assert!(matches!(office.step(&mut sales), Ok(Step::GaveBack { offer: own, .. }) if own == offer));
    assert!(is_ended(&office.step(&mut sales)));
    assert_eq!((held(&office, &mut sales), sales.returned.len()), (["held"; 2].map(str::to_owned), 1));

    // a reorganization brings the log back, and another line takes the log coin
    office.lab.core.remove(height);
    office.lab.core.forget();
    sales.sell("other", 1);
    assert_eq!(office.work(&mut sales), Step::Nothing);
    assert_eq!((office.lab.core.waiting().len(), sales.voided.len(), sales.returned.len()), (2, 0, 1));
}

/// Without a block nobody has paid. In the network it can still count, and else it gives way.
#[test]
fn an_append_with_its_payment_at_the_end_of_the_log() {
    for place in 0..3 {
        let (mut office, mut sales) = two_sales();
        office.lab.core.mine();
        let (offer, tx) = renew(&mut office, &mut sales);
        match place {
            0 => {}
            1 => {
                office.nameservers[1].shut(true);
                assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
                office.nameservers[1].shut(false);
            }
            _ => assert_eq!(office.sent(&mut sales), tx),
        }
        steal_link_coin(&office);
        if place == 2 {
            assert!(is_ended(&office.step(&mut sales)));
            assert_eq!(sales.voided, []);
            office.lab.core.forget();
        }
        let step = office.step(&mut sales);
        let is_over = |reason: &str| reason.contains("the log has ended");
        assert!(
            matches!(&step, Ok(Step::GaveWay { offer: own, reason }) if *own == offer && is_over(reason)),
            "{step:?}"
        );
        assert!(is_ended(&office.step(&mut sales)));
        assert_eq!((sales.voided.len(), sales.returned.len()), (1, 0));
    }
}
