//! More paid sales at once than appends can wait for a block.
use bitcoin::Transaction;
use rgb_names::audit_log::{Line, read_entry};
use rgb_names_check::equal;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, UNIT, old_coin};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_operator::fees::MAX_WAITING;
use serde_json::json;

/// The appends that wait at most, and two more sales.
const SALES: usize = MAX_WAITING as usize + 2;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[30_000; SALES], &[]);
    let coin = old_coin(&shop.stack);
    let names: Vec<_> = (0..SALES).map(|n| format!("sale{n}")).collect();
    let payments: Vec<_> = names
        .iter()
        .map(|name| {
            let order = buyer.order_with(name, UNIT, false, &coin);
            let paying = buyer.pay(&shop.offer(&order).expect("an offer"));
            assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
            paying.transaction
        })
        .collect();
    shop.block(&payments.iter().collect::<Vec<&Transaction>>());
    (1..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));

    let most = MAX_WAITING as usize;
    let service = shop.service.as_ref().expect("the service runs");
    let first = shop.waiting();
    let text = format!("{} appends wait for a block, and {} sales are paid", first.len(), SALES);
    equal("REQ-84", "sixty-four-appends-wait", (first.len(), service.says("wait for a block")), (most, true), text);
    shop.mine(1);
    let rest = shop.waiting();
    let text = format!("{} appends follow behind the block {}", rest.len(), shop.stack.height());
    equal("REQ-84", "next-append-after-the-next-block", rest.len(), SALES - most, text);
    shop.mine(2);

    let log = shop.log();
    let lines = |entry: &Vec<u8>| read_entry(entry).unwrap_or_default();
    let of_each: Vec<Vec<Line>> =
        log.appends().iter().map(|one| one.entries.iter().flat_map(lines).collect()).collect();
    let single = of_each.iter().filter(|lines| matches!(lines[..], [Line::Sale { .. }])).count();
    let text = format!("{} appends, {single} of them with one sale and nothing else", of_each.len());
    equal("REQ-84", "each-sale-in-its-own-append", (of_each.len(), single), (SALES, SALES), text);
    let mut sold: Vec<_> = of_each.iter().flatten().filter_map(Line::label).map(<[u8]>::to_vec).collect();
    sold.sort();
    let mut expected: Vec<_> = names.iter().map(|name| name.clone().into_bytes()).collect();
    expected.sort();
    let text = format!("the log has {} sales of {SALES} names", sold.len());
    equal("REQ-84", "every-sale-once", sold, expected, text);
}
