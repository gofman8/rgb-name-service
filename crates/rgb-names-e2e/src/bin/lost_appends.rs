//! Appends that wait for a block, get a higher fee or are lost, and renewals whose append is lost until the name is free.
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, Transaction, Txid};
use rgb_names::audit_log::Line;
use rgb_names::token::Sale;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_buyer::Paying;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, FEE_RATE, HIGHEST_RATE, UNIT, new_coin, old_coin, spend};
use rgb_names_e2e::{TestBuyer, TestShop};
use serde_json::{Value, json};

/// The blocks behind the end of a term until the name is free.
const GRACE: u32 = 8;
/// The name that gets a sale and a renewal.
const RENEWED: &str = "later";

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 13], &[]);
    let raised = higher_fees(&mut shop, &mut buyer);
    let (lost, end) = lost(&mut shop, &mut buyer);
    let sold = [raised, lost].concat();
    let mut expected: Vec<_> = sold.iter().map(|name| format!("sale of {name}")).collect();
    expected.push(format!("renewal of {RENEWED}"));
    expected.sort();
    let mut lines = shop.lines();
    lines.sort();
    let text = format!("{} appends: {}; the renewal ends at {end}", lines.len(), lines.join(", "));
    equal("REQ-86", "every-line-once", (lines, shop.end_of(RENEWED)), (expected, Some(end)), text);
    late_renewals(&mut shop, &mut buyer);
}

/// The registrar accepts a payment in bitcoin for each name.
fn sell(shop: &TestShop, buyer: &mut TestBuyer, names: &[&str]) -> Vec<Paying> {
    let coin = old_coin(&shop.stack);
    names.iter().map(|name| sell_to(shop, buyer, name, &coin)).collect()
}

fn sell_to(shop: &TestShop, buyer: &mut TestBuyer, name: &str, first: &Sale) -> Paying {
    let order = buyer.order_with(name, UNIT, false, first);
    hand_in(shop, buyer, &order)
}

fn hand_in(shop: &TestShop, buyer: &mut TestBuyer, order: &Value) -> Paying {
    let paying = buyer.pay(&shop.offer(order).expect("an offer"));
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    paying
}

fn transactions(payments: &[Paying]) -> Vec<&Transaction> {
    payments.iter().map(|paying| &paying.transaction).collect()
}

/// The fees of waiting transactions and their virtual sizes, as the node says.
fn fees(shop: &TestShop, txs: &[Txid]) -> (Vec<u64>, Vec<u64>) {
    let entries = txs.iter().map(|tx| {
        let entry = shop.stack.rpc("getmempoolentry", json!([tx]));
        let fee = Amount::from_btc(entry["fees"]["base"].as_f64().expect("a fee")).expect("an amount");
        (fee.to_sat(), entry["vsize"].as_u64().expect("a size"))
    });
    entries.unzip()
}

/// The sum of the fees, and the one that all transactions together need at this rate.
fn sums((fees, sizes): &(Vec<u64>, Vec<u64>), rate: u64) -> (u64, u64) {
    (fees.iter().sum(), rate * sizes.iter().sum::<u64>())
}

/// The registrar starts again with this fee rate for its appends.
fn set_rate(shop: &mut TestShop, rate: u64) {
    shop.restart(|shop| shop.change(|settings| settings["log"]["feeRate"] = rate.into()));
}

/// The append in the answer for a buyer.
fn append_of(shop: &TestShop, paying: &Paying) -> Option<Txid> {
    let answer = shop.hand_in(paying).expect("an answer");
    answer["append"]["txid"].as_str().map(|id| id.parse().expect("an ID"))
}

/// Gives the sold names.
fn higher_fees(shop: &mut TestShop, buyer: &mut TestBuyer) -> Vec<&'static str> {
    let first = sell(shop, buyer, &["first0", "first1", "first2"]);
    shop.block(&transactions(&first));
    let later = sell(shop, buyer, &[RENEWED]);
    shop.block(&transactions(&later));
    (2..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));
    let old = shop.waiting();
    let (low, sizes) = fees(shop, &old);
    assert_eq!(low, sizes.iter().map(|size| size * FEE_RATE).collect::<Vec<_>>());
    let before = shop.stack.transaction(&old[2]);

    // the node of the registrar takes no transaction for a while
    let rate = 5;
    shop.service = None;
    shop.change(|settings| settings["log"]["feeRate"] = rate.into());
    shop.node.withhold(|method, _| {
        let refusal = || Err(json!({ "code": -26, "message": "not now" }));
        (method == "sendrawtransaction").then(refusal)
    });
    shop.start();
    let mut shown = [None; 2];
    wait("both nameservers have another version", || {
        shown = [0, 1].map(|n| shop.published_ids(n).last().copied().filter(|id| *id != old[2]));
        shown.iter().all(Option::is_some)
    });
    let mut answered = None;
    wait("the buyer has it too", || {
        answered = append_of(shop, &first[2]);
        answered == shown[0]
    });
    let waiting = shop.waiting();
    shop.node.honest();
    wait("the node has the version", || shown[0].is_some_and(|new| shop.stack.mempool().contains(&new)));
    shop.settle();
    let new = shown[0].expect("a version");
    let text = format!("both nameservers and the buyer have {new} while {} waits", old[2]);
    let found = (shown, answered, waiting);
    equal("REQ-85", "higher-fee-version-shown-first", found, ([Some(new); 2], Some(new), old.clone()), text);

    let after = shop.stack.transaction(&new);
    let is_same = (&before.input[0].previous_output, &before.output[0], before.lock_time, before.output.len())
        == (&after.input[0].previous_output, &after.output[0], after.lock_time, after.output.len());
    let lower = before.output[1].value > after.output[1].value;
    let paid = fees(shop, &shop.waiting());
    let (sum, needed) = sums(&paid, rate);
    let text = format!(
        "the fee of the newest append goes from {} to {} sat, and {} appends with {:?} vB pay {sum} sat at {rate} sat/vB",
        low[2],
        paid.0[2],
        paid.0.len(),
        paid.1,
    );
    let found = (is_same, lower, paid.0.len(), sum);
    equal("REQ-85", "newest-append-replaced-for-a-higher-rate", found, (true, true, 3, needed), text);

    // the next append comes together with a higher rate
    let rate = 8;
    shop.service = None;
    shop.stack.block(&[]);
    set_rate(shop, rate);
    shop.settle();
    let line = shop.waiting();
    let paid = fees(shop, &line);
    let (sum, needed) = sums(&paid, rate);
    let text = format!("the fees {:?} for {:?} vB are {rate} sat/vB together", paid.0, paid.1);
    let found = (&line[..3], line.len(), sum);
    let expected = (&[old[0], old[1], new][..], 4, needed);
    equal("REQ-85", "next-append-pays-for-the-waiting-ones", found, expected, text);

    set_rate(shop, HIGHEST_RATE + 1);
    wait("the signers refuse", || {
        let lines = shop.service.as_ref().expect("the service runs").lines();
        lines.iter().any(|line| line.contains("refuses") && line.contains("sat/vB"))
    });
    let after_refusal = shop.waiting();
    let lines = shop.service.as_ref().expect("the service runs").lines();
    let said = lines.into_iter().find(|line| line.contains("refuses")).expect("the refusal");
    set_rate(shop, HIGHEST_RATE);
    shop.settle();
    let highest = shop.waiting();
    let (sum, needed) = sums(&fees(shop, &highest), HIGHEST_RATE);
    let text = format!("at {} sat/vB the registrar says: {said}; at {HIGHEST_RATE} sat/vB it sends", HIGHEST_RATE + 1);
    let found = (after_refusal, highest[3] != line[3], sum);
    equal("REQ-85", "rate-above-the-limit-refused", found, (line.clone(), true, needed), text);
    let text = format!("{:?} stand as before the last two changes of the rate", &highest[..3]);
    equal("REQ-85", "older-append-never-replaced", &highest[..3], &line[..3], text);

    set_rate(shop, FEE_RATE);
    shop.mine(2);
    assert_eq!(shop.waiting(), []);
    vec!["first0", "first1", "first2", RENEWED]
}

/// Gives the sold names, and the end of the renewed one.
fn lost(shop: &mut TestShop, buyer: &mut TestBuyer) -> (Vec<&'static str>, u32) {
    let first = sell(shop, buyer, &["lost0", "lost1"]);
    shop.block(&transactions(&first));
    (1..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));
    let old = shop.waiting();
    assert_eq!(old.len(), 2);
    shop.stack.forget();
    let gone = shop.waiting();
    shop.block(&[]);
    let again = shop.waiting();
    let text = format!("{gone:?} wait in the empty mempool, and {again:?} behind the next block");
    equal("REQ-86", "append-sent-again-after-an-empty-mempool", (gone, &again), (vec![], &old), text);

    // two sales and a renewal stand behind the second version of the append before them, and a block takes the first one
    let versions = old.iter().map(|id| shop.stack.transaction(id)).collect::<Vec<_>>();
    set_rate(shop, 2 * FEE_RATE);
    shop.settle();
    let higher = shop.waiting()[1];
    assert_ne!(higher, old[1]);
    let mut behind = sell(shop, buyer, &["behind0"]);
    let token = shop.deals(RENEWED)[0].offer().token.to_lower_hex_string();
    let order = buyer.renewal(RENEWED, UNIT, false, &token);
    behind.push(hand_in(shop, buyer, &order));
    let end = behind[1].offer.offer().end;
    behind.extend(sell(shop, buyer, &["behind1"]));
    shop.block(&transactions(&behind));
    (1..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));
    let line = shop.waiting();
    assert_eq!((line.len(), line[1]), (5, higher));
    shop.block(&versions.iter().collect::<Vec<_>>());
    let new = shop.waiting();
    let answers = behind.iter().map(|paying| append_of(shop, paying).expect("an append")).collect::<Vec<_>>();
    let of_the_first = append_of(shop, &first[1]);
    let written: Vec<_> = shop.lines().split_off(shop.log().appends().len() - new.len());
    let text = format!("{:?} are lost, and {new:?} are written behind {}: {}", &line[2..], old[1], written.join(", "));
    let found = (written, new.iter().any(|id| line.contains(id)), answers, of_the_first);
    let lines = ["sale of behind0".into(), format!("renewal of {RENEWED}"), "sale of behind1".into()];
    let expected = (lines.to_vec(), false, new.clone(), Some(old[1]));
    equal("REQ-86", "lines-written-again-after-an-older-version-was-mined", found, expected, text);
    set_rate(shop, FEE_RATE);
    shop.mine(2);
    (vec!["lost0", "lost1", "behind0", "behind1"], end)
}

fn late_renewals(shop: &mut TestShop, buyer: &mut TestBuyer) {
    let names = ["late", "moved"];
    let coins = [old_coin(&shop.stack), Sale { first_coin: new_coin(&shop.stack), ..old_coin(&shop.stack) }];
    let sold: Vec<_> = names.iter().zip(&coins).map(|(name, coin)| sell_to(shop, buyer, name, coin)).collect();
    shop.mine(CONFIRMATIONS + DEPTH);
    let end = shop.end_of("late").expect("a sold name");
    assert_eq!(shop.end_of("moved"), Some(end));
    let spent = spend(&shop.stack, coins[1].first_coin);
    shop.block(&[&spent]);
    let to = |shop: &TestShop, height: u32| {
        while (shop.stack.height() as u32) < height {
            shop.block(&[]);
        }
    };

    // the append of another sale stands before both renewals and gets a second version
    to(shop, end - 1);
    let cover = sell(shop, buyer, &["cover"]);
    shop.block(&transactions(&cover));
    let orders = [0, 1].map(|n| {
        let token = sold[n].offer.offer().token;
        buyer.renewal(names[n], 2 * UNIT, false, &token.to_lower_hex_string())
    });
    let renewals = orders.map(|order| hand_in(shop, buyer, &order));
    shop.block(&transactions(&renewals));
    (2..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));
    let old = shop.stack.transaction(&shop.waiting()[0]);
    set_rate(shop, 2 * FEE_RATE);
    shop.block(&[]);
    let line = shop.waiting();
    let written: Vec<_> =
        shop.journal().iter().filter(|built| line[1..].contains(&built.id())).map(|b| b.line()).collect();
    let is_renewal = |line: &Option<Line>| matches!(line, Some(Line::Renewal { .. }));
    assert_eq!((line.len(), written.iter().filter(|line| is_renewal(line)).count()), (3, 2));

    // the name is free when a block takes the first version
    to(shop, end + GRACE);
    assert_eq!(names.map(|name| shop.end_of(name)), [None; 2], "nobody has the names");
    shop.block(&[&old]);
    shop.mine(DEPTH);
    let height = shop.stack.height();
    let at_end = |n: usize| (shop.sales_of(names[n]), shop.end_of(names[n]));
    let expected = |n: usize| (vec![shop.sales_of(names[n])[0]; 2], Some(renewals[n].offer.offer().end));
    let coin_of = |n: usize| shop.sales_of(names[n])[0].first_coin;
    let text = format!("the name was over at {end}, and at {height} the same token has it until {:?}", at_end(0).1);
    assert_eq!(coin_of(0), coins[0].first_coin);
    equal("REQ-80", "late-renewal-sold-to-the-same-token", at_end(0), expected(0), text);
    let is_spent = !shop.stack.is_unspent(&coins[1].first_coin);
    let text = format!("its first coin is spent, and the token has the name until {:?}", at_end(1).1);
    let is_same = at_end(1) == expected(1) && coin_of(1) == coins[1].first_coin;
    holds("REQ-80", "late-renewal-of-a-moved-token", is_spent && is_same, text);
}
