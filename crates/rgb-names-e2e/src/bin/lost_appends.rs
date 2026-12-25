//! Appends that wait for a block, get a higher fee or are lost, and renewals whose append is lost until the name is free.
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, Transaction, Txid};
use rgb_names::audit_log::{Line, read_entry};
use rgb_names::token::Sale;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::stack::{now, wait};
use rgb_names_e2e::test_buyer::Paying;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, FEE_RATE, HIGHEST_RATE, UNIT, new_coin, old_coin, spend};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_operator::fees::APPEND;
use serde_json::{Value, json};

/// The blocks behind the end of a term until the name is free.
const GRACE: u32 = 8;
/// The mempool of Bitcoin Core forgets a transaction before this many seconds.
const FORGET: u64 = 15 * 24 * 60 * 60;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[60_000; 12], &[]);
    let raised = higher_fees(&mut shop, &mut buyer);
    let lost = lost(&mut shop, &mut buyer);
    let sold = [raised, lost].concat();
    let found: Vec<_> = sold.iter().map(|name| shop.sales_of(name).len()).collect();
    let (appends, lines) = (shop.log().appends().len(), sales(&shop));
    let text = format!("{appends} appends hold {lines} sales of {} names", sold.len());
    let expected = (vec![1; sold.len()], sold.len(), sold.len());
    equal("REQ-86", "every-line-once", (found, appends, lines), expected, text);
    late_renewals(&mut shop, &mut buyer);
}

/// The operator accepts a payment in bitcoin for each name.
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

/// The sales in the log.
fn sales(shop: &TestShop) -> usize {
    let log = shop.log();
    let lines = log.appends().iter().flat_map(|append| &append.entries).filter_map(|entry| read_entry(entry)).flatten();
    lines.filter(|line| matches!(line, Line::Sale { .. })).count()
}

/// The fee of a waiting transaction.
fn fee(shop: &TestShop, tx: &Txid) -> u64 {
    let fee = shop.stack.rpc("getmempoolentry", json!([tx]))["fees"]["base"].as_f64().expect("a fee");
    Amount::from_btc(fee).expect("an amount").to_sat()
}

fn fees(shop: &TestShop, txs: &[Txid]) -> Vec<u64> {
    txs.iter().map(|tx| fee(shop, tx)).collect()
}

/// The operator starts again with this fee rate for its appends.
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
    let later = sell(shop, buyer, &["later"]);
    shop.block(&transactions(&later));
    (2..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));
    let old = shop.waiting();
    assert_eq!(fees(shop, &old), [APPEND * FEE_RATE; 3]);
    let before = shop.stack.transaction(&old[2]);

    // the node of the operator takes no transaction for a while
    let rate = 5;
    shop.service = None;
    shop.change(|settings| settings["log"]["feeRate"] = rate.into());
    shop.node.withhold(|method, _| {
        let refusal = || Err(json!({ "code": -26, "message": "not now" }));
        (method == "sendrawtransaction").then(refusal)
    });
    shop.start();
    let mut shown = [None; 2];
    wait("both publishers have another version", || {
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
    let text = format!("two publishers and the buyer have {new} while {} waits", old[2]);
    let found = (shown, answered, waiting);
    equal("REQ-85", "higher-fee-version-shown-first", found, ([Some(new); 2], Some(new), old.clone()), text);

    let after = shop.stack.transaction(&new);
    let is_same = (&before.input[0].previous_output, &before.output[0], before.lock_time, before.output.len())
        == (&after.input[0].previous_output, &after.output[0], after.lock_time, after.output.len());
    let lower = before.output[1].value > after.output[1].value;
    let paid = fees(shop, &shop.waiting());
    let text = format!("the fee of the newest append goes from {} to {} sat", APPEND * FEE_RATE, paid[2]);
    let sum = paid.iter().sum::<u64>();
    let found = (is_same, lower, sum);
    equal("REQ-85", "newest-append-replaced-for-a-higher-rate", found, (true, true, 3 * APPEND * rate), text);

    // the next append comes together with a higher rate
    let rate = 8;
    shop.service = None;
    shop.stack.block(&[]);
    set_rate(shop, rate);
    shop.settle();
    let line = shop.waiting();
    let paid = fees(shop, &line);
    let text = format!("the fees {paid:?} are {rate} sat/vB for {} appends", line.len());
    let found = (&line[..3], paid.iter().sum::<u64>());
    equal(
        "REQ-85",
        "next-append-pays-for-the-waiting-ones",
        found,
        (&[old[0], old[1], new][..], 4 * APPEND * rate),
        text,
    );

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
    let sum = fees(shop, &highest).iter().sum::<u64>();
    let text = format!("at {} sat/vB the operator says: {said}; at {HIGHEST_RATE} sat/vB it sends", HIGHEST_RATE + 1);
    let found = (after_refusal, highest[3] != line[3], sum);
    equal("REQ-85", "rate-above-the-limit-refused", found, (line.clone(), true, 4 * APPEND * HIGHEST_RATE), text);
    let text = format!("{:?} stand as before the last two changes of the rate", &highest[..3]);
    equal("REQ-85", "older-append-never-replaced", &highest[..3], &line[..3], text);

    set_rate(shop, FEE_RATE);
    shop.mine(2);
    assert_eq!(shop.waiting(), []);
    vec!["first0", "first1", "first2", "later"]
}

/// Both nodes forget every waiting transaction.
fn forget(shop: &TestShop) {
    shop.stack.leave_second();
    for node in [&*shop.stack, shop.stack.second()] {
        node.rpc("setmocktime", json!([now() + FORGET]));
    }
    // a node looks for old transactions when it takes a new one
    let address = shop.stack.rpc("getnewaddress", json!([]));
    let new = shop.stack.rpc("sendtoaddress", json!([address, 0.001]));
    let new = shop.stack.transaction(&new.as_str().expect("an ID").parse().expect("an ID"));
    shop.stack.second().rpc("sendrawtransaction", json!([serialize_hex(&new)]));
    for node in [&*shop.stack, shop.stack.second()] {
        node.rpc("setmocktime", json!([0]));
        assert_eq!(node.mempool(), [new.compute_txid()], "the mempool of the node is empty but for the new one");
    }
    shop.stack.join_second();
}

/// Gives the sold names.
fn lost(shop: &mut TestShop, buyer: &mut TestBuyer) -> Vec<&'static str> {
    let first = sell(shop, buyer, &["lost0", "lost1"]);
    shop.block(&transactions(&first));
    (1..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));
    let old = shop.waiting();
    assert_eq!(old.len(), 2);
    forget(shop);
    let gone = shop.waiting();
    shop.block(&[]);
    let again = shop.waiting();
    let text = format!("{gone:?} wait in the empty mempool, and {again:?} behind the next block");
    equal("REQ-86", "append-sent-again-after-an-empty-mempool", (gone, &again), (vec![], &old), text);

    // two sales stand behind the second version of the append before them, and a block takes the first version
    let versions = old.iter().map(|id| shop.stack.transaction(id)).collect::<Vec<_>>();
    set_rate(shop, 2 * FEE_RATE);
    shop.settle();
    let higher = shop.waiting()[1];
    assert_ne!(higher, old[1]);
    let behind = sell(shop, buyer, &["behind0", "behind1"]);
    shop.block(&transactions(&behind));
    (1..CONFIRMATIONS).for_each(|_| assert!(shop.block(&[]) > 0));
    let line = shop.waiting();
    assert_eq!((line.len(), line[1]), (4, higher));
    shop.block(&versions.iter().collect::<Vec<_>>());
    let new = shop.waiting();
    let answers = behind.iter().map(|paying| append_of(shop, paying).expect("an append")).collect::<Vec<_>>();
    let of_the_first = append_of(shop, &first[1]);
    let text = format!("{:?} are lost, and {new:?} are written behind {}", &line[2..], old[1]);
    let found = (new.len(), new.iter().any(|id| line.contains(id)), answers, of_the_first);
    let expected = (2, false, new.clone(), Some(old[1]));
    equal("REQ-86", "lines-written-again-after-an-older-version-was-mined", found, expected, text);
    set_rate(shop, FEE_RATE);
    shop.mine(2);
    vec!["lost0", "lost1", "behind0", "behind1"]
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
        buyer.renewal(names[n], 2 * UNIT, false, &token.map(|byte| format!("{byte:02x}")).concat())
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
