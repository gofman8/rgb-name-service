//! A thief with two daily keys lets transactions wait on the last log coin. Two offline keys end the log with a link that
//! pays the fee of the registrar program, and Bitcoin Core decides which transaction stays.
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_names::audit_log::Leaf;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::Stack;
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_office::{DEPTH, FEE, LOG_COINS, NEXT_COINS, TestOffice, no_commitment, output_1};
use rgb_names_testkit::sale;
use serde_json::{Value, json};

/// The smallest link coin that the registrar program allows holds as much as the log coin.
const EQUAL_COINS: [Amount; 2] = [Amount::from_sat(1_000_000); 2];
/// Bitcoin Core does not relay an output at a Taproot address below this value.
const DUST: Amount = Amount::from_sat(330);
/// The weight of the smallest transaction with the witness of two daily keys that looks like an append.
const SMALLEST_WEIGHT: u64 = 721;
/// The most transactions in a cluster of Bitcoin Core.
const CLUSTER: usize = 64;
/// The blocks until the end of each name.
const TERM: u32 = 50;

fn main() {
    let stack = Stack::from_env();
    two_waiting_appends(&stack);
    behind_a_confirmed_append(&stack);
    the_whole_log_coin(&stack);
    behind_appends_of_the_registrar(&stack);
    full_clusters(&stack);
    two_confirmed_appends(&stack);
}

/// The fee of a waiting transaction and of everything behind it, in satoshis.
fn fees(stack: &Stack, tx: &Transaction) -> u64 {
    let entry = stack.rpc("getmempoolentry", json!([tx.compute_txid()]));
    Amount::from_btc(entry["fees"]["descendant"].as_f64().expect("a fee")).expect("an amount").to_sat()
}

fn is_waiting(stack: &Stack, txs: &[&Transaction]) -> bool {
    let there = stack.mempool();
    txs.iter().any(|tx| there.contains(&tx.compute_txid()))
}

/// The program that waits in ALARM writes nothing more.
fn alarm(office: &TestOffice, tx: Txid) {
    let step = office.step();
    assert!(step.starts_with("ALARM: ") && step.contains(&tx.to_string()), "{step}");
}

fn two_waiting_appends(stack: &Stack) {
    let office = TestOffice::new(stack, LOG_COINS);
    office.next_log(1, NEXT_COINS);
    let first = office.unreadable(office.log_coin(), FEE);
    let second = office.unreadable(output_1(&first), FEE * 5);
    [&first, &second].iter().for_each(|tx| stack.send(tx));
    alarm(&office, first.compute_txid());

    let same = office.make_link("same", Some(fees(stack, &first))).expect("a request");
    let result = office.finish(&same);
    refused("REQ-100", "link-with-the-same-fee-refused", result, "insufficient fee");
    assert!(is_waiting(stack, &[&first]) && is_waiting(stack, &[&second]));

    let link = office.link("link");
    let text = format!("the link {} with {} sat in the place of two appends with {} sat", link.tx, link.fee, same.fee);
    holds("REQ-100", "link-replaces-two-waiting-appends", !is_waiting(stack, &[&first, &second]), text);
    office.mine(1);
    assert_eq!(office.operations(office.root), [vec![link.tx], vec![link.tx]]);
}

/// The first append of the thief has a block, and the second one waits behind it.
fn behind_a_confirmed_append(stack: &Stack) {
    let office = TestOffice::new(stack, LOG_COINS);
    office.next_log(1, NEXT_COINS);
    let first = office.unreadable(office.log_coin(), FEE);
    stack.send(&first);
    office.mine(1);
    let second = office.unreadable(output_1(&first), FEE * 50);
    stack.send(&second);
    alarm(&office, first.compute_txid());
    let link = office.link("link");
    let drops = format!("It DROPS the transaction {}, which nobody can read.", first.compute_txid());
    assert!(link.text.contains(&drops), "{}", link.text);
    let inputs: Vec<_> = stack.transaction(&link.tx).input.iter().map(|input| input.previous_output).collect();
    let is_replaced = !is_waiting(stack, &[&second]) && inputs[1] == output_1(&first).0;
    let text = format!("the link {} with {} sat in the place of {}", link.tx, link.fee, second.compute_txid());
    holds("REQ-100", "link-behind-a-confirmed-append-replaces-the-waiting-one", is_replaced, text);
    office.mine(1);
    assert_eq!(stack.confirmations(&link.tx), 1);
}

/// The smallest transaction with two daily keys that looks like an append. It leaves nothing but the smallest output.
fn smallest(office: &TestOffice, coin: (OutPoint, TxOut)) -> Transaction {
    let nothing = TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(vec![0x6a]) };
    let rest = TxOut { value: DUST, script_pubkey: office.keys.public().log_address() };
    let tx = office.steal(coin, vec![nothing, rest], Leaf::Daily);
    assert_eq!(tx.weight().to_wu(), SMALLEST_WEIGHT);
    tx
}

fn the_whole_log_coin(stack: &Stack) {
    let office = TestOffice::new(stack, EQUAL_COINS);
    office.next_log(1, NEXT_COINS);
    let coin = office.log_coin();
    let all = coin.1.value.to_sat();
    let burned = smallest(&office, coin);
    stack.send(&burned);
    let found = fees(stack, &burned);
    assert_eq!(found, all - DUST.to_sat());
    let link = office.link("link");
    let text = format!("the link {} with {} sat in the place of {found} of {all} sat", link.tx, link.fee);
    holds("REQ-100", "smallest-append-that-burns-the-log-coin-outbid", !is_waiting(stack, &[&burned]), text);
    office.mine(1);
    assert_eq!(stack.confirmations(&link.tx), 1);
}

/// The thief burns the log coin behind appends of the registrar that wait with a low fee. The link keeps them.
fn behind_appends_of_the_registrar(stack: &Stack) {
    let mut office = TestOffice::new(stack, EQUAL_COINS);
    office.next_log(1, NEXT_COINS);
    let end = stack.height() as u32 + TERM;
    let own: Vec<_> = (1..=9).map(|n| office.sell(sale(&format!("name{n}"), n, end))).collect();
    let last = OutPoint::new(own[8], 1);
    let burned = smallest(&office, (last, office.output(last)));
    stack.send(&burned);
    alarm(&office, burned.compute_txid());
    let link = office.link("link");
    let there = stack.mempool();
    assert!(own.iter().all(|tx| there.contains(tx)) && !is_waiting(stack, &[&burned]));
    office.mine(1);
    assert_eq!(office.operations(office.root)[0], [&own[..], &[link.tx]].concat());
    println!("the link {} with {} sat outbids a thief behind {} waiting appends", link.tx, link.fee, own.len());
}

/// Transactions behind this one, each on output 1 of the one before, until the cluster is full.
fn fill_cluster(office: &TestOffice, first: &Transaction, leaf: Leaf) {
    let mut coin = output_1(first);
    for _ in 1..CLUSTER {
        let rest = TxOut { value: coin.1.value - FEE, script_pubkey: coin.1.script_pubkey.clone() };
        let tx = office.steal(coin, vec![no_commitment(), rest], leaf);
        office.stack.rpc("sendrawtransaction", json!([serialize_hex(&tx)]));
        coin = output_1(&tx);
    }
    let cluster: Value = office.stack.rpc("getmempoolcluster", json!([first.compute_txid()]));
    assert_eq!(cluster["txcount"], CLUSTER, "{cluster}");
}

/// The thief has offline keys too, so a full cluster hangs on each coin of the link. These are more than 100 transactions.
fn full_clusters(stack: &Stack) {
    let office = TestOffice::new(stack, LOG_COINS);
    office.next_log(1, NEXT_COINS);
    let first = office.unreadable(office.log_coin(), FEE);
    stack.send(&first);
    fill_cluster(&office, &first, Leaf::Daily);
    let coin = office.read_log().link_coin().expect("a link coin");
    let output = office.output(coin);
    let rest = TxOut { value: output.value - FEE, script_pubkey: output.script_pubkey.clone() };
    let second = office.steal((coin, output), vec![no_commitment(), rest], Leaf::Link);
    stack.send(&second);
    fill_cluster(&office, &second, Leaf::Link);
    let count = stack.mempool().len();
    wait("the second node has every transaction", || stack.second().mempool().len() == count);
    let link = office.link("link");
    assert_eq!((count, stack.mempool()), (2 * CLUSTER, vec![link.tx]));
    office.mine(1);
    println!("the link {} with {} sat takes the place of {count} transactions", link.tx, link.fee);
}

/// Two transactions that look like appends have a block, so the link of the registrar can keep neither the list nor
/// drop both.
fn two_confirmed_appends(stack: &Stack) {
    let office = TestOffice::new(stack, LOG_COINS);
    office.next_log(1, NEXT_COINS);
    let first = office.unreadable(office.log_coin(), FEE);
    let second = office.unreadable(output_1(&first), FEE);
    [&first, &second].iter().for_each(|tx| stack.send(tx));
    office.mine(DEPTH);
    let ids = [&first, &second].map(|tx| tx.compute_txid().to_string());
    let names_both = |text: &str| text.contains(" has ended: ") && ids.iter().all(|id| text.contains(id));
    let (look, step) = (office.run(&["look"], &[]).expect("a look"), office.step());
    let link = office.make_link("link", None).map(|link| link.text).expect_err("no link");
    let found = [names_both(&look), names_both(&step), names_both(&link), office.has_file("link")];
    let text = link.trim_start_matches("error: ").to_owned();
    equal("REQ-100", "two-confirmed-unreadable-appends-are-named-as-the-end", found, [true, true, true, false], text);
}
