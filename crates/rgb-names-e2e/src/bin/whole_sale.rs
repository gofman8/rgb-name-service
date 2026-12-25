//! The complete sale with the real programs: the wallet `rgb-names`, the operator, two signers and two publishers. One
//! name is sold for units of an asset and one for bitcoin.
use rgb_names_check::{equal, holds};
use rgb_names_e2e::TestShop;
use rgb_names_e2e::shop_wallets::trade;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, PAY_BLOCKS, SATOSHIS, UNIT, UNITS, asset_text};

/// The units of the wallet at the start.
const STOCK: u64 = 100;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let wallet = shop.wallet("wallet", &[]);
    shop.mine(1);
    shop.give(&wallet, STOCK);
    let asset = asset_text(&shop.asset);
    let first = sale(&shop, &wallet, "alice", &asset);
    let units = wallet.units(&shop.asset).0;
    let text = format!("{first}; the wallet has {units} units of {STOCK}");
    let is_paid = shop.operator_units() == UNITS;
    holds("RUN-05", "sold-for-a-test-asset", units == STOCK - UNITS && is_paid, text);
    let second = sale(&shop, &wallet, "bob", BITCOIN);
    holds("RUN-05", "sold-for-bitcoin", true, format!("{second} for {SATOSHIS} sat"));
    renewal(&shop, &wallet);
    refund(&shop, &wallet, &asset);
    wallet_alone(&mut shop, &wallet);
}

/// Sells a name to the wallet from the question to the final sale. Gives the facts.
fn sale(shop: &TestShop, wallet: &Buyer, name: &str, currency: &str) -> String {
    let start = shop.stack.height();
    let payment = shop.pay(wallet, "buy", name, currency).compute_txid();
    shop.mine(CONFIRMATIONS);
    wallet.advance();
    let append = shop.waiting();
    assert_eq!((append.len(), wallet.name(name)), (1, String::new()), "the append has no block");
    shop.mine(DEPTH - 1);
    wallet.advance();
    assert_eq!(wallet.name(name), "", "one block is too few");
    shop.mine(1);
    wallet.advance();
    let works = wallet.name(name);
    let end = shop.end_of(name).expect("the log has the name");
    assert!(works.starts_with(&format!("{name}: until height {end}, working")), "{works}");

    // the next append makes the sale final
    let grace = shop.names().rules.grace.first.to_string();
    let term = shop.names().rules.term.first.to_string();
    let terms = shop.home().join("terms.txt");
    let terms = terms.to_str().expect("a path in UTF-8");
    shop.order_line(&["settings", "--term", &term, "--grace", &grace, "--terms", terms]);
    shop.mine(1 + DEPTH);
    wallet.advance();
    let is_final = wallet.name(name);
    assert!(is_final.starts_with(&format!("{name}: until height {end}, final")), "{is_final}");
    assert_eq!(shop.sales_of(name).len(), 1);
    format!("{name} from block {start}: payment {payment}, append {}, {is_final}", append[0])
}

fn renewal(shop: &TestShop, wallet: &Buyer) {
    let end = shop.end_of("bob").expect("a name");
    trade(wallet, "renew", "bob", BITCOIN);
    shop.mine(CONFIRMATIONS + DEPTH);
    wallet.advance();
    let line = wallet.name("bob");
    println!("the renewal of bob goes from {end} to {:?}: {line}", shop.end_of("bob"));
    assert_eq!(shop.end_of("bob"), Some(end + UNIT));
    assert!(line.starts_with(&format!("bob: until height {}", end + UNIT)), "{line}");
}

/// The payment gets its block behind the last payment block, and the wallet takes the refund.
fn refund(shop: &TestShop, wallet: &Buyer, currency: &str) {
    let before = wallet.units(&shop.asset).0;
    let late = shop.pay(wallet, "buy", "carol", currency);
    (0..=PAY_BLOCKS).for_each(|_| assert!(shop.block(&[]) > 0));
    wallet.advance();
    shop.block(&[&late]);
    shop.mine(CONFIRMATIONS - 1);
    wallet.advance();
    shop.mine(CONFIRMATIONS);
    wallet.advance();
    let after = wallet.units(&shop.asset).0;
    println!("carol was paid too late: the wallet has {before} units before it and {after} behind the refund");
    assert_eq!((after, shop.sales_of("carol").len()), (before, 0));
}

/// The node of the operator is cut off when the operator sends the payment to it.
fn wallet_alone(shop: &mut TestShop, wallet: &Buyer) {
    shop.use_node(1);
    shop.settle();
    shop.stack.leave_second();
    // the node without a connection does not have the new coin of the token
    let output = trade(wallet, "buy", "dora", BITCOIN);
    assert!(output.contains("does not sell the name now: first-coin"), "{output}");
    shop.stack.join_second();
    shop.mine(1);
    shop.stack.leave_second();
    let there = shop.pay(wallet, "buy", "dora", BITCOIN).compute_txid();
    let operator = shop.stack.second().mempool();
    shop.stack.join_second();
    shop.mine(CONFIRMATIONS + 1);
    let found = (operator.contains(&there), shop.sales_of("dora").len());
    let text = format!("{there} is in the network while the node of the operator has no connection");
    equal("REQ-82", "sent-by-the-wallet-alone", found, (true, 1), text);
}
