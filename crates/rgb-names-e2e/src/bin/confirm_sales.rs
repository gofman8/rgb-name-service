//! The confirmations that the registrar waits for before it writes a sale into its log.
use bitcoin::{Transaction, Txid};
use rgb_names::token::Sale;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_buyer::Paying;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, UNIT, new_coin, old_coin};
use rgb_names_e2e::{TestBuyer, TestShop};
use rgb_names_registrar::journal::Built;
use serde_json::json;

/// Another number of confirmations for the settings.
const OTHER: u32 = 2;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let mut buyer = TestBuyer::new(&mut shop, &[100_000; 3], &[100; 3]);
    at_the_confirmations(&shop, &mut buyer);
    together(&shop, &mut buyer);
    other_number(&mut shop, &mut buyer);
    own_node_counts(&mut shop, &mut buyer);
}

/// The buyer pays for a name with this token, and the registrar says yes.
fn pay(shop: &TestShop, buyer: &mut TestBuyer, name: &str, is_asset: bool, token: &Sale) -> Paying {
    let order = buyer.order_with(name, UNIT, is_asset, token);
    let paying = buyer.pay(&shop.offer(&order).expect("an offer"));
    assert_eq!(shop.hand_in(&paying), Ok(json!({ "yes": true })));
    paying
}

/// The append with the sale of this name, and the newest block when the registrar wrote it.
fn append(shop: &TestShop, name: &str) -> Option<(Txid, u32)> {
    let holds = |built: &Built| built.line().is_some_and(|line| line.label() == Some(name.as_bytes()));
    shop.journal().iter().find(|built| holds(built)).map(|built| (built.id(), built.height))
}

fn height(shop: &TestShop) -> u32 {
    shop.stack.height() as u32
}

fn at_the_confirmations(shop: &TestShop, buyer: &mut TestBuyer) {
    let token = buyer.token("alice");
    let paying = pay(shop, buyer, "alice", true, &token);
    shop.mine(CONFIRMATIONS - 1);
    let (early, confirmations) = (append(shop, "alice"), shop.stack.confirmations(&paying.txid()));
    let text = format!("no append at {confirmations} confirmations");
    equal("REQ-72", "no-append-one-block-earlier", (early, confirmations), (None, u64::from(CONFIRMATIONS) - 1), text);
    shop.mine(1);
    let (tx, block) = append(shop, "alice").expect("the append");
    let confirmations = shop.stack.confirmations(&paying.txid());
    holds(
        "REQ-72",
        "append-at-the-confirmations",
        block == height(shop) && confirmations == u64::from(CONFIRMATIONS) && shop.stack.mempool().contains(&tx),
        format!("the append {tx} at {confirmations} confirmations"),
    );
}

/// Makes a token on an output that waits for a block. Gives its transaction too.
fn waiting_token(shop: &TestShop, buyer: &mut TestBuyer, name: &str) -> (Sale, Transaction) {
    // the wallet has a free output only behind this
    while buyer.rgb.make_token("another token").is_ok() {}
    buyer.rgb.add_outputs(2, 3_000, false, 2).expect("an output for the token and one for the change");
    let token = buyer.token(name);
    assert_eq!(shop.stack.confirmations(&token.first_coin.txid), 0);
    (token, shop.stack.transaction(&token.first_coin.txid))
}

fn together(shop: &TestShop, buyer: &mut TestBuyer) {
    let (token, coin) = waiting_token(shop, buyer, "bob");
    let paying = pay(shop, buyer, "bob", true, &token);
    shop.mine(1);
    let one = height(shop);
    let confirmations = [&coin, &paying.transaction].map(|tx| shop.stack.confirmations(&tx.compute_txid()));
    assert_eq!(confirmations, [1, 1], "one block has the coin and the payment");
    shop.mine(CONFIRMATIONS - 1);
    let bob = append(shop, "bob").map(|(_, block)| block);

    // the coin gets its block one block after the payment
    shop.mine(1);
    let later = Sale { first_coin: new_coin(&shop.stack), ..token };
    let paying = pay(shop, buyer, "carol", false, &later);
    let two = shop.stack.block(&[&paying.transaction]) as u32;
    shop.settle();
    shop.mine(CONFIRMATIONS - 1);
    assert_eq!(shop.stack.confirmations(&paying.txid()), u64::from(CONFIRMATIONS));
    let early = append(shop, "carol");
    shop.mine(1);
    let carol = append(shop, "carol").map(|(_, block)| block);
    let more = CONFIRMATIONS - 1;
    equal(
        "REQ-72",
        "payment-and-first-coin-wait-together",
        (bob, early, carol),
        (Some(one + more), None, Some(two + 1 + more)),
        format!("both in block {one}: append at {bob:?}; payment in block {two}, coin one later: append at {carol:?}"),
    );
    buyer.rgb.add_outputs(2, 3_000, false, 2).expect("an output for the refund and one for the change");
    shop.mine(1);
}

fn other_number(shop: &mut TestShop, buyer: &mut TestBuyer) {
    shop.restart(|shop| shop.change(|settings| settings["sales"]["confirmations"] = OTHER.into()));
    shop.idle();
    let token = old_coin(&shop.stack);
    let paying = pay(shop, buyer, "dave", false, &token);
    shop.mine(OTHER - 1);
    let early = append(shop, "dave");
    shop.mine(1);
    let (found, confirmations) = (append(shop, "dave"), shop.stack.confirmations(&paying.txid()));
    equal(
        "REQ-72",
        "other-number-in-the-settings-counts",
        (early, found.map(|(_, block)| block), confirmations),
        (None, Some(height(shop)), OTHER.into()),
        format!("with {OTHER} in the settings the append comes at {confirmations} confirmations"),
    );
    shop.restart(|shop| shop.change(|settings| settings["sales"]["confirmations"] = CONFIRMATIONS.into()));
}

fn own_node_counts(shop: &mut TestShop, buyer: &mut TestBuyer) {
    shop.use_node(1);
    shop.idle();
    let token = old_coin(&shop.stack);
    let paying = pay(shop, buyer, "erin", true, &token);
    wait("the first node has the payment", || shop.stack.mempool().contains(&paying.txid()));
    shop.mine(CONFIRMATIONS - 1);
    shop.stack.leave_second();
    shop.stack.mine(1);
    shop.stack.wait_electrs();
    shop.idle();
    let there = [shop.stack.confirmations(&paying.txid()), shop.stack.second().confirmations(&paying.txid())];
    let early = append(shop, "erin");
    shop.stack.join_second();
    shop.settle();
    let found = append(shop, "erin").map(|(_, block)| block);
    let all = u64::from(CONFIRMATIONS);
    equal(
        "REQ-72",
        "confirmations-only-at-the-electrum-server-do-not-count",
        (there, early, found),
        ([all, all - 1], None, Some(height(shop))),
        format!(
            "{} at the Electrum server and {} at the own node: no append until both have {all}",
            there[0], there[1]
        ),
    );
}
