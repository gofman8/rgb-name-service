//! Renewals whose append holds their payment, with the real programs. The wallet builds the append, and the signers of the
//! log sign last.
use std::thread;
use std::time::Duration;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::opcodes::all::{OP_DROP, OP_PUSHNUM_1};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute::LockTime, script};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::shop_wallets::{order_file, stage, trade};
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::{BITCOIN, TERM};
use rgb_names_e2e::test_shop::{APPEND_BLOCKS, CONFIRMATIONS, DEPTH, SATOSHIS, UNIT, UNITS, asset_text};
use rgb_names_e2e::{Stack, TestShop};
use rgb_names_testkit::Dice;
use rgb_names_wallet::rgb::check::asset_id;
use serde_json::json;

/// The units of the wallet at the start.
const STOCK: u64 = 1_000;
/// The first maximum term of the log leaves room for one renewal behind it.
const FIRST_TERM: u32 = 4 * UNIT;
const APPEND: &str = "append";
/// The satoshis of a coin for the rules of the node, and the fee of each transaction that spends one.
const COIN: u64 = 100_000;
const FEE: u64 = 500;
/// The least number of kills at random moments for each currency.
const KILLS: usize = 10;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let [wallet, other] = ["wallet", "other"].map(|name| shop.wallet(name, &[]));
    node_rules(&shop.stack);
    shop.mine(1);
    shop.give(&wallet, STOCK);
    let asset = asset_text(&shop.asset);
    buy(&shop, &wallet, &["alice", "bob"]);
    renewed(&shop, &wallet, "for-units", "alice", &asset);
    renewed(&shop, &wallet, "for-bitcoin", "bob", BITCOIN);
    let units = shop.registrar_units();
    equal("RUN-19", "registrar-has-the-units", units, UNITS, format!("the wallet of the registrar has {units} units"));
    unsigned(&mut shop, &wallet, &other, &asset);
    at_once(&shop, &wallet, &other, &asset);
    for (name, currency) in [("dora", &*asset), ("emil", BITCOIN)] {
        kills(&mut shop, &wallet, &other, name, currency);
    }
}

/// The answers of the node on which the registrar and the nameservers rely.
fn node_rules(stack: &Stack) {
    // any word is a signature for this script, so one transaction can have many witnesses
    let any = script::Builder::new().push_opcode(OP_DROP).push_opcode(OP_PUSHNUM_1).into_script();
    let to = ScriptBuf::new_p2wsh(&any.wscript_hash());
    let spend = |coin: OutPoint, value: u64, burned: Option<u64>, word: u8| {
        let burned = burned.map(|sats| (sats, ScriptBuf::new_op_return([0; 32])));
        let outputs = burned.into_iter().chain([(value, to.clone())]);
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: coin,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::from_slice(&[&[word][..], any.as_bytes()]),
                ..TxIn::default()
            }],
            output: outputs
                .map(|(sats, script)| TxOut { value: Amount::from_sat(sats), script_pubkey: script })
                .collect(),
        }
    };
    let coin = || {
        let tx = stack.pay(&to, Amount::from_sat(COIN));
        let place = tx.output.iter().position(|output| output.script_pubkey == to).expect("the output");
        OutPoint::new(tx.compute_txid(), place.try_into().expect("a small number"))
    };
    let (first, second, third, mut last) = (coin(), coin(), coin(), coin());
    stack.mine(1);
    let check = |tx: &Transaction| {
        let answer = stack.rpc("testmempoolaccept", json!([[serialize_hex(tx)]]))[0].clone();
        answer["reject-reason"].as_str().unwrap_or("allowed").to_owned()
    };

    let [one, other] = [1, 2].map(|word| spend(first, COIN - FEE, None, word));
    stack.send(&one);
    let sent = stack.try_rpc("sendrawtransaction", json!([serialize_hex(&other)])).is_ok();
    let found = (check(&one), check(&other), sent);
    let wanted = ("txn-already-in-mempool".into(), "txn-same-nonwitness-data-in-mempool".into(), true);
    equal(
        "RUN-19",
        "node-has-one-witness-of-a-transaction",
        found,
        wanted,
        "the answers about the first and the second",
    );

    let burns = spend(second, COIN - FEE, Some(1), 1);
    let refused = stack.try_rpc("sendrawtransaction", json!([serialize_hex(&burns)])).expect_err("a burned satoshi");
    let taken = stack.try_rpc("sendrawtransaction", json!([serialize_hex(&burns), 0, 21_000_000]));
    let is_good = refused.contains("maxburnamount") && taken.is_ok();
    holds("RUN-19", "node-takes-a-burned-satoshi-if-asked", is_good, format!("{refused}; then {taken:?}"));

    // the first input has no signature yet
    let unsigned = |sats| {
        let mut tx = spend(third, sats, Some(0), 1);
        tx.input[0].witness = Witness::new();
        check(&tx)
    };
    let found = [COIN - FEE, 100, COIN + 1].map(unsigned);
    let is_good =
        found[0].starts_with("mempool-script-verify-flag-failed") && found[1..] == ["dust", "bad-txns-in-belowout"];
    holds("RUN-19", "node-looks-at-signatures-last", is_good, format!("{found:?}"));

    let mut line = vec![];
    let why = loop {
        let next = spend(last, COIN - FEE * (line.len() as u64 + 1), None, 1);
        match check(&next).as_str() {
            "allowed" => _ = stack.rpc("sendrawtransaction", json!([serialize_hex(&next)])),
            why => break why.to_owned(),
        }
        last = OutPoint::new(next.compute_txid(), 0);
        line.push(last);
    };
    let found = (line.len(), &*why);
    equal(
        "RUN-19",
        "node-takes-a-line-of-64",
        found,
        (64, "too-large-cluster"),
        "the length of the line and the refusal",
    );
}

/// The wallet buys names that last long enough for this scenario. Their entries are final.
fn buy(shop: &TestShop, wallet: &Buyer, names: &[&str]) {
    let (term, most) = (FIRST_TERM.to_string(), (u64::from(FIRST_TERM / UNIT) * SATOSHIS).to_string());
    for name in names {
        wallet.ok(&Buyer::order("buy", name, BITCOIN, &["--term", &term, "--at-most", &most, "--fee-rate", "5"]));
    }
    shop.mine(CONFIRMATIONS + DEPTH);
    let said = wallet.advance();
    names.iter().for_each(|name| assert!(shop.end_of(name).is_some(), "{name}: {said}"));
}

fn end(shop: &TestShop, name: &str) -> u32 {
    shop.end_of(name).expect("the log has the name")
}

/// The satoshis that the transaction pays for the newest offer of a name.
fn paid(shop: &TestShop, tx: &bitcoin::Transaction, name: &str) -> u64 {
    let deals = shop.deals(name);
    let script = &deals.last().expect("an offer").script;
    tx.output.iter().filter(|output| output.script_pubkey == *script).map(|output| output.value.to_sat()).sum()
}

/// One renewal: the transaction with the payment is the append with the line.
fn renewed(shop: &TestShop, wallet: &Buyer, case: &str, name: &str, currency: &str) {
    let (before, units, appends) = (end(shop, name), wallet.units(&shop.asset).0, shop.published_ids(0).len());
    let tx = shop.pay(wallet, APPEND, name, currency);
    let txid = tx.compute_txid();
    shop.mine(DEPTH);
    let said = wallet.advance();
    let (after, ids) = (end(shop, name), shop.published_ids(0));
    let gone = if currency == BITCOIN { paid(shop, &tx, name) } else { units - wallet.units(&shop.asset).0 };
    let price = if currency == BITCOIN { SATOSHIS } else { UNITS };
    let is_one = ids.len() == appends + 1 && ids.last() == Some(&txid);
    let size = tx.vsize();
    let fact = format!("{txid} with {size} vB is the append and pays {gone}; {name} ends at {after} after {before}");
    holds("RUN-19", &format!("{case}-in-one-append"), is_one && gone == price && after == before + TERM, fact);
    assert!(said.contains(&format!("{after}")), "{said}");
}

/// The signers are off, so nobody gets anything. The log goes on when they are back.
fn unsigned(shop: &mut TestShop, wallet: &Buyer, other: &Buyer, asset: &str) {
    buy(shop, other, &["carol"]);
    let (before, last) = (wallet.units(&shop.asset), end(shop, "alice"));
    shop.signers = [None, None];
    let mut said = trade(wallet, APPEND, "alice", asset);
    let locked = wallet.units(&shop.asset);
    let mut blocks = 0;
    while stage(wallet, "alice") != "end" {
        assert!(blocks <= 2 * APPEND_BLOCKS, "the order does not end: {said}");
        shop.stack.mine(1);
        shop.stack.wait_same_tip();
        said += &wallet.advance();
        blocks += 1;
    }
    shop.stack.mine(CONFIRMATIONS.into());
    shop.stack.wait_same_tip();
    said += &wallet.advance();
    let (after, now) = (wallet.units(&shop.asset), end(shop, "alice"));
    let is_back = locked.1 < before.1 && after == before && now == last;
    let fact = format!("units before {before:?}, with the payment {locked:?}, at the end {after:?}: {said}");
    holds("RUN-19", "unsigned-append-pays-nothing", is_back, fact);

    (0..2).for_each(|n| shop.start_signer(n));
    let first = end(shop, "carol");
    shop.pay(other, APPEND, "carol", BITCOIN);
    shop.mine(DEPTH);
    other.advance();
    let next = end(shop, "carol");
    holds("RUN-19", "log-goes-on-behind-it", next == first + TERM, format!("carol ends at {next} after {first}"));
}

/// Two wallets renew two names at the same moment. Both get their blocks, and both pay once.
fn at_once(shop: &TestShop, wallet: &Buyer, other: &Buyer, asset: &str) {
    let names = [("bob", wallet, asset), ("carol", other, BITCOIN)];
    let (start, before) = (shop.stack.height(), names.map(|(name, ..)| end(shop, name)));
    let words = names.map(|(name, _, currency)| Buyer::order(APPEND, name, currency, &["--fee-rate", "5"]));
    let programs = [0, 1].map(|n| names[n].1.start(&words[n]));
    programs.into_iter().for_each(|mut one| assert!(one.wait().expect("the wallet ends").success()));
    let is_done = || [0, 1].iter().all(|n| end(shop, names[*n].0) != before[*n]);
    let mut said = vec![];
    while !is_done() {
        assert!(said.len() <= 2 * APPEND_BLOCKS as usize, "a renewal does not end: {said:?}");
        shop.settle();
        shop.mine(1);
        said.extend(names.map(|(_, wallet, _)| wallet.advance()));
    }
    shop.mine(DEPTH);
    let after = names.map(|(name, ..)| end(shop, name));
    let payments = names.map(|(name, ..)| shop.payments(start, name).len());
    let is_good = after == before.map(|end| end + TERM) && payments == [1, 1];
    let fact = format!("the ends {before:?} became {after:?} with {payments:?} payments: {said:?}");
    holds("RUN-19", "two-at-once-both-renewed", is_good, fact);
}

/// Renewals in one currency, whose wallet is killed at random moments, and the registrar too.
fn kills(shop: &mut TestShop, wallet: &Buyer, owner: &Buyer, name: &str, currency: &str) {
    let seed = Dice::seed();
    println!("RNS_SEED={seed}");
    // enough for a name behind each kill
    [owner, owner, owner, wallet].iter().for_each(|one| one.fund(&shop.stack));
    shop.mine(1);
    let (mut dice, mut stages, mut names, mut facts, mut is_good) = (Dice(seed), vec![], vec![], vec![], true);
    while stages.len() < KILLS {
        let name = format!("{name}-{}", names.len());
        buy(shop, owner, &[&name]);
        let (is_right, fact) = killed(shop, wallet, &name, currency, &mut dice, &mut stages);
        is_good &= is_right;
        facts.push(fact);
        names.push(name);
    }
    // an order ends when its line is final, and the append of one more sale makes the last one final
    buy(shop, owner, &[&format!("{name}-last")]);
    wallet.advance();
    let open: Vec<_> = names.iter().filter(|name| stage(wallet, name) != "end").collect();
    let held = wallet.rgb().open_bitcoin().expect("the open payments");
    let case = if currency == BITCOIN { "killed-with-bitcoin" } else { "killed-with-units" };
    let facts = format!("{}; open orders {open:?}, open payments {held:?}", facts.join("; "));
    let fact = format!("seed {seed}, {} kills at {stages:?}: {facts}", stages.len());
    holds("RUN-19", case, is_good && open.is_empty() && held.is_empty(), fact);
}

/// One renewal of the name of another wallet with kills. It has one payment and one line.
fn killed(
    shop: &mut TestShop,
    wallet: &Buyer,
    name: &str,
    currency: &str,
    dice: &mut Dice,
    stages: &mut Vec<&'static str>,
) -> (bool, String) {
    let (before, last, start) = (wallet.units(&shop.asset).0, end(shop, name), shop.stack.height());
    let token = asset_id(&shop.deals(name).pop().expect("an offer").offer().token);
    let words = Buyer::order(APPEND, name, currency, &["--token", &token, "--fee-rate", "5"]);
    let mut longest = 600;
    while end(shop, name) == last {
        assert!(
            shop.stack.height() < u64::from(last),
            "{name} ends before its renewal: {:?}",
            order_file(wallet, name)
        );
        let old = stage(wallet, name);
        let mut program = if old == "nothing" { wallet.start(&words) } else { wallet.start(&["advance"]) };
        thread::sleep(Duration::from_millis(dice.below(longest).into()));
        let runs = program.try_wait().expect("the program").is_none();
        program.kill().expect("the program is killed");
        program.wait().expect("the program ends");
        let new = stage(wallet, name);
        if runs && new != "nothing" {
            stages.push(new);
        }
        longest = if new == old { longest + longest / 3 } else { longest - longest / 3 };
        if new == "answer" || new == "payment" && dice.below(3) == 0 {
            if dice.below(3) == 0 {
                shop.restart(|_| {});
            }
            shop.mine(1);
        }
    }
    shop.mine(CONFIRMATIONS);
    let said = wallet.advance();
    let (now, payments) = (end(shop, name), shop.payments(start, name));
    let price = if currency == BITCOIN { 0 } else { UNITS };
    let gone = before - wallet.units(&shop.asset).0;
    let is_good = now == last + TERM && payments.len() == 1 && gone == price;
    (is_good, format!("{name} ends at {now} after {last}, payments {payments:?}, {gone} units paid, {said:?}"))
}
