//! The purchase of names from a registrar on regtest, with the real program `rgb-names` and its files.
use std::process::Child;

use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, Transaction, Txid};
use rgb_lib::{Assignment, ReceiveAmountPolicy};
use rgb_names::audit_log::Line;
use rgb_names::offer::Offer;
use rgb_names::token::details;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::asset_wallet::{endpoint, recipient};
use rgb_names_e2e::servers::script;
use rgb_names_e2e::stack::{now, wait};
use rgb_names_e2e::test_registrar::test_keys;
use rgb_names_e2e::test_service::world::{
    BITCOIN, BROKEN, Buyer, DEPTH, ESTIMATE, SATS, STOCK, TERM, UNITS, World, faults,
};
use rgb_names_e2e::test_service::{ORDER, PAYMENT, PRICE, Word};
use rgb_names_testkit::nameserver::{TestNameserver, problem};
use rgb_names_testkit::{entry, regtest_rules, sale};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_wallet::rgb::check::SaleInvoice;
use rgb_names_wallet::rgb::sale::transaction_of;
use rgb_names_wallet::rgb::{ReceiveOrder, Target};
use serde_json::{Value, json};

/// The fee rate that a user sets, in sat/vB.
const SET_RATE: u64 = 7;
const HOUR: u64 = 60 * 60;
/// The confirmation depth of one wallet, which is larger than the one of the root.
const OWN_DEPTH: u8 = DEPTH + 2;

/// Changes an offer before the signature.
type Fault = Box<dyn Fn(&mut Offer) + Send>;

/// A free name, its price, its entry and the next append.
fn good_purchase(w: &mut World, alice: &Buyer) {
    // the first nameserver has an older log, which is longer with appends that no node has
    let mut liar = w.registrar.clone();
    w.write(&[sale("taken", 1, w.newest() + 40)]);
    w.blocks(2);
    for n in 0..3 {
        liar.append(&[entry(&[sale("alice", 70 + n, w.newest() + 40)])], w.newest());
    }
    liar.prove(&w.stack);
    *w.nameservers[0].files() = liar.files.clone();
    let count = |files: &LogFiles| files.log(files.root()).expect("a log").txs().len();
    let counts = [count(&liar.files), count(&w.registrar.files)];

    w.next_offer(Word::Yes);
    w.estimate(None);
    let refusal = alice.buy("alice", BITCOIN, &[]);
    assert!(w.service.asked(PRICE).is_empty() && alice.order_line("alice").is_empty());
    refused("REQ-103", "no-estimate-no-payment", refusal, "the source has no fee estimate");

    w.estimate(Some(ESTIMATE));
    let mut said = vec![alice.buy("alice", BITCOIN, &[]).expect("a purchase")];
    let asked: Vec<Value> =
        w.node.calls().into_iter().filter(|(m, _)| m == "estimatesmartfee").map(|(_, p)| p).collect();
    let (payment, offer) = (w.service.asked(PAYMENT).swap_remove(0), w.service.offer());
    let tx = payment.transaction();
    let txid = tx.compute_txid();
    let fact = format!("the node had {txid} neither at the question nor before it");
    holds("REQ-71", "nothing-sent-before-the-yes", !payment.is_sent, fact);
    let fact = format!("{txid} waits in the mempool");
    holds("REQ-71", "payment-sent-after-the-yes", w.stack.mempool().contains(&txid), fact);
    let (rate, wanted) = (w.rate(&tx), ESTIMATE as f64);
    let fact = format!("{rate:.2} sat/vB with the estimate {ESTIMATE} for the parameters {}", asked[0]);
    let is_next = asked.iter().all(|params| params[0] == json!(1));
    holds("REQ-103", "fee-from-next-block-estimate", is_next && (wanted..wanted + 1.0).contains(&rate), fact);
    let paid = World::paid(&tx, &offer);
    assert_eq!(w.received(&offer), SATS);
    equal("REQ-101", "free-name-paid", paid, SATS, format!("{paid} sat to {}", offer.pay_to));
    let is_longer = counts[0] > counts[1];
    let fact = format!("{} appends of a false log against {} of the chain, and {paid} sat paid", counts[0], counts[1]);
    let case = "longer-false-log-of-one-nameserver-does-not-count";
    holds("REQ-101", case, is_longer && paid == SATS, fact);
    // the same copy decides about a name whose sale only the true log has
    let taken = alice.buy("taken", BITCOIN, &[]).expect_err("a name with a token");
    assert!(taken.contains("the log says held"), "{taken}");

    let append = w.write(&[w.line()]).compute_txid();
    let part = w.last_part();
    w.service.change(|script| script.append = Some((append, part)));
    said.push(alice.advance());
    w.blocks(u64::from(DEPTH) - 1);
    said.push(alice.advance());
    let before = (alice.ok(&["names"]), w.stack.confirmations(&append));
    let fact = format!("no name with {} confirmation of {append}", before.1);
    equal("REQ-74", "not-one-block-earlier", before, (String::new(), u64::from(DEPTH) - 1), fact);
    w.blocks(1);
    said.push(alice.advance());
    let names = alice.ok(&["names"]);
    let works = format!("alice: until height {}, working", offer.end);
    let fact = format!("{names} with {} confirmations", w.stack.confirmations(&append));
    holds("REQ-74", "works-at-the-depth", names.starts_with(&works), fact);

    w.write(&[sale("later", 2, w.newest() + 40)]);
    w.blocks(u64::from(DEPTH) - 1);
    said.push(alice.advance());
    let early = alice.ok(&["names"]);
    w.blocks(1);
    said.push(alice.advance());
    let names = alice.ok(&["names"]);
    let is_final = |names: &str| names.starts_with(&format!("alice: until height {}, final", offer.end));
    let ended = alice.order_line("alice");
    let is_good = !is_final(&early) && is_final(&names) && ended.ends_with("is final");
    holds("REQ-74", "final-with-the-next-append", is_good, format!("before: {early}; then: {names}; {ended}"));
    let reports: Vec<&str> = said.iter().flat_map(|output| faults(output)).collect();
    let fact = format!("{} calls from the payment to the final sale report no broken promise", said.len());
    equal("REQ-104", "right-entry-not-reported", reports, vec![], fact);
}

/// A wallet with a larger confirmation depth than the one of the root.
fn own_depth(w: &mut World, careful: &Buyer) {
    w.next_offer(Word::Yes);
    careful.buy("careful", BITCOIN, &[]).expect("a purchase");
    let end = w.service.offer().end;
    let append = w.write(&[w.line()]).compute_txid();
    let part = w.last_part();
    w.service.change(|script| script.append = Some((append, part)));
    let mut works = vec![];
    for _ in 0..OWN_DEPTH {
        w.blocks(1);
        careful.advance();
        works.push(careful.ok(&["names"]).starts_with(&format!("careful: until height {end}, working")));
    }
    let fact = format!("the name works with 1 to {OWN_DEPTH} confirmations of {append}: {works:?}");
    let expected = [vec![false; usize::from(OWN_DEPTH) - 1], vec![true]].concat();
    equal("REQ-132", "wallet-waits-for-its-own-depth", works, expected, fact);
}

/// The registrar takes the same payment when its units have more confirmations.
fn young_units(w: &mut World, buyer: &Buyer) {
    let asset = w.asset.clone();
    w.give(buyer, &asset, Assignment::Fungible(STOCK));
    w.next_offer(Word::No("young-history"));
    let output = buyer.buy("young", &w.units, &[]).expect("an order");
    let txid = w.payment().transaction().compute_txid();
    let is_waiting = output.contains("the registrar takes it when it has more confirmations");
    assert!(!output.contains("refused") && !w.stack.mempool().contains(&txid), "{output}");
    w.service.change(|script| script.word = Word::Yes);
    w.blocks(1);
    let output = buyer.advance();
    let is_same = output.contains(&format!("accepted the payment {txid}")) && w.stack.mempool().contains(&txid);
    let fact = format!("the wallet keeps {txid} after the no and hands it in again: {output}");
    holds("REQ-71", "young-units-wait", is_waiting && is_same, fact);
    let output = w.enter(buyer);
    assert!(output.contains("young: the name works until height "), "{output}");
}

/// The price without an order, and an order without a limit.
fn prices(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    let term = TERM.to_string();
    let ask = |more: &[&str]| bob.run(&[&["price", "bella", "--term", &term, "--currency"], more].concat());
    assert_eq!(ask(&[BITCOIN, "--pay-first"]), Ok(format!("price: {SATS} sat")));
    assert_eq!(ask(&[&w.units, "--renewal"]), Ok(format!("price: {UNITS} units of the asset")));
    let asked: Vec<Value> = w.service.asked(PRICE).iter().map(|asked| asked.body["renewal"].clone()).collect();
    assert_eq!(asked, [json!(false), json!(true)]);
    for command in ["buy", "renew"] {
        let refusal = bob.run(&[command, "bella", "--term", &term, "--currency", BITCOIN]).expect_err("no limit");
        assert!(refusal.contains("--at-most <AMOUNT>"), "{refusal}");
    }
    assert!(w.service.asked(ORDER).is_empty() && bob.order_line("bella").is_empty());
}

/// The answers of the log without a payment. One name goes through all of them.
fn other_answers(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    // the wallet asks for a price only behind a good answer of the log
    let passes = |w: &World| {
        w.service.forget();
        let output = bob.buy("bella", BITCOIN, &["--at-most", "1"]).expect("a free name");
        assert!(output.contains("above your limit of 1"), "{output}");
        assert_eq!((w.service.asked(PRICE).len(), w.service.asked(ORDER).len()), (1, 0));
    };
    let refuses = |w: &World, case: &str, says: &str| {
        w.service.forget();
        let refusal = bob.buy("bella", BITCOIN, &[]);
        let asked = [PRICE, ORDER, PAYMENT].map(|path| w.service.asked(path).len());
        assert_eq!(asked, [0; 3], "{case}");
        refused("REQ-101", case, refusal, &format!("the log says {says} for this name"));
    };
    passes(w);
    // the own copy of the log can be old
    w.nameservers.iter().for_each(|nameserver| nameserver.set("/v1/root", problem(503, "unknown")));
    let refusal = bob.buy("bella", BITCOIN, &[]);
    let refusal = refusal.expect_err("no nameserver");
    assert!(refusal.contains("the log from a nameserver, and none gave it"), "{refusal}");
    w.nameservers.iter().for_each(TestNameserver::honest);
    // one nameserver is enough
    let one = Buyer { folder: w.path("one").into(), electrum: bob.electrum.clone() };
    let mut settings = w.settings();
    settings.truncate(settings.len() - 2);
    one.ok(&[vec!["create".into()], settings].concat());
    let output = one.buy("bella", BITCOIN, &["--at-most", "1"]).expect("a free name");
    assert!(output.contains("above your limit of 1"), "{output}");

    let end = w.newest() + 6;
    w.send(&[sale("bella", 3, end)]);
    w.mine(1);
    refuses(w, "no-payment-when-not-proven", "not proven");
    w.publish();
    refuses(w, "no-payment-when-pending", "pending");
    w.blocks(1);
    refuses(w, "no-payment-when-held", "held");
    w.blocks_until(end + 1);
    refuses(w, "no-payment-when-ended", "ended");
    // the grace period of the first term
    let grace = regtest_rules(DEPTH).grace.first;
    w.blocks_until(end + grace + 1);
    passes(w);

    // the registrar holds its answer until the log has another sale of the name
    w.next_offer(Word::Yes);
    w.service.change(|script| script.held = Some(ORDER));
    let program = bob.start(&Buyer::order("buy", "bruno", BITCOIN, &[]));
    wait("the order arrives", || !w.service.asked(ORDER).is_empty());
    w.write(&[sale("bruno", 4, w.newest() + 40)]);
    w.blocks(DEPTH.into());
    w.service.go_on();
    let output = program.wait_with_output().expect("the program ends");
    let output = String::from_utf8(output.stdout).expect("text");
    assert!(output.contains("the registrar offers the name"), "{output}");
    let is_good = output.contains("the log says held for this name, so the wallet pays nothing");
    let is_unpaid = w.service.asked(PAYMENT).is_empty() && w.received(&w.service.offer()) == 0;
    let fact = output.lines().last().unwrap_or_default();
    holds("REQ-101", "sold-between-offer-and-payment-no-payment", is_good && is_unpaid, fact);
}

/// The tokens of refused orders, and the money of a refused payment.
fn refused_payments(w: &mut World, carol: &Buyer) {
    let root = w.root();
    let text = details(&root, "nora");
    let stranger = w.issuer.issue_single(&text);
    w.give(carol, &stranger, Assignment::NonFungible);
    let tokens = |text: &str| carol.rgb().tokens_with(text).expect("the tokens");
    assert_eq!(tokens(&text), std::slice::from_ref(&stranger));

    w.next_offer(Word::No("low-fee"));
    let before = carol.units(&w.asset);
    assert_eq!(before, (STOCK, STOCK));
    let output = carol.buy("nora", &w.units, &["--fee-rate", &SET_RATE.to_string()]).expect("an order");
    let (order, payment) = (w.service.asked(ORDER).swap_remove(0), w.payment());
    let (token, tx) = (w.token(&order), payment.transaction());
    let txid = tx.compute_txid();
    let known = tokens(&text);
    let keys = |value: &Value| {
        let mut keys: Vec<String> = value.as_object().expect("an object").keys().cloned().collect();
        keys.sort();
        keys
    };
    let at = |words: &str| output.find(words).unwrap_or_else(|| panic!("{words}: {output}"));
    let is_first = at(&format!("made the token {token}")) < at("the registrar offers the name");
    let is_whole = keys(&order.body["first"]) == ["random", "time", "txid", "vout"]
        && keys(&order.body) == ["currency", "first", "name", "refund", "root", "term"];
    let fact = format!("the order has only the first coin, the time and the random number of {token}");
    holds("REQ-73", "token-made-before-the-offer", is_first && is_whole && known.contains(&token), fact);
    let is_other = token != stranger && known.len() == 2 && known.contains(&stranger);
    let fact = format!("the wallet has {stranger} with the same text and ordered with {token}");
    holds("REQ-73", "token-of-a-stranger-not-used", is_other, fact);
    let (rate, wanted) = (w.rate(&tx), SET_RATE as f64);
    let is_good = (wanted..wanted + 1.0).contains(&rate);
    holds("REQ-103", "fee-that-the-user-sets", is_good, format!("{rate:.2} sat/vB with the rate {SET_RATE}"));

    let is_nowhere = || [&*w.stack, w.stack.second()].iter().all(|node| !node.mempool().contains(&txid));
    assert!(output.contains(&format!("the registrar refused the payment {txid}: low-fee")), "{output}");
    assert!(is_nowhere() && !payment.is_sent);
    let after = carol.units(&w.asset);
    // one transfer of all units spends the coins of the refused payment
    let invoice = w.issuer.invoice_for(&w.asset, STOCK, HOUR);
    carol.ok(&["send-asset", &invoice, "--fee-rate", "2"]);
    w.issuer.refresh();
    carol.advance();
    let spends = |other: &Transaction| {
        tx.input.iter().any(|input| other.input.iter().any(|found| found.previous_output == input.previous_output))
    };
    let spender = w.stack.mempool().into_iter().find(|txid| spends(&w.stack.transaction(txid)));
    let fact = format!("{after:?} units after the no, and {spender:?} sends all of them in the place of {txid}");
    holds("REQ-71", "no-leaves-all-units-free", is_nowhere() && after == before && spender.is_some(), fact);
    w.blocks(1);
    let output = carol.advance();
    assert!(output.contains(&format!("another transaction has spent a coin of the payment {txid}")), "{output}");
    w.blocks(u64::from(DEPTH) - 1);
    let output = carol.advance();
    assert!(output.contains("another transaction spent a coin of the refused payment"), "{output}");
    w.issuer.refresh();

    // the same name again, now for bitcoin
    w.next_offer(Word::No("late"));
    let before = carol.satoshis();
    carol.buy("nora", BITCOIN, &[]).expect("an order");
    let again = w.token(&w.service.asked(ORDER)[0]);
    let fact = format!("{again} in both orders, and the wallet made no other one");
    let is_same = again == token && tokens(&text).len() == 2;
    holds("REQ-73", "unused-token-used-again", is_same, fact);
    let (tx, after) = (w.payment().transaction(), carol.satoshis());
    let txid = tx.compute_txid();
    let is_nowhere = !w.stack.mempool().contains(&txid);
    let other = script(&w.till.address().expect("an address"));
    let address = rgb_names_e2e::stack::address(&other).to_string();
    let fee = 1_500;
    let sent = carol.ok(&["send", &address, "--amount", &(before - fee).to_string(), "--fee-rate", "2"]);
    let sent: Txid = sent.lines().next().and_then(|line| line.parse().ok()).expect("an ID");
    let spent = w.stack.transaction(&sent);
    let is_spent =
        tx.input.iter().all(|input| spent.input.iter().any(|found| found.previous_output == input.previous_output));
    let fact = format!("{after} sat are free after the no, and {sent} spends all coins of {txid}");
    holds("REQ-71", "no-leaves-all-bitcoin-free", is_nowhere && after == before && is_spent, fact);
    carol.fund(&w.stack);
    w.blocks(1);
    carol.advance();

    w.next_offer(Word::No("late"));
    carol.buy("olaf", BITCOIN, &[]).expect("an order");
    let other = w.token(&w.service.asked(ORDER)[0]);
    let made = [tokens(&text).len() - 1, tokens(&details(&root, "olaf")).len()];
    let fact = format!("two orders for nora with {token}, one for olaf with {other}");
    holds("REQ-73", "one-token-for-one-name", other != token && made == [1, 1], fact);

    // the token moves to another output of the same wallet
    let first = w.service.asked(ORDER)[0].first().first_coin;
    let mut rgb = carol.rgb();
    let order = ReceiveOrder {
        asset_id: Some(other.clone()),
        assignment: Assignment::NonFungible,
        policy: ReceiveAmountPolicy::Whatever,
        expiry: now() + 2 * HOUR,
        proxy: endpoint(&w.servers),
    };
    let (invoice, _) = rgb.receive(order, Target::New).expect("an invoice");
    let to = recipient(&invoice, Assignment::NonFungible);
    let signed = rgb.begin_transfer(other.clone(), to, now() + HOUR, endpoint(&w.servers), 2).expect("a transfer");
    rgb.end_transfer(&signed).expect("a transfer");
    let moved = transaction_of(&signed).expect("a transaction").compute_txid();
    wait("the token moves", || {
        rgb.follow().expect("a refresh");
        w.stack.mempool().contains(&moved)
    });
    w.blocks(1);
    wait("the token has moved", || {
        rgb.follow().expect("a refresh");
        rgb.token_output(&other).expect("the token").is_some_and(|output| output.txid == moved)
    });
    drop(rgb);
    w.next_offer(Word::No("late"));
    carol.buy("olaf", BITCOIN, &[]).expect("an order");
    let new = w.token(&w.service.asked(ORDER)[0]);
    let fact = format!("{other} moved from {first} to {moved}, and the next order has {new}");
    holds("REQ-73", "moved-token-not-used-again", new != other, fact);
}

/// An offer with one fault gets no payment. The same order passes without the fault.
fn false_offers(w: &mut World, dora: &Buyer) {
    let (asset, units) = (w.asset.clone(), w.units.clone());
    let more = w.till.sale_invoice(&asset, UNITS + 1, DEPTH, now()).expect("an invoice").0;
    let with_proxy = w.issuer.invoice_for(&asset, UNITS, HOUR);
    let pay_to = |invoice: String| move |offer: &mut Offer| offer.pay_to.clone_from(&invoice);
    let offers: [(_, &str, _, Fault, _); 3] = [
        ("dilan", BITCOIN, "amount-above-the-price-refused", Box::new(|offer| offer.amount += 1), "is above the price"),
        ("dina", &units, "invoice-of-another-amount-refused", Box::new(pay_to(more)), "is for another amount"),
        ("dolf", &units, "invoice-with-a-proxy-refused", Box::new(pay_to(with_proxy)), "names an RGB proxy"),
    ];
    for (name, currency, case, fault, says) in offers {
        let mut order = |fault| {
            w.next_offer(Word::Yes);
            w.service.change(|script| script.fault = fault);
            let output = dora.buy(name, currency, &[]).expect("an order");
            assert_eq!(w.service.asked(ORDER).len(), 1, "{output}");
            // the last line about this order
            let said =
                output.lines().rfind(|line| line.starts_with(&format!("{name}: "))).unwrap_or(&output).to_owned();
            if w.payments().is_empty() { Err(said) } else { Ok(output) }
        };
        let before = dora.units(&asset);
        refused("REQ-67", case, order(fault), says);
        assert_eq!(dora.units(&asset), before);
        let good = order(Box::new(|_| {}));
        assert!(good.as_ref().is_ok_and(|output| output.contains("the registrar accepted the payment ")), "{good:?}");
        w.blocks(DEPTH.into());
        dora.advance();
    }
}

/// Entries that are not what the offer promises, for payments in bitcoin.
fn wrong_entries(w: &mut World, bob: &Buyer) {
    let mut lines = vec![];
    for name in ["bernd", "berta"] {
        w.next_offer(Word::Yes);
        bob.buy(name, BITCOIN, &[]).expect("a purchase");
        lines.push(w.line());
        w.blocks(1);
    }
    let Line::Sale { end, .. } = lines[0] else { panic!("a sale") };
    let Line::Sale { label, first, end: later } = lines.remove(1) else { panic!("a sale") };
    let lines = [sale("bernd", 5, end), Line::Sale { label, first, end: later - 1 }];
    // first only the registrar shows the append
    let tx = w.registrar.append(&[entry(&lines)], w.newest());
    let part = w.last_part();
    w.service.change(|script| script.append = Some((tx.compute_txid(), part)));
    let output = bob.advance();
    assert_eq!(faults(&output).len(), 2, "{output}");
    assert!(faults(&output).iter().all(|line| line.contains(&format!("its append {}", tx.compute_txid()))));
    w.stack.send(&tx);
    w.publish();
    w.blocks(1);
    let output = bob.advance();
    let found = faults(&output);
    let is_good = found.len() == 2
        && found[0].starts_with("bernd: ")
        && found[0].contains("the log gives the name to the token rgb:")
        && found[1].starts_with("berta: ")
        && found[1].contains(&format!("the earlier end {}", later - 1));
    holds("REQ-104", "wrong-entry-reported", is_good, found.join("; "));
}

/// An accepted payment without an entry, and its refund in bitcoin.
fn missing_entry(w: &mut World, erin: &Buyer) {
    w.next_offer(Word::Yes);
    erin.buy("bodo", BITCOIN, &[]).expect("a purchase");
    let offer = w.service.offer();
    let of_name = |output: &str| {
        output.lines().filter(|line| line.starts_with("bodo: ")).map(str::to_owned).collect::<Vec<_>>().join("; ")
    };
    w.blocks_until(offer.append_until);
    let before = of_name(&erin.advance());
    w.blocks(1);
    let after = of_name(&erin.advance());
    let is_good = before.contains("the registrar has time up to block")
        && !before.contains(BROKEN)
        && after.contains(&format!("{BROKEN}: up to block {} neither the entry nor a refund", offer.append_until));
    let fact = format!("at block {}: {before}; at the next one: {after}", offer.append_until);
    holds("REQ-104", "missing-entry-reported", is_good, fact);

    // the first payment of a wallet has its change on the address for the refund
    let payment = w.payment().transaction();
    let refund = offer.refund.as_deref().expect("a refund");
    let to = script(refund);
    assert!(payment.output.iter().any(|output| output.script_pubkey == to));
    let own = erin.ok(&["send", refund, "--amount", &SATS.to_string()]);
    let own: Txid = own.lines().next().and_then(|line| line.parse().ok()).expect("an ID");
    w.blocks(DEPTH.into());
    let refund_with = |txid: Txid| {
        w.service.change(|script| script.refund = Some((txid, None)));
        of_name(&erin.advance())
    };
    for txid in [payment.compute_txid(), own] {
        let output = refund_with(txid);
        assert!(output.contains(BROKEN) && !output.contains(&txid.to_string()), "{output}");
    }
    let again = erin.buy("bodo", BITCOIN, &[]).expect_err("a paid order");
    assert!(again.contains("the wallet has paid the order"), "{again}");

    // the registrar takes the fee of the refund from the amount
    let (before, back) = (erin.satoshis(), SATS - 400);
    let refund = w.stack.pay(&to, Amount::from_sat(back)).compute_txid();
    let waits = format!("the refund {refund} does not have the confirmation depth yet");
    let output = refund_with(refund);
    assert!(output.contains(&waits), "{output}");
    w.blocks(u64::from(DEPTH) - 1);
    let output = of_name(&erin.advance());
    assert!(output.contains(&waits), "{output}");
    w.blocks(1);
    let output = of_name(&erin.advance());
    let says = format!("the registrar paid {back} sat back with {refund}, and 400 sat of the payment are missing");
    assert!(output.contains(&says) && !output.contains(BROKEN), "{output}");
    assert_eq!(erin.satoshis(), before + back);
    let proof = w.path("payment.json");
    erin.ok(&["payment", "proof", "bodo", "--out", &proof]);
    w.next_offer(Word::No("late"));
    erin.buy("bodo", BITCOIN, &[]).expect("a new order");
}

/// The registrar writes the entry and names a refund that does not exist.
fn false_refund(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    bob.buy("bert", BITCOIN, &[]).expect("a purchase");
    w.service.change(|script| script.refund = Some((Txid::from_byte_array([1; 32]), None)));
    let output = bob.advance();
    assert!(output.contains("bert: waits: the refund "), "{output}");
    let output = w.enter(bob);
    assert!(output.contains("bert: the name works until height "), "{output}");
}

/// An append with the entry that the next link drops.
fn dropped_entry(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    bob.buy("bruna", BITCOIN, &[]).expect("a purchase");
    let append = w.write(&[w.line()]).compute_txid();
    w.blocks(1);
    let output = bob.advance();
    assert!(output.contains(&format!("the append {append} has the entry")), "{output}");
    let (next, coin) = (w.registrar.next_log(&w.stack, test_keys(1)), w.registrar.log_coin());
    w.publish();
    let link = w.registrar.link(next, false, &[coin]);
    w.stack.send(&link);
    w.blocks(1);
    let output = bob.advance();
    let found: Vec<&str> = faults(&output).into_iter().filter(|line| line.starts_with("bruna: ")).collect();
    let is_good = found.len() == 1 && found[0].contains(&format!("a link dropped the append {append}"));
    holds("REQ-104", "entry-dropped-by-a-link-reported", is_good, found.join("; "));
}

/// A refused payment that somebody sends, and its refund in units.
fn sent_anyway(w: &mut World, dora: &Buyer) {
    w.next_offer(Word::No("late"));
    dora.buy("doris", &w.units, &[]).expect("an order");
    let payment = w.payment();
    let tx = payment.transaction();
    let txid = tx.compute_txid();
    assert_eq!(dora.units(&w.asset), (STOCK, STOCK));
    w.stack.send(&tx);
    w.blocks(1);
    let height = w.newest();
    w.service.forget();
    let output = dora.advance();
    let (young, asked) = (dora.units(&w.asset).1, w.service.asked(PAYMENT).len());
    w.blocks(1);
    dora.advance();
    let deep = dora.units(&w.asset).0;
    let is_good = output.contains(&format!("somebody sent the refused payment {txid}, which is in block {height}"))
        && (young, deep) == (0, STOCK - UNITS)
        && asked == 1;
    let fact = format!(
        "{output}; the wallet asked {asked} time for the refund, could send {young} units with 1 confirmation, and has \
         {deep} of {STOCK} with {DEPTH}"
    );
    holds("REQ-104", "refused-payment-sent-anyway-reported", is_good, fact);

    let refund = w.pay_units_back(&payment);
    let refund_id = refund.0;
    w.service.change(|script| script.refund = Some(refund));
    let output = dora.advance();
    assert!(output.contains(&format!("the refund {refund_id} does not have the confirmation depth")), "{output}");
    w.blocks(DEPTH.into());
    let output = dora.advance();
    assert!(output.contains(&format!("the registrar paid the money back with {refund_id}")), "{output}");
    assert_eq!(dora.units(&w.asset).0, STOCK);
}

/// A payment without a clear answer.
fn no_answer(w: &mut World, dora: &Buyer) {
    w.next_offer(Word::Busy);
    let before = dora.units(&w.asset);
    let output = dora.buy("dieter", &w.units, &[]).expect("an order");
    let (offer, txid) = (w.service.offer(), w.payment().transaction().compute_txid());
    let waits = format!("the payment has no clear answer, and at height {} this counts as a no", offer.pay_until);
    assert!(output.contains(&waits), "{output}");
    w.service.change(|script| script.word = Word::Nothing);
    w.blocks_until(offer.pay_until - 1);
    let output = dora.advance();
    assert!(output.contains(&waits), "{output}");
    let held = dora.units(&w.asset);
    w.blocks(1);
    let output = dora.advance();
    let after = dora.units(&w.asset);
    let is_good = output.contains(&format!("no answer to the payment {txid} came before the last payment block"))
        && held.1 < before.1
        && after == before
        && !w.stack.mempool().contains(&txid)
        && w.service.asked(PAYMENT).iter().all(|asked| !asked.is_sent);
    let fact =
        format!("{} units can be sent at block {}, and {} at the next one", held.1, offer.pay_until - 1, after.1);
    holds("REQ-104", "no-answer-frees-the-units-after-the-last-payment-block", is_good, fact);
}

/// The program is killed while the registrar has a question and gives no answer yet.
fn killed(w: &mut World, dora: &Buyer) {
    let mut facts = vec![];
    for (name, currency) in [("dirk", BITCOIN.to_owned()), ("dana", w.units.clone())] {
        w.next_offer(Word::Yes);
        let stop = |w: &World, mut program: Child, path: &'static str| {
            wait("the question arrives", || !w.service.asked(path).is_empty());
            program.kill().expect("the program is killed");
            program.wait().expect("the program ends");
        };
        w.service.change(|script| script.held = Some(ORDER));
        stop(w, dora.start(&Buyer::order("buy", name, &currency, &[])), ORDER);
        w.service.go_on();
        w.service.change(|script| script.held = Some(PAYMENT));
        stop(w, dora.start(&["advance"]), PAYMENT);
        let orders = w.service.asked(ORDER);
        assert!(orders.len() == 2 && orders[0].body == orders[1].body, "{orders:?}");
        w.service.go_on();

        let again = dora.buy(name, &currency, &[]).expect_err("a paid order");
        assert!(again.contains("the wallet has paid the order"), "{again}");
        let output = dora.advance();
        assert!(output.contains("the registrar accepted the payment"), "{output}");
        let offer = w.service.offer();
        let digest = json!(offer.digest().to_lower_hex_string());
        let mut asked = w.service.asked(PAYMENT);
        asked.retain(|asked| asked.body["offer"] == digest);
        let mut payments: Vec<Txid> = asked.iter().map(|asked| asked.transaction().compute_txid()).collect();
        let questions = payments.len();
        payments.dedup();
        let to = if currency == BITCOIN {
            script(&offer.pay_to)
        } else {
            SaleInvoice::parse(&offer.pay_to).expect("an invoice").script.expect("a witness invoice")
        };
        let pays = |txid: &Txid| w.stack.transaction(txid).output.iter().any(|output| output.script_pubkey == to);
        let sent = w.stack.mempool().iter().filter(|txid| pays(txid)).count();
        assert!(!asked[0].is_sent && questions > 1);
        facts.push((payments.len(), sent, format!("{questions} questions with {}", payments[0])));
        let line = w.line();
        w.write(&[line]);
        w.blocks(DEPTH.into());
        dora.advance();
        let names = dora.ok(&["names"]);
        assert!(names.contains(&format!("{name}: until height {}, working", offer.end)), "{names}");
        w.write(&[sale(&format!("after-{name}"), 6, w.newest() + 40)]);
        w.blocks(DEPTH.into());
        let output = dora.advance();
        assert!(output.contains(&format!("{name}: the term up to height {} is final", offer.end)), "{output}");
    }
    let is_good = facts.iter().all(|(payments, sent, _)| (*payments, *sent) == (1, 1));
    let fact = facts.into_iter().map(|(.., fact)| fact).collect::<Vec<_>>().join(", ");
    holds("REQ-110", "second-payment-for-an-offer-not-made", is_good, format!("one payment for each offer: {fact}"));
}

/// The own name and the name of another wallet get more blocks.
fn renewals(w: &mut World, alice: &Buyer, dora: &Buyer) {
    let end = |names: &str| -> u32 {
        let (_, rest) = names.split_once("alice: until height ").expect("the name");
        rest.split(',').next().and_then(|text| text.parse().ok()).expect("a height")
    };
    let token = alice.ok(&["names"]).rsplit(' ').next().expect("a token").to_owned();
    for (buyer, more) in [(alice, vec![]), (dora, vec!["--token", &token])] {
        w.next_offer(Word::Yes);
        let old = end(&alice.ok(&["names"]));
        w.service.change(|script| script.old_end = old);
        if !more.is_empty() {
            let refusal = buyer.run(&Buyer::order("renew", "alice", BITCOIN, &[])).expect_err("another wallet");
            assert!(refusal.contains(&format!("name its token, which is {token}")), "{refusal}");
        }
        buyer.ok(&Buyer::order("renew", "alice", BITCOIN, &more));
        let output = w.enter(buyer);
        assert!(output.contains(&format!("the name works until height {}", old + TERM)), "{output}");
        assert_eq!(end(&alice.ok(&["names"])), old + TERM);
    }
}

/// The seed alone brings a bought name back.
fn restored(w: &World, alice: &Buyer) {
    let (again, output) = w.restore(alice, "restored", None);
    let output = output.expect("a restored wallet");
    assert!(output.contains("the wallet has the token"), "{output}");
    assert_eq!(again.ok(&["names"]), alice.ok(&["names"]));
}

/// The token of a used name moves to a buyer. A backup file brings the bought name back.
fn resold(w: &mut World, alice: &Buyer, dora: &Buyer) {
    let held = alice.ok(&["names"]);
    w.resell(alice, dora, "alice");
    let bought = dora.ok(&["names"]);
    assert_eq!(
        bought,
        format!("{held}\nalice: the seed alone does not bring this name back, only a new backup file does")
    );
    assert!(!alice.ok(&["names"]).contains("alice: "));

    let file = w.backup(dora, "backup");
    let (again, output) = w.restore(dora, "from-backup", Some(&file));
    output.expect("a restored wallet");
    let restored = again.ok(&["names"]);
    assert_eq!(restored.lines().next(), Some(&*held), "{restored}");
}

/// The proof of a used name that the program writes is good for a node without an index.
fn proof_of_used(w: &World, dora: &Buyer) {
    let file = w.folder.path().join("proof");
    dora.ok(&["name", "proof", "alice", "--out", file.to_str().expect("a path in UTF-8")]);
    let proof = std::fs::read(&file).expect("a file");
    rgb_names_e2e::test_names::check_proof_of_used(&w.stack, &w.registrar.files, &proof);
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let [alice, bob, carol, dora, erin] = ["alice", "bob", "carol", "dora", "erin"].map(|name| w.buyer(name));
    let careful = w.buyer_with("careful", &["--confirmations", &OWN_DEPTH.to_string()]);
    let fresh = w.buyer("fresh");
    w.blocks(1);
    good_purchase(w, &alice);
    renewals(w, &alice, &dora);
    restored(w, &alice);
    resold(w, &alice, &dora);
    proof_of_used(w, &dora);
    let asset = w.asset.clone();
    for buyer in [&carol, &dora] {
        w.give(buyer, &asset, Assignment::Fungible(STOCK));
    }
    prices(w, &bob);
    other_answers(w, &bob);
    refused_payments(w, &carol);
    sent_anyway(w, &dora);
    no_answer(w, &dora);
    killed(w, &dora);
    false_offers(w, &dora);
    missing_entry(w, &erin);
    false_refund(w, &bob);
    wrong_entries(w, &bob);
    dropped_entry(w, &bob);
    own_depth(w, &careful);
    young_units(w, &fresh);
}
