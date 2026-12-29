//! Renewals on regtest with the real program `rgb-names`: everybody can pay one, a wallet refuses a bad offer, and a
//! name whose renewal the registrar refuses ends.
use std::fs;

use rgb_lib::Assignment;
use rgb_names::audit_log::Line;
use rgb_names::offer::Offer;
use rgb_names::token::details;
use rgb_names_chain::Limits;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_service::world::{BITCOIN, Buyer, DEPTH, SATS, STOCK, TERM, UNITS, World};
use rgb_names_e2e::test_service::{ORDER, Word};
use rgb_names_testkit::sale;
use rgb_names_verify::Proof;
use rgb_names_verify::logs::Says;
use rgb_names_wallet::{PurchaseRequest, TokenInvoice, Wallet, WalletError};

const DAY: u64 = 24 * 60 * 60;
/// The grace period of the later settings line.
const LONG_GRACE: u32 = 26;

fn end_of(w: &World, name: &str) -> u32 {
    match w.names().says(name.as_bytes()) {
        Says::Held(held) => held.end,
        says => panic!("{name}: {says}"),
    }
}

/// The last grace block of a name.
fn last_of(w: &World, name: &str) -> u32 {
    w.names().later.names[name.as_bytes()].last as u32
}

/// Asks for an invoice for the token of a used name. Gives the invoice, the end of the name and if this is final.
fn ask_invoice(buyer: &Buyer, name: &str) -> Result<(String, u32, bool), WalletError> {
    let mut wallet = Wallet::open(&buyer.folder, Limits::default()).expect("a wallet");
    let request = PurchaseRequest { hidden: false, valid: DAY, fee_rate: Some(2) };
    let TokenInvoice { invoice, end, is_final, .. } = wallet.token_invoice(name, &request, now())?;
    Ok((invoice.text, end, is_final))
}

/// Two renewals that the holder does not pay. Its program does not run in this time.
fn renewals_of_another_wallet(w: &mut World, alice: &Buyer, bob: &Buyer, carol: &Buyer) {
    let first = w.sell(alice, "alice", BITCOIN);
    let token = w.token(&w.last_order());
    let file = w.publish_record(alice, "alice");
    let read = |file| Proof::from_json(&fs::read(file).expect("a file")).expect("a proof");
    let record = read(&file);
    let before = w.verify(&record).expect("a good record");

    let refusal = bob.run(&Buyer::order("renew", "alice", BITCOIN, &[])).expect_err("a name of another wallet");
    assert!(refusal.contains(&token), "{refusal}");
    let mut ends = vec![end_of(w, "alice")];
    let (invoice, end, is_final) = ask_invoice(carol, "alice").expect("an invoice");
    assert_eq!((end, is_final), (ends[0], false));
    let (units, currency) = (bob.units(&w.asset).0, w.units.clone());
    let output = w.renew(bob, "alice", &currency, &["--token", &token]);
    assert!(output.contains("the registrar accepted the payment"), "{output}");
    let output = w.enter(bob);
    ends.push(end_of(w, "alice"));
    assert!(output.contains(&format!("alice: waits: the name works until height {}", ends[1])), "{output}");
    let (paid, txid) = (units - bob.units(&w.asset).0, w.payment().transaction().compute_txid());
    assert_eq!(ask_invoice(carol, "alice"), Ok((invoice.clone(), ends[1], false)));
    let fact = format!("{txid} paid {paid} units, and the end went from {} to {}", ends[0], ends[1]);
    equal("REQ-107", "renewed-in-an-asset", (paid, ends[1]), (UNITS, ends[0] + TERM), fact);

    w.renew(bob, "alice", BITCOIN, &["--token", &token]);
    w.enter(bob);
    ends.push(end_of(w, "alice"));
    let (paid, txid) = (w.received(&w.service.offer()), w.payment().transaction().compute_txid());
    let fact = format!("{txid} paid {paid} sat, and the end went from {} to {}", ends[1], ends[2]);
    equal("REQ-107", "renewed-in-bitcoin", (paid, ends[2]), (SATS, ends[1] + TERM), fact);

    let tokens = bob.rgb().tokens_with(&details(&w.root(), "alice")).expect("the tokens");
    let is_other = tokens.is_empty() && bob.ok(&["names"]).is_empty();
    holds("REQ-107", "renewed-by-another-wallet", is_other, format!("the payer has no token, and it said: {refusal}"));

    let after = w.verify(&record).expect("a good record");
    let output = alice.rgb().token_output(&token).expect("the outputs");
    let is_same = read(&file) == record
        && output == Some(first)
        && w.stack.is_unspent(&first)
        && after.holder.output.outpoint == first
        && after.selected.record == before.selected.record;
    let fact = format!("{token} is still on {first}, and the record counts up to height {}", after.holder.held.end);
    holds("REQ-107", "token-and-record-stay", is_same && after.holder.held.end == ends[2], fact);
}

/// Another wallet renews a name that has ended.
fn renewal_in_the_grace_period(w: &mut World, alice: &Buyer, bob: &Buyer, carol: &Buyer) {
    w.sell(alice, "gina", BITCOIN);
    // this append makes the last renewal final
    let (_, end, is_final) = ask_invoice(carol, "alice").expect("an invoice");
    assert_eq!((end, is_final), (end_of(w, "alice"), true));
    let token = w.token(&w.last_order());
    let file = w.publish_record(alice, "gina");
    let proof = Proof::from_json(&fs::read(file).expect("a file")).expect("a proof");
    let end = end_of(w, "gina");
    w.verify(&proof).expect("a good record");
    w.blocks_until(end + 1);
    let refusal = w.verify(&proof).expect_err("a name that has ended").to_string();
    assert!(refusal.contains("ended"), "{refusal}");
    w.service.change(|script| script.append_for = script.pay_for + 1);
    let output = w.renew(bob, "gina", BITCOIN, &["--token", &token]);
    assert!(output.contains("the registrar accepted the payment"), "{output}");
    w.enter(bob);
    let found = w.verify(&proof).map(|verified| verified.holder.held.end);
    let fact = format!("at height {}: {refusal}; after the renewal {found:?}", end + 1);
    equal("REQ-107", "renewal-in-the-grace-period-resolves-again", found.ok(), Some(end + TERM), fact);
}

/// The payment for the last offer, or why the wallet did not pay it.
fn paid(w: &World, output: &str) -> Result<String, String> {
    if w.payments().is_empty() { Err(output.to_owned()) } else { Ok(output.to_owned()) }
}

/// An offer for a renewal with one fault gets no payment.
fn refuse_offer(
    w: &mut World,
    bob: &Buyer,
    (name, token): (&str, &str),
    case: &str,
    fault: impl Fn(&mut Offer) + Send + 'static,
    says: &str,
) {
    w.service.change(|script| script.fault = Box::new(fault));
    let output = w.renew(bob, name, BITCOIN, &["--token", token]);
    w.service.change(|script| script.fault = Box::new(|_| {}));
    assert_eq!((w.service.asked(ORDER).len(), w.received(&w.service.offer())), (1, 0), "{case}");
    refused("REQ-108", case, paid(w, &output), says);
}

/// Offers with one fault each, and the same offer at the limits of the rules.
fn offers(w: &mut World, alice: &Buyer, bob: &Buyer) {
    let mut tokens = vec![];
    for name in ["hugo", "ida"] {
        w.sell(alice, name, BITCOIN);
        tokens.push(w.token(&w.last_order()));
    }
    let [hugo, ida] = [("hugo", &*tokens[0]), ("ida", &*tokens[1])];
    let (end, last) = (end_of(w, "hugo"), last_of(w, "hugo"));
    let most = w.newest() + 1 + w.names().later.term;
    let late = move |offer: &mut Offer| offer.append_until = last + 1;
    let says = |last: u32| format!("the last append block {} is above the last grace block {last}", last + 1);
    refuse_offer(w, bob, hugo, "append-after-the-grace-period-refused", late, &says(last));
    let cut = move |offer: &mut Offer| offer.end = most + 1;
    let why = format!("its end {} is above {most}, so the rules cut it", most + 1);
    refuse_offer(w, bob, hugo, "end-beyond-the-maximum-refused", cut, &why);
    let same = move |offer: &mut Offer| offer.end = end;
    let why = format!("its end {end} is below {}", end + TERM);
    refuse_offer(w, bob, hugo, "end-not-later-refused", same, &why);
    let id = rgb_names_e2e::test_service::currency_of(ida.1);
    let other = move |offer: &mut Offer| offer.token = id_of(&id);
    refuse_offer(w, bob, hugo, "other-token-refused", other, "it is for another token");
    // the user names a token that the log does not give this name
    w.next_offer(Word::Yes);
    let output = bob.run(&Buyer::order("renew", "hugo", BITCOIN, &["--token", ida.1]));
    refused("REQ-108", "other-token-refused", output, "the log says held for this name");
    assert!(w.service.asked(ORDER).is_empty());

    w.service.change(|script| script.fault = Box::new(move |offer| (offer.append_until, offer.end) = (last, most)));
    let output = w.renew(bob, "hugo", BITCOIN, &["--token", hugo.1]);
    w.service.change(|script| script.fault = Box::new(|_| {}));
    let is_paid = paid(w, &output).is_ok() && w.received(&w.service.offer()) == SATS;
    let fact = format!("{SATS} sat for an offer with the last append block {last} and the end {most}");
    holds("REQ-108", "good-renewal-paid", is_paid, fact);
    // the settings line follows the renewal in the same append
    let settings = Line::Settings { term: w.names().later.term, grace: LONG_GRACE, terms: [7; 32] };
    w.write(&[w.line()]);
    w.blocks(1);
    w.write(&[settings]);
    w.blocks(DEPTH.into());
    w.write(&[sale("jana", 9, w.newest() + TERM)]);
    w.blocks(DEPTH.into());
    bob.advance();
    assert_eq!(end_of(w, "hugo"), most);
    assert_eq!(last_of(w, "jana") - end_of(w, "jana"), LONG_GRACE);

    let (end, last) = (end_of(w, "ida"), last_of(w, "ida"));
    let late = move |offer: &mut Offer| offer.append_until = last + 1;
    assert!(last - end < LONG_GRACE);
    refuse_offer(w, bob, ida, "larger-grace-period-of-a-later-settings-line-does-not-count", late, &says(last));
    w.service.change(|script| script.fault = Box::new(move |offer| offer.append_until = last));
    let output = w.renew(bob, "ida", BITCOIN, &["--token", ida.1]);
    w.service.change(|script| script.fault = Box::new(|_| {}));
    assert!(paid(w, &output).is_ok(), "{output}");
    w.enter(bob);
}

fn id_of(hex: &str) -> [u8; 32] {
    bitcoin::hex::FromHex::from_hex(hex).expect("an ID")
}

/// The nameservers have a log to which the registrar has added something.
fn old_logs(w: &mut World, alice: &Buyer, bob: &Buyer) {
    w.sell(alice, "karl", BITCOIN);
    let token = w.token(&w.last_order());
    let order = |w: &World| {
        w.service.forget();
        let output = bob.run(&Buyer::order("renew", "karl", BITCOIN, &["--token", &token]));
        assert!(w.service.asked(ORDER).is_empty());
        output
    };
    // the sale stands in the last append that the nameservers show
    w.send(&[sale("lena", 10, w.newest() + 40)]);
    w.mine(1);
    let says = "the log says not proven for this name";
    refused("REQ-108", "no-payment-when-not-proven", order(w), says);
    w.blocks(1);
    w.send(&[sale("lisa", 11, w.newest() + 40)]);
    w.mine(1);
    // the sale is older now, and only the last log coin shows that something is missing
    refused("REQ-108", "old-log-no-payment", order(w), says);
    w.blocks(1);
    let output = w.renew(bob, "karl", BITCOIN, &["--token", &token]);
    assert!(paid(w, &output).is_ok(), "{output}");
    w.enter(bob);
}

/// Another payer renews a name up to the same end, and the registrar pays the units of this wallet back.
fn refund_of_a_renewal(w: &mut World, alice: &Buyer, bob: &Buyer) {
    w.sell(alice, "nele", BITCOIN);
    let token = w.token(&w.last_order());
    let (units, currency) = (bob.units(&w.asset).0, w.units.clone());
    w.renew(bob, "nele", &currency, &["--token", &token]);
    let payment = w.payment();
    let output = w.enter(bob);
    assert!(output.contains("nele: waits: the name works until height "), "{output}");
    let refund = w.pay_units_back(&payment);
    w.service.change(|script| script.refund = Some(refund));
    bob.advance();
    w.blocks(DEPTH.into());
    let output = bob.advance();
    assert!(output.contains("nele: the registrar paid the money back with "), "{output}");
    assert_eq!(bob.units(&w.asset).0, units);
}

/// The registrar refuses each renewal of a name, and sells it when it is free again.
fn refused_renewal(w: &mut World, alice: &Buyer, bob: &Buyer, carol: &Buyer) {
    w.sell(alice, "mona", BITCOIN);
    let (invoice, ..) = ask_invoice(carol, "mona").expect("an invoice");
    let token = w.token(&w.last_order());
    let file = w.publish_record(alice, "mona");
    let proof = Proof::from_json(&fs::read(file).expect("a file")).expect("a proof");
    let (end, last) = (end_of(w, "mona"), last_of(w, "mona"));
    let renew = |w: &World| {
        w.service.change(|script| script.refusal = Some("renewal"));
        let output = alice.ok(&Buyer::order("renew", "mona", BITCOIN, &[]));
        w.service.change(|script| script.refusal = None);
        assert!(w.service.asked(ORDER).is_empty());
        let mut ended = output.lines().filter(|line| line.contains("ended: the registrar refuses the order: "));
        ended.next().unwrap_or_else(|| panic!("{output}")).to_owned()
    };
    w.next_offer(Word::Yes);
    let refusal = renew(w);
    w.blocks_until(end);
    let works = w.verify(&proof).map(|verified| verified.holder.held.end);
    w.blocks(1);
    let after = w.verify(&proof).expect_err("a name that has ended").to_string();
    let is_good = works == Ok(end) && after.contains("ended");
    let fact = format!("{refusal}; the name works at height {end}, and at the next one: {after}");
    holds("REQ-109", "name-works-until-its-end", is_good, fact);

    assert_eq!(ask_invoice(carol, "mona"), Err(WalletError::NotHeld(Says::Ended)));
    let refusal = renew(w);
    let buy = |w: &World| {
        w.service.forget();
        bob.buy("mona", BITCOIN, &[])
    };
    let mut said = vec![buy(w).expect_err("a name in its grace period")];
    w.blocks_until(last - 1);
    said.push(buy(w).expect_err("a name in its grace period"));
    assert!(w.service.asked(ORDER).is_empty());
    let is_good = said.iter().all(|said| said.contains("the log says ended for this name"));
    let fact = format!("at height {}: {refusal}; a buyer up to height {}: {}", end + 1, last - 1, said[1]);
    holds("REQ-109", "refused-in-the-grace-period-too", is_good, fact);

    w.blocks(1);
    w.sell(bob, "mona", BITCOIN);
    let (names, new) = (bob.ok(&["names"]), w.token(&w.last_order()));
    alice.advance();
    let is_good = names.contains(&new) && new != token && !alice.ok(&["names"]).contains("mona");
    let fact = format!("bought at height {last}: {}", names.lines().next().unwrap_or_default());
    holds("REQ-109", "sold-to-another-wallet-after-it", is_good, fact);
    // the open invoice of a third wallet is for the old token
    assert_eq!(ask_invoice(carol, "mona"), Err(WalletError::NewToken(new)));
    let (again, end, _) = ask_invoice(carol, "mona").expect("an invoice for the new token");
    assert!(again != invoice && end == end_of(w, "mona"));
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let [alice, bob, carol] = ["alice", "bob", "carol"].map(|name| w.buyer(name));
    w.blocks(1);
    let asset = w.asset.clone();
    w.give(&bob, &asset, Assignment::Fungible(STOCK));
    renewals_of_another_wallet(w, &alice, &bob, &carol);
    renewal_in_the_grace_period(w, &alice, &bob, &carol);
    w.service.change(|script| script.append_for = 2 * script.pay_for);
    offers(w, &alice, &bob);
    old_logs(w, &alice, &bob);
    refund_of_a_renewal(w, &alice, &bob);
    refused_renewal(w, &alice, &bob, &carol);
}
