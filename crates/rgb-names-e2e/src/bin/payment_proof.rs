//! The proof of a payment on regtest: the wallet writes it with the real program `rgb-names`, and a third person checks
//! it with a log and an own node.
use std::fs;
use std::path::Path;

use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use rgb_lib::Assignment;
use rgb_names::audit_log::Line;
use rgb_names::offer::SignedOffer;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::program;
use rgb_names_e2e::test_service::Word;
use rgb_names_e2e::test_service::world::{BITCOIN, Buyer, DEPTH, SATS, STOCK, UNITS, World};
use rgb_names_testkit::registrar::key_pair;
use rgb_names_testkit::{public_key, sale};
use rgb_names_wallet::order::append_of;
use rgb_names_wallet::payment_proof::{CONFIRMATIONS, Paid, PaymentProof};

/// The offer key of a later key line, and a key that the log never had.
const NEW_KEY: u8 = 8;
const OTHER_KEY: u8 = 9;

/// Where the third person takes the log from.
enum Log<'a> {
    Nameservers,
    Folder(&'a str),
}

/// The third person has only the file, the root ID, a log and an own node.
fn check(w: &World, file: &str, log: &Log) -> Result<String, String> {
    let settings = w.settings();
    let of = |name: &str| {
        let pairs = settings.chunks(2).filter(|pair| pair[0] == name);
        pairs.flat_map(|pair| pair.iter().map(String::as_str)).collect::<Vec<_>>()
    };
    let mut arguments = vec!["wallet", "payment", "check", file];
    for name in ["--network", "--root-id", "--electrum", "--core", "--core-login"] {
        arguments.extend(of(name));
    }
    match log {
        Log::Nameservers => arguments.extend(of("--nameserver")),
        Log::Folder(folder) => arguments.extend(["--logs", folder]),
    }
    program::run(&arguments)
}

fn read(file: &str) -> PaymentProof {
    serde_json::from_slice(&fs::read(file).expect("a file")).expect("a proof")
}

/// Writes the proof into a new file and checks it.
fn check_as(w: &World, name: &str, proof: &PaymentProof) -> Result<String, String> {
    let file = w.path(name);
    fs::write(&file, serde_json::to_vec(proof).expect("JSON")).expect("a file");
    check(w, &file, &Log::Nameservers)
}

/// The present log as a file.
fn save_log(w: &World, name: &str) -> String {
    let folder = w.path(name);
    fs::create_dir(Path::new(&folder)).expect("a folder");
    w.registrar.files.save(Path::new(&folder)).expect("the files of the log");
    folder
}

/// A paid name, its proof file, and what the third person sees.
fn proved(w: &mut World, buyer: &Buyer, name: &str, currency: &str, case: &str) -> String {
    let first = w.sell(buyer, name, currency);
    w.blocks(1);
    let order = w.last_order();
    let (offer, txid) = (w.service.offer(), w.payment().transaction().compute_txid());
    let file = w.path(&format!("{name}.json"));
    buyer.ok(&["payment", "proof", name, "--out", &file]);
    let output = check(w, &file, &Log::Nameservers).expect("a good proof");
    let amount = if currency == BITCOIN { format!("{SATS} sat") } else { format!("{UNITS} units of {}", w.asset) };
    let promise = format!(
        "promise: the registrar gives the name {name} to the token {} up to height {}, for {amount}",
        w.token(&order),
        offer.end
    );
    let confirmations = w.stack.confirmations(&txid);
    let height = u64::from(w.newest()) + 1 - confirmations;
    let payment = format!("payment: {txid} in block {height} with {confirmations} confirmations, which is in time");
    let append = append_of(&w.registrar.files, &offer).expect("the append");
    let entry = format!("entry: stands in the log with the append {append}");
    let is_good = [promise, payment, entry].iter().all(|line| output.contains(line));
    assert!(w.stack.is_unspent(&first));
    holds("REQ-105", case, is_good && confirmations >= CONFIRMATIONS.into(), output.replace('\n', "; "));
    file
}

/// The payment has one confirmation less than the proof needs.
fn young_payment(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    bob.buy("bella", BITCOIN, &[]).expect("a purchase");
    w.blocks(2);
    let file = w.path("bella.json");
    bob.ok(&["payment", "proof", "bella", "--out", &file]);
    let output = check(w, &file, &Log::Nameservers);
    refused("REQ-105", "two-confirmations-not-proved", output, "has 2 confirmations, and a proof needs 3");
    w.blocks(1);
    let output = check(w, &file, &Log::Nameservers).expect("a good proof");
    assert!(output.contains("with 3 confirmations"), "{output}");
    assert!(output.contains("entry: not in the log, and the registrar has time up to block"), "{output}");
    w.write(&[w.line()]);
    w.blocks(DEPTH.into());
}

/// Every change of a file ends the proof. `files` are two payments in units and two in bitcoin.
fn changed_files(w: &World, files: &[String; 4]) {
    let proofs = files.each_ref().map(|file| read(file));
    let [units, more_units, coins, more_coins] = &proofs;
    // the second payment in units spends the change of the first one, so its file has both
    let pairs = [units, more_units, coins, more_coins].into_iter().zip([more_units, units, more_coins, coins]);
    for (n, (own, other)) in pairs.enumerate() {
        let mixed = PaymentProof { offer: own.offer.clone(), payment: other.payment.clone() };
        let output = check_as(w, &format!("mixed-{n}"), &mixed);
        refused("REQ-105", "file-of-another-offer-refused", output, "pays ");
    }
    let kinds = PaymentProof { offer: units.offer.clone(), payment: coins.payment.clone() };
    let output = check_as(w, "kinds", &kinds);
    refused("REQ-105", "file-of-another-offer-refused", output, "another kind of payment");

    let offer = SignedOffer::parse(&units.offer).expect("an offer").offer().clone();
    let signed = offer.sign(&key_pair(OTHER_KEY)).expect("an offer").write();
    let output = check_as(w, "other-key", &PaymentProof { offer: signed, ..units.clone() });
    refused("REQ-105", "offer-of-another-key-refused", output, "no offer key that the log ever had");

    let name = "promises-more";
    let more = units.offer.replace("amount:20", "amount:21");
    assert_ne!(more, units.offer);
    let output = check_as(w, name, &PaymentProof { offer: more, ..units.clone() });
    refused("REQ-105", "changed-file-refused", output, "no offer key that the log ever had");
    let Paid::Consignment(text) = &units.payment else { panic!("a transfer file") };
    let mut bytes = STANDARD.decode(text).expect("base64");
    // the last bytes hold the newest transfer
    let at = bytes.len() - 40;
    bytes[at] ^= 1;
    let payment = Paid::Consignment(STANDARD.encode(bytes));
    let output = check_as(w, name, &PaymentProof { payment, ..units.clone() });
    refused("REQ-105", "changed-file-refused", output, "the transfer file: ");
    let Paid::Bitcoin(form) = &coins.payment else { panic!("a transaction") };
    let mut form = form.clone();
    let proof = form.proof.as_mut().expect("a block proof");
    proof.height -= 1;
    let output = check_as(w, name, &PaymentProof { payment: Paid::Bitcoin(form), ..coins.clone() });
    refused("REQ-105", "changed-file-refused", output, "the Merkle branch does not lead");
    for (n, proof) in proofs.iter().enumerate() {
        check_as(w, &format!("same-{n}"), proof).expect("the same file without a change");
    }
}

/// The registrar gets a new offer key. Old offers still prove, and new ones have the new key.
fn later_key(w: &mut World, bob: &Buyer, file: &str) {
    let before = check(w, file, &Log::Nameservers).expect("a good proof");
    let line = |output: &str| output.lines().nth(1).unwrap_or_default().to_owned();
    w.write(&[Line::Key(public_key(NEW_KEY).serialize())]);
    w.blocks(DEPTH.into());
    let output = check(w, file, &Log::Nameservers).expect("a good proof");
    let from = w.names().keys[1].from;
    let old = "signed by: the offer key of the log from height 0".to_owned();
    let found = [line(&before), line(&output)];
    let fact = format!("before the key line: {}; after it: {}", found[0], found[1]);
    equal(
        "REQ-105",
        "offer-before-a-key-line-proved",
        found,
        [old.clone(), format!("{old} up to height {from}")],
        fact,
    );
    w.service.change(|script| script.key = NEW_KEY);
    w.sell(bob, "bruno", BITCOIN);
    w.blocks(1);
    let file = w.path("bruno.json");
    bob.ok(&["payment", "proof", "bruno", "--out", &file]);
    let output = check(w, &file, &Log::Nameservers).expect("a good proof");
    assert_eq!(line(&output), format!("signed by: the offer key of the log from height {from}"));
}

/// The registrar took a payment and writes no entry.
fn missing_entry(w: &mut World, bob: &Buyer) {
    w.next_offer(Word::Yes);
    bob.buy("bodo", BITCOIN, &[]).expect("a purchase");
    let offer = w.service.offer();
    let until = offer.append_until;
    w.blocks(CONFIRMATIONS.into());
    let file = w.path("bodo.json");
    bob.ok(&["payment", "proof", "bodo", "--out", &file]);
    let entry = |w: &World, log: &Log| {
        let output = check(w, &file, log).expect("a good payment");
        output.lines().last().unwrap_or_default().to_owned()
    };
    let old = save_log(w, "old-log");
    // the registrar writes this one in time, and the copy of the third person does not have it
    w.write(&[sale("bea", 1, w.newest() + 40)]);
    w.blocks_until(until);
    let before = entry(w, &Log::Nameservers);
    assert!(before.contains(&format!("the registrar has time up to block {until}")), "{before}");
    w.blocks(1);
    let (missing, unknown) = (entry(w, &Log::Nameservers), entry(w, &Log::Folder(&old)));
    let is_good = unknown.starts_with("entry: not proven: ");
    holds("REQ-105", "old-log-does-not-prove-a-missing-entry", is_good, format!("at block {}: {unknown}", until + 1));

    // nobody can drop the first one of these two any more
    w.write(&[sale("britta", 2, w.newest() + 40)]);
    w.write(&[sale("birte", 4, w.newest() + 40)]);
    w.blocks(DEPTH.into());
    let behind = save_log(w, "log-behind-the-block");
    w.write(&[sale("bianca", 3, w.newest() + 40)]);
    w.blocks(1);
    let found = entry(w, &Log::Folder(&behind));
    let says = format!("entry: missing after the last append block {until}");
    let is_good =
        missing.starts_with(&says) && found.starts_with(&says) && append_of(&w.registrar.files, &offer).is_none();
    let fact = format!(
        "at block {until}: {before}; with the newest log one block later: {missing}; with an older log that goes on: \
         {found}"
    );
    holds("REQ-105", "missing-entry-proved", is_good, fact);
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let [alice, bob] = ["alice", "bob"].map(|name| w.buyer(name));
    w.blocks(1);
    let asset = w.asset.clone();
    w.give(&alice, &asset, Assignment::Fungible(STOCK));
    let units = w.units.clone();
    let first = proved(w, &alice, "alice", &units, "asset-payment-proved");
    let second = proved(w, &bob, "bob", BITCOIN, "bitcoin-payment-proved");
    young_payment(w, &bob);
    w.sell(&alice, "anna", &units);
    let more = w.path("anna.json");
    alice.ok(&["payment", "proof", "anna", "--out", &more]);
    let files = [first, more, second, w.path("bella.json")];
    w.blocks(1);
    changed_files(w, &files);
    later_key(w, &bob, &files[0]);
    missing_entry(w, &bob);
}
