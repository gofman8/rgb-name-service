//! The purchase of a used name with the real program. The buyer reads the log, asks for exactly the token of the name
//! and refuses every other one. A real publisher then gives the name with the record of the buyer.
use std::process::Command;

use rgb_lib::Assignment::NonFungible;
use rgb_lib::wallet::Invoice;
use rgb_names::bip322;
use rgb_names::text::{Body, MAX_NUMBER, Signed, Signer, Statement};
use rgb_names::token::details;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::name_zone::{proof_of, uri};
use rgb_names_e2e::program::{self, field};
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_dns::invoice_uri;
use rgb_names_e2e::test_service::world::{BITCOIN, DEPTH};
use rgb_names_e2e::test_service::{Buyer, Word, World};
use rgb_names_e2e::{AssetWallet, NameZone};
use rgb_names_testkit::sale;

const NAME: &str = "vera";
const TERM: &str = "50";
const DAY: u64 = 24 * 60 * 60;

/// The invoice of the buyer for the token of the name, and what the program says to the user before it.
fn invoice(buyer: &Buyer) -> (String, String) {
    let folder = buyer.folder.to_str().expect("a path in UTF-8");
    let arguments = ["wallet", "name", "invoice", NAME, "--fee-rate", "2", "--wallet", folder];
    let output = Command::new(program::path()).args(arguments).output().expect("the program runs");
    let [invoice, said] = [output.stdout, output.stderr].map(|bytes| String::from_utf8(bytes).expect("text"));
    assert!(output.status.success(), "{said}");
    (invoice.trim_end().to_owned(), said.trim_end().to_owned())
}

/// Another token goes to the invoice. Gives why the buyer refused it.
fn sent_other(issuer: &mut AssetWallet, buyer: &Buyer, other: &str, invoice: &str) -> Result<(), String> {
    issuer.send(other, NonFungible, invoice);
    let said = buyer.advance();
    let ended = said.lines().find_map(|line| line.strip_prefix(&format!("{NAME}: ended: ")));
    ended.map_or(Ok(()), |why| Err(why.to_owned()))
}

/// A record with the last sequence number, which the seller signs with the output of the token.
fn last_record(w: &World, seller: &Buyer) -> Signed {
    let coin = w.last_order().first().first_coin;
    let script = w.stack.transaction(&coin.txid).output[coin.vout as usize].script_pubkey.clone();
    let statement = Statement {
        root: w.root(),
        name: NAME.into(),
        signer: Signer::Output(coin),
        seq: MAX_NUMBER,
        expires: now() + DAY,
        body: Body::Record { uri: invoice_uri(now() + DAY, 20) },
    };
    let text = statement.text();
    let psbt = seller.rgb().sign_psbt(&bip322::psbt(&script, text.as_bytes())).expect("a signature");
    let signature = bip322::from_psbt(&script, text.as_bytes(), &psbt).expect("a BIP 322 signature");
    Signed::new(statement, signature).expect("a text")
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let zone = NameZone::new(w);
    let [seller, buyer] = ["seller", "buyer"].map(|name| zone.wallet(w, name));
    w.blocks(1);
    w.next_offer(Word::Yes);
    seller.ok(&["buy", NAME, "--term", TERM, "--currency", BITCOIN]);
    w.enter(&seller);
    let (token, end) = (w.token(&w.last_order()), w.service.offer().end);

    zone.follow(w);
    let mut proof = proof_of(w, &seller, NAME);
    let last = last_record(w, &seller);
    proof.texts.push(last.encode());
    zone.send(&proof).expect("the publisher takes the record of the seller");
    zone.wait_uri(NAME, uri(&last));
    let before = zone.ask("resolve", NAME, &["--network", "regtest"]).expect("the record of the seller");
    assert_eq!(field(&before, "URI"), Some(uri(&last)));

    let refusal = buyer.run(&["name", "invoice", "nobody"]).expect_err("nobody holds the name");
    assert!(refusal.contains("the log says free for this name"), "{refusal}");
    let line = |w: &World, stage: &str| {
        let left = end - w.newest();
        format!("{NAME}: the token {token} has the name until height {end}, which is {left} blocks away, {stage}")
    };
    let (first, early) = invoice(&buyer);
    let expected = [line(w, "working, final with the next append"), String::new()];
    let other = w.issuer.issue_single("a picture");
    let of_other = sent_other(&mut w.issuer, &buyer, &other, &first);
    // the next append makes the sale final
    w.write(&[sale("later", 1, w.newest() + 40)]);
    w.blocks(DEPTH.into());
    let (second, late) = invoice(&buyer);
    let expected = [expected[0].clone(), line(w, "final")];
    let fact = format!("{early}; and behind the next append: {late}");
    equal("REQ-131", "end-shown-before-the-purchase", [early, late], expected, fact);
    let named = Invoice::new(second.clone()).expect("an invoice").invoice_data().asset_id;
    let fact = format!("the invoice is for {token}, which follows from the line of the log");
    equal("REQ-131", "buyer-names-contract", named, Some(token.clone()), fact);
    let why = |found: &str| {
        format!(
            "refused the transfer to the invoice for the token {token}: its consignment is for the contract {found}"
        )
    };

    // a stranger makes a token with the same text, and it also arrives on an invoice for any asset
    let copy = w.issuer.issue_single(&details(&w.root(), NAME));
    assert_ne!(copy, token);
    let of_copy = sent_other(&mut w.issuer, &buyer, &copy, &second);
    let received = w.issuer.issue_single(&details(&w.root(), NAME));
    w.give(&buyer, &received, NonFungible);
    assert!(buyer.rgb().token_output(&received).expect("the outputs").is_some());
    let accepted = buyer.run(&["name", "accept", NAME]);
    let not_held = format!("this wallet does not hold the token of the name, which is {token}");
    assert!(accepted.as_ref().is_err_and(|why| why.contains(&not_held)), "{accepted:?}");
    assert!(!buyer.ok(&["names"]).contains(NAME) && seller.ok(&["names"]).contains(&token));

    w.resell(&seller, &buyer, NAME);
    let held = buyer.ok(&["names"]);
    assert!(held.starts_with(&format!("{NAME}: until height {end}, final, token {token}")), "{held}");
    refused("REQ-131", "other-contract-refused", of_other, &why(&other));
    refused("REQ-131", "copied-token-refused", of_copy, &why(&copy));

    zone.follow(w);
    let (printed, record) = zone.record(w, &buyer, NAME);
    let kept = zone.proof(NAME).texts;
    let is_first = printed.contains(&format!("{NAME}: published the record 1, ")) && record.statement().seq == 1;
    let is_kept = kept.contains(&record.encode()) && !kept.contains(&last.encode());
    let fact = format!("the publisher has the record 1 of the buyer after the record {MAX_NUMBER} of the seller");
    holds("REQ-131", "buyer-record-with-sequence-1-ok", is_first && is_kept, fact);

    let light = zone.ask("resolve", NAME, &["--network", "regtest"]).expect("the record of the buyer");
    let (root, publisher) = (rgb_names_resolver::logs::id_text(w.operator.root()), zone.publisher.to_string());
    let (node, login) = (w.stack.core_url(), w.path("login"));
    let mode = ["--root-id", &root, "--publisher", &publisher, "--core", node, "--core-login", &login];
    let full = zone.ask("resolve", NAME, &[&["--network", "regtest"], &mode[..]].concat());
    let full = full.expect("the record of the buyer");
    let output = buyer.rgb().token_output(&token).expect("the outputs").expect("the token");
    let holder = format!("utxo:{output}");
    let found = [field(&light, "URI"), field(&full, "URI"), field(&full, "holder")];
    let fact = format!("both modes give the invoice of the buyer, who holds the token at {output}");
    equal("REQ-131", "resolves-to-buyer", found, [Some(uri(&record)), Some(uri(&record)), Some(&holder)], fact);
}
