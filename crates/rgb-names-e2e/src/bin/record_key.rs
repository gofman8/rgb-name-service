//! The theft of a record key on regtest: the real program `rgb-names` shuts the thief out with its next delegation. A
//! free name is enough.
use std::fs;
use std::path::Path;

use bitcoin::NetworkKind;
use bitcoin::key::Keypair;
use rgb_names::keys::NameKeys;
use rgb_names::select::Selected;
use rgb_names::text::{Body, MAX_NUMBER, RecordKey, Signed, Signer, Statement};
use rgb_names::uri;
use rgb_names_check::holds;
use rgb_names_e2e::stack::{now, reaches};
use rgb_names_e2e::test_service::world::{Buyer, World};
use rgb_names_testkit::NETWORK;
use rgb_names_verify::{Proof, verify_free};
use serde_json::Value;

const DAY: u64 = 24 * 60 * 60;

fn read(file: &Path) -> Proof {
    Proof::from_json(&fs::read(file).expect("a file")).expect("a proof")
}

/// The record that a payer uses.
fn select(name: &str, texts: &[String]) -> Selected {
    verify_free(NETWORK, name, texts, now()).expect("a record that counts")
}

/// The record key of the wallet, which a thief of its folder has.
fn record_key(buyer: &Buyer, name: &str) -> Keypair {
    let seed = fs::read_to_string(buyer.folder.join("seed")).expect("a seed");
    let state: Value =
        serde_json::from_slice(&fs::read(buyer.folder.join("state.json")).expect("a file")).expect("JSON");
    let index = state["records"][name]["recordKeys"][0].as_u64().expect("the number of a key");
    let keys = NameKeys::from_mnemonic(seed.trim(), NetworkKind::Test).expect("keys");
    keys.record(index as u32).expect("a record key")
}

/// A record of the thief under the delegation of a record of the wallet, with the last number and an own invoice.
fn theft(own: &Selected, stolen: &Keypair, uri: &str) -> Signed {
    let delegation = own.delegation.as_ref().expect("a delegation").statement().digest();
    let statement = Statement {
        signer: Signer::Delegation(delegation),
        seq: MAX_NUMBER,
        body: Body::Record { uri: uri.to_owned() },
        ..own.record.statement().clone()
    };
    statement.sign_bip340(stolen).expect("a text")
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let alice = w.buyer("alice");
    w.blocks(1);
    let name = alice.ok(&["alias"]);
    let file = w.publish_record(&alice, &name);
    let (mut proof, stolen) = (read(&file), record_key(&alice, &name));
    let own = select(&name, &proof.texts);
    let uri = uri::from_invoice(&w.issuer.invoice_for(&w.asset, 1, DAY)).expect("a URI");
    let first = theft(&own, &stolen, &uri);
    proof.texts.push(first.encode());
    fs::write(&file, proof.to_json().expect("a proof")).expect("a file");
    assert_eq!(select(&name, &proof.texts).record, first);

    let mut output = String::new();
    let mut signs = || {
        output = alice.advance();
        output.contains(&format!("{name}: published the record "))
    };
    // the wallet looks at its nameservers again after a minute, which is the limit of one poll
    assert!(reaches(&mut signs) || reaches(&mut signs), "the wallet signs no new record");
    let texts = read(&file).texts;
    let new = select(&name, &texts);
    let delegation = new.delegation.as_ref().expect("a delegation").statement();
    let is_other = delegation.body != Body::Delegation { record_key: RecordKey::Bip340(stolen.x_only_public_key().0) };
    let is_own = new.record != first && new.uri == own.uri;
    let again = theft(&new, &stolen, &uri);
    let all = [texts, proof.texts, vec![again.encode()]].concat();
    let last = select(&name, &all);
    let fact = format!(
        "the thief signed the number {MAX_NUMBER}, and the wallet then the delegation {} and the record {}, which \
         counts among all {} texts: {}",
        delegation.seq,
        new.record.statement().seq,
        all.len(),
        output.lines().next().unwrap_or_default()
    );
    holds("REQ-59", "stolen-key-shut-out", is_other && is_own && last == new, fact);
}
