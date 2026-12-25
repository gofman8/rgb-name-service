//! A name that lapsed and has a new holder, with the real program: the token, the record and the delegation of the
//! former holder do not count any more.
use rgb_names::select::{Context, parse_all};
use rgb_names::spec::RULE_SET;
use rgb_names::text::Signed;
use rgb_names_check::{equal, refused};
use rgb_names_e2e::name_zone::proof_of;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::test_service::World;
use rgb_names_e2e::test_service::world::{BITCOIN, DEPTH};
use rgb_names_testkit::{NETWORK, regtest_rules};
use rgb_names_verify::logs::{Known, Says};
use rgb_names_verify::readable::{self, Logs, Verified};
use rgb_names_verify::{Proof, Reason, Refusal, check};

const NAME: &str = "vera";

/// The six checks at the newest block of the node.
fn verify(w: &World, proof: &Proof) -> Result<Verified, Refusal> {
    let (copy, known) = (w.operator.files.copy(), Known::default());
    let logs = Logs { network: NETWORK, root: w.operator.root(), rule_set: &RULE_SET, copy, known: &known };
    readable::verify(&w.stack.core(), &logs, proof, now())
}

/// The holder of a proof that passes the checks.
fn context(w: &World, verified: &Verified) -> Context {
    let output = &verified.holder.output;
    Context::paid(w.root(), NETWORK, NAME, output.outpoint, output.output.script_pubkey.clone())
}

/// The record and the delegation of a wallet.
fn texts(proof: &Proof) -> [Signed; 2] {
    let (records, delegations): (Vec<_>, Vec<_>) =
        parse_all(&proof.texts).into_iter().partition(|text| text.statement().is_record());
    [records, delegations].map(|texts| <[Signed; 1]>::try_from(texts).expect("one text of each kind")[0].clone())
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let [first, former, new] = ["first", "former", "new"].map(|name| w.buyer(name));
    w.blocks(1);
    // the former holder bought the name used, so the proof has a consignment
    w.sell(&first, NAME, BITCOIN);
    let (old_token, end) = (w.token(&w.last_order()), w.service.offer().end);
    w.resell(&first, &former, NAME);
    former.ok(&["record", "publish", NAME]);
    let old = proof_of(w, &former, NAME);
    let [old_record, old_delegation] = texts(&old);
    let good = verify(w, &old).expect("the former holder has the name");
    assert_eq!((&good.selected.record, &good.selected.delegation), (&old_record, &Some(old_delegation.clone())));
    let holder = context(w, &good);
    assert_eq!(holder.check_delegation(&old_delegation), Ok(()));
    assert_eq!(holder.check_record(Some(&old_delegation), &old_record), Ok(()));

    w.blocks_until(end + regtest_rules(DEPTH).grace.first + 1);
    let lapsed = verify(w, &old).expect_err("the name has lapsed");
    assert!(matches!(&lapsed.reason, Reason::Log(says) if **says == Says::Free), "{lapsed}");

    w.sell(&new, NAME, BITCOIN);
    let token = w.token(&w.last_order());
    assert_ne!(token, old_token);
    new.ok(&["record", "publish", NAME]);
    let proof = proof_of(w, &new, NAME);
    let [record, delegation] = texts(&proof);
    // the texts of the former holder stand beside the new ones
    let all = Proof { texts: [&proof.texts[..], &old.texts].concat(), ..proof.clone() };
    let verified = verify(w, &all).expect("the new holder has the name");
    let found = (verified.holder.token.to_string(), &verified.selected.record, &verified.selected.delegation);
    let fact = format!("{} holds the name with the token {token}", verified.holder.output.outpoint);
    equal("REQ-115", "new-holder-ok", found, (token.clone(), &record, &Some(delegation)), fact);

    let of_token = verify(w, &old).map(|_| ());
    assert!(of_token.as_ref().is_err_and(|refusal| refusal.check == check::TOKEN), "{of_token:?}");
    let why = format!("the consignment is for the contract {old_token}, and the name token is {token}");
    refused("REQ-115", "old-token-refused", of_token, &why);
    let of_texts = verify(w, &Proof { texts: old.texts.clone(), ..proof }).map(|_| ());
    assert!(of_texts.as_ref().is_err_and(|refusal| refusal.check == check::RECORD), "{of_texts:?}");
    refused("REQ-115", "old-record-refused", of_texts, "no record verifies for this root, name and holder");
    let of_delegation = context(w, &verified).check_delegation(&old_delegation);
    refused("REQ-115", "old-delegation-refused", of_delegation, "the text names another holder");
}
