//! A reorganization removes the append of a sale, and no mempool has it any more. The wallet, the verifier and the DNS
//! follow. Then the registrar sends the append again, and the name comes back.
use rgb_names_check::{equal, holds};
use rgb_names_e2e::TestShop;
use rgb_names_e2e::name_zone::{record_of, uri};
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH};
use rgb_names_verify::logs::Says;
use rgb_names_verify::{Proof, Reason, check};

const NAME: &str = "vera";

/// The end that the verifier gives for a proof, or the number of the failed check with what the log says.
fn verified(shop: &TestShop, proof: &Proof) -> Result<u32, (u8, Says)> {
    match shop.verify(proof) {
        Ok(verified) => Ok(verified.holder.held.end),
        Err(refusal) => match refusal.reason {
            Reason::Log(says) => Err((refusal.check, *says)),
            other => panic!("the log is not the reason: {other}"),
        },
    }
}

fn main() {
    let mut shop = TestShop::new(|_| {});
    let (zone, payer) = shop.zone();
    let wallet = shop.wallet("wallet", &["--nameserver", &zone.address().to_string()]);
    shop.mine(1);
    shop.pay(&wallet, "buy", NAME, BITCOIN);
    shop.mine(CONFIRMATIONS);
    let append = shop.waiting();
    assert_eq!(append.len(), 1, "one append waits");
    shop.mine(DEPTH);
    wallet.advance();
    let (name, end) = (wallet.name(NAME), shop.end_of(NAME).expect("a sold name"));
    assert!(name.starts_with(&format!("{NAME}: until height {end}, ")), "{name}");
    wallet.ok(&["record", "publish", NAME]);
    let proof = wallet.proof(NAME);
    let record = uri(&record_of(&proof)).to_owned();
    zone.wait_uri(NAME, &record);
    assert_eq!(verified(&shop, &proof), Ok(end));
    let pays = || payer.full(NAME, &zone, &zone).map(|answer| answer.answer.uri);
    assert_eq!(pays().as_ref(), Ok(&record));

    let height = shop.stack.height() + 1 - u64::from(DEPTH);
    let newest = shop.stack.replace_blocks(height, &[]);
    // the registrar sees the append in the mempool before the nodes forget it
    shop.settle();
    shop.stack.forget();
    zone.follow(&shop.stack);
    let output = wallet.advance();
    let said = output.lines().find(|line| line.starts_with(&format!("{NAME}: "))).unwrap_or_default();
    let fact = format!("before: {name}; without the blocks from {height} to {newest}: {said}");
    equal("RUN-10", "wallet-drops-name", wallet.name(NAME), String::new(), fact);
    let refusal = verified(&shop, &proof);
    let fact = format!("the proof was good until {end}, and now check {} says free", check::HELD);
    equal("RUN-10", "verifier-drops-token", refusal, Err((check::HELD, Says::Free)), fact);
    let is_gone = zone.loses(NAME);
    let fact = format!("the zone had {record}, and a payer gets: {}", pays().expect_err("no record"));
    holds("RUN-10", "dns-record-gone", is_gone, fact);

    let gone = shop.waiting();
    shop.block(&[]);
    let again = shop.waiting();
    shop.mine(DEPTH);
    zone.follow(&shop.stack);
    wallet.advance();
    zone.wait_uri(NAME, &record);
    let found = (gone, &again, wallet.name(NAME), verified(&shop, &proof), pays());
    let fact = format!("{} is in the mempool behind the next block, and {name}", append[0]);
    equal("RUN-10", "append-sent-again", found, (vec![], &append, name.clone(), Ok(end), Ok(record)), fact);
}
