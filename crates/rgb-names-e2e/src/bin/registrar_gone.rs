//! The program of the registrar and both signers stop for good behind a sale. The token of the name still moves to
//! another wallet, and the name works in the full mode until its end and not one block longer.
use rgb_names_check::{equal, holds};
use rgb_names_e2e::name_zone::{record_of, uri};
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::{NameserverProgram, TestShop};
use rgb_names_verify::logs::Says;
use serde_json::json;

const NAME: &str = "vera";

/// The wallet publishes a record. Gives its URI, which the zone has then.
fn publish(zone: &NameserverProgram, wallet: &Buyer) -> String {
    wallet.ok(&["record", "publish", NAME]);
    let uri = uri(&record_of(&wallet.proof(NAME))).to_owned();
    zone.wait_uri(NAME, &uri);
    uri
}

fn main() {
    let mut shop = TestShop::new(|_| {});
    let (zone, payer) = shop.zone();
    let address = zone.address().to_string();
    let [seller, buyer] = ["seller", "buyer"].map(|name| shop.wallet(name, &["--nameserver", &address]));
    shop.mine(1);
    shop.sell(&seller, "buy", NAME, BITCOIN);
    shop.service = None;
    shop.signers = [None, None];
    let end = shop.end_of(NAME).expect("a sold name");
    let token = seller.name(NAME);
    assert!(token.starts_with(&format!("{NAME}: until height {end}, ")), "{token}");
    let height = || shop.stack.height() as u32;
    let block = || {
        shop.stack.mine(1);
        shop.stack.wait_same_tip();
        zone.follow(&shop.stack);
    };
    let pays = || payer.full(NAME, &zone, &zone).map(|answer| answer.answer.uri);

    let old = publish(&zone, &seller);
    assert_eq!(pays().as_ref(), Ok(&old));
    seller.resell(&buyer, NAME, block);
    let moved = (seller.name(NAME), buyer.name(NAME));
    let fact = format!("at height {} the other wallet has: {}", height(), moved.1);
    let is_gone = shop.ask("price", &json!({})).is_err_and(|status| status == "0");
    holds("REQ-130", "token-moves-to-another-holder", is_gone && moved == (String::new(), token), fact);
    let new = publish(&zone, &buyer);
    assert_ne!(new, old);
    let fact = format!("at height {} a payer gets {new} and not {old}", height());
    equal("REQ-130", "record-of-the-new-holder-counts", pays(), Ok(new.clone()), fact);

    let mut good = vec![];
    while height() < end {
        block();
        good.push((height(), pays()));
    }
    let fact = format!("a payer gets the record at each height up to {end}");
    let is_good = good.iter().all(|(_, uri)| uri.as_ref() == Ok(&new));
    holds("REQ-130", "name-works-until-its-end", is_good && good.last().is_some_and(|last| last.0 == end), fact);
    block();
    let refusal = pays().expect_err("the name has ended");
    let fact = format!("at height {} the DNS has no record, and a payer gets: {refusal}", height());
    holds("REQ-130", "not-one-block-longer", zone.loses(NAME) && height() == end + 1, fact);
    let is_ended = refusal.starts_with(&format!("the answer for {NAME} is \"{}\"", Says::Ended));
    let says = shop.names().says(NAME.as_bytes());
    equal("REQ-130", "ended-after-it", (is_ended, says), (true, Says::Ended), format!("the log says {says}"));
}
