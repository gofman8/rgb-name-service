//! A thief has the offer key and answers in the place of the registrar. The names that are sold stay good, and behind
//! the line with the next key a wallet refuses each offer of the stolen key.
use std::mem;

use bitcoin::hex::DisplayHex;
use rgb_names_check::{equal, refused};
use rgb_names_e2e::shop_wallets::trade;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_service::{ORDER, PAYMENT};
use rgb_names_e2e::test_shop::SATOSHIS;
use rgb_names_e2e::{TestService, TestShop};
use rgb_names_testkit::{OFFER_KEY, public_key};
use rgb_names_verify::logs::Says;
use serde_json::json;

const NAME: &str = "vera";
const NEXT_KEY: u8 = OFFER_KEY + 1;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let holder = shop.wallet("holder", &[]);
    let thief = TestService::new(shop.stack.core());
    let address = shop.stack.rpc("getnewaddress", json!([]));
    thief.change(|script| {
        script.key = OFFER_KEY;
        script.prices = [(BITCOIN.into(), SATOSHIS)].into();
        script.pay_to = [(BITCOIN.into(), address.as_str().expect("an address").into())].into();
    });
    // the questions of this wallet go to the thief, and it has the log from the copy of somebody else
    let [_, copy] = shop.nameserver_urls();
    let service = mem::replace(&mut shop.doors.service, thief.address.clone());
    let victim = shop.wallet("victim", &["--nameserver", &copy]);
    shop.doors.service = service;
    shop.mine(1);
    shop.sell(&holder, "buy", NAME, BITCOIN);
    holder.ok(&["record", "publish", NAME]);
    let (proof, line) = (holder.proof(NAME), holder.name(NAME));
    let state = |shop: &TestShop| {
        let end = shop.verify(&proof).map(|verified| verified.holder.held.end);
        (end.expect("the holder has the name"), holder.name(NAME))
    };
    let end = shop.end_of(NAME).expect("a sold name");
    assert_eq!(state(&shop), (end, line.clone()));

    // nobody can see the theft before the line with the next key
    let paid = trade(&victim, "buy", "early", BITCOIN);
    assert!(paid.contains("accepted the payment"), "{paid}");
    let next = public_key(NEXT_KEY);
    shop.order_line(&["key", &next.to_string()]);
    shop.write_secret("offer.key", &format!("{NEXT_KEY:02x}").repeat(32));
    // the first block brings the append, and the second one has it
    shop.mine(2);
    assert_eq!(shop.names().key, next.serialize());
    shop.restart(|_| {});
    shop.settle();
    thief.forget();
    let output = trade(&victim, "buy", "late", BITCOIN);
    assert_eq!((thief.asked(ORDER).len(), thief.offer().label.as_str()), (1, "late"));
    let offer = json!(thief.offer().digest().to_lower_hex_string());
    let is_paid = thief.asked(PAYMENT).iter().any(|asked| asked.body["offer"] == offer);
    let found = if is_paid { Ok(()) } else { Err(output) };
    let why = "late: ended: the wallet does not pay the offer: the newest offer key of the log did not sign it";
    refused("REQ-95", "false-offer-refused-after-the-key-line", found, why);

    // the registrar goes on with the next key
    shop.sell(&holder, "buy", "next", BITCOIN);
    assert!(!holder.name("next").is_empty());
    let says = ["early", "late"].map(|name| shop.names().says(name.as_bytes()));
    let text = format!("the names of the thief are {}, and the holder still has: {}", says[0], holder.name(NAME));
    let (now, name) = state(&shop);
    let is_same = name.starts_with(&format!("{NAME}: until height {end}, "));
    equal("REQ-95", "names-stay-good", (now, is_same, says), (end, true, [Says::Free; 2]), text);
}
