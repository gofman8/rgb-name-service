//! The promise of a registrar to renew a name for the price of its day, with the real programs. Everybody can check if
//! the registrar keeps it.
use std::fs;

use rgb_names_check::holds;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{DEPTH, SATOSHIS, UNIT, UNITS, asset_text};
use rgb_names_e2e::{TestShop, program};
use rgb_names_resolver::logs::id_text;
use serde_json::json;

/// The first maximum term of the log.
const LARGEST: u32 = 5 * UNIT;
const TERM: u32 = 2 * UNIT;
/// The price of the term in units.
const PRICE: u64 = 2 * UNITS;
/// The blocks from the end of a name to the last order for its renewal: the grace period without its last blocks.
const BEHIND_THE_END: u32 = 3;
const STOCK: u64 = 1_000;

fn main() {
    let mut shop = TestShop::new(|settings| {
        settings["sales"]["promiseRenewals"] = json!(true);
        settings["sales"]["exchange"] =
            json!({ "openOrders": 9, "openOrdersPerClient": 9, "payBlocks": 8, "largestTerm": LARGEST });
    });
    let wallet = shop.wallet("wallet", &[]);
    shop.mine(1);
    shop.give(&wallet, STOCK);
    let asset = asset_text(&shop.asset);
    buy(&shop, &wallet, "buy", &[("bob", BITCOIN, LARGEST)]);
    // the second exchange pays with the units that the first one gives back
    let said = buy(&shop, &wallet, "exchange", &[("alice", &asset, TERM), ("carol", &asset, TERM)]);
    let young = "the registrar takes it when it has more confirmations";
    let is_good = said.contains(young) && !said.contains("refused the payment");
    holds("RUN-16", "second-exchange-with-the-change-of-the-first", is_good, lines_with(&said, young));
    fresh(&shop, &wallet);
    kept(&mut shop, &wallet, &asset);
    broken(&mut shop, &wallet, &asset);
}

/// The wallet gets names. Gives what it printed in the meantime.
fn buy(shop: &TestShop, wallet: &Buyer, way: &str, names: &[(&str, &str, u32)]) -> String {
    for (name, currency, term) in names {
        wallet.ok(&Buyer::order(way, name, currency, &["--term", &term.to_string(), "--fee-rate", "5"]));
    }
    let is_here = |(name, ..): &(&str, &str, u32)| wallet.name(name).starts_with(&format!("{name}: until height"));
    let mut said = String::new();
    for _ in 0..6 * DEPTH {
        shop.settle();
        shop.mine(1);
        said += &wallet.advance();
        if names.iter().all(is_here) {
            return said;
        }
    }
    panic!("{}", wallet.ok(&["status"]));
}

/// The lines with this text.
fn lines_with(said: &str, text: &str) -> String {
    said.lines().filter(|line| line.contains(text)).collect::<Vec<_>>().join(" | ")
}

fn end(shop: &TestShop, name: &str) -> u32 {
    shop.end_of(name).expect("the log has the name")
}

/// What somebody without a wallet finds out with the file of the holder, an own node and a question to the registrar.
fn check(shop: &TestShop, wallet: &Buyer, name: &str) -> String {
    let file = wallet.folder.join(format!("{name}-proof.json"));
    let file = file.to_str().expect("a path in UTF-8");
    wallet.ok(&["payment", "proof", name, "--out", file]);
    let (root, login) = (id_text(shop.root), shop.path("login"));
    let [nameserver, _] = shop.nameserver_urls();
    let words = ["wallet", "payment", "check", file, "--network", "regtest", "--root-id", &root];
    let node = ["--electrum", &wallet.electrum, "--core", shop.stack.core_url(), "--core-login"];
    let others = [login.to_str().expect("a path in UTF-8"), "--nameserver", &nameserver, "--registrar"];
    program::run(&[&words[..], &node, &others, &[&shop.doors.service]].concat()).expect("a good proof")
}

/// The promises behind the first purchases.
fn fresh(shop: &TestShop, wallet: &Buyer) {
    let until = end(shop, "alice") + BEHIND_THE_END;
    let promised = format!("{TERM} more blocks for at most {PRICE} units of the asset, ordered up to height {until}");
    let status = wallet.ok(&["status"]);
    let is_there = status.contains(&format!("alice: the registrar promised {promised}"));
    holds("RUN-18", "wallet-shows-the-promise", is_there, status.replace('\n', " | "));

    let checked = check(shop, wallet, "alice");
    let is_good = checked.contains(&format!("renewal: the registrar promises {promised}, which counts now"))
        && checked.contains(&format!("registrar: keeps its promise to renew: it asks {PRICE}"));
    holds("RUN-18", "third-person-checks-the-promise", is_good, checked.replace('\n', " | "));

    // the log allows no end that is further away than the maximum term
    let (checked, from) = (check(shop, wallet, "bob"), end(shop, "bob") - 1);
    let price = 5 * SATOSHIS;
    let is_later = checked.contains(&format!("{LARGEST} more blocks for at most {price} sat"))
        && checked.contains(&format!("which counts from height {from}, because the log allows no longer term before"))
        && !checked.contains("registrar: ");
    holds("RUN-18", "promise-waits-for-the-maximum-term", is_later, checked.replace('\n', " | "));
}

/// The registrar takes three times as much, and it refuses alice.
fn kept(shop: &mut TestShop, wallet: &Buyer, asset: &str) {
    shop.restart(|shop| {
        shop.change(|settings| {
            let sales = &mut settings["sales"];
            sales["assets"][0]["units"] = json!(3 * UNITS);
            sales["refusedNames"] = json!(["alice"]);
        });
    });
    shop.settle();
    let (before, units) = (end(shop, "alice"), wallet.units(&shop.asset).0);
    let checked = check(shop, wallet, "alice");
    let is_kept = checked.contains(&format!("registrar: keeps its promise to renew: it asks {PRICE}"));
    holds("RUN-18", "price-of-the-promise-stays", is_kept, checked.replace('\n', " | "));

    let (term, most) = (TERM.to_string(), PRICE.to_string());
    let words = Buyer::order("renew", "alice", asset, &["--term", &term, "--at-most", &most, "--fee-rate", "5"]);
    let mut said = wallet.ok(&words);
    for _ in 0..6 * DEPTH {
        if end(shop, "alice") != before {
            break;
        }
        shop.settle();
        shop.mine(1);
        said += &wallet.advance();
    }
    let (after, paid) = (end(shop, "alice"), units - wallet.units(&shop.asset).0);
    let fact = format!("the end goes from {before} to {after} for {paid} units: {said}");
    holds("RUN-18", "renewal-for-the-promised-price", (after, paid) == (before + TERM, PRICE), fact);

    let again = wallet.ok(&words);
    let promise = shop.deals("alice").pop().expect("an offer").offer().promise;
    let is_over = again.contains("the registrar refuses the order: refused-name")
        && !again.contains("broke its promise")
        && promise.is_none();
    holds("RUN-18", "promise-counts-once", is_over, format!("{again}; the last offer promises {promise:?}"));
}

/// The registrar does not know its offers any more.
fn broken(shop: &mut TestShop, wallet: &Buyer, asset: &str) {
    shop.restart(|shop| fs::rename(shop.home().join("offers"), shop.path("lost-offers")).expect("the offers are gone"));
    shop.settle();
    let (term, most) = (TERM.to_string(), PRICE.to_string());
    let words = Buyer::order("renew", "carol", asset, &["--term", &term, "--at-most", &most, "--fee-rate", "5"]);
    let ordered = wallet.ok(&words);
    let until = end(shop, "carol") + BEHIND_THE_END;
    let promised = format!("{TERM} more blocks for at most {PRICE} units of the asset, ordered up to height {until}");
    let higher = 3 * PRICE;
    let is_reported =
        ordered.contains(&format!("carol: the registrar broke its promise of {promised}: it asks {higher}"));
    holds("RUN-18", "wallet-reports-a-broken-promise", is_reported, ordered);
    let checked = check(shop, wallet, "carol");
    let is_seen = checked.contains(&format!("registrar: breaks its promise to renew: it asks {higher}"));
    holds("RUN-18", "third-person-sees-the-broken-promise", is_seen, checked.replace('\n', " | "));

    shop.restart(|shop| shop.change(|settings| settings["sales"]["refusedNames"] = json!(["carol"])));
    shop.settle();
    let checked = check(shop, wallet, "carol");
    let is_seen = checked.contains("registrar: breaks its promise to renew: it says refused-name");
    holds("RUN-18", "third-person-sees-the-refusal", is_seen, checked.replace('\n', " | "));
}
