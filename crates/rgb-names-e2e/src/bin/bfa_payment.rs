//! An asset of the schema BFA pays for names with the real programs. A small server stands in the place of the chain on
//! which its units are locked, and the registrar asks it through a proxy.
use std::iter;

use rgb_names_check::{equal, holds};
use rgb_names_e2e::other_chain::CHAIN;
use rgb_names_e2e::shop_wallets::trade;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, UNITS, asset_text};
use rgb_names_e2e::{AssetWallet, OtherChain, Proxy, Reply, Servers, TestShop};
use serde_json::json;

/// The units of the wallet at the start.
const STOCK: u64 = 100;
/// The most calls of a wallet until the registrar answers it.
const TRIES: usize = 5;

fn main() {
    let mut shop = TestShop::new(|_| {});
    let chain = OtherChain::new();
    let proxy = Proxy::web(shop.stack.port(), &chain.address);
    let [direct, through] = [&chain.address, &proxy.address()].map(|address| format!("http://{address}"));

    let servers = Servers { chains: [(CHAIN, direct.clone())].into(), ..Servers::of(&shop.stack) };
    let [mut issuer, mut holder] = [(); 2].map(|_| AssetWallet::new(&shop.stack, &servers));
    let asset = issuer.issue_locked();
    issuer.mint(&asset, STOCK, &mut holder, &chain);
    shop.mine(1);
    holder.refresh();
    issuer.refresh();
    assert_eq!(holder.balance(&asset), STOCK);
    let contract = issuer.contract(&asset, shop.folder.path());
    let id = asset_text(&asset);
    (shop.issuer, shop.asset) = (holder, asset.clone());
    let form = json!({
        "id": id, "units": UNITS, "contractFile": contract, "chain": { "id": CHAIN, "server": through },
    });
    shop.restart(|shop| shop.change(|settings| settings["sales"]["assets"] = json!([form])));
    shop.settle();
    let wallet = shop.wallet("wallet", &["--chain", &format!("{CHAIN}={direct}")]);
    let other = shop.wallet("other", &[]);
    shop.mine(1);
    shop.give(&wallet, STOCK);

    shop.sell(&wallet, "buy", "first", &id);
    let end = shop.end_of("first").expect("a sold name");
    let units = (wallet.units(&asset).0, shop.registrar_units());
    let fact = format!("{UNITS} units of {asset} paid for the name until {end}, and the wallet has {}", units.0);
    equal("REQ-106", "bfa-asset-pays-a-name", units, (STOCK - UNITS, UNITS), fact);

    proxy.change(|_, _, _| Reply::Silence);
    let said = trade(&wallet, "buy", "second", &id);
    // the registrar answers one question after the other, so the yes to a payment in bitcoin comes behind this one
    let first = iter::once_with(|| trade(&other, "buy", "third", BITCOIN));
    let mut tries = first.chain(iter::repeat_with(|| other.advance())).take(TRIES);
    assert!(tries.any(|output| output.contains("third: the registrar accepted the payment ")));
    let (asked, start) = (proxy.calls().len(), shop.stack.height());
    let is_kept = shop.deals("second").iter().any(|deal| deal.entry.payment.is_some());
    let is_paid = said.contains("accepted") || is_kept || !shop.payments(start, "second").is_empty();
    let last = said.lines().last().unwrap_or_default();
    let fact = format!("{asked} question to the silent server, and the wallet says: {last}");
    holds("REQ-106", "silent-chain-server-nothing-accepted", asked > 0 && !is_paid, fact);
    proxy.honest();
    let output = wallet.advance();
    let yes = output.lines().find(|line| line.starts_with("second: the registrar accepted the payment "));
    let yes = yes.unwrap_or_else(|| panic!("no yes: {output}"));
    shop.mine(CONFIRMATIONS + DEPTH);
    wallet.advance();
    let (paid, sold) = (shop.payments(start, "second").len(), shop.sales_of("second").len());
    let fact = format!("{paid} payment and {sold} line, and the wallet says: {yes}");
    let found = (paid, sold, wallet.units(&asset).0);
    equal("REQ-106", "goes-on-when-the-server-is-back", found, (1, 1, STOCK - 2 * UNITS), fact);
}
