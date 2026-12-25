//! An asset of the schema BFA pays for names with the real programs. A small server stands in the place of the chain on
//! which its units are locked, and the operator asks it through a proxy.
use rgb_names_check::{equal, holds};
use rgb_names_e2e::other_chain::CHAIN;
use rgb_names_e2e::shop_wallets::trade;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, UNITS, asset_text};
use rgb_names_e2e::{AssetWallet, OtherChain, Proxy, Reply, Servers, TestShop};
use serde_json::json;

/// The units of the wallet at the start.
const STOCK: u64 = 100;
/// The most calls of the wallet until the operator answers again.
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
    shop.mine(1);
    shop.give(&wallet, STOCK);

    shop.sell(&wallet, "buy", "first", &id);
    let end = shop.end_of("first").expect("a sold name");
    let units = (wallet.units(&asset).0, shop.operator_units());
    let fact = format!("{UNITS} units of {asset} paid for the name until {end}, and the wallet has {}", units.0);
    equal("REQ-106", "bfa-asset-pays-a-name", units, (STOCK - UNITS, UNITS), fact);

    proxy.change(|_, _, _| Reply::Silence);
    let said = trade(&wallet, "buy", "second", &id);
    let (asked, start) = (proxy.calls().len(), shop.stack.height());
    let is_paid = said.contains("accepted") || !shop.payments(start, "second").is_empty();
    let last = said.lines().last().unwrap_or_default();
    let fact = format!("{asked} question to the silent server, and the wallet says: {last}");
    holds("REQ-106", "silent-chain-server-nothing-accepted", asked > 0 && !is_paid, fact);
    proxy.honest();
    // the operator still waits for the answer to its old question, and the wallet waits as long as the operator lets it
    let is_yes = |line: &&str| line.starts_with("second: the operator accepted the payment ");
    let mut tries = (0..TRIES).map(|_| wallet.advance());
    let yes = tries.find_map(|output| output.lines().find(is_yes).map(str::to_owned)).expect("a yes");
    shop.mine(CONFIRMATIONS + DEPTH);
    wallet.advance();
    let (paid, sold) = (shop.payments(start, "second").len(), shop.sales_of("second").len());
    let fact = format!("{paid} payment and {sold} line, and the wallet says: {yes}");
    let found = (paid, sold, wallet.units(&asset).0);
    equal("REQ-106", "goes-on-when-the-server-is-back", found, (1, 1, STOCK - 2 * UNITS), fact);
}
