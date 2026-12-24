//! Names that wallets sell and buy: the invoice of the buyer, two sales in a row, a sale during a renewal, and the
//! refusals of both sides.
use std::fs;
use std::sync::Arc;

use rgb_lib::Assignment::{Fungible, NonFungible};
use rgb_lib::wallet::Invoice;
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names::token::details;
use rgb_names_check::{equal, refused};
use rgb_names_e2e::stack::now;
use rgb_names_e2e::{AssetWallet, Home, IssuedRoot, ReleasedBuyer, Servers, Stack, WriteStop};
use rgb_names_wallet::{
    Deed, End, MAX_INVOICE_LIFE, MIN_INVOICE_LIFE, News, PublishRequest, PurchaseRequest, ReceiveRequest,
    RenewalRequest, SendRequest, Wallet, WalletError,
};

const FUNDS: u64 = 40_000;
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
const REQUEST: PurchaseRequest = PurchaseRequest { hidden: false, valid: DAY, fee_rate: None };
/// What an invoice for another asset asks for.
const UNITS: u64 = 5;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    servers: Servers,
    other: AssetWallet,
    numbers: Numbers,
}

fn main() {
    let stack = Stack::from_env();
    let numbers = Numbers { start_height: 100, term_unit: 200, max_ahead: 450, ..Numbers::regtest() };
    let (root, servers) = (IssuedRoot::new(numbers.clone()), Servers::of(&stack));
    let other = AssetWallet::new(&stack, &servers);
    let mut s = Scenario { stack, root, servers, other, numbers };
    released_buyer(&mut s);
    let (mut seller, mut buyer) = other_contract(&mut s);
    sales_in_a_row(&s, &seller, &buyer);
    during_a_renewal(&s, &seller, &buyer);
    refusals_of_names(&mut s, &mut seller, &mut buyer);
    refusals_of_assets(&mut s, &seller);
    too_late(&s, &seller, &buyer);
}

impl Scenario {
    fn home(&self) -> Home {
        let home = Home::new(&self.root, &self.servers);
        home.fund(&self.stack, 3, FUNDS);
        home
    }

    /// Registers a name until its token is in the wallet, and one block more. Gives the ID of the token.
    fn register(&self, home: &Home, label: &str) -> String {
        let (token, _) = home.register(&self.stack, label);
        self.stack.mine(1);
        self.stack.wait_electrs();
        token
    }

    /// The line of the program for a name that the wallet holds.
    fn line(&self, home: &Home, label: &str) -> Option<String> {
        let names = home.call("names", &[]).expect("the names");
        names.lines().find(|line| line.starts_with(&format!("{label}: until height "))).map(str::to_owned)
    }

    fn expiry(&self, label: &str) -> u64 {
        let standing = self.root.test.read(&self.stack.core(), label).expect("a known state").standing;
        standing.settled.state.holder.expect("a holder").expiry
    }
}

/// The program sells to a wallet with the released rgb-lib.
fn released_buyer(s: &mut Scenario) {
    println!("a buyer with the released rgb-lib");
    let seller = s.home();
    let token = s.register(&seller, "first");
    let (asset_id, contract) = s.root.token(&s.stack, "first");
    assert_eq!(asset_id, token);
    let file = seller.files().join("token.rgb");
    fs::write(&file, contract).expect("a file");
    let mut buyer = ReleasedBuyer::new(&s.servers);
    let invoice = buyer.buy(&file, &asset_id);
    let txid = seller.offer("first", &invoice).expect("a transfer");
    buyer.refresh();
    seller.call("advance", &[]).expect("the wallet sends the transaction");
    let before = buyer.balance(&token);
    s.stack.mine(1);
    s.stack.wait_electrs();
    seller.call("advance", &[]).expect("the wallet sees the block");
    buyer.refresh();
    let fact = format!("a buyer with rgb-lib from crates.io holds 1 unit of {token} after {txid}");
    equal("REQ-40", "balance-1-at-buyer", (before, buyer.balance(&token)), (0, 1), fact);
    assert_eq!(s.line(&seller, "first"), None);
    let status = seller.call("status", &[]).expect("the state");
    assert!(status.contains(&format!("first: the name is sold: its token left the wallet with {txid}")));
}

/// Another asset with the details of the token goes to the invoice of the buyer. Gives the seller and the buyer after
/// the true sale.
fn other_contract(s: &mut Scenario) -> (Home, Home) {
    println!("a token of another contract");
    let (seller, mut buyer) = (s.home(), s.home());
    let token = s.register(&seller, "second");
    // an invoice that is not on the disk was never shown, and the next call makes another one
    stopped(&mut buyer, |wallet| wallet.buy("second", &REQUEST, now()));
    let invoice = buyer.ask_for("second", &[]).expect("an invoice");
    let named = Invoice::new(invoice.clone()).expect("an invoice").invoice_data().asset_id;
    let fact = format!("the invoice is for {token}, which the seller holds");
    equal("REQ-64", "buyer-names-contract", named, Some(token.clone()), fact);
    assert_eq!(buyer.ask_for("second", &[]), Ok(invoice.clone()));

    let copy = s.other.issue_single(&details(&s.root.root.contract_id(), "second"));
    s.other.send(&copy, NonFungible, &invoice);
    let printed = buyer.call("advance", &[]).expect("the wallet answers");
    let end = printed.lines().find_map(|line| line.strip_prefix("second: ended: "));
    let expected = End::Refused { found: Some(copy.clone()), expected: token.clone() }.to_string();
    assert_eq!(end, Some(expected.as_str()));
    assert_eq!((s.line(&buyer, "second"), s.stack.mempool()), (None, vec![]));

    // the same buyer takes the true token
    let again = buyer.ask_for("second", &[]).expect("an invoice");
    assert_ne!(again, invoice);
    seller.sell_to(&s.stack, &buyer, "second", &again);
    let line = s.line(&buyer, "second").expect("the name at the buyer");
    assert!(line.ends_with(&token), "{line}");
    for (home, warned) in [(&buyer, true), (&seller, false)] {
        let status = home.call("status", &[]).expect("the state");
        assert_eq!(status.contains("second: the seed alone does not bring this name back"), warned, "{status}");
    }
    buyer.call("name accept", &["second"]).expect("the wallet holds the name");
    refused("REQ-64", "other-contract-refused", end.map_or(Ok(()), Err), &expected);
    (seller, buyer)
}

/// The name goes from the first holder to a buyer, to a hidden output of another one, and back to the first holder.
fn sales_in_a_row(s: &Scenario, first: &Home, second: &Home) {
    println!("a name that is sold again and again");
    let third = s.home();
    let token = s.root.token(&s.stack, "second").0;
    let shown = |home: &Home| {
        let checked = s.root.check_proof(&s.stack, home.proof("second"));
        assert_eq!(home.open().token_output(&token), Ok(Some(checked.output)));
        assert!(checked.proof.texts.is_empty());
        checked.output
    };
    let mut outputs = vec![s.root.claim(&s.stack, "second"), shown(second)];
    // the wallet of the buyer has no free coloured output for a hidden one, and creates it
    let refusal = third.ask_for("second", &["--blind", "--fee-rate", "2"]).expect_err("no free output");
    assert!(refusal.contains(&WalletError::NoFreeOutput.to_string()), "{refusal}");
    third.advance(&s.stack);
    s.stack.mine(1);
    s.stack.wait_electrs();
    let invoice = third.ask_for("second", &["--blind"]).expect("an invoice");
    second.sell_to(&s.stack, &third, "second", &invoice);
    outputs.push(shown(&third));
    let invoice = first.ask_for("second", &[]).expect("an invoice of the first holder");
    // the seller pays the older one of two invoices
    let newer = first.open().buy("second", &REQUEST, now() + 2 * DAY).expect("another invoice");
    assert_ne!(newer.invoice.text, invoice);
    third.sell_to(&s.stack, first, "second", &invoice);
    outputs.push(shown(first));
    assert!(s.line(first, "second").is_some());
    for home in [second, &third] {
        assert_eq!(s.line(home, "second"), None);
        let refusal = home.call("name proof", &["second", "--out", "proof.json"]).expect_err("no proof");
        assert!(refusal.contains(&WalletError::OtherHolder(outputs[0]).to_string()), "{refusal}");
    }
    outputs.sort();
    outputs.dedup();
    assert_eq!(outputs.len(), 4);
}

/// The payment of the seller for the name counts for the buyer.
fn during_a_renewal(s: &Scenario, seller: &Home, buyer: &Home) {
    println!("a sale while a renewal is open");
    s.register(seller, "third");
    let before = s.expiry("third");
    let invoice = buyer.ask_for("third", &[]).expect("an invoice");
    seller.call("renew", &["third", "--units", "1", "--fee-rate", "2"]).expect("a renewal");
    let renewal = s.stack.mempool();
    assert_eq!(renewal.len(), 1);
    let txid = seller.sell_to(&s.stack, buyer, "third", &invoice);
    assert_ne!(renewal[0], txid);
    assert!(s.stack.confirmations(&renewal[0]) > 0);
    assert_eq!(s.expiry("third"), before + s.numbers.term_unit);
    let line = s.line(buyer, "third").expect("the name at the buyer");
    assert!(line.starts_with(&format!("third: until height {}", before + s.numbers.term_unit)), "{line}");
    // nothing is left to do for the seller
    let printed = seller.call("advance", &[]).expect("no open work");
    assert!(!printed.contains("third"), "{printed}");
}

/// The name ends while its token is on the way. All names of the scenario end with it.
fn too_late(s: &Scenario, seller: &Home, buyer: &Home) {
    println!("a name that ends before its token arrives");
    s.register(seller, "fifth");
    let invoice = buyer.ask_for("fifth", &[]).expect("an invoice");
    let txid = seller.offer("fifth", &invoice).expect("a transfer");
    buyer.call("advance", &[]).expect("the buyer accepts the transfer");
    let last = s.expiry("fifth") + s.numbers.grace;
    s.stack.mine_until(last);
    s.stack.wait_electrs();
    seller.call("advance", &[]).expect("the seller sends the transaction");
    s.stack.mine(2);
    let news = buyer.advance(&s.stack);
    assert!(s.stack.confirmations(&txid) > 0 && news.contains(&News::Ended(End::BoughtLate(NameState::Free))));
    assert_eq!(s.line(buyer, "fifth"), None);
}

/// Expects this error of a call that sends nothing.
fn refuse<T: std::fmt::Debug>(
    s: &Scenario,
    home: &Home,
    error: WalletError,
    call: impl FnOnce(&mut Wallet) -> Result<T, WalletError>,
) {
    let mempool = s.stack.mempool();
    let found = call(&mut home.open()).expect_err("a refused call");
    println!("  refused: {found}");
    assert_eq!((found, s.stack.mempool()), (error, mempool));
}

fn refusals_of_names(s: &mut Scenario, seller: &mut Home, buyer: &mut Home) {
    println!("refusals of sales and purchases");
    let held = s.register(seller, "fourth");
    let asset = s.other.issue(&[100]);
    let [any, wrong] = [s.other.invoice(), s.other.invoice_for(&asset, UNITS, DAY)];
    let claim = s.root.claim(&s.stack, "fourth");
    refuse(s, seller, WalletError::NoAsset, |w| w.sell("fourth", &any, Some(2), now()));
    refuse(s, seller, WalletError::OtherAsset(asset.clone()), |w| w.sell("fourth", &wrong, Some(2), now()));
    refuse(s, seller, WalletError::NotHeld(NameState::Free), |w| w.sell("nobody", &any, Some(2), now()));
    refuse(s, buyer, WalletError::OtherHolder(claim), |w| w.sell("fourth", &any, Some(2), now()));
    refuse(s, seller, WalletError::Known, |w| w.buy("fourth", &REQUEST, now()));
    refuse(s, buyer, WalletError::NotHeld(NameState::Free), |w| w.buy("nobody", &REQUEST, now()));
    let short = PurchaseRequest { valid: 15 * 60, ..REQUEST };
    refuse(s, buyer, WalletError::InvoiceTime, |w| w.buy("fourth", &short, now()));

    // a wallet from the seed that does not know its own name must find it and not buy it
    let (restored, _) = seller.restore(&s.root, &s.servers, &[], None);
    refuse(s, &restored, WalletError::OwnClaim, |w| w.buy("fourth", &REQUEST, now()));

    println!("an invoice without a payment, and a second sale before the first one ends");
    let purchase = buyer.open().buy("fourth", &REQUEST, now()).expect("an invoice");
    AssetWallet::of(buyer, &s.servers).end_receive(purchase.receive);
    let reports = buyer.open().advance(now() + 2 * DAY).expect("a state on the disk");
    let ended = format!("fourth: ended: {}", End::NoToken);
    assert!(reports.iter().any(|report| report.to_string() == ended), "{reports:?}");
    let invoice = buyer.ask_for("fourth", &[]).expect("an invoice");
    assert_ne!(invoice, purchase.invoice.text);
    let txid = seller.offer("fourth", &invoice).expect("a transfer");
    refuse(s, seller, WalletError::SaleRuns, |w| w.sell("fourth", &invoice, Some(2), now()));
    buyer.call("advance", &[]).expect("the buyer accepts the transfer");
    refuse(s, buyer, WalletError::PurchaseRuns, |w| w.buy("fourth", &REQUEST, now() + 2 * DAY));
    seller.call("advance", &[]).expect("the seller sends the transaction");
    s.stack.mine(1);
    s.stack.wait_electrs();
    buyer.call("advance", &[]).expect("the wallet sees the block");
    assert_eq!((s.stack.confirmations(&txid), s.line(buyer, "fourth")), (1, None));
    let at = s.stack.height() + 1;
    refuse(s, buyer, WalletError::Shallow { at }, |w| w.proof("fourth", now()));
    refuse(s, buyer, WalletError::PurchaseRuns, |w| w.sell("fourth", &names_asset(&held, &invoice), Some(2), now()));
    buyer.call("name accept", &["fourth"]).expect_err("the confirmation depth is missing");
    s.stack.mine(1);
    s.stack.wait_electrs();
    // the wallets stop before they write the end of the sale
    stopped(buyer, |wallet| wallet.advance(now()));
    buyer.call("name accept", &["fourth"]).expect("the wallet holds the name");
    stopped(seller, |wallet| wallet.advance(now()));
    let sold = News::Did(Deed::Sold { txid: txid.to_string() });
    assert!(seller.advance(&s.stack).contains(&sold));
}

/// The call ends before the first write of the state.
fn stopped<T: std::fmt::Debug>(home: &mut Home, call: impl FnOnce(&mut Wallet) -> Result<T, WalletError>) {
    home.stop_at(Some(WriteStop::before(1)));
    let result = call(&mut home.open());
    assert!(matches!(result, Err(WalletError::Save { .. })), "{result:?}");
    home.stop_at(None);
}

/// The invoice, after a check that it is for this asset.
fn names_asset(asset_id: &str, invoice: &str) -> String {
    let data = Invoice::new(invoice.into()).expect("an invoice").invoice_data();
    assert_eq!(data.asset_id.as_deref(), Some(asset_id));
    invoice.into()
}

/// The checks of the input for other assets, which a sale of a name shares.
fn refusals_of_assets(s: &mut Scenario, home: &Home) {
    println!("refusals of sends and receives");
    let (asset, single) = (s.other.issue(&[100, 100]), s.other.issue_single("a picture"));
    home.receive(&s.stack, &mut s.other, &asset, Fungible(100));
    home.receive(&s.stack, &mut s.other, &single, NonFungible);
    let ask = |invoice| SendRequest { invoice, asset_id: Some(&asset), amount: Some(UNITS), fee_rate: Some(2) };
    let [any, right] = [s.other.invoice(), s.other.invoice_for(&asset, UNITS, DAY)];
    let [short, closed] = [s.other.invoice_for(&asset, UNITS, 15 * 60), s.other.invoice_without_proxy()];
    refuse(s, home, WalletError::OtherAsset(asset.clone()), |w| {
        w.send_asset(&SendRequest { asset_id: Some(&single), ..ask(&right) }, now())
    });
    refuse(s, home, WalletError::OtherAmount(UNITS), |w| {
        w.send_asset(&SendRequest { amount: Some(UNITS + 1), ..ask(&right) }, now())
    });
    refuse(s, home, WalletError::Single, |w| {
        w.send_asset(&SendRequest { asset_id: Some(&single), ..ask(&any) }, now())
    });
    refuse(s, home, WalletError::NoAsset, |w| w.send_asset(&SendRequest { asset_id: None, ..ask(&any) }, now()));
    refuse(s, home, WalletError::NoAmount, |w| w.send_asset(&SendRequest { amount: None, ..ask(&any) }, now()));
    refuse(s, home, WalletError::InvoiceTime, |w| w.send_asset(&ask(&short), now()));
    refuse(s, home, WalletError::NoEndpoint, |w| w.send_asset(&ask(&closed), now()));

    println!("a restored wallet whose source cannot give the state of a name");
    let (restored, _) = home.restore(&s.root, &s.servers, &["nobody"], None);
    restored.call("accept-loss", &[]).expect("the user accepts the loss");
    let mut late = restored;
    let source = Arc::new(s.stack.electrum(false));
    let why = s.root.test.read(&*source, "nobody").expect_err("an unknown state");
    late.use_source(Some(source));
    refuse(s, &late, WalletError::NameUnknown { label: "nobody".into(), why }, |w| w.send_asset(&ask(&right), now()));

    println!("a wallet without an RGB proxy and without a publisher");
    let bare = Home::new(&s.root, &Servers { rgb_proxy: String::new(), ..Servers::of(&s.stack) });
    let receive = ReceiveRequest { valid: DAY, ..ReceiveRequest::default() };
    let publish = PublishRequest { name: "fourth", asset_id: None, valid: DAY, accept_jump: false };
    refuse(s, &bare, WalletError::NoProxy, |w| w.receive_asset(&receive, now()));
    refuse(s, &bare, WalletError::NoProxy, |w| w.send_asset(&ask(&right), now()));
    refuse(s, &bare, WalletError::NoProxy, |w| w.buy("fourth", &REQUEST, now()));
    refuse(s, &bare, WalletError::NoProxy, |w| w.publish(&publish, now()));
    refuse(s, home, WalletError::NoPublisher, |w| w.publish(&publish, now()));
    for valid in [HOUR - 1, 30 * DAY] {
        let life = WalletError::InvoiceLife { least: MIN_INVOICE_LIFE, most: MAX_INVOICE_LIFE };
        refuse(s, home, life, |w| w.publish(&PublishRequest { valid, ..publish }, now()));
    }
    let sold = RenewalRequest { units: 1, holder: None, accept_late: false, fee_rate: Some(2) };
    let claim = s.root.claim(&s.stack, "fourth");
    refuse(s, home, WalletError::NameHolder(claim), |w| w.renew("fourth", &sold, now()));

    // the same input without the fault
    let txid = home.open().send_asset(&ask(&right), now()).expect("a transfer").txid;
    home.finish(&s.stack, &mut s.other, &txid);
    assert_eq!(s.other.balance(&asset), 100 + UNITS);
}
