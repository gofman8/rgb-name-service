//! Transfers whose transaction comes late, never or not in this chain, transfers at a high fee rate, and stops during a
//! transfer. The other wallet, the mempools and the miners cost the wallet no name and no asset, and never stop it.
use std::process::Command;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Transaction, Txid};
use rgb_lib::Assignment::Fungible;
use rgb_names::numbers::Numbers;
use rgb_names_e2e::home::program;
use rgb_names_e2e::hostile::{lose_broadcasts, refuse_broadcasts, stop_when};
use rgb_names_e2e::stack::now;
use rgb_names_e2e::{AssetWallet, Gate, Home, IssuedRoot, Mode, Proxy, Servers, Stack};
use rgb_names_wallet::{SentAsset, WalletError};
use serde_json::json;

const FUNDS: u64 = 60_000;
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
/// The units of the other asset that a wallet gets.
const TAKEN: u64 = 100;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    servers: Servers,
}

/// A wallet with its own way to the Electrum server and to the RGB proxy.
struct Party {
    home: Home,
    electrum: Proxy,
    proxy: Gate,
}

fn main() {
    let stack = Stack::from_env();
    let root = IssuedRoot::new(Numbers { start_height: 100, term_unit: 1_000, max_ahead: 2_500, ..Numbers::regtest() });
    let servers = Servers::of(&stack);
    let s = Scenario { stack, root, servers };
    held_back(&s);
    late(&s);
    lost(&s);
    sold_twice(&s);
    high_fees(&s);
    paid_twice(&s);
    hidden_output(&s);
    stopped(&s);
    stopped_sale(&s);
    failed_second_sale(&s);
}

impl Scenario {
    fn party(&self) -> Party {
        let electrum = Proxy::electrum(self.stack.port(), self.stack.electrs());
        let proxy = Gate::new(&self.stack, &self.servers.rgb_proxy);
        let servers = Servers { electrum: electrum.address(), rgb_proxy: proxy.address(), ..Servers::of(&self.stack) };
        Party { home: Home::new(&self.root, &servers), electrum, proxy }
    }

    /// A party with bitcoin that holds these names.
    fn holder(&self, labels: &[&str]) -> Party {
        let party = self.party();
        party.home.fund(&self.stack, 3, FUNDS);
        for label in labels {
            party.home.commit(&self.stack, label);
            self.stack.mine(1);
            party.home.claim(&self.stack);
            party.home.import(&self.stack);
        }
        self.blocks(1);
        party
    }

    /// A second wallet that can sell the name.
    fn copy(&self, seller: &Home, label: &str) -> Home {
        let backup = seller.backup("copy");
        let (copy, printed) = seller.restore(&self.root, &self.servers, &[label], Some(&backup));
        printed.expect("a copy of the wallet");
        copy.call("accept-loss", &[]).expect("the copy can send");
        copy.open().create_outputs(1, Some(2)).expect("a free output");
        self.blocks(1);
        copy
    }

    /// A party with free outputs and with an asset in outputs of these units, the issuer of the asset and its ID.
    fn payer(&self, outputs: u8, units: &[u64]) -> (Party, AssetWallet, String) {
        let payer = self.holder(&[]);
        payer.home.open().create_outputs(outputs, Some(2)).expect("free outputs");
        self.blocks(1);
        let mut issuer = AssetWallet::new(&self.stack, &self.servers);
        let asset = issuer.issue(units);
        for units in units {
            payer.home.receive(&self.stack, &mut issuer, &asset, Fungible(*units));
        }
        (payer, issuer, asset)
    }

    fn blocks(&self, count: u64) {
        self.stack.mine(count);
        self.stack.wait_electrs();
    }

    fn waits(&self, txid: &Txid) -> bool {
        self.stack.mempool().contains(txid)
    }

    /// The token of the name is at the buyer, and the seller says so.
    fn is_sold(&self, label: &str, seller: &Home, buyer: &Home) {
        self.blocks(2);
        for home in [seller, buyer] {
            home.call("advance", &[]).expect("the wallet sees the block");
        }
        let status = seller.call("status", &[]).expect("the state of the seller");
        assert!(status.contains(&format!("{label}: the name is sold")), "{status}");
        assert_eq!((has(seller, label), has(buyer, label)), (false, true));
        buyer.call("name accept", &[label]).expect("the buyer holds the name");
    }
}

/// True if the wallet lists the name as its own.
fn has(home: &Home, label: &str) -> bool {
    let names = home.call("names", &[]).expect("the names");
    names.lines().any(|line| line.starts_with(&format!("{label}: until height ")))
}

/// The wallet shows these units of the asset, and can send all of them.
fn has_units(home: &Home, asset: &str, units: u64) {
    let printed = home.call("assets", &[]).expect("the assets");
    let shown = format!("settled {units}, spendable {units}");
    assert!(printed.lines().any(|line| line.starts_with(asset) && line.ends_with(&shown)), "{units}: {printed}");
}

fn advance(home: &Home) -> String {
    home.call("advance", &[]).expect("a state on the disk")
}

/// The buyer accepts a sale, keeps the transaction for itself and sends it at the worst time.
fn held_back(s: &Scenario) {
    println!("a buyer that holds the transaction back");
    let seller = s.holder(&["held", "forgotten"]);
    let buyer = s.party();
    let ask = |label| buyer.home.ask_for(label, &["--hours", "2"]).expect("an invoice");
    let (first, second) = (ask("held"), ask("forgotten"));

    println!("the seller comes back after the end of the invoice");
    let sale = seller.home.offer("held", &first).expect("a transfer");
    let status = seller.home.call("status", &[]).expect("the state");
    assert!(status.contains(&format!("the outgoing transfer {sale} waits for the other wallet")), "{status}");
    assert!(has(&seller.home, "held"));
    buyer.electrum.withhold(refuse_broadcasts);
    advance(&buyer.home);
    assert!(!s.waits(&sale));
    seller.home.rgb_later(3 * HOUR);
    advance(&seller.home);
    assert!(s.waits(&sale), "the seller sends the accepted transaction");
    // the chain shows it as the holder until the transaction is in a block
    assert!(has(&seller.home, "held"));
    s.is_sold("held", &seller.home, &buyer.home);

    println!("the RGB proxy forgets the transfer before the seller comes back");
    let sale = seller.home.offer("forgotten", &second).expect("a transfer");
    advance(&buyer.home);
    seller.proxy.set(Mode::Forgets);
    seller.home.rgb_later(2 * DAY);
    let printed = advance(&seller.home);
    let warning = format!("the outgoing transfer {sale} ended, and this wallet knows of no acceptance");
    assert!(printed.contains(&warning), "{printed}");
    // the chain shows it as the holder, and the warning stays
    let status = seller.home.call("status", &[]).expect("the state");
    assert!(status.contains(&warning) && has(&seller.home, "forgotten"), "{status}");
    seller.proxy.set(Mode::Open);
    buyer.electrum.honest();
    advance(&buyer.home);
    assert!(s.waits(&sale), "the buyer sends the transaction");
    // the seller opens its wallet with the transaction in the mempool, and again with it in a block
    advance(&seller.home);
    s.is_sold("forgotten", &seller.home, &buyer.home);
    let address = buyer.home.open().address().expect("an address");
    let paid = seller.home.call("send", &[&address, "--amount", "10000", "--fee-rate", "2"]);
    paid.expect("the wallet of the seller works");
    s.blocks(1);
}

/// The transaction of a purchase confirms long after the time in which rgb-lib expects it.
fn late(s: &Scenario) {
    println!("a transaction that confirms days later");
    let seller = s.holder(&["slow", "missing"]);
    let buyer = s.party();
    let ask = |label| buyer.home.ask_for(label, &[]).expect("an invoice");
    let sale = seller.home.offer("slow", &ask("slow")).expect("a transfer");
    advance(&buyer.home);
    assert!(s.waits(&sale));
    // the end of the transfer, and the time of the RGB proxy and of rgb-lib after it
    buyer.home.rgb_later(3 * DAY);
    let printed = advance(&buyer.home);
    assert!(printed.contains(&format!("the incoming transfer {sale} has no confirmation yet")), "{printed}");
    advance(&seller.home);
    s.is_sold("slow", &seller.home, &buyer.home);

    println!("the mempools lose the transaction, and the seller sends it days later");
    let sale = seller.home.offer("missing", &ask("missing")).expect("a transfer");
    buyer.electrum.withhold(lose_broadcasts);
    advance(&buyer.home);
    assert!(!s.waits(&sale));
    buyer.home.rgb_later(3 * DAY);
    let printed = advance(&buyer.home);
    assert!(printed.contains(&format!("the seller sent the token with {sale}")), "{printed}");
    let again = buyer.home.ask_for("missing", &[]).expect("another invoice");
    advance(&seller.home);
    assert!(s.waits(&sale));
    s.blocks(1);
    // the output with the token is no free output before the wallet has taken the transfer up again
    let refusal = buyer.home.call("receive", &["--blind"]).expect_err("the wallet has no free output");
    assert!(refusal.contains(&WalletError::NoFreeOutput.to_string()), "{refusal}");
    let printed = advance(&buyer.home);
    assert!(printed.contains(&format!("the incoming transfer {sale} has no confirmation yet")), "{printed}");
    s.is_sold("missing", &seller.home, &buyer.home);
    let refusal = seller.home.offer("missing", &again).expect_err("the seller has sold the name");
    println!("  {refusal}");
}

/// The mempools lose what the wallet has sent: a sale, a payment and a new output.
fn lost(s: &Scenario) {
    println!("transactions that the mempools lose");
    let seller = s.holder(&["lost"]);
    let far = s.party();
    let servers = Servers { electrum: far.electrum.address(), ..Servers::of(&s.stack) };
    let mut other = AssetWallet::new(&s.stack, &servers);
    let asset = other.issue(&[TAKEN]);
    seller.home.receive(&s.stack, &mut other, &asset, Fungible(TAKEN));
    seller.home.open().create_outputs(2, Some(2)).expect("an output for each transfer");
    s.blocks(1);
    let sale = far.home.ask_for("lost", &[]).expect("an invoice");
    let sale = seller.home.offer("lost", &sale).expect("a transfer");
    let payment = seller.home.order(&mut other, &asset, 1).expect("a payment");
    // only the seller can send the transactions
    far.electrum.withhold(refuse_broadcasts);
    advance(&far.home);
    other.refresh();
    seller.electrum.withhold(lose_broadcasts);
    let printed = advance(&seller.home);
    assert!(printed.contains(&format!("{sale} has no confirmation yet")), "{printed}");
    assert_eq!(s.stack.mempool(), vec![]);
    let more = seller.home.open().create_outputs(1, Some(2)).expect("another output");
    println!("  the wallet creates another output: {more:?}");
    assert_eq!(s.stack.mempool(), vec![]);
    seller.electrum.honest();
    far.electrum.honest();
    advance(&seller.home);
    let mempool = s.stack.mempool();
    assert!(mempool.contains(&sale) && mempool.contains(&payment) && mempool.len() > 2, "{mempool:?}");
    s.is_sold("lost", &seller.home, &far.home);
    other.refresh();
    assert_eq!((seller.home.open().token_balance(&asset), other.balance(&asset)), (Ok(TAKEN - 1), 1));
}

/// The seller has two copies of its wallet, and a reorganization takes the first sale out of the chain.
fn sold_twice(s: &Scenario) {
    println!("a name that is sold twice");
    let seller = s.holder(&["twice"]).home;
    let (first, second) = (s.party().home, s.party().home);
    let copy = s.copy(&seller, "twice");
    let [to_first, to_second] = [&first, &second].map(|home| home.ask_for("twice", &[]).expect("an invoice"));
    let one = seller.offer("twice", &to_first).expect("a transfer");
    let two = copy.open().sell("twice", &to_second, Some(8), now()).expect("the second transfer").txid;
    advance(&first);
    assert!(s.waits(&one));
    s.blocks(1);
    let height = s.stack.height();
    let printed = advance(&first);
    assert!(printed.contains(&format!("the incoming transfer {one} is complete")), "{printed}");
    s.stack.remove_blocks(height);
    advance(&second);
    assert!(s.waits(&two) && !s.waits(&one));
    s.blocks(3);
    advance(&second);
    assert_eq!((has(&first, "twice"), has(&second, "twice")), (false, true));
    let printed = advance(&first);
    let end = format!("twice: ended: the seller spent the token in another transaction, so {one} can never confirm");
    assert!(printed.contains(&end), "{printed}");
    let status = first.call("status", &[]).expect("the state");
    assert!(status.contains("the seller spent the token in another transaction"), "{status}");

    println!("the first buyer buys the name from the second one");
    second.fund(&s.stack, 1, FUNDS);
    let invoice = first.ask_for("twice", &[]).expect("another invoice");
    let mut sale = second.offer("twice", &invoice);
    if sale.is_err() {
        advance(&second);
        s.blocks(1);
        sale = second.offer("twice", &invoice);
    }
    println!("  the sale of the second buyer: {sale:?}");
    advance(&first);
    advance(&second);
    s.is_sold("twice", &second, &first);
}

/// At these fee rates the output with the token and the free output of the wallet do not hold the fee.
fn high_fees(s: &Scenario) {
    println!("high fee rates");
    let seller = s.holder(&["costly"]).home;
    seller.fund(&s.stack, 2, 200_000);
    let buyer = s.party().home;
    let mut other = AssetWallet::new(&s.stack, &s.servers);
    let asset = other.issue(&[TAKEN]);
    seller.receive(&s.stack, &mut other, &asset, Fungible(TAKEN));
    let invoice = buyer.ask_for("costly", &[]).expect("an invoice");
    let sale = at_rate(s, &seller, || seller.open().sell("costly", &invoice, Some(50), now()));
    advance(&buyer);
    advance(&seller);
    s.is_sold("costly", &seller, &buyer);
    let to = other.invoice();
    let payment = at_rate(s, &seller, || {
        let request = rgb_names_wallet::SendRequest {
            invoice: &to,
            asset_id: Some(&asset),
            amount: Some(1),
            fee_rate: Some(200),
        };
        seller.open().send_asset(&request, now())
    });
    seller.finish(&s.stack, &mut other, &payment.txid);
    assert_eq!(other.balance(&asset), 1);
    for SentAsset { txid, fee } in [sale, payment] {
        // the node gives the fee of a transaction in a block in bitcoin
        let paid = s.stack.rpc("getrawtransaction", json!([txid, 2]))["fee"].as_f64().expect("a fee");
        assert_eq!(fee.map(|fee| fee as f64), Some((paid * 1e8).round()));
    }
}

/// The first call orders a larger output, and the same call in the next block sends the transfer.
fn at_rate(s: &Scenario, home: &Home, mut call: impl FnMut() -> Result<SentAsset, WalletError>) -> SentAsset {
    let refusal = call().expect_err("the outputs are too small");
    println!("  {refusal}");
    assert!(matches!(refusal, WalletError::SmallOutputs(_)), "{refusal:?}");
    advance(home);
    s.blocks(1);
    call().expect("the new output holds the fee")
}

/// A payment fails while its receiver keeps the signed transaction, and the wallet pays with the same units again. One
/// of the two transactions confirms, and the wallet keeps the units that only the other one spends.
fn paid_twice(s: &Scenario) {
    // the units of the second payment, and whether the nodes get its transaction first
    for (units, first) in [(TAKEN, false), (60, false), (60, true)] {
        println!("a second payment of {units} units, whose transaction is the first in the mempools: {first}");
        let (payer, mut other, asset) = s.payer(6, &[TAKEN / 2; 2]);
        let far = s.party();
        let mut keeper =
            AssetWallet::new(&s.stack, &Servers { electrum: far.electrum.address(), ..Servers::of(&s.stack) });
        let one = payer.home.order(&mut keeper, &asset, 10).expect("a payment");
        far.electrum.withhold(refuse_broadcasts);
        keeper.refresh();
        let kept = far.electrum.calls().into_iter().find(|(method, _)| method == "blockchain.transaction.broadcast");
        let kept = kept.expect("a transaction").1[0].as_str().map(deserialize_hex::<Transaction>);
        let kept = kept.expect("a text").expect("a transaction");
        assert_eq!(kept.compute_txid(), one);
        payer.proxy.set(Mode::Forgets);
        payer.home.rgb_later(2 * DAY);
        advance(&payer.home);
        payer.proxy.set(Mode::Open);
        has_units(&payer.home, &asset, TAKEN);

        let two = payer.home.order(&mut other, &asset, units).expect("a second payment");
        if first {
            other.refresh();
            advance(&payer.home);
            assert!(s.waits(&two));
            s.stack.block(&[&kept]);
            s.stack.wait_electrs();
        } else {
            far.electrum.honest();
            keeper.refresh();
            assert!(s.waits(&one));
            advance(&payer.home);
            payer.home.call("assets", &[]).expect("the wallet counts its units");
            other.refresh();
        }
        for _ in 0..3 {
            advance(&payer.home);
            s.blocks(1);
        }
        keeper.refresh();
        assert_eq!((s.waits(&two), s.stack.confirmations(&one) > 0, keeper.balance(&asset)), (false, true, 10));
        has_units(&payer.home, &asset, TAKEN - 10);
        let last = payer.home.order(&mut keeper, &asset, TAKEN - 10).expect("another payment");
        payer.home.finish(&s.stack, &mut keeper, &last);
        assert_eq!(keeper.balance(&asset), TAKEN);
    }
}

/// The transaction of an accepted sale to a hidden output comes late or can never confirm. Until then the wallet spends
/// the output for nothing else.
fn hidden_output(s: &Scenario) {
    println!("late sales to hidden outputs");
    let sellers = ["veiled", "vacant"].map(|label| (label, s.holder(&[label]).home));
    let (buyer, mut issuer, asset) = s.payer(2, &[TAKEN]);
    let copy = s.copy(&sellers[1].1, "vacant");
    for (label, seller) in &sellers {
        let invoice = buyer.home.ask_for(label, &["--blind"]).expect("an invoice");
        seller.offer(label, &invoice).expect("a transfer");
    }
    buyer.electrum.withhold(lose_broadcasts);
    advance(&buyer.home);
    buyer.home.rgb_later(3 * DAY);
    let printed = advance(&buyer.home);
    assert_eq!(printed.matches("The wallet takes the token if it still confirms").count(), 2, "{printed}");
    buyer.electrum.honest();
    let full = WalletError::NoFreeOutput.to_string();
    let refusal = buyer.home.order(&mut issuer, &asset, 1).expect_err("the wallet waits for two sales");
    assert!(refusal.contains(&full), "{refusal}");
    advance(&buyer.home);
    s.blocks(1);
    let payment = buyer.home.order(&mut issuer, &asset, 1).expect("a payment with a new output");
    buyer.home.finish(&s.stack, &mut issuer, &payment);

    println!("one sale confirms");
    let [(label, seller), _] = &sellers;
    advance(seller);
    advance(&buyer.home);
    s.is_sold(label, seller, &buyer.home);

    println!("the other name goes to another buyer");
    // the refusal orders one more output
    while buyer.home.call("receive", &["--blind"]).is_ok() {}
    let rival = s.party().home;
    let invoice = rival.ask_for("vacant", &[]).expect("an invoice");
    copy.offer("vacant", &invoice).expect("a transfer");
    advance(&rival);
    s.blocks(2);
    advance(&buyer.home);
    s.blocks(1);
    for _ in 0..2 {
        buyer.home.call("receive", &["--blind"]).expect("the output is free again, and a new one too");
    }
}

/// The program stops while the RGB proxy of the receiver keeps it waiting.
fn stopped(s: &Scenario) {
    let (payer, _, asset) = s.payer(3, &[TAKEN]);
    let far = s.party();
    let mut other = AssetWallet::new(&s.stack, &Servers { rgb_proxy: far.proxy.address(), ..Servers::of(&s.stack) });
    far.proxy.set(Mode::Mute);

    println!("a stop during a payment, whose receiver sends the transaction");
    stop_when(&mut payment(&payer.home, &other.invoice(), &asset), || {
        other.refresh();
        !s.stack.mempool().is_empty()
    });
    let status = payer.home.call("status", &[]).expect("the state");
    let sent = s.stack.mempool()[0];
    assert!(status.contains(&format!("wallet: the program stopped during the transfer {sent}, ")), "{status}");
    for _ in 0..2 {
        s.blocks(1);
        advance(&payer.home);
    }
    other.refresh();
    has_units(&payer.home, &asset, TAKEN - 1);
    assert_eq!(other.balance(&asset), 1);

    println!("a stop during a payment, and the RGB proxy of the wallet does not come back");
    let started = "select idx from batch_transfer where status = 5".to_owned();
    stop_when(&mut payment(&payer.home, &other.invoice(), &asset), || {
        !payer.home.rgb_database(std::slice::from_ref(&started)).is_empty()
    });
    payer.proxy.set(Mode::Closed);
    let printed = advance(&payer.home);
    assert!(printed.contains("tries again later"), "{printed}");
    payer.home.rgb_later(2 * DAY);
    advance(&payer.home);
    has_units(&payer.home, &asset, TAKEN - 1);
}

/// The same for a name. The wallet of the seller still works.
fn stopped_sale(s: &Scenario) {
    println!("a stop during a sale, whose buyer sends the transaction");
    let (seller, buyer) = (s.holder(&["halted", "kept"]).home, s.party());
    buyer.proxy.set(Mode::Mute);
    let invoice = buyer.home.ask_for("halted", &[]).expect("an invoice");
    let mut sale = program();
    sale.args(["wallet", "name", "sell", "halted", &invoice, "--fee-rate", "2", "--wallet"]).arg(seller.folder());
    stop_when(&mut sale, || {
        advance(&buyer.home);
        !s.stack.mempool().is_empty()
    });
    let status = seller.call("status", &[]).expect("the state");
    let sent = s.stack.mempool()[0];
    assert!(status.contains(&format!("halted: the outgoing transfer {sent} ")), "{status}");
    advance(&seller);
    s.is_sold("halted", &seller, &buyer.home);
    seller.call("renew", &["kept", "--units", "1", "--fee-rate", "2"]).expect("the wallet still works");
}

/// The program that pays one unit.
fn payment(home: &Home, invoice: &str, asset: &str) -> Command {
    let mut program = program();
    program.args(["wallet", "send-asset", "--wallet"]).arg(home.folder()).arg(invoice);
    program.args(["--asset", asset, "--amount", "1", "--fee-rate", "2"]);
    program
}

/// The first sale ends without a known acceptance and confirms after the end of a second one.
fn failed_second_sale(s: &Scenario) {
    println!("a sale that confirms after the end of a second one");
    let (seller, first, second) = (s.holder(&["shifted"]), s.party(), s.party().home);
    let invoice = first.home.ask_for("shifted", &[]).expect("an invoice");
    let sale = seller.home.offer("shifted", &invoice).expect("a transfer");
    first.electrum.withhold(refuse_broadcasts);
    advance(&first.home);
    seller.proxy.set(Mode::Forgets);
    seller.home.rgb_later(2 * DAY);
    advance(&seller.home);
    seller.proxy.set(Mode::Open);
    let invoice = second.ask_for("shifted", &[]).expect("an invoice");
    seller.home.offer("shifted", &invoice).expect("a second transfer");
    seller.home.rgb_later(2 * DAY);
    advance(&seller.home);
    first.electrum.honest();
    advance(&first.home);
    assert!(s.waits(&sale));
    advance(&seller.home);
    s.is_sold("shifted", &seller.home, &first.home);
}
