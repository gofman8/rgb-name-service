//! Transfers whose transaction comes late, never or not in this chain, and transfers at a high fee rate. The other
//! wallet, the mempools and the miners cost the wallet no name and no asset, and never stop it.
use bitcoin::Txid;
use rgb_lib::Assignment::Fungible;
use rgb_names::numbers::Numbers;
use rgb_names_e2e::hostile::{lose_broadcasts, refuse_broadcasts};
use rgb_names_e2e::stack::now;
use rgb_names_e2e::{AssetWallet, Gate, Home, IssuedRoot, Mode, Proxy, Servers, Stack};
use rgb_names_wallet::WalletError;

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
    let backup = seller.backup("copy");
    let (copy, printed) = seller.restore(&s.root, &s.servers, &["twice"], Some(&backup));
    printed.expect("a copy of the wallet");
    copy.call("accept-loss", &[]).expect("the copy can send");
    copy.open().create_outputs(1, Some(2)).expect("a free output");
    s.blocks(1);
    let [to_first, to_second] = [&first, &second].map(|home| home.ask_for("twice", &[]).expect("an invoice"));
    let one = seller.offer("twice", &to_first).expect("a transfer");
    let two = copy.open().sell("twice", &to_second, Some(8), now()).expect("the second transfer");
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
    seller.finish(&s.stack, &mut other, &payment);
    assert_eq!((s.stack.confirmations(&sale) > 0, other.balance(&asset)), (true, 1));
}

/// The first call orders a larger output, and the same call in the next block sends the transfer.
fn at_rate(s: &Scenario, home: &Home, mut call: impl FnMut() -> Result<Txid, WalletError>) -> Txid {
    let refusal = call().expect_err("the outputs are too small");
    println!("  {refusal}");
    assert!(matches!(refusal, WalletError::SmallOutputs(_)), "{refusal:?}");
    advance(home);
    s.blocks(1);
    call().expect("the new output holds the fee")
}
