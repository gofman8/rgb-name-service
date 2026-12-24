//! Renewals by a wallet that does not hold the names: when it pays, how much, and when it sends nothing.
use bitcoin::{OutPoint, Script, Txid};
use rgb_names::numbers::Numbers;
use rgb_names::replay::{Kind, State};
use rgb_names_check::equal;
use rgb_names_e2e::home::rgb_proxy;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::{Coin, Home, IssuedRoot, Servers, Stack, TestWallet, WriteStop};
use rgb_names_wallet::rules::{RenewalQuote, RenewalRefusal};
use rgb_names_wallet::{Deed, End, News, RenewalRequest, Wait, WalletError};

/// One term unit of a label with five or more characters.
const PRICE: u64 = 1_000;
/// The premium of a claim less than one interval after the release of a name.
const PREMIUM: u64 = 4_000;
/// The fee rate of each renewal in sat/vB.
const RATE: Option<u64> = Some(2);

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    numbers: Numbers,
}

impl Scenario {
    /// Commits in one block and claims for `wallet` after the minimum age in one block. Gives the claims.
    fn claims(&self, wallet: &TestWallet, coins: &mut Vec<Coin>, names: &[&str], paid: u64) -> Vec<Txid> {
        let owner: &Script = &wallet.script();
        let commits: Vec<_> = names
            .iter()
            .map(|label| wallet.commit(&coins.remove(0), &self.root.test.commit_value(label, owner)))
            .collect();
        self.stack.block(&commits.iter().map(|(tx, _)| tx).collect::<Vec<_>>());
        self.stack.mine(self.numbers.commit_min - 1);
        let claim =
            |((_, coin), label): (&(_, Coin), &&str)| wallet.claim(coin, &self.root.test.addresses(label), paid, owner);
        let claims: Vec<_> = commits.iter().zip(names).map(claim).collect();
        self.stack.block(&claims.iter().collect::<Vec<_>>());
        claims.iter().map(|claim| claim.compute_txid()).collect()
    }

    /// The state after every confirmed payment, and the number of confirmed renewals.
    fn state(&self, label: &str) -> (State, usize) {
        let reading = self.root.test.read(&self.stack.core(), label).expect("a known state");
        let renewals = reading.payments.iter().filter(|payment| payment.kind == Kind::Renewal).count();
        (reading.standing.confirmed.state, renewals)
    }

    /// The output of the holder and the expiry height.
    fn holder(&self, label: &str) -> (OutPoint, u64) {
        let holder = self.state(label).0.holder.expect("a holder");
        (holder.owner.outpoint, holder.expiry)
    }

    fn renew(&self, home: &Home, label: &str, request: RenewalRequest) -> Result<RenewalQuote, WalletError> {
        self.stack.wait_electrs();
        home.open().renew(label, &request, now())
    }

    /// Orders a renewal and lets the wallet stop after it wrote the signed payment and before it sends it.
    fn stop_with_payment(&self, home: &mut Home, label: &str, holder: OutPoint) -> Txid {
        self.renew(home, label, request(1, holder)).expect("a renewal in time");
        home.stop_at(Some(WriteStop::after(1)));
        assert!(matches!(home.open().advance(now()), Err(WalletError::Save { .. })));
        home.stop_at(None);
        let renewal = home.open().state().names[label].renewal.clone().expect("an open renewal");
        let payment = renewal.payment.expect("a signed payment");
        let txid = payment.tx.txid();
        assert!(!payment.sent && !self.stack.mempool().contains(&txid));
        txid
    }
}

fn request(units: u64, holder: OutPoint) -> RenewalRequest {
    RenewalRequest { units, holder: Some(holder), accept_late: false, fee_rate: RATE }
}

fn paid(news: &[News]) -> Vec<(u64, u64)> {
    let paid = |news: &News| match news {
        News::Did(Deed::Renewal { units, value, .. }) => Some((*units, *value)),
        _ => None,
    };
    news.iter().filter_map(paid).collect()
}

fn main() {
    let stack = Stack::from_env();
    // the premium is over at the first claim
    let numbers = Numbers { start_height: 100, ..Numbers::regtest() };
    let root = IssuedRoot::new(numbers.clone());
    let servers = Servers { core: None, electrum: stack.electrs().to_owned(), rgb_proxy: rgb_proxy() };
    // the first wallet reads names from the Electrum server, the others from the node
    let awake = Home::new(&root, &servers);
    let mut asleep = [(); 2].map(|()| Home::new(&root, &Servers::of(&stack)));
    let s = Scenario { stack, root, numbers };
    let (first, rival) = (TestWallet::new(0x31), TestWallet::new(0x32));
    let mut coins = first.fund(&s.stack, 6, 20_000);
    let mut rival_coins = rival.fund(&s.stack, 1, 20_000);
    awake.fund(&s.stack, 4, 30_000);
    asleep.iter().for_each(|home| home.fund(&s.stack, 2, 30_000));
    s.claims(&first, &mut coins, &["alice", "units", "later", "grace", "rival"], PRICE);
    let claimed = s.stack.height();
    let (unit, grace) = (s.numbers.term_unit, s.numbers.grace);
    let last = claimed + unit + grace;
    s.stack.mine(1);

    println!("a renewal of the name of another wallet");
    let before = s.holder("alice");
    assert_eq!(before.1, claimed + unit);
    let nameless = RenewalRequest { holder: None, ..request(1, before.0) };
    assert_eq!(s.renew(&awake, "alice", nameless), Err(WalletError::NameHolder(before.0)));
    let quote = s.renew(&awake, "alice", request(1, before.0));
    let mut news = vec![awake.advance(&s.stack)];
    for _ in 0..2 {
        s.stack.mine(1);
        news.push(awake.advance(&s.stack));
    }
    let after = s.holder("alice");
    let fact = format!("holder {} before and after, expiry height {} then {}", after.0, before.1, after.1);
    equal("REQ-22", "renewed-by-another-wallet", after, (before.0, before.1 + unit), fact);
    assert_eq!(quote, Ok(RenewalQuote { units: 1, value: PRICE, expiry: after.1, cut: 0 }));
    assert_eq!(paid(&news[0]), [(1, PRICE)]);
    assert!(matches!(news[1][..], [News::Waits(Wait::Depth { .. })]));
    assert_eq!(news[2], [News::Did(Deed::Renewed { expiry: after.1 })]);

    println!("more units than useful");
    let (holder, expiry) = s.holder("units");
    let next = s.stack.height() + 1;
    let limit = next + s.numbers.max_ahead;
    let useful = (limit - expiry).div_ceil(unit);
    let quote = s.renew(&awake, "units", request(1_000, holder)).expect("a renewal in time");
    let expected =
        RenewalQuote { units: useful, value: useful * PRICE, expiry: limit, cut: expiry + useful * unit - limit };
    assert_eq!(quote, expected);
    assert_eq!(paid(&awake.advance(&s.stack)), [(useful, useful * PRICE)]);
    s.stack.mine(1);
    assert_eq!((s.stack.height(), s.holder("units")), (next, (holder, limit)));
    s.stack.mine(1);
    awake.advance(&s.stack);

    println!("two wallets that stop with a signed payment");
    let old = ["grace", "rival"].map(|label| s.holder(label).0);
    let signed = s.stop_with_payment(&mut asleep[0], "grace", old[0]);
    s.stop_with_payment(&mut asleep[1], "rival", old[1]);

    println!("an order that waits until the grace period almost ends");
    let (holder, expiry) = s.holder("later");
    let no_rate = RenewalRequest { fee_rate: None, ..request(1, holder) };
    s.renew(&awake, "later", no_rate).expect("a renewal in time");
    assert_eq!(awake.advance(&s.stack), [News::Waits(Wait::FeeRate)]);
    let margin = 4;
    s.stack.mine_until(last - margin - 1);
    assert_eq!(awake.advance(&s.stack), [News::Waits(Wait::FeeRate)]);
    s.stack.mine(1);
    assert_eq!(awake.advance(&s.stack), [News::Waits(Wait::Confirmation { left: margin, last })]);
    s.stack.mine_until(last - 1);
    let refusal = RenewalRefusal::NeedsConfirmation { left: 1, last };
    assert_eq!(s.renew(&awake, "later", request(1, holder)), Err(refusal.into()));
    let confirmed = RenewalRequest { accept_late: true, ..request(1, holder) };
    s.renew(&awake, "later", confirmed).expect("a renewal in the last block of the grace period");
    assert_eq!(paid(&awake.advance(&s.stack)), [(1, PRICE)]);
    s.stack.mine(1);
    assert_eq!((s.stack.height(), s.holder("later")), (last, (holder, expiry + unit)));

    println!("after the grace period");
    let refusal = RenewalRefusal::AfterGrace(last);
    let late = RenewalRequest { accept_late: true, ..request(1, old[0]) };
    let result = s.renew(&awake, "grace", late);
    let found = (result, asleep[0].advance(&s.stack), s.stack.mempool(), s.state("grace").1);
    let (height, waiting) = (s.stack.height(), found.2.len());
    let fact = format!("{signed} is signed, {waiting} payments wait at height {height}, {} are confirmed", found.3);
    let expected = (Err(refusal.into()), vec![News::Ended(End::Renewal(refusal))], vec![], 0);
    equal("REQ-22", "no-renewal-after-grace", found, expected, fact);

    println!("another holder");
    let claims = s.claims(&rival, &mut rival_coins, &["rival"], PRICE + PREMIUM);
    let taken = OutPoint { txid: claims[0], vout: 1 };
    let refusal = RenewalRefusal::OtherHolder { found: taken, named: old[1] };
    let news = asleep[1].advance(&s.stack);
    let result = s.renew(&asleep[1], "rival", request(1, old[1]));
    let found = (news, result, asleep[1].advance(&s.stack), s.stack.mempool(), s.state("rival").1);
    let fact = format!("{refusal}: {} payments wait, {} are confirmed", found.3.len(), found.4);
    let expected = (vec![News::Ended(End::Renewal(refusal))], Err(refusal.into()), vec![], vec![], 0);
    equal("REQ-22", "no-renewal-for-rival-holder", found, expected, fact);
    // the same call with the present holder pays, and the bitcoin of the dropped payment is free again
    s.renew(&asleep[1], "rival", request(1, taken)).expect("the present holder");
    assert_eq!(paid(&asleep[1].advance(&s.stack)), [(1, PRICE)]);
}
