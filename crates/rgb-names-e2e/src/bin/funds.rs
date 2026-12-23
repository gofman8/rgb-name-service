//! Bitcoin that waits, disappears or pays too little. A stranger, a reorganization and a high minimum fee cost the
//! wallet nothing and never stop it.
use std::sync::Arc;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{FeeRate, OutPoint, Sequence, Transaction, Txid};
use rgb_names::numbers::Numbers;
use rgb_names_e2e::home::script;
use rgb_names_e2e::stack::{address, now, wait};
use rgb_names_e2e::test_wallet::output;
use rgb_names_e2e::{Coin, Home, IssuedRoot, Servers, Stack, StoppingSource, TestWallet};
use rgb_names_wallet::decide::Reason;
use rgb_names_wallet::store::Attempt;
use rgb_names_wallet::{Deed, End, News, RenewalRequest, Wait, transactions};
use serde_json::json;

/// One term unit of a label with five or more characters.
const PRICE: u64 = 1_000;
const FUNDS: u64 = 60_000;
const RATE: Option<u64> = Some(2);
const REPLACEABLE: Sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    /// Somebody who knows the addresses of the wallet, and its rival.
    stranger: TestWallet,
    coins: Vec<Coin>,
}

fn attempt(home: &Home, label: &str) -> Attempt {
    home.open().state().names[label].attempt.clone().expect("an open registration")
}

fn renewal(news: &[News]) -> Option<Txid> {
    news.iter().find_map(|news| match news {
        News::Did(Deed::Renewal { txid, .. }) => Some(*txid),
        _ => None,
    })
}

fn renewed(news: &News) -> Option<()> {
    matches!(news, News::Did(Deed::Renewed { .. })).then_some(())
}

fn renew(home: &Home, label: &str, holder: Option<OutPoint>) {
    let request = RenewalRequest { units: 1, holder, accept_late: false, fee_rate: RATE };
    home.open().renew(label, &request, now()).expect("a renewal in time");
}

impl Scenario {
    fn home(&self) -> Home {
        Home::new(&self.root, &Servers::of(&self.stack))
    }

    fn send(&self, tx: &Transaction) {
        self.stack.rpc("sendrawtransaction", json!([serialize_hex(tx)]));
    }

    fn inputs(&self, txid: &Txid) -> Vec<OutPoint> {
        self.stack.transaction(txid).input.iter().map(|input| input.previous_output).collect()
    }

    /// Pays from the wallet to the stranger.
    fn pay(&self, home: &Home, value: u64) -> Txid {
        let to = address(&self.stranger.script()).to_string();
        home.open().send(&to, value, RATE, now()).expect("a payment").txid()
    }

    /// The commit of the stranger and its claim, which is good after the minimum age.
    fn rival(&mut self, label: &str) -> (Transaction, Transaction) {
        let owner = self.stranger.script();
        let coin = self.coins.pop().expect("a coin");
        let (commit, coin) = self.stranger.commit(&coin, &self.root.test.commit_value(label, &owner));
        (commit, self.stranger.claim(&coin, &self.root.test.addresses(label), PRICE, &owner))
    }

    /// The output of the stranger that holds the name from now on.
    fn held_by_rival(&mut self, label: &str) -> OutPoint {
        let (commit, claim) = self.rival(label);
        self.stack.block(&[&commit]);
        self.stack.mine(self.root.root.numbers().commit_min - 1);
        self.stack.block(&[&claim]);
        self.stack.mine(1);
        OutPoint { txid: claim.compute_txid(), vout: 1 }
    }
}

fn main() {
    let stack = Stack::from_env();
    // the premium is over at the first claim
    let numbers = Numbers { start_height: 100, ..Numbers::regtest() };
    let stranger = TestWallet::new(0x51);
    let coins = stranger.fund(&stack, 8, 5_000_000);
    stack.mine_until(116);
    let mut s = Scenario { root: IssuedRoot::new(numbers), stack, stranger, coins };
    let home = coins_of_a_stranger(&mut s);
    low_fees(&s, home);
    waiting_cancel(&mut s);
    reorganization(&mut s);
}

/// The stranger pays the public change address of a claim. The wallet spends neither his unconfirmed coins, which he
/// replaces, nor his dust.
fn coins_of_a_stranger(s: &mut Scenario) -> Home {
    println!("coins of a stranger");
    let home = s.home();
    home.fund(&s.stack, 4, 1_000_000);
    home.commit(&s.stack, "alice");
    s.stack.mine(3);
    home.claim(&s.stack);
    let claim = attempt(&home, "alice").claim.expect("a claim").tx;
    let change = &claim.output[2].script_pubkey;
    let (dust, bait) = (s.coins.pop().expect("a coin"), s.coins.pop().expect("a coin"));
    let dust = s.stranger.sign(2, &[(&dust, Sequence::MAX)], vec![output(330, change.clone()); 50]);
    s.stack.rpc("sendrawtransaction", json!([serialize_hex(&dust), 0]));
    s.stack.block(&[&claim, &dust]);
    let from = [(&bait, REPLACEABLE)];
    let waiting = s.stranger.sign(2, &from, vec![output(2_400_000, change.clone()); 2]);
    s.send(&waiting);
    s.stack.block(&[]);
    wait("the wallet sees the coins", || home.open().balance().expect("a balance").pending >= 4_800_000);

    let news = home.advance(&s.stack);
    assert!(news.contains(&News::Did(Deed::Spare)), "{news:?}");
    renew(&home, "alice", None);
    renewal(&home.advance(&s.stack)).expect("a renewal");
    s.pay(&home, 5_000);
    let own: Vec<Txid> = s.stack.mempool().into_iter().filter(|txid| *txid != waiting.compute_txid()).collect();
    assert_eq!(own.len(), 3);
    for txid in &own {
        let inputs = s.inputs(txid);
        let confirmed = inputs.iter().all(|input| s.stack.confirmations(&input.txid) > 0);
        assert!(confirmed && inputs.len() == 1, "{txid} spends {inputs:?}");
    }
    s.send(&s.stranger.sign(2, &from, vec![output(4_700_000, s.stranger.script())]));
    let mempool = s.stack.mempool();
    assert!(own.iter().all(|txid| mempool.contains(txid)) && !mempool.contains(&waiting.compute_txid()));
    home.advance_until(&s.stack, 3, renewed);
    println!("  the wallet spent one own coin in each of {} transactions, and all are confirmed", own.len());
    home
}

/// The nodes refuse a commit for its low fee. The other work goes on, and a higher rate or the end of the registration
/// replaces the commit.
fn low_fees(s: &Scenario, mut home: Home) {
    println!("a commit that the nodes refuse");
    home.fund(&s.stack, 3, FUNDS);
    home.use_source(Some(Arc::new(StoppingSource::before(s.stack.core(), 1))));
    home.open().register("bobby", Some(1), now()).expect("a free name");
    home.try_advance(&s.stack);
    home.use_source(None);
    let first = attempt(&home, "bobby").commit;
    // the node counts the fee as zero, as if its minimum had risen above this rate
    s.stack.rpc("prioritisetransaction", json!([first.txid(), 0, -(first.fee as i64)]));
    renew(&home, "alice", None);
    let news = home.try_advance(&s.stack);
    let refused = news.iter().filter(|news| matches!(news, News::Failed(_))).count();
    let paid = [renewal(&news).expect("a renewal"), s.pay(&home, 6_000)];
    assert_eq!((refused, paid.iter().all(|txid| s.stack.mempool().contains(txid))), (1, true));

    assert_eq!(home.open().register("bobby", Some(5), now()), Ok(None));
    home.advance(&s.stack);
    let second = attempt(&home, "bobby").commit;
    let tx = s.stack.transaction(&second.txid());
    assert_eq!((second.fee, s.stack.mempool().contains(&second.txid())), (5 * tx.vsize() as u64, true));
    assert!(first.tx.input.iter().all(|input| s.inputs(&second.txid()).contains(&input.previous_output)));
    assert_eq!(tx.output[..2], first.tx.output[..2]);

    println!("the user gives up a commit in the mempool and one in the chain");
    home.commit(&s.stack, "carol");
    let carol = attempt(&home, "carol").commit.txid();
    s.stack.block(&[&s.stack.transaction(&carol)]);
    s.stack.wait_electrs();
    home.commit(&s.stack, "david");
    let david = attempt(&home, "david").commit.txid();
    for label in ["carol", "david"] {
        home.open().give_up(label, None).expect("an open registration");
    }
    let news = home.advance(&s.stack);
    for commit in [carol, david] {
        let back = news.iter().find_map(|news| match news {
            News::Did(Deed::Cancel { txid, reason: Reason::User, .. }) => Some(s.stack.transaction(txid)),
            _ => None,
        });
        let back = back.expect("a transaction that takes the bitcoin back");
        assert_eq!(back.output.len(), 1);
        assert!(s.stack.mempool().contains(&back.compute_txid()), "{commit}");
    }
    assert!(!s.stack.mempool().contains(&david) && s.stack.confirmations(&carol) == 1);
    s.stack.mine(1);
    home.advance(&s.stack);
    s.stack.mine(1);
    let ends = home.advance(&s.stack).into_iter().filter(|news| *news == News::Ended(End::GivenUp)).count();
    assert_eq!((ends, home.open().state().names["carol"].attempt.clone()), (2, None));
    // the second version of the commit is as good as the first one
    home.import(&s.stack);
    assert!(
        home.open().status(now()).expect("a status").iter().any(|name| name.label == "bobby" && name.own.is_some())
    );
}

/// The wallet raises the fee of a cancel after each block, so nothing may spend the output of the cancel before it is
/// confirmed.
fn waiting_cancel(s: &mut Scenario) {
    println!("a cancel that waits");
    let holder = s.held_by_rival("other");
    let (commit, claim) = s.rival("taken");
    let home = s.home();
    s.stack.wait_electrs();
    let payment = home.open().register("taken", RATE, now()).expect("a free name").expect("a payment");
    let rate = FeeRate::from_sat_per_vb(2).expect("a rate");
    // one coin without a rest after the commit
    home.fund(&s.stack, 1, transactions::commit_output_value(payment, rate).expect("a value") + 500);
    s.stack.block(&[&commit]);
    home.advance(&s.stack);
    let own = s.stack.transaction(&attempt(&home, "taken").commit.txid());
    assert_eq!(own.output.len(), 2);
    s.stack.block(&[&own]);
    s.stack.mine(2);
    home.claim(&s.stack);
    s.stack.block(&[&claim]);
    renew(&home, "other", Some(holder));
    let mut fees = vec![];
    for _ in 0..4 {
        let news = home.advance(&s.stack);
        assert!(news.iter().any(|news| matches!(news, News::Waits(Wait::Money { .. }))), "{news:?}");
        let cancel = attempt(&home, "taken").cancel.expect("a cancel");
        assert_eq!(s.stack.mempool(), [cancel.txid()]);
        fees.push(cancel.fee);
        s.stack.block(&[]);
    }
    assert!(fees.is_sorted_by(|a, b| a < b), "{fees:?}");
    home.advance(&s.stack);
    let cancel = attempt(&home, "taken").cancel.expect("a cancel").txid();
    s.stack.mine(1);
    let paid = renewal(&home.advance(&s.stack)).expect("a renewal");
    assert_eq!(s.inputs(&paid), [OutPoint { txid: cancel, vout: 0 }]);
    home.advance_until(&s.stack, 3, renewed);
    println!("  the renewal {paid} spends the confirmed cancel {cancel}, whose fee rose from {} sat", fees[0]);
}

/// Another block takes the bitcoin of the wallet away, which open transactions of each kind spend. They end, their
/// other inputs are free again, and the commit and the renewal follow with new bitcoin.
fn reorganization(s: &mut Scenario) {
    println!("a reorganization that takes the bitcoin of the wallet away");
    let holder = s.held_by_rival("again");
    let home = s.home();
    home.fund(&s.stack, 1, FUNDS - 10_000);
    let coin = s.coins.pop().expect("a coin");
    let own = |_| output(FUNDS, script(&home.open().address().expect("an address")));
    let funding = s.stranger.sign(2, &[(&coin, REPLACEABLE)], (0..4).map(own).collect());
    let other = s.stranger.sign(2, &[(&coin, REPLACEABLE)], vec![output(4_900_000, s.stranger.script())]);
    let height = s.stack.block(&[&funding]);
    home.commit(&s.stack, "erica");
    renew(&home, "again", Some(holder));
    let first = renewal(&home.advance(&s.stack)).expect("a renewal");
    assert_eq!(home.retry(|wallet| wallet.create_outputs(1, RATE)), 1);
    let commit = attempt(&home, "erica").commit.txid();
    let outputs = s.stack.mempool().into_iter().find(|txid| ![commit, first].contains(txid)).expect("new outputs");
    let sent = s.pay(&home, FUNDS + 20_000);
    assert_eq!((s.inputs(&sent).len(), s.stack.mempool().len()), (2, 4));

    s.stack.remove_blocks(height);
    s.stack.block(&[&other]);
    assert_eq!(s.stack.mempool(), []);
    s.stack.mine(1);
    let news = home.try_advance(&s.stack);
    let refused = news.iter().filter(|news| matches!(news, News::Failed(_))).count();
    let money = home.open().balance().expect("a balance");
    assert_eq!((refused, money.confirmed, money.commits), (4, 0, 0));
    s.stack.mine(1);
    let news = home.advance(&s.stack);
    for end in [End::Gone(sent), End::Gone(outputs), End::Commit(commit)] {
        assert!(news.contains(&News::Ended(end.clone())), "{end}: {news:?}");
    }
    // the coin that the lost payment also spent pays the next commit
    let next = attempt(&home, "erica").commit;
    assert!(next.txid() != commit && s.stack.mempool() == [next.txid()], "{news:?}");
    assert!(news.iter().any(|news| matches!(news, News::Waits(Wait::Money { .. }))), "{news:?}");
    home.fund(&s.stack, 1, FUNDS);
    let second = renewal(&home.advance(&s.stack)).expect("another payment of the renewal");
    assert_ne!(second, first);
    home.advance_until(&s.stack, 3, renewed);
    home.import(&s.stack);
    let paid = s.root.test.read(&s.stack.core(), "again").expect("a known state").payments.len();
    let state = home.open().state().clone();
    assert_eq!((paid, state.sends.len(), state.gone.len()), (2, 0, 0));
}
