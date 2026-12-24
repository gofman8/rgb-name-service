//! Bitcoin that waits, disappears or pays too little, and transactions with several versions. A stranger, a server, a
//! reorganization and a high fee rate cost the wallet nothing and never stop it.
use std::sync::Arc;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{FeeRate, OutPoint, Sequence, Transaction, Txid};
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names_e2e::home::{rgb_proxy, script};
use rgb_names_e2e::stack::{address, now, wait};
use rgb_names_e2e::test_wallet::output;
use rgb_names_e2e::{Coin, Home, IssuedRoot, Proxy, Reply, Servers, Stack, StoppingSource, TestWallet};
use rgb_names_wallet::decide::Reason;
use rgb_names_wallet::rules::{RenewalQuote, RenewalRefusal};
use rgb_names_wallet::store::Attempt;
use rgb_names_wallet::{Deed, End, News, RenewalRequest, Wait, WalletError, transactions};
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

fn renew(
    home: &Home,
    label: &str,
    holder: Option<OutPoint>,
    fee_rate: Option<u64>,
) -> Result<RenewalQuote, WalletError> {
    let request = RenewalRequest { units: 1, holder, accept_late: true, fee_rate };
    home.open().renew(label, &request, now())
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
        self.pay_at(home, value, RATE)
    }

    fn pay_at(&self, home: &Home, value: u64, rate: Option<u64>) -> Txid {
        let to = address(&self.stranger.script()).to_string();
        home.open().send(&to, value, rate, now()).expect("a payment").txid()
    }

    /// The number of confirmed payments for a name, with the one of its claim.
    fn payments(&self, label: &str) -> usize {
        self.root.test.read(&self.stack.core(), label).expect("a known state").payments.len()
    }

    fn is_known(&self, txid: &Txid) -> bool {
        self.stack.try_rpc("getrawtransaction", json!([txid, 0])).is_ok()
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
    let coins = stranger.fund(&stack, 16, 5_000_000);
    stack.mine_until(116);
    let mut s = Scenario { root: IssuedRoot::new(numbers), stack, stranger, coins };
    let home = coins_of_a_stranger(&mut s);
    low_fees(&s, home);
    waiting_cancel(&mut s);
    reorganization(&mut s);
    lost_input(&mut s);
    hidden_input(&mut s);
    old_file(&mut s);
    high_estimate(&mut s);
    taken_back(&s);
    small_wallet(&mut s);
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
    assert!(news.iter().any(|news| matches!(news, News::Did(Deed::Spare { .. }))), "{news:?}");
    renew(&home, "alice", None, RATE).expect("a renewal in time");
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
    renew(&home, "alice", None, RATE).expect("a renewal in time");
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
    renew(&home, "other", Some(holder), RATE).expect("a renewal in time");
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
    renew(&home, "again", Some(holder), RATE).expect("a renewal in time");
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
    let state = home.open().state().clone();
    assert_eq!((s.payments("again"), state.sends.len(), state.gone.len()), (2, 0, 0));
}

/// The last version of a renewal, of a taken back payment and of a commit has a second input, which a reorganization
/// takes away. The next version spends the input that every version has, so that only one of them confirms.
fn lost_input(s: &mut Scenario) {
    println!("a reorganization that takes the second input of the last version away");
    let holder = s.held_by_rival("later");
    let homes = [s.home(), s.home(), s.home()];
    let [payer, taker, buyer] = &homes;
    for (home, value) in homes.iter().zip([2_000, 2_000, 4_800]) {
        home.fund(&s.stack, 1, value);
    }
    renew(payer, "later", Some(holder), RATE).expect("a renewal in time");
    let first = renewal(&payer.advance(&s.stack)).expect("a renewal");
    let paid = s.pay(taker, 1_000);
    buyer.commit(&s.stack, "frank");
    let commit = attempt(buyer, "frank").commit.txid();
    for home in &homes {
        wait("rgb-lib knows the first version", || home.open().balance().expect("a balance").pending > 0);
    }

    let coin = s.coins.pop().expect("a coin");
    let own = |home: &Home| output(FUNDS / 2, script(&home.open().address().expect("an address")));
    let funding = s.stranger.sign(2, &[(&coin, REPLACEABLE)], homes.iter().map(own).collect());
    let other = s.stranger.sign(2, &[(&coin, REPLACEABLE)], vec![output(4_900_000, s.stranger.script())]);
    let height = s.stack.block(&[&funding]);
    s.stack.wait_electrs();
    renew(payer, "later", Some(holder), Some(20)).expect("a higher rate");
    let second = renewal(&payer.advance(&s.stack)).expect("the next version");
    let back = taker.open().take_back(&paid, Some(20), now()).expect("the payment goes back").txid();
    assert_eq!(buyer.open().register("frank", Some(20), now()), Ok(None));
    buyer.advance(&s.stack);
    for txid in [second, back, attempt(buyer, "frank").commit.txid()] {
        assert_eq!((s.inputs(&txid).len(), s.stack.mempool().contains(&txid)), (2, true));
    }

    s.stack.remove_blocks(height);
    s.stack.block(&[&other]);
    assert_eq!(s.stack.mempool(), []);
    for _ in 0..3 {
        homes.iter().for_each(|home| drop(home.try_advance(&s.stack)));
        s.stack.block(&[]);
    }
    // the claim needs more bitcoin at the last rate
    buyer.fund(&s.stack, 1, FUNDS);
    s.stack.mine(1);
    let news = [payer, taker].map(|home| home.advance(&s.stack)).concat();
    assert!(matches!(&news[..], [News::Did(Deed::Renewed { .. }), News::Did(Deed::Back(_))]), "{news:?}");
    buyer.import(&s.stack);
    let known = [first, second, paid, back, commit].map(|txid| s.is_known(&txid));
    assert_eq!((s.payments("later"), known), (2, [false; 5]));
}

/// The only source hides the bitcoin that a renewal spends. That proves nothing, so the wallet pays no second time.
fn hidden_input(s: &mut Scenario) {
    println!("a server that hides the bitcoin of a renewal");
    let holder = s.held_by_rival("unseen");
    let server = Proxy::electrum(s.stack.port(), s.stack.electrs());
    let servers = Servers { electrum: server.address(), core: None, rgb_proxy: rgb_proxy() };
    let home = Home::new(&s.root, &servers);
    home.fund(&s.stack, 2, FUNDS);
    renew(&home, "unseen", Some(holder), RATE).expect("a renewal in time");
    let paid = renewal(&home.advance(&s.stack)).expect("a renewal");
    let parent = s.inputs(&paid)[0].txid;
    let refused = [paid, parent].map(|txid| json!(serialize_hex(&s.stack.transaction(&txid))));
    let hidden: Vec<Txid> = s.inputs(&parent).iter().map(|input| input.txid).chain([parent]).collect();
    server.change(move |method, params, answer| match method {
        "blockchain.transaction.get" if hidden.iter().any(|txid| params[0] == json!(txid)) => {
            Reply::Error(2, "daemon error: No such mempool or blockchain transaction.".into())
        }
        "blockchain.transaction.broadcast" if refused.contains(&params[0]) => {
            Reply::Error(2, "bad-txns-inputs-missingorspent".into())
        }
        _ => answer.into(),
    });
    home.try_advance(&s.stack);
    s.stack.block(&[]);
    let news = home.try_advance(&s.stack);
    assert!(news.contains(&News::Ended(End::Unseen(paid))), "{news:?}");
    s.stack.block(&[]);
    home.try_advance(&s.stack);
    assert_eq!(s.stack.mempool(), [paid]);
    server.honest();
    s.stack.mine(2);
    home.advance(&s.stack);
    assert_eq!((s.payments("unseen"), s.stack.mempool()), (2, vec![]));
}

/// The lost wallet replaced each transaction of its backup file by a later version. The restored wallet repeats no work.
fn old_file(s: &mut Scenario) {
    println!("a backup file from before the last versions");
    let holder = s.held_by_rival("filed");
    let home = s.home();
    home.fund(&s.stack, 3, FUNDS);
    renew(&home, "filed", Some(holder), RATE).expect("a renewal in time");
    renewal(&home.advance(&s.stack)).expect("a renewal");
    let paid = s.pay(&home, 7_000);
    home.commit(&s.stack, "given");
    let file = home.backup("file");
    renew(&home, "filed", Some(holder), Some(5)).expect("a higher rate");
    s.pay_at(&home, 7_000, Some(5));
    home.open().give_up("given", Some(5)).expect("an open registration");
    home.advance(&s.stack);
    assert_eq!(s.stack.mempool().len(), 3);
    s.stack.mine(2);
    home.advance(&s.stack);

    let (new, printed) = home.restore(&s.root, &Servers::of(&s.stack), &[], Some(&file));
    printed.expect("the wallet of the file");
    let mut news = vec![];
    for _ in 0..4 {
        s.stack.mine(1);
        news.extend(new.try_advance(&s.stack));
    }
    let ends = |end: End| news.iter().filter(|news| **news == News::Ended(end.clone())).count();
    assert_eq!((ends(End::OldPayment(paid)), ends(End::OldOrder)), (1, 2), "{news:?}");
    let given = s.root.test.read(&s.stack.core(), "given").expect("a known state").standing.state;
    assert_eq!((s.payments("filed"), given, s.stack.mempool()), (2, NameState::Free, vec![]));
}

/// The estimate rises to a rate that costs more than the transactions save. Only a rate of the user pays it.
fn high_estimate(s: &mut Scenario) {
    println!("an estimate that rises");
    let node = Proxy::core(s.stack.port(), s.stack.core_url().trim_start_matches("http://"));
    let estimate = |rate: f64| {
        node.change(move |method, _, answer| match method {
            "estimatesmartfee" => Reply::Result(json!({ "feerate": rate / 1e5, "blocks": 2 })),
            _ => answer.into(),
        });
    };
    let home = Home::new(&s.root, &Servers { core: Some(node.address()), ..Servers::of(&s.stack) });
    home.fund(&s.stack, 4, 100_000);

    println!("a commit that gets too old");
    estimate(2.0);
    home.open().register("ageing", None, now()).expect("a free name");
    home.advance(&s.stack);
    s.stack.mine(s.root.root.numbers().commit_max - 1);
    estimate(250.0);
    home.advance(&s.stack);
    let aged = attempt(&home, "ageing");
    let (value, fee) = (aged.coin().expect("an output").output.value.to_sat(), aged.cancel.expect("a cancel").fee);
    assert!(fee <= value / 4, "{fee} sat of {value} sat");
    s.stack.mine(1);

    println!("a renewal, and a commit that the user gives up");
    let holder = s.held_by_rival("valued");
    let expiry = s.root.test.read(&s.stack.core(), "valued").expect("a known state").standing;
    let expiry = expiry.confirmed.state.holder.expect("a holder").expiry;
    estimate(2.0);
    home.open().register("given", None, now()).expect("a free name");
    renew(&home, "valued", Some(holder), None).expect("a renewal in time");
    home.advance(&s.stack);
    let commit = attempt(&home, "given").commit;
    estimate(250.0);
    home.open().give_up("given", None).expect("an open registration");
    let payment = |home: &Home| home.open().state().names["valued"].renewal.clone().and_then(|open| open.payment);
    let first = payment(&home).expect("a payment").tx;
    home.advance(&s.stack);
    let (second, given) = (payment(&home).expect("a payment").tx, attempt(&home, "given").commit);
    assert!(given.fee < 2 * commit.fee, "{} sat after {} sat", given.fee, commit.fee);
    assert!(first.fee < second.fee && second.fee <= PRICE, "{} sat after {} sat", second.fee, first.fee);
    let news = home.advance(&s.stack);
    assert!(news.contains(&News::Waits(Wait::HighFee { txid: second.txid(), estimate: 250 })), "{news:?}");

    println!("the renewal is too late");
    let end = expiry + s.root.root.numbers().grace;
    while s.stack.height() <= end {
        s.stack.block(&[]);
    }
    s.stack.wait_electrs();
    // the call for a new registration leaves the end of the renewal to the next round
    let price = home.open().register("valued", None, now()).expect("a free name");
    let news = home.advance(&s.stack);
    let refusals = news.iter().filter(|news| matches!(news, News::Ended(End::Renewal(RenewalRefusal::AfterGrace(_)))));
    assert_eq!((price.is_some(), refusals.count()), (true, 1), "{news:?}");
    let back = home.open().state().sends[0].clone();
    assert_eq!((back.paid, back.replaced.contains(&second.txid())), (0, true));
    assert!(back.fee < second.fee + PRICE / 2, "{} sat after {} sat", back.fee, second.fee);
}

/// The payment or the transaction that takes it back confirms, and the wallet says which one.
fn taken_back(s: &Scenario) {
    println!("a payment that confirms after the user took it back");
    let home = s.home();
    home.fund(&s.stack, 2, FUNDS);
    let paid = s.pay(&home, 9_000);
    let tx = s.stack.transaction(&paid);
    home.open().take_back(&paid, None, now()).expect("the payment goes back");
    s.stack.block(&[&tx]);
    s.stack.wait_electrs();
    let refusal = home.open().take_back(&paid, None, now());
    assert_eq!(refusal, Err(WalletError::PaymentConfirmed { txid: paid, confirmations: 1 }));
    s.stack.block(&[]);
    assert_eq!(home.advance(&s.stack), [News::Ended(End::Paid(paid))]);

    let paid = s.pay(&home, 9_500);
    let back = home.open().take_back(&paid, None, now()).expect("the payment goes back").txid();
    s.stack.mine(2);
    assert_eq!(home.advance(&s.stack), [News::Did(Deed::Back(back))]);
}

/// The wallet says so if a second order changes nothing: its rate is not higher, the bitcoin does not suffice, or the
/// renewal is confirmed.
fn small_wallet(s: &mut Scenario) {
    println!("orders that do not raise a renewal");
    let holder = s.held_by_rival("small");
    let home = s.home();
    home.fund(&s.stack, 1, 2_000);
    let order = |rate| renew(&home, "small", Some(holder), Some(rate));
    order(2).expect("a renewal in time");
    let paid = renewal(&home.advance(&s.stack)).expect("a renewal");
    assert_eq!([order(2), order(1)], [Err(WalletError::RenewalRuns), Err(WalletError::RenewalRuns)]);
    order(20).expect("a higher rate");
    let news = home.advance(&s.stack);
    let money = |news: &News| matches!(news, News::Waits(Wait::Money { .. }));
    assert!(news.contains(&News::Waits(Wait::Renewal(paid))) && news.iter().any(money), "{news:?}");
    s.stack.mine(1);
    s.stack.wait_electrs();
    assert_eq!(order(30), Err(WalletError::RenewalRuns));
}
