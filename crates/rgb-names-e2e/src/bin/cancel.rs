//! When the wallet sends no claim and takes the bitcoin of its commit back.
use std::sync::Arc;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{OutPoint, Transaction, Txid};
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::stack::{now, wait};
use rgb_names_e2e::{Coin, Home, IssuedRoot, Proxy, Reply, Servers, Stack, StoppingSource, TestWallet};
use rgb_names_wallet::decide::Reason;
use rgb_names_wallet::store::Attempt;
use rgb_names_wallet::{Deed, End, News, ReceiveRequest, Wait, WalletError};

/// One term unit of a label with five or more characters.
const PRICE: u64 = 1_000;
const FUNDS: u64 = 40_000;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    rival: TestWallet,
    coins: Vec<Coin>,
}

/// A wallet that registers one name.
struct Buyer {
    home: Home,
    label: &'static str,
}

impl Buyer {
    fn attempt(&self) -> Attempt {
        self.home.open().state().names[self.label].attempt.clone().expect("an open registration")
    }

    /// The output of the commit.
    fn output(&self) -> OutPoint {
        self.attempt().coin().expect("the output of the commit").outpoint
    }
}

fn cancel(news: &[News]) -> Option<(Txid, u64, Reason)> {
    news.iter().find_map(|news| match news {
        News::Did(Deed::Cancel { txid, fee, reason }) => Some((*txid, *fee, *reason)),
        _ => None,
    })
}

fn claim(news: &[News]) -> Option<Txid> {
    news.iter().find_map(|news| match news {
        News::Did(Deed::Claim { txid, .. }) => Some(*txid),
        _ => None,
    })
}

fn import(news: &News) -> Option<String> {
    match news {
        News::Did(Deed::Import { asset_id, .. }) => Some(asset_id.clone()),
        _ => None,
    }
}

impl Scenario {
    fn new(stack: Stack, numbers: Numbers) -> Self {
        let rival = TestWallet::new(0x41);
        let coins = rival.fund(&stack, 4, 20_000);
        Scenario { root: IssuedRoot::new(numbers), stack, rival, coins }
    }

    fn buyer(&self, label: &'static str, servers: &Servers) -> Buyer {
        let home = Home::new(&self.root, servers);
        home.fund(&self.stack, 1, FUNDS);
        Buyer { home, label }
    }

    /// Orders the name and sends the commit, which the next block confirms.
    fn commit(&self, buyer: &Buyer) {
        self.stack.wait_electrs();
        buyer.home.open().register(buyer.label, Some(2), now()).expect("a free name");
        let news = buyer.home.advance(&self.stack);
        assert!(matches!(news[..], [News::Did(Deed::Commit { .. })]), "{news:?}");
    }

    /// The commit of the rival. Its claim is good after the minimum age.
    fn rival_claim(&mut self, label: &str) -> (Transaction, Transaction) {
        let owner = self.rival.script();
        let coin = self.coins.pop().expect("a coin");
        let (commit, coin) = self.rival.commit(&coin, &self.root.test.commit_value(label, &owner));
        (commit, self.rival.claim(&coin, &self.root.test.addresses(label), PRICE, &owner))
    }

    fn state(&self, label: &str) -> NameState {
        self.root.test.read(&self.stack.core(), label).expect("a known state").standing.state
    }

    /// The transaction in the mempool that spends the output of the commit, and whether it pays the claim address.
    fn spend(&self, buyer: &Buyer) -> Option<(Txid, bool)> {
        let output = buyer.output();
        let claim = self.root.test.addresses(buyer.label).claim;
        let waiting = self.stack.mempool().into_iter().map(|txid| (txid, self.stack.transaction(&txid)));
        let mut spends = waiting.filter(|(_, tx)| tx.input.iter().any(|input| input.previous_output == output));
        spends.next().map(|(txid, tx)| (txid, tx.output.iter().any(|output| output.script_pubkey == claim)))
    }

    /// The commit age of a claim in the next block.
    fn age(&self, buyer: &Buyer) -> u64 {
        self.stack.confirmations(&buyer.output().txid)
    }

    /// For a name in this state, a wallet without a claim sends a cancel with this reason and no claim.
    fn check_cancel(&self, buyer: &Buyer, (id, case): (&str, &str), state: NameState, reason: Reason) {
        assert_eq!(self.state(buyer.label), state);
        let news = buyer.home.advance(&self.stack);
        let (sent, on_disk) = (cancel(&news), buyer.attempt().claim.map(|claim| claim.txid()));
        let spend = self.spend(buyer);
        let txid = spend.map(|(txid, _)| txid.to_string()).unwrap_or_default();
        let (commit, age, height) = (buyer.output(), self.age(buyer), self.stack.height());
        let fact = format!(
            "{state:?} at height {height}, the commit age is {age}: {txid} spends {commit} and pays no claim address"
        );
        let found = (sent.map(|(.., reason)| reason), claim(&news).or(on_disk), spend);
        equal(id, case, found, (Some(reason), None, sent.map(|(txid, ..)| (txid, false))), fact);
    }
}

fn main() {
    let numbers = Numbers { start_height: 100, ..Numbers::regtest() };
    // a term and a grace period that end before the commits of the other wallets are too old
    let short = Numbers { term_unit: 2, grace: 1, ..numbers.clone() };
    other_states(Scenario::new(Stack::from_env(), short));
    late_blocks(Scenario::new(Stack::from_env(), numbers));
}

fn other_states(mut s: Scenario) {
    let servers = Servers::of(&s.stack);
    let node = Proxy::core(s.stack.port(), servers.core.as_deref().expect("a node"));
    let watched = Servers { core: Some(node.address()), ..Servers::of(&s.stack) };
    let [pending, held, grace] = ["rival"; 3].map(|label| s.buyer(label, &servers));
    let taken = s.buyer("taken", &servers);
    let blind = s.buyer("blind", &watched);
    let aged = s.buyer("aged", &servers);
    let mut older = s.buyer("older", &watched);

    let (first_commit, first_claim) = s.rival_claim("rival");
    let (second_commit, second_claim) = s.rival_claim("taken");
    s.stack.block(&[&first_commit, &second_commit]);
    for buyer in [&pending, &held, &grace, &taken, &blind, &aged, &older] {
        s.commit(buyer);
    }
    s.stack.mine(2);
    s.stack.block(&[&first_claim]);
    s.stack.wait_electrs();

    println!("the commits have the minimum age, and the claim of the rival has one confirmation");
    assert_eq!(aged.home.open().register("rival", None, now()), Err(WalletError::Pending));
    s.check_cancel(&pending, ("REQ-60", "no-claim-when-pending"), NameState::Pending, Reason::Rival);
    let (sent, claim_fee) = {
        let sent = claim(&taken.home.advance(&s.stack)).expect("a claim of a name that nobody holds");
        (sent, taken.attempt().claim.expect("the claim").fee)
    };
    // rgb-lib knows the owner output of the claim before the cancel takes the place of the claim
    taken.home.open().balance().expect("a balance");
    let hides = |method: &str, _: &_, answer: Result<_, _>| match method {
        "scanblocks" => Reply::Error(-1, "Index is not enabled".into()),
        _ => answer.into(),
    };
    node.change(hides);
    let news = blind.home.advance(&s.stack);
    let waits = matches!(news[..], [News::Waits(Wait::Unknown(_))]);
    let quiet = waits && s.spend(&blind).is_none() && blind.attempt().claim.is_none();
    holds("REQ-60", "no-claim-when-unknown", quiet, format!("the commit age {}: {news:?}", s.age(&blind)));
    assert!(matches!(blind.home.open().register("other", None, now()), Err(WalletError::Unknown(_))));
    // the claim is on the disk, but it is not sent
    older.home.use_source(Some(Arc::new(StoppingSource::before(s.stack.core(), 1))));
    assert!(matches!(older.home.try_advance(&s.stack)[..], [News::Failed(_)]));
    older.home.use_source(None);
    assert!(older.attempt().claim.is_some() && s.spend(&older).is_none());

    println!("the next blocks");
    s.stack.block(&[&second_claim]);
    s.stack.wait_electrs();
    let refusal = aged.home.open().register("rival", None, now());
    assert!(matches!(refusal, Err(WalletError::Held { .. })), "{refusal:?}");
    s.check_cancel(&held, ("REQ-60", "no-claim-when-held"), NameState::Held, Reason::Rival);
    let news = taken.home.advance(&s.stack);
    let higher = cancel(&news).filter(|(_, fee, reason)| *fee > claim_fee && *reason == Reason::Rival);
    let replaced = higher.is_some_and(|(txid, ..)| s.spend(&taken) == Some((txid, false)));
    let fact = format!("{news:?} after the claim of the rival, the own claim {sent} has a fee of {claim_fee} sat");
    holds("REQ-61", "cancel-after-rival-claim", replaced && !s.stack.mempool().contains(&sent), fact);
    s.stack.mine(2);
    s.check_cancel(&grace, ("REQ-60", "no-claim-in-grace"), NameState::Grace, Reason::Rival);
    let refusal = aged.home.open().register("rival", None, now());
    assert!(matches!(refusal, Err(WalletError::Held { .. })), "{refusal:?}");

    node.honest();
    let sent = claim(&blind.home.advance(&s.stack)).expect("a claim with the true answers");
    assert_eq!(s.spend(&blind), Some((sent, true)));

    println!("the commits come near the maximum age");
    s.stack.mine(2);
    assert_eq!(s.age(&aged), 8);
    s.check_cancel(&aged, ("REQ-61", "cancel-near-maximum-age"), NameState::Free, Reason::Age);
    s.stack.mine(1);

    println!("the ends");
    for buyer in [&pending, &held, &grace, &taken] {
        let news = buyer.home.advance(&s.stack);
        assert!(matches!(news[..], [News::Ended(End::Rival)]), "{news:?}");
        let money = buyer.home.open().balance().expect("a balance");
        assert!(money.confirmed > FUNDS - 2_000 && money.commits == 0, "{money:?}");
    }
    // the wallet starts again with a new commit
    aged.home.advance_until(&s.stack, 8, import);

    println!("a wallet starts again with a claim on the disk that is too late");
    let (age, most) = (s.age(&older), s.root.root.numbers().commit_max);
    assert!(age > most, "{age}");
    let old = older.attempt().claim.expect("the claim on the disk").txid();
    // the node counts the calls from here on
    node.honest();
    let sent_cancel = cancel(&older.home.advance(&s.stack)).map(|(txid, ..)| txid);
    let id = |raw: &str| deserialize_hex::<Transaction>(raw).expect("a transaction").compute_txid();
    let calls = node.calls().into_iter().filter(|(method, _)| method == "sendrawtransaction");
    let sent: Vec<_> = calls.map(|(_, params)| params[0].as_str().map(id)).collect();
    let ids: Vec<_> = sent.iter().map(|txid| txid.map_or("no transaction".into(), |txid| txid.to_string())).collect();
    let ids = ids.join(", ");
    let fact = format!("the commit age is {age} of at most {most}: the only broadcast is {ids}, not the claim {old}");
    let expected = (vec![sent_cancel], sent_cancel.map(|txid| (txid, false)));
    equal("REQ-61", "no-claim-with-old-commit", (sent, s.spend(&older)), expected, fact);
}

fn late_blocks(mut s: Scenario) {
    let servers = Servers::of(&s.stack);
    let slow = s.buyer("slowly", &servers);
    let victim = s.buyer("copied", &servers);
    for buyer in [&slow, &victim] {
        s.commit(buyer);
    }
    s.stack.mine(1);
    let committed = s.stack.height();

    println!("someone copies the commit and sends a claim with the owner script of the victim");
    let owner = victim.attempt().owner;
    let coin = s.coins.pop().expect("a coin");
    let (copy, coin) = s.rival.commit(&coin, &s.root.test.commit_value("copied", &owner));
    s.stack.block(&[&copy]);
    s.stack.mine(1);
    let coloured = || {
        s.stack.wait_electrs();
        victim.home.open().balance().expect("a balance").coloured
    };
    let before = coloured();
    let own = claim(&victim.home.advance(&s.stack)).expect("a claim");
    wait("the Electrum server shows the own claim", || coloured() > before);
    let one = coloured() - before;
    let waiting = claim(&slow.home.advance(&s.stack)).expect("a claim");
    let waiting = s.stack.transaction(&waiting);
    s.stack.block(&[]);
    let foreign = s.rival.claim(&coin, &s.root.test.addresses("copied"), PRICE, &owner);
    s.stack.block(&[&foreign]);
    // the script holds two outputs now, and neither of them is free for a transfer
    assert_eq!(coloured(), before + 2 * one);
    let request = ReceiveRequest { blind: true, valid: 3_600, ..ReceiveRequest::default() };
    assert_eq!(victim.home.open().receive_asset(&request, now()), Err(WalletError::NoFreeOutput));
    let (taken_back, _, reason) = cancel(&victim.home.advance(&s.stack)).expect("a cancel");
    assert_eq!((reason, s.stack.mempool().contains(&own)), (Reason::Own, false));
    let cancel_tx = s.stack.transaction(&taken_back);
    s.stack.block(&[&cancel_tx]);
    let asset_id = victim.home.advance(&s.stack).iter().find_map(import).expect("the token");
    let mut wallet = victim.home.open();
    let token = wallet.state().names["copied"].token.clone().expect("a token");
    assert_eq!(token.holder, OutPoint { txid: foreign.compute_txid(), vout: 1 });
    assert_eq!(wallet.token_balance(&asset_id), Ok(1));
    assert_eq!(wallet.status(now()).expect("a status")[0].own, Some(asset_id));
    drop(wallet);

    println!("no block takes the claim, and later one takes it after all");
    assert_eq!(s.stack.height(), committed + 5);
    s.stack.block(&[]);
    assert_eq!(slow.home.advance(&s.stack), [News::Waits(Wait::Claim(waiting.compute_txid()))]);
    slow.home.open().balance().expect("a balance");
    let mut fees = vec![slow.attempt().claim.expect("the claim").fee];
    for _ in 0..3 {
        s.stack.block(&[]);
        let sent = cancel(&slow.home.advance(&s.stack));
        let found = (sent.map(|(.., reason)| reason), s.spend(&slow));
        let expected = (Some(Reason::Age), sent.map(|(txid, ..)| (txid, false)));
        let shown =
            sent.map_or("no cancel".into(), |(txid, fee, _)| format!("the cancel {txid} with a fee of {fee} sat"));
        let fact = format!("{shown} takes the place of the claim at the commit age {}", s.age(&slow));
        equal("REQ-61", "cancel-near-maximum-age", found, expected, fact);
        let (txid, fee, _) = sent.expect("a cancel");
        // a second look at the same tip changes nothing
        assert_eq!(slow.home.advance(&s.stack), [News::Waits(Wait::Cancel(txid))]);
        slow.home.open().balance().expect("a balance after the claim is replaced");
        fees.push(fee);
    }
    assert!(fees.is_sorted_by(|a, b| a < b), "{fees:?}");
    s.stack.block(&[&waiting]);
    assert_eq!(s.stack.height(), committed + 10);
    slow.home.advance_until(&s.stack, 2, import);
    println!("fees of the claim and of the cancels: {fees:?} sat");
}
