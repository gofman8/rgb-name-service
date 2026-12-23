//! The state of names on regtest: the start height, the confirmation depth, the sweep and a reorganization.
use bitcoin::{Script, ScriptBuf, Transaction, Txid};
use rgb_names::address::{NameAddresses, Use};
use rgb_names::numbers::Numbers;
use rgb_names::replay::{NameState, Payment};
use rgb_names_chain::proof::ProofError;
use rgb_names_chain::{Core, Electrum, Place, Reading, Source, SourceError, Unknown, at_one_tip};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::test_wallet::{FEE, OWNER_VALUE, coins, output, pay_to_anchor};
use rgb_names_e2e::{Coin, Stack, TestRoot, TestWallet, stack};

/// The premium of the first claims, which confirm less than one interval after the start height.
const FIRST_PREMIUM: u64 = 4_000;
/// One term unit of a label with five or more characters.
const PRICE: u64 = 1_000;

struct Scenario {
    stack: Stack,
    wallet: TestWallet,
    funds: Vec<Coin>,
    core: Core,
    electrum: Electrum,
}

/// The place, the output, the value and the transaction of a payment.
type Paid = (u64, u32, u32, u64, Txid);

fn owner(byte: u8) -> ScriptBuf {
    TestWallet::new(byte).script()
}

fn paid(payments: &[Payment]) -> Vec<Paid> {
    payments.iter().map(|p| (p.at.height, p.at.index, p.at.vout, p.value, p.txid)).collect()
}

fn holder(reading: &Reading) -> Option<Txid> {
    reading.standing.settled.state.holder.as_ref().map(|holder| holder.owner.outpoint.txid)
}

impl Scenario {
    fn fund(&mut self) -> Coin {
        self.funds.pop().expect("a coin")
    }

    fn sources(&self) -> [&dyn Source; 2] {
        [&self.core, &self.electrum]
    }

    /// What each source says about the name.
    fn outcomes(&self, root: &TestRoot, label: &str) -> [Result<Reading, Unknown>; 2] {
        self.stack.wait_electrs();
        self.sources().map(|source| root.read(source, label))
    }

    /// Reads the name from both sources, which agree on each payment.
    fn read(&self, root: &TestRoot, label: &str) -> Reading {
        let [from_node, from_server] = self.outcomes(root, label).map(|outcome| outcome.expect("a known state"));
        assert_eq!(from_node.standing, from_server.standing, "{label}");
        assert_eq!((from_node.tip, &from_node.payments), (from_server.tip, &from_server.payments), "{label}");
        assert_eq!((from_node.on_trust_of, from_server.on_trust_of), (None, Some(self.stack.electrs().to_owned())));
        assert_eq!(from_node.tip.height, self.stack.height());
        Reading { on_trust_of: None, ..from_server }
    }

    fn state(&self, root: &TestRoot, label: &str) -> NameState {
        self.read(root, label).standing.state
    }

    /// Commits for each label and owner in one block, then waits for the minimum age.
    fn commits(&mut self, root: &TestRoot, names: &[(&str, &Script)]) -> Vec<Coin> {
        let commit = |(label, owner): &(&str, &Script)| {
            self.funds.pop().map(|coin| self.wallet.commit(&coin, &root.commit_value(label, owner))).expect("a coin")
        };
        let (transactions, coins): (Vec<_>, Vec<_>) = names.iter().map(commit).unzip();
        self.stack.block(&transactions.iter().collect::<Vec<_>>());
        self.stack.mine(root.numbers.commit_min - 1);
        coins
    }

    /// Registers names in one block and gives the claims.
    fn claims(&mut self, root: &TestRoot, names: &[(&str, &Script)]) -> (u64, Vec<Transaction>) {
        let commits = self.commits(root, names);
        let claim = |(coin, (label, owner)): (&Coin, &(&str, &Script))| {
            self.wallet.claim(coin, &root.addresses(label), PRICE, owner)
        };
        let claims: Vec<_> = commits.iter().zip(names).map(claim).collect();
        (self.stack.block(&claims.iter().collect::<Vec<_>>()), claims)
    }
}

fn main() {
    let stack = Stack::from_env();
    let wallet = TestWallet::new(0x33);
    let funds = wallet.fund(&stack, 40, 100_000);
    stack.wait_electrs();
    let (core, electrum) = (stack.core(), stack.electrum(true));
    let mut scenario = Scenario { stack, wallet, funds, core, electrum };
    let root = TestRoot::new(0x51, Numbers::regtest());

    start_height(&mut scenario, &root);
    confirmation_depth(&mut scenario, &root);
    renewal_in_the_last_grace_block(&mut scenario);
    payments_without_effect(&mut scenario, &root);
    sweep(&mut scenario, &root);
    reorganization(&mut scenario, &root);
    outputs(&mut scenario);
}

/// REQ-33: the claim one block below the start height does not count, and every later payment is in the history.
fn start_height(s: &mut Scenario, root: &TestRoot) {
    let (label, start) = ("early", root.numbers.start_height);
    let addresses = root.addresses(label);
    let (first, second) = (owner(0x41), owner(0x42));
    assert_eq!(s.read(root, label).standing.state, NameState::Pending, "the root has not started");
    s.stack.mine_until(start - 2 - root.numbers.commit_min);
    let commits = s.commits(root, &[(label, &first), (label, &second)]);
    let claim = |coin, owner| s.wallet.claim(coin, &addresses, FIRST_PREMIUM + PRICE, owner);
    let (too_early, good) = (claim(&commits[0], &first), claim(&commits[1], &second));
    assert_eq!((s.stack.block(&[&too_early]), s.stack.block(&[&good])), (start - 1, start));

    // two renewals and one claim without effect in one transaction, then a renewal of another party
    let (renewal, claim) = (addresses.renewal.clone(), addresses.claim.clone());
    let coin = s.fund();
    let outputs = vec![output(PRICE, renewal.clone()), output(9 * PRICE, claim), output(PRICE + 1, renewal.clone())];
    let several = s.wallet.sign(2, &[(&coin, bitcoin::Sequence::MAX)], outputs);
    assert_eq!(s.stack.block(&[&several]), start + 1);
    let foreign = s.stack.pay(&renewal, bitcoin::Amount::from_sat(700));
    s.stack.mine(2);

    let foreign_out = coins(&foreign, &renewal)[0].outpoint.vout;
    let payments: Vec<Paid> = vec![
        (start, 1, 0, FIRST_PREMIUM + PRICE, good.compute_txid()),
        (start + 1, 1, 0, PRICE, several.compute_txid()),
        (start + 1, 1, 1, 9 * PRICE, several.compute_txid()),
        (start + 1, 1, 2, PRICE + 1, several.compute_txid()),
        (start + 2, 1, foreign_out, 700, foreign.compute_txid()),
    ];
    let found = s.outcomes(root, label).map(|outcome| {
        let reading = outcome?;
        let holder = reading.standing.settled.state.holder.as_ref().map(|h| (h.owner.outpoint.txid, h.expiry));
        Ok::<_, Unknown>((paid(&reading.payments), holder))
    });
    // both sources know the payment below the start height
    let all = s.sources().map(|source| {
        at_one_tip(source, stack::now(), |tip| source.payments(&addresses, start - 1, tip)).map(|(_, all)| all.len())
    });
    let counts = found.each_ref().map(|found| found.as_ref().map(|(payments, holder)| (payments.len(), *holder)));
    let fact =
        format!("payments from {start} on, holder and expiry: {counts:?}; payments from {} on: {all:?}", start - 1);
    // the second renewal meets the maximum term ahead
    let holder = Some((good.compute_txid(), start + 1 + root.numbers.max_ahead));
    let expected = [(); 2].map(|()| Ok((payments.clone(), holder)));
    let one_more = [(); 2].map(|()| Ok(payments.len() + 1));
    equal("REQ-33", "history-from-start-height", (found, all), (expected, one_more), fact);
}

/// REQ-30: a claim counts from the depth on.
fn confirmation_depth(s: &mut Scenario, root: &TestRoot) {
    // the premium of a new label ends one window after the start height
    s.stack.mine_until(root.numbers.start_height + root.numbers.premium_window);
    let (label, script) = ("depth", owner(0x43));
    assert_eq!(s.state(root, label), NameState::Free);
    let (height, claims) = s.claims(root, &[(label, &script)]);
    let waiting = s.read(root, label);
    s.stack.mine(1);
    let counted = s.read(root, label);
    let found = (waiting.standing.state, holder(&waiting));
    let fact = format!("claim at {height}, tip {}: {found:?}", waiting.tip.height);
    equal("REQ-30", "pending-one-block-earlier", found, (NameState::Pending, None), fact);
    let found = (counted.standing.state, holder(&counted), counted.tip.height);
    let expected = (NameState::Held, Some(claims[0].compute_txid()), height + root.numbers.confirmations - 1);
    equal("REQ-30", "counts-at-depth", found, expected, format!("claim at {height}, held at the tip {}", found.2));
}

/// REQ-30: with the depth 6 the grace period ends before the renewal counts.
fn renewal_in_the_last_grace_block(s: &mut Scenario) {
    let root = TestRoot::new(0x52, Numbers { confirmations: 6, ..Numbers::regtest() });
    let (renewed, lapsed, script) = ("renewed", "lapsed", owner(0x44));
    let (height, _) = s.claims(&root, &[(renewed, &script), (lapsed, &script)]);
    let last_grace = height + root.numbers.term_unit + root.numbers.grace;
    s.stack.mine_until(last_grace - 1);
    assert_eq!([renewed, lapsed].map(|label| s.state(&root, label)), [NameState::Grace; 2]);
    let coin = s.fund();
    let renewal = s.wallet.renewal(&coin, &root.addresses(renewed), PRICE);
    assert_eq!(s.stack.block(&[&renewal]), last_grace);

    let mut found = vec![];
    for tip in last_grace..=last_grace + 5 {
        s.stack.mine_until(tip);
        found.push([renewed, lapsed].map(|label| s.state(&root, label)));
    }
    let mut expected = vec![[NameState::Pending, NameState::Free]; 6];
    expected[0] = [NameState::Grace; 2];
    expected[5][0] = NameState::Held;
    let fact = format!("renewal at {last_grace}, then at the next tips with and without it: {found:?}");
    equal("REQ-30", "waiting-renewal-is-pending", found, expected, fact);
}

/// REQ-30: payments without effect at one and at more confirmations.
fn payments_without_effect(s: &mut Scenario, root: &TestRoot) {
    let (label, script) = ("noeffect", owner(0x45));
    let addresses = root.addresses(label);
    let commits = s.commits(root, &[(label, &script)]);
    let (renewal, plain, young) = (s.fund(), s.fund(), s.fund());
    let below_price = s.wallet.claim(&commits[0], &addresses, PRICE - 1, &script);
    let without_commit = s.wallet.claim(&plain, &addresses, PRICE, &script);
    let of_free_name = s.wallet.renewal(&renewal, &addresses, 5 * PRICE);
    let (commit, young) = s.wallet.commit(&young, &root.commit_value(label, &script));
    let too_young = s.wallet.claim(&young, &addresses, PRICE, &script);
    let height = s.stack.block(&[&below_price, &without_commit, &of_free_name, &commit, &too_young]);

    let mut found = vec![];
    for tip in height..height + 3 {
        s.stack.mine_until(tip);
        let reading = s.read(root, label);
        let replay = &reading.standing.confirmed;
        let without = replay.effects.iter().filter(|(_, effect)| effect.is_err()).count();
        found.push((reading.standing.state, without, replay.effects.len()));
    }
    let fact = format!("4 payments at {height} and the state at three tips: {found:?}");
    equal("REQ-30", "payment-without-effect-stays-free", found, vec![(NameState::Free, 4, 4); 3], fact);
}

/// REQ-10 and REQ-29: the root authority spends payments, and the states stay the same.
fn sweep(s: &mut Scenario, root: &TestRoot) {
    let labels = ["bykey", "byscript", "bysmall"];
    let ([by_key, by_script, by_small], script, to) = (labels, owner(0x46), owner(0x47));
    let (height, claims) = s.claims(root, &labels.map(|label| (label, script.as_script())));
    let coin = s.fund();
    let renewal = s.wallet.renewal(&coin, &root.addresses(by_key), PRICE);
    s.stack.block(&[&renewal]);
    s.stack.mine(1);
    let before = labels.map(|label| s.read(root, label));
    assert!(before.iter().all(|reading| reading.standing.state == NameState::Held));

    let paid_to = |tx: &Transaction, address: fn(NameAddresses) -> ScriptBuf, label: &str| {
        coins(tx, &address(root.addresses(label))).remove(0)
    };
    let claimed = paid_to(&claims[0], |a| a.claim, by_key);
    let renewed = paid_to(&renewal, |a| a.renewal, by_key);
    let other = paid_to(&claims[1], |a| a.claim, by_script);
    let spends = [
        ("claim-spent-by-key", &claimed, root.spend_by_key(by_key, Use::Claim, &claimed, &to)),
        ("renewal-spent-by-key", &renewed, root.spend_by_key(by_key, Use::Renewal, &renewed, &to)),
        ("claim-spent-by-script", &other, root.spend_by_script(by_script, Use::Claim, &other, &to)),
    ];
    // the node refuses the witness of another label
    let wrong = root.spend_by_key("other", Use::Claim, &claimed, &to);
    assert!(matches!(s.core.broadcast(&wrong), Err(SourceError::Refused { .. })));
    for (n, (_, payment, tx)) in spends.iter().enumerate() {
        assert_eq!(s.unspent_heights(payment), [Some(()); 2]);
        // both sources send; the node gets each transaction from one of them
        s.sources()[n % 2].broadcast(tx).expect("the node accepts the spend");
    }
    let sweep_height = s.stack.height() + 1;
    s.stack.mine(1);
    s.stack.wait_electrs();
    for (case, payment, tx) in &spends {
        let spent = s.unspent_heights(payment) == [None; 2];
        let places = s.places(&tx.compute_txid());
        let confirmed = places.iter().all(|place| place.is_some_and(|place| place.height == sweep_height));
        let items = tx.input[0].witness.len();
        let fact = format!("{} at {sweep_height}, {items} witness items", tx.compute_txid());
        holds("REQ-10", case, spent && confirmed && items == if case.ends_with("script") { 5 } else { 1 }, fact);
    }

    // a spend with the size of an inner node of a Merkle tree
    let claimed = paid_to(&claims[2], |a| a.claim, by_small);
    let small = root.spend_by_key(by_small, Use::Claim, &claimed, &pay_to_anchor());
    s.stack.block(&[&small]);
    // a Merkle branch does not prove the place of this spend
    s.stack.wait_electrs();
    let place = at_one_tip(&s.electrum, stack::now(), |tip| s.electrum.place(&small.compute_txid(), tip));
    assert_eq!(place, Err(ProofError::NodeSize.into()));
    let expiry = before[0].standing.settled.state.holder.as_ref().map(|holder| holder.expiry);
    assert_eq!((expiry, small.base_size()), (Some(height + 40), 64));
    let state = |reading: Reading| (reading.payments, reading.standing.state, reading.standing.settled.state);
    let after = labels.map(|label| s.outcomes(root, label).map(|outcome| outcome.map(state)));
    let expected = before.map(state).map(|state| [Ok(state.clone()), Ok(state)]);
    let short = after.each_ref().map(|[node, _]| node.as_ref().ok().map(|(all, state, _)| (all.len(), *state)));
    let fact =
        format!("payments and states of three names after 4 spends, one of {} bytes: {short:?}", small.base_size());
    equal("REQ-29", "same-state-after-sweep", after, expected, fact);
}

/// REQ-35: the claim of one party leaves the chain, and the claim of a rival confirms.
fn reorganization(s: &mut Scenario, root: &TestRoot) {
    let (label, first, rival) = ("contested", owner(0x48), owner(0x49));
    let commits = s.commits(root, &[(label, &first), (label, &rival)]);
    let addresses = root.addresses(label);
    let claim = s.wallet.claim(&commits[0], &addresses, PRICE, &first);
    let other = s.wallet.claim(&commits[1], &addresses, PRICE, &rival);
    let height = s.stack.block(&[&claim]);
    s.stack.mine(1);
    let before = s.read(root, label);
    assert_eq!((before.standing.state, holder(&before)), (NameState::Held, Some(claim.compute_txid())));

    let removed = s.stack.best_hash();
    s.stack.remove_blocks(height);
    // the blocks leave out the claim, which waits in the mempool again
    for _ in 0..3 {
        s.stack.block(&[]);
    }
    let after = s.read(root, label);
    assert!(s.core.block_hash(height + 1).expect("a block") != removed);
    let found = (after.standing.state, after.payments.len(), holder(&after));
    let fact = format!("claim at {height} removed: {found:?} at the tip {}", after.tip.height);
    equal("REQ-35", "reorganization-removes-claim", found, (NameState::Free, 0, None), fact);

    let rival_height = s.stack.block(&[&other]);
    // this block takes the first claim from the mempool
    s.stack.mine(1);
    let last = s.read(root, label);
    let found = (last.standing.state, holder(&last), last.payments.len());
    let fact = format!("claim {} at {rival_height}, the first claim follows without effect", other.compute_txid());
    equal("REQ-35", "rival-claim-becomes-holder", found, (NameState::Held, Some(other.compute_txid()), 2), fact);
}

impl Scenario {
    /// If each source shows the output as unspent.
    fn unspent_heights(&self, coin: &Coin) -> [Option<()>; 2] {
        self.sources().map(|source| {
            let read = at_one_tip(source, stack::now(), |tip| source.unspent_output(&coin.outpoint, tip));
            read.expect("an answer").1.map(|unspent| assert_eq!(unspent.output, coin.output))
        })
    }

    fn places(&self, txid: &Txid) -> [Option<Place>; 2] {
        self.sources()
            .map(|source| at_one_tip(source, stack::now(), |tip| source.place(txid, tip)).expect("an answer").1)
    }
}

/// Unspent outputs, transactions in the mempool and fee rates, with the same answers from both sources.
fn outputs(s: &mut Scenario) {
    // keys 1 and 3 have an output, and more unused keys follow than the gap allows
    let scripts: Vec<_> = (1..=8).map(|n| owner(0x60 + n)).collect();
    let gap = 3;
    let (one, two) = (s.fund(), s.fund());
    let to_scripts = |s: &Scenario, coin: &Coin, places: &[usize]| {
        let mut outputs: Vec<_> = places.iter().map(|n| output(OWNER_VALUE, scripts[*n].clone())).collect();
        outputs.push(output(100_000 - FEE - OWNER_VALUE * places.len() as u64, s.wallet.script()));
        s.wallet.sign(2, &[(coin, bitcoin::Sequence::MAX)], outputs)
    };
    let first = to_scripts(s, &one, &[0, 2, 7]);
    let height = s.stack.block(&[&first]);
    let waiting = to_scripts(s, &two, &[0]);
    s.core.broadcast(&waiting).expect("the node accepts the payment");
    // sends an output of the first key again, so the mempool spends it
    let keys = TestWallet::new(0x61);
    let coin = coins(&first, &scripts[0]).remove(0);
    let spend = keys.sign(2, &[(&coin, bitcoin::Sequence::MAX)], vec![output(OWNER_VALUE / 2, scripts[1].clone())]);
    s.electrum.broadcast(&spend).expect("the node accepts the spend");
    s.electrum.broadcast(&spend).expect("the node knows the spend");
    s.stack.wait_electrs();
    stack::wait("the server sees the mempool", || s.electrum.spender(&coin.outpoint) == Ok(Some(spend.compute_txid())));

    let unspent = |source: &dyn Source, scripts: &[ScriptBuf], gap| {
        let read = at_one_tip(source, stack::now(), |tip| source.unspent(scripts, gap, tip));
        let mut found = read.expect("an answer").1;
        found.sort_by_key(|u| u.outpoint);
        found.into_iter().map(|u| (u.outpoint.txid, u.outpoint.vout, u.output, u.height)).collect::<Vec<_>>()
    };
    let expected = |places: &[(u32, usize)]| {
        let one =
            |(vout, n): &(u32, usize)| (first.compute_txid(), *vout, output(OWNER_VALUE, scripts[*n].clone()), height);
        places.iter().map(one).collect::<Vec<_>>()
    };
    let all = expected(&[(0, 0), (1, 2), (2, 7)]);
    assert_eq!(unspent(&s.core, &scripts, gap), all);
    assert_eq!(unspent(&s.electrum, &scripts, 100), all);
    // the server stops before the last key
    assert_eq!(unspent(&s.electrum, &scripts, gap), expected(&[(0, 0), (1, 2)]));

    let second = coins(&first, &scripts[2]).remove(0).outpoint;
    let unknown = bitcoin::OutPoint { txid: first.compute_wtxid().to_raw_hash().into(), vout: 0 };
    assert_eq!(s.places(&first.compute_txid()), [Some(Place { height, index: 1 }); 2]);
    assert_eq!((s.places(&spend.compute_txid()), s.places(&unknown.txid)), ([None; 2], [None; 2]));
    for source in s.sources() {
        assert_eq!(source.spender(&coin.outpoint), Ok(Some(spend.compute_txid())));
        assert_eq!((source.spender(&second), source.spender(&unknown)), (Ok(None), Ok(None)));
        assert_eq!(source.transaction(&spend.compute_txid()), Ok(Some(spend.clone())));
        assert_eq!(source.transaction(&unknown.txid), Ok(None));
        assert_eq!(source.fee_rate(), Ok(None), "a new node has no estimate");
        assert!(matches!(source.broadcast(&too_large(&spend)), Err(SourceError::Refused { .. })));
        let one = |outpoint| {
            at_one_tip(source, stack::now(), |tip| source.unspent_output(outpoint, tip)).expect("an answer").1
        };
        // the spend in the mempool does not count here
        assert_eq!(one(&coin.outpoint).map(|unspent| unspent.height), Some(height));
        let in_mempool = coins(&waiting, &scripts[0]).remove(0).outpoint;
        assert_eq!((one(&in_mempool), one(&unknown)), (None, None));
    }
    println!("both sources give the same unspent outputs, places and spends at the height {height}");
}

/// A spend of the same output that creates coins.
fn too_large(spend: &Transaction) -> Transaction {
    let mut tx = spend.clone();
    tx.output[0].value = bitcoin::Amount::from_sat(OWNER_VALUE * 2);
    tx
}
