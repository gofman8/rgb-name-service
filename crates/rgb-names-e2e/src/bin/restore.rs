//! A new wallet from the seed: which names come back, and when an asset can move again.
use std::collections::BTreeSet;
use std::sync::Arc;

use bitcoin::{OutPoint, Txid};
use rgb_lib::Assignment::Fungible;
use rgb_lib::ConsignmentExt;
use rgb_names::numbers::Numbers;
use rgb_names::token::name_token;
use rgb_names_chain::electrum::script_hash;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::proxy::ElectrumLine;
use rgb_names_e2e::restored::RATE;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::{AssetWallet, Home, IssuedRoot, Proxy, Servers, Stack, StoppingSource, TestWallet};
use rgb_names_wallet::store::Attempt;
use rgb_names_wallet::transactions::Coin;
use rgb_names_wallet::{End, News, ReceiveRequest, Wait, WalletError};
use serde_json::json;

/// One term unit of a label with five or more characters.
const PRICE: u64 = 1_000;
const FUNDS: u64 = 40_000;
/// The units of the other asset in one transfer to a wallet, and in one from it.
const TAKEN: u64 = 100;
const SENT: u64 = 5;
/// More scripts than a scan of rgb-lib skips.
const UNUSED: usize = 25;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    servers: Servers,
    other: AssetWallet,
    asset: String,
}

fn main() {
    let stack = Stack::from_env();
    // the depth leaves room for a block between the first confirmation of a claim and its import
    let numbers = Numbers { start_height: 100, confirmations: 3, term_unit: 200, max_ahead: 450, ..Numbers::regtest() };
    let (root, servers) = (IssuedRoot::new(numbers), Servers::of(&stack));
    let other = AssetWallet::new(&stack, &servers);
    let asset = other.issue(&[TAKEN; 10]);
    let mut s = Scenario { stack, root, servers, other, asset };
    scans(&s);
    names(&mut s);
    hidden(&s);
    commits(&s);
    claims(&mut s);
}

impl Scenario {
    fn home(&self) -> Home {
        let home = Home::new(&self.root, &self.servers);
        home.fund(&self.stack, 3, FUNDS);
        home
    }

    /// The wallet gives out scripts that nobody pays.
    fn unused(&self, home: &Home) {
        for _ in 0..UNUSED {
            let request = ReceiveRequest { valid: 2, ..Default::default() };
            home.open().receive_asset(&request, now()).expect("an invoice");
        }
    }

    fn restore(&self, home: &Home, labels: &[&str]) -> (Home, String) {
        self.restore_with(&self.servers, home, labels)
    }

    fn restore_with(&self, servers: &Servers, home: &Home, labels: &[&str]) -> (Home, String) {
        let (home, printed) = home.restore(&self.root, servers, labels, None);
        (home, printed.expect("a restored wallet"))
    }

    /// The Electrum server alone, without the node.
    fn electrum(&self) -> Servers {
        Servers { core: None, ..Servers::of(&self.stack) }
    }

    /// The owner output of a name and the ID of its token, as the chain shows them.
    fn holder(&self, label: &str) -> (OutPoint, String) {
        let reading = self.root.test.read(&self.stack.core(), label).expect("a known state");
        let holder = reading.standing.settled.state.holder.expect("a holder").owner.outpoint;
        let token = name_token(&self.root.root, label, holder).expect("a token");
        (holder, token.contract_id().to_string())
    }

    /// True if the program shows the name with its token and its owner output is unspent.
    fn shows(&self, home: &Home, label: &str) -> bool {
        let (output, id) = self.holder(label);
        let names = home.call("names", &[]).expect("the names");
        let line = names.lines().find(|line| line.starts_with(&format!("{label}: until height ")));
        line.is_some_and(|line| line.ends_with(&id)) && self.stack.is_unspent(&output)
    }

    /// What the program does at a send and a blind receive, apart from this refusal.
    fn passes(&mut self, home: &Home, refusal: &WalletError) -> Vec<String> {
        let (before, refusal) = (self.stack.mempool(), refusal.to_string());
        let send = home.order(&mut self.other, &self.asset, SENT).map(|txid| txid.to_string());
        let answers = [send, home.call("receive", &["--blind"])];
        let sent = self.stack.mempool().into_iter().filter(|txid| !before.contains(txid)).map(|txid| txid.to_string());
        let other = |answer: Result<String, String>| match answer {
            Err(error) if error.contains(&refusal) => None,
            Ok(text) | Err(text) => Some(text),
        };
        answers.into_iter().filter_map(other).chain(sent).collect()
    }

    /// The program, which each call starts again, refuses a send and a blind receive because of the claim.
    fn waits(&mut self, home: &Home, case: &str, claim: Txid) {
        let passed = self.passes(home, &WalletError::ClaimOnItsWay(claim));
        let depth = self.stack.confirmations(&claim);
        let fact = format!("the seed alone: no send and no blind receive at {depth} confirmations of {claim}");
        equal("RUN-08", case, passed, vec![], fact);
    }

    /// Sends the other asset. The first call can order the free output that the transfer needs.
    fn send(&mut self, home: &Home) -> Txid {
        let txid = home.order(&mut self.other, &self.asset, SENT).unwrap_or_else(|error| {
            assert!(error.contains(&WalletError::NoFreeOutput.to_string()), "{error}");
            home.call("advance", &[]).expect("a free output");
            self.stack.mine(1);
            self.stack.wait_electrs();
            home.order(&mut self.other, &self.asset, SENT).expect("a transfer")
        });
        home.finish(&self.stack, &mut self.other, &txid);
        txid
    }
}

/// Names that stayed, moved and belong to others, and the other asset of the wallet.
fn names(s: &mut Scenario) {
    println!("the names of two wallets and of another one");
    let (first, far) = (s.home(), s.home());
    let foreign = TestWallet::new(0x51);
    let coin = foreign.fund(&s.stack, 1, 20_000).remove(0);
    s.unused(&far);
    first.commit(&s.stack, "alice");
    first.commit(&s.stack, "moved");
    far.commit(&s.stack, "distant");
    let value = s.root.test.commit_value("foreign", &foreign.script());
    let (commit, coin) = foreign.commit(&coin, &value);
    s.stack.block(&[&commit]);
    s.stack.mine(3);
    let claim = foreign.claim(&coin, &s.root.test.addresses("foreign"), PRICE, &foreign.script());
    first.claim(&s.stack);
    far.claim(&s.stack);
    s.stack.block(&[&claim]);
    s.stack.mine(1);
    first.import(&s.stack);
    far.import(&s.stack);
    s.stack.mine(1);
    let (moved, moved_id) = s.holder("moved");
    first.sell(&s.stack, &s.servers, &moved_id, &mut s.other);
    assert_eq!((s.other.balance(&moved_id), s.stack.is_unspent(&moved)), (1, false));

    println!("another asset comes and goes");
    first.retry(|wallet| wallet.create_outputs(2, Some(2)));
    s.stack.mine(1);
    first.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let before = s.other.balance(&s.asset);
    let txid = s.send(&first);
    assert_eq!(s.other.balance(&s.asset), before + SENT);
    let (output, id) = s.holder("alice");
    let invoice = s.other.invoice();
    let refusal = first.call("send-asset", &[&invoice, "--asset", &id]).expect_err("a token of a name");
    assert!(refusal.contains(&WalletError::NameToken("alice".into()).to_string()), "{refusal}");
    let fact = format!("{output} is unspent after {TAKEN} units came and {SENT} left with {txid}");
    holds("REQ-62", "other-asset-leaves-token", s.shows(&first, "alice"), fact);
    let rest = first.open().token_output(&s.asset).expect("an answer").expect("the rest of the asset");

    println!("a new wallet from the seed");
    let (again, printed) = s.restore(&first, &["alice", "moved", "foreign"]);
    let (output, id) = s.holder("alice");
    let fact = format!("the program shows {id} on {output} in a new wallet");
    holds("RUN-08", "unmoved-name-restored-from-seed", s.shows(&again, "alice"), fact);
    let moved = ["moved", "foreign"].map(|label| printed.contains(&format!("{label}: ended: {}", End::Moved)));
    let fact = format!("moved and foreign named as such: {moved:?}, and alice is in the wallet");
    holds("RUN-08", "moved-name-does-not-block", moved == [true; 2] && s.shows(&again, "alice"), fact);

    println!("the seed does not show what the other coloured outputs hold");
    again.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let unknown = again.open().unknown_outputs().expect("the outputs");
    assert!(unknown.contains(&rest) && !unknown.contains(&output), "{unknown:?}");
    let listed = unknown.iter().all(|output| printed.contains(&output.to_string()));
    let passed = s.passes(&again, &WalletError::Locked(unknown.clone()));
    let fact = format!("{} outputs listed, {rest} with {} units too, and no send", unknown.len(), TAKEN - SENT);
    equal("RUN-08", "unknown-output-locks-sends", (passed, listed), (vec![], true), fact);
    let accepted = again.call("accept-loss", &[]).expect("the user accepts the loss");
    assert!(unknown.iter().all(|output| accepted.contains(&output.to_string())), "{accepted}");
    let txid = s.send(&again);
    let fact = format!("{output} is unspent after {txid}, the first send of the restored wallet");
    holds("REQ-62", "send-after-restore-leaves-token", s.shows(&again, "alice"), fact);

    println!("an Electrum server that is one block late can hide an output");
    let (late, old) = (Proxy::electrum(s.stack.port(), s.stack.electrs()), s.stack.height());
    s.stack.mine(1);
    s.stack.wait_electrs();
    late.end_at(s.stack.electrs(), old);
    let servers = Servers { electrum: late.address(), ..Servers::of(&s.stack) };
    let (home, printed) = s.restore_with(&servers, &first, &["alice"]);
    let error = WalletError::ServerLate { server: old, tip: old + 1 }.to_string();
    let refused = home.call("accept-loss", &[]).expect_err("a refused step");
    assert!(printed.contains(&error) && refused.contains(&error), "{printed}");
    late.honest();
    let printed = home.call("advance", &[]).expect("a step");
    assert!(printed.contains(&rest.to_string()), "{printed}");

    println!("a name behind {UNUSED} unused scripts, whose label the user finds later");
    let (again, _) = s.restore(&far, &[]);
    assert_eq!(again.call("names", &[]), Ok("".into()));
    again.call("find", &["distant"]).expect("the name");
    assert!(s.shows(&again, "distant"));

    println!("a name of the first copy behind {UNUSED} more scripts, after the scan of the second one");
    s.unused(&far);
    far.commit(&s.stack, "farther");
    s.stack.mine(1);
    far.claim(&s.stack);
    far.import(&s.stack);
    again.open().find(&["farther".into()], None, now()).expect("an order");
    assert_eq!(again.advance(&s.stack), [News::Waits(Wait::Start)]);
    again.call("advance", &[]).expect("the name");
    assert!(s.shows(&again, "farther"));
}

/// A server that leaves transactions out is no proof that the token of a name moved.
fn hidden(s: &Scenario) {
    println!("an Electrum server that hides the owner output");
    let server = Proxy::electrum(s.stack.port(), s.stack.electrs());
    let servers = Servers { electrum: server.address(), core: None, ..Servers::of(&s.stack) };
    let home = Home::new(&s.root, &servers);
    home.fund(&s.stack, 1, FUNDS);
    home.commit(&s.stack, "hidden");
    s.stack.mine(1);
    let attempt = home.open().state().names["hidden"].attempt.clone().expect("a commit");
    let shown = [&s.root.test.addresses("hidden").claim, &attempt.commit.tx.output[1].script_pubkey]
        .map(|script| json!(script_hash(script)));
    let (mut line, height) = (ElectrumLine::open(s.stack.electrs()).expect("a connection"), s.stack.height());
    server.change(
        move |method, params, answer| {
            if shown.contains(&params[0]) { answer.into() } else { line.cut(height, method, params, answer) }
        },
    );
    home.claim(&s.stack);
    s.stack.mine(s.root.root.numbers().confirmations);
    assert_eq!(home.advance(&s.stack), [News::Waits(Wait::OwnerOutput)]);
    let (again, printed) = s.restore_with(&servers, &home, &["hidden"]);
    assert!(printed.contains(&format!("hidden: {}", News::Waits(Wait::OwnerOutput))), "{printed}");
    server.honest();
    for wallet in [&home, &again] {
        wallet.call("advance", &[]).expect("the name");
        assert!(s.shows(wallet, "hidden"));
    }
}

/// A restored wallet scans the node once for each block, and again when the user asks for a name.
fn scans(s: &Scenario) {
    println!("the scans of a restored wallet");
    let node = Proxy::core(s.stack.port(), s.servers.core.as_deref().expect("a node"));
    let servers = Servers { core: Some(node.address()), ..Servers::of(&s.stack) };
    let (home, _) = s.restore_with(&servers, &s.home(), &["nobody"]);
    let scans = |work: &dyn Fn()| {
        node.honest();
        work();
        node.calls().iter().filter(|(method, _)| method == "scantxoutset").count()
    };
    let advance = || drop(home.advance(&s.stack));
    assert_eq!(scans(&advance), 0);
    s.stack.mine(1);
    assert!(scans(&advance) > 0);
    assert_eq!(scans(&advance), 0);
    home.call("find", &["somebody"]).expect("a look");
    assert_eq!(scans(&advance), 0);
    home.open().find(&["anybody".into()], None, now()).expect("an order");
    assert!(scans(&advance) > 0);
}

/// The bitcoin of a commit whose registration only the lost wallet knew.
fn commits(s: &Scenario) {
    let node = || Servers::of(&s.stack);
    // the second name of a wallet has a later commit key
    let variants =
        [(true, node(), &["early", "later"][..]), (false, node(), &["early"]), (true, s.electrum(), &["early"])];
    for (confirmed, servers, labels) in variants {
        let reader = if servers.core.is_some() { "node" } else { "Electrum server" };
        println!("a restore between commit and claim, commit confirmed: {confirmed}, seen by the {reader}");
        let lost = s.home();
        labels.iter().for_each(|label| lost.commit(&s.stack, label));
        let names = lost.open().state().names.clone();
        let attempts: Vec<Attempt> = names.into_values().filter_map(|name| name.attempt).collect();
        let commits: Vec<Coin> = attempts.iter().filter_map(Attempt::coin).collect();
        if confirmed {
            s.stack.mine(1);
        }
        let (mut home, _) = s.restore_with(&servers, &lost, labels);
        if !confirmed {
            // the node shows an unconfirmed commit to nobody who asks for its output
            assert_eq!(s.stack.mempool(), [commits[0].outpoint.txid]);
            s.stack.mine(1);
            // a stop after the write and before the broadcast, then a start
            home.use_source(Some(Arc::new(StoppingSource::before(s.stack.core(), 1))));
            assert!(matches!(home.try_advance(&s.stack)[..], [News::Failed(WalletError::Source(_))]));
            home.use_source(None);
            let sweeps = home.open().state().restore.clone().expect("an open restore").sweeps;
            assert_eq!((s.stack.mempool(), sweeps.len()), (vec![], 1));
            home.advance(&s.stack);
            assert_eq!(s.stack.mempool(), [sweeps[0].txid()]);
        }
        let sweeps: Vec<_> = s.stack.mempool().iter().map(|txid| s.stack.transaction(txid)).collect();
        let swept: BTreeSet<OutPoint> = sweeps.iter().map(|sweep| sweep.input[0].previous_output).collect();
        s.stack.mine(1);
        s.stack.wait_electrs();
        let money = home.open().balance().expect("a balance").confirmed;
        let committed: u64 = commits.iter().map(|commit| commit.output.value.to_sat()).sum();
        let returned: u64 = sweeps.iter().map(|sweep| sweep.output[0].value.to_sat()).sum();
        let fees = attempts.iter().map(|attempt| attempt.commit.fee).sum::<u64>() + committed - returned;
        let keys: Vec<u32> = attempts.iter().map(|attempt| attempt.key).collect();
        let size: u64 = sweeps.iter().map(|sweep| sweep.vsize() as u64).sum();
        let fact = format!(
            "{returned} of {committed} sat at the commit keys {keys:?} are back after {size} vB: {money} of {} sat",
            3 * FUNDS
        );
        let expected =
            (commits.iter().map(|commit| commit.outpoint).collect(), committed - RATE * size, 3 * FUNDS - fees);
        equal("RUN-08", "commit-money-restored", (swept, returned, money), expected, fact);
    }
}

/// Restores while the claim is on its way. Without the wait the next send would spend the owner output.
fn claims(s: &mut Scenario) {
    println!("the claim of one wallet waits in the mempool, the claim of the other has one confirmation");
    let lost = ["carol", "david"].map(|label| (label, s.home()));
    for (label, home) in &lost {
        home.commit(&s.stack, label);
    }
    s.stack.mine(1);
    let [waiting, shallow] = lost.map(|(label, home)| {
        home.claim(&s.stack);
        let attempt = home.open().state().names[label].attempt.clone().expect("a registration");
        (label, home, attempt.claim.expect("a claim").tx)
    });
    s.stack.block(&[&shallow.2]);
    s.stack.wait_electrs();
    let [first, second] = [&waiting, &shallow].map(|(label, home, claim)| {
        let (home, _) = s.restore(home, &[label]);
        (home, claim.compute_txid())
    });
    // the Electrum server alone shows the claim in the mempool too
    let (third, _) = s.restore_with(&s.electrum(), &waiting.1, &[waiting.0]);
    let answer = third.call("receive", &["--blind"]);
    // another asset arrives, and the claim still waits
    let taken = [&first.0, &second.0].map(|home| home.take_from(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN)));
    s.stack.block(&[&taken[0], &taken[1]]);
    for home in [&first.0, &second.0] {
        home.settle(&s.stack, &mut s.other);
    }
    let depth = |s: &Scenario, claim: &bitcoin::Transaction| s.stack.confirmations(&claim.compute_txid());
    assert_eq!((depth(s, &waiting.2), depth(s, &shallow.2)), (0, 2));
    let [unconfirmed, below] = ["unconfirmed", "shallow"].map(|claim| format!("{claim}-claim-imported-before-send"));
    s.waits(&first.0, &unconfirmed, first.1);
    s.waits(&second.0, &below, second.1);
    let text = answer.expect_err("a refused receive");
    assert!(text.contains(&WalletError::ClaimOnItsWay(first.1).to_string()), "{text}");
    s.stack.mine(1);
    s.stack.wait_electrs();
    assert_eq!((depth(s, &waiting.2), depth(s, &shallow.2)), (1, 3));
    s.waits(&first.0, &unconfirmed, first.1);

    println!("the tokens");
    let txid = s.send(&second.0);
    let fact = format!("the seed alone: {txid} followed the import of the token of {}", second.1);
    holds("RUN-08", &below, s.shows(&second.0, "david"), fact);
    while depth(s, &waiting.2) < 3 {
        s.stack.mine(1);
    }
    s.stack.wait_electrs();
    let txid = s.send(&first.0);
    let fact = format!("the seed alone: {txid} followed the import of the token of {}", first.1);
    holds("RUN-08", &unconfirmed, s.shows(&first.0, "carol"), fact);
    third.call("advance", &[]).expect("the token of the third wallet");
    assert!(s.shows(&third, "carol"));
    for home in [&first.0, &second.0] {
        s.stack.wait_electrs();
        home.call("advance", &[]).expect("a free output");
        s.stack.mine(1);
        s.stack.wait_electrs();
        let invoice = home.call("receive", &["--blind"]).expect("a blind receive after the import");
        assert!(invoice.contains("utxob:"), "{invoice}");
    }
}
