//! Servers whose answers are lost, wrong or refused, and a stranger who fills the public script of a commit. The wallet
//! never pays twice, asks before a high fee, and goes on with everything that it can see.
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{ScriptBuf, Sequence, Txid};
use rgb_names::numbers::Numbers;
use rgb_names_chain::electrum::script_hash;
use rgb_names_e2e::home::rgb_proxy;
use rgb_names_e2e::stack::{address, now};
use rgb_names_e2e::test_wallet::output;
use rgb_names_e2e::{Home, IssuedRoot, Proxy, Reply, Servers, Stack, TestWallet};
use rgb_names_wallet::decide::Reason;
use rgb_names_wallet::{Deed, News, Wait, WalletError};
use serde_json::json;

const FUNDS: u64 = 100_000;
/// Longer than an unconfirmed transaction stays in the mempools.
const DAYS: u64 = 15 * 24 * 60 * 60;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    electrum: Proxy,
}

impl Scenario {
    /// The names come from the Electrum server alone.
    fn servers(&self) -> Servers {
        Servers { electrum: self.electrum.address(), core: None, rgb_proxy: rgb_proxy() }
    }

    fn output(&self, home: &Home, label: &str) -> rgb_names_wallet::transactions::Coin {
        let attempt = home.open().state().names[label].attempt.clone().expect("an open registration");
        attempt.coin().expect("the output of the commit")
    }

    /// The waiting transactions that pay the script.
    fn payments(&self, script: &ScriptBuf) -> Vec<Txid> {
        let pays = |txid: &Txid| self.stack.transaction(txid).output.iter().any(|o| o.script_pubkey == *script);
        self.stack.mempool().into_iter().filter(pays).collect()
    }

    /// The server refuses everything about these scripts, as a small server does with a long history.
    fn refuse(&self, scripts: &[&ScriptBuf]) {
        let hashes: Vec<String> = scripts.iter().map(|script| script_hash(script)).collect();
        self.electrum.change(move |method, params, answer| {
            let asked = method.starts_with("blockchain.scripthash.") && hashes.iter().any(|hash| params[0] == **hash);
            if asked { Reply::Error(1, "history too large".into()) } else { answer.into() }
        });
    }
}

fn main() {
    let stack = Stack::from_env();
    // the premium is over at the first claim
    let root = IssuedRoot::new(Numbers { start_height: 100, ..Numbers::regtest() });
    let electrum = Proxy::electrum(stack.port(), stack.electrs());
    let s = Scenario { stack, root, electrum };
    lost_answer(&s);
    wrong_estimate(&s);
    let home = Home::new(&s.root, &s.servers());
    home.fund(&s.stack, 4, FUNDS);
    s.stack.mine_until(s.stack.height().max(116));
    long_history(&s, &home);
    small_coin(&s);
}

/// The server takes a payment and the answer is lost.
fn lost_answer(s: &Scenario) {
    println!("a payment whose answer is lost");
    let home = Home::new(&s.root, &s.servers());
    home.fund(&s.stack, 2, FUNDS);
    let script = TestWallet::new(0x61).script();
    let to = address(&script).to_string();
    let pay = |rate: &str| home.call("send", &[&to, "--amount", "30000", "--fee-rate", rate]);
    let gone = AtomicBool::new(false);
    s.electrum.change(move |method, _, answer| {
        if method == "blockchain.transaction.broadcast" {
            gone.store(true, Ordering::SeqCst);
        }
        if gone.load(Ordering::SeqCst) { Reply::Raw(vec![]) } else { answer.into() }
    });
    let error = pay("2").expect_err("no answer");
    s.electrum.honest();
    let sent = s.payments(&script);
    let first = sent.first().expect("a payment").to_string();
    assert!(sent.len() == 1 && error.contains(&first) && error.contains("perhaps on its way"), "{error}");
    let status = home.call("status", &[]).expect("a status");
    let waits = home.call("advance", &[]).expect("the open work");
    assert!(status.contains(&first) && waits.contains(&first), "{status}\n{waits}");
    for rate in ["2", "1"] {
        let error = pay(rate).expect_err("the payment runs");
        assert!(error.contains(&first), "{error}");
    }
    assert_eq!(s.payments(&script), sent);

    println!("a higher fee for the payment, and its end");
    let printed = pay("5").expect("the next version");
    let second = s.payments(&script);
    let size = s.stack.transaction(&second[0]).vsize();
    assert_eq!((second.len(), second != sent), (1, true));
    assert_eq!(printed, format!("{}\nfee: {} sat\n", second[0], 5 * size));
    home.call("take-back", &[&second[0].to_string()]).expect("a replacement");
    let [back] = s.stack.mempool()[..] else { panic!("not one transaction") };
    assert_eq!(s.payments(&script), []);
    s.stack.mine(1);
    assert!(matches!(home.advance(&s.stack)[..], [News::Waits(Wait::Depth { .. })]));
    s.stack.mine(1);
    assert_eq!(home.advance(&s.stack), [News::Did(Deed::Back(back))]);
    let wallet = home.open().balance().expect("a balance").confirmed;
    assert!(home.open().state().sends.is_empty() && wallet > 2 * FUNDS - 3_000, "{wallet}");
}

/// Without a rate of the user the wallet pays no fee that a wrong estimate makes high.
fn wrong_estimate(s: &Scenario) {
    println!("an estimate of 9,000 sat/vB");
    let home = Home::new(&s.root, &s.servers());
    home.fund(&s.stack, 2, 5_000_000);
    let estimate = |sat: f64| {
        s.electrum.change(move |method, _, answer| match method {
            "blockchain.estimatefee" => Reply::Result(json!(sat / 1e5)),
            _ => answer.into(),
        });
    };
    let to = address(&TestWallet::new(0x62).script()).to_string();
    let pay = || home.call("send", &[&to, "--amount", "5000"]);
    home.open().register("early", None, now()).expect("a free name");
    for sat in [9_000.0, 301.0, 20_000.0] {
        estimate(sat);
        let error = pay().expect_err("no fee rate");
        assert!(error.contains("set a fee rate"), "{error}");
        assert_eq!(home.advance(&s.stack), [News::Waits(Wait::FeeRate)]);
        assert_eq!(home.open().create_outputs(1, None), Err(WalletError::NoFeeRate));
    }
    assert_eq!(s.stack.mempool(), []);
    estimate(3.0);
    let printed = pay().expect("a payment");
    let size = s.stack.transaction(&s.stack.mempool()[0]).vsize();
    assert!(printed.ends_with(&format!("\nfee: {} sat\n", 3 * size)), "{printed}");
    s.electrum.honest();
    home.open().give_up("early", None).expect("an order");
    s.stack.mine(1);
}

/// The server refuses the long history of the scripts of two commits, which any stranger can make long.
fn long_history(s: &Scenario, home: &Home) {
    println!("a server that refuses the scripts of two commits");
    home.commit(&s.stack, "alice");
    s.stack.mine(3);
    home.claim(&s.stack);
    let (asset, _) = home.import(&s.stack);
    s.stack.mine(1);
    home.advance(&s.stack);
    s.stack.mine(1);
    s.stack.wait_electrs();
    let other = Home::new(&s.root, &s.servers());
    other.fund(&s.stack, 1, FUNDS);
    home.commit(&s.stack, "bobby");
    other.commit(&s.stack, "carol");
    let (bobby, carol) = (s.output(home, "bobby"), s.output(&other, "carol"));
    s.refuse(&[&bobby.output.script_pubkey, &carol.output.script_pubkey]);
    s.stack.mine(3);
    home.claim(&s.stack);
    home.import(&s.stack);
    let max = s.root.root.numbers().commit_max;
    s.stack.mine(max - s.stack.confirmations(&carol.outpoint.txid));
    let news = other.advance(&s.stack);
    let back = |news: &News| matches!(news, News::Did(Deed::Cancel { reason: Reason::Age, .. }));
    assert!(news.iter().any(back), "{news:?}");
    s.stack.mine(1);
    assert!(!s.stack.is_unspent(&carol.outpoint) && !s.stack.is_unspent(&bobby.outpoint));

    println!("a restore from the seed at this server");
    let (new, printed) = home.restore(&s.root, &s.servers(), &["alice", "bobby"], None);
    let printed = printed.expect("a restored wallet");
    assert!(printed.contains("another server or an own node can show it"), "{printed}");
    let held = new.open().status(now()).expect("a status");
    assert!(held.iter().all(|name| name.own.is_some()) && held.len() == 2, "{held:?}");
    assert_eq!(held[0].own.as_ref(), Some(&asset));
    // the refused script can hide a claim on its way, so the assets wait for the user
    assert!(new.open().state().restore.as_ref().is_some_and(|restore| restore.locked));
    new.open().accept_loss(now()).expect("the user decides");
    s.stack.wait_electrs();
    new.open().create_outputs(1, Some(2)).expect("a new output");
    s.electrum.honest();
    s.stack.mine(1);
    new.advance(&s.stack);
    assert_eq!(new.open().state().restore.as_ref().map(|restore| restore.locked), Some(false));

    println!("a backup that does not reach its file");
    assert_eq!(home.open().needs_backup(), Ok(true));
    home.backup("first");
    assert_eq!(home.open().needs_backup(), Ok(false));
    let password = home.files().join("password");
    let result = home.open().backup(&home.files().join("missing/backup"), &password);
    assert!(matches!(result, Err(WalletError::File { .. })), "{result:?}");
    assert_eq!(home.open().needs_backup(), Ok(true));
    home.backup("second");
    assert_eq!(home.open().needs_backup(), Ok(false));
}

/// A stranger pays the public script of an old commit less than its fee. The restore still ends, and an own node gets
/// one scan for each block.
fn small_coin(s: &Scenario) {
    println!("a small coin on the script of an old commit");
    let node = Proxy::core(s.stack.port(), s.stack.core_url().trim_start_matches("http://"));
    let servers = Servers { core: Some(node.address()), ..Servers::of(&s.stack) };
    let home = Home::new(&s.root, &servers);
    home.fund(&s.stack, 2, FUNDS);
    home.commit(&s.stack, "david");
    let script = s.output(&home, "david").output.script_pubkey;
    s.stack.mine(3);
    home.claim(&s.stack);
    home.import(&s.stack);
    let stranger = TestWallet::new(0x63);
    let coin = stranger.fund(&s.stack, 1, 20_000).remove(0);
    let dust =
        stranger.sign(2, &[(&coin, Sequence::MAX)], vec![output(330, script), output(18_000, stranger.script())]);
    s.stack.rpc("sendrawtransaction", json!([serialize_hex(&dust)]));
    s.stack.mine(2);
    let (new, printed) = home.restore(&s.root, &servers, &["david"], None);
    printed.expect("a restored wallet");
    let advance = |time: u64| {
        s.stack.wait_electrs();
        let reports = new.open().advance(now() + time).expect("a state on the disk");
        reports.iter().for_each(|report| println!("  height {}, {report}", s.stack.height()));
    };
    advance(0);
    s.stack.mine(1);
    node.honest();
    (0..4).for_each(|_| advance(0));
    let scans = |(method, params): &(String, serde_json::Value)| method == "scantxoutset" && params[0] == "start";
    assert_eq!(node.calls().iter().filter(|call| scans(call)).count(), 1);
    assert!(new.open().state().restore.as_ref().is_some_and(|restore| restore.sweeps.is_empty()));
    s.stack.mine(1);
    advance(DAYS);
    if new.open().state().restore.is_some() {
        new.open().accept_loss(now() + DAYS).expect("the user decides");
        advance(DAYS);
    }
    assert_eq!(new.open().state().restore, None);
}
