//! The registration of names by the wallet: the commit, the claim, the token, and what the servers see before.
use std::process::Command;
use std::sync::Arc;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, OutPoint, Sequence, Transaction, Txid};
use rgb_names::alias;
use rgb_names::label::LabelError;
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names_chain::electrum::script_hash;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::home::rgb_proxy;
use rgb_names_e2e::stack::{address, now};
use rgb_names_e2e::{Home, IssuedRoot, Proxy, Reply, Servers, Stack, StoppingSource, Tap, TestWallet};
use rgb_names_wallet::store::Attempt;
use rgb_names_wallet::{Deed, News, Wait, WalletError};
use serde_json::json;

/// One term unit of a label with five or more characters.
const PRICE: u64 = 1_000;

/// A wallet whose servers stand behind taps.
struct Watched {
    home: Home,
    label: &'static str,
    electrum: Tap,
    rgb_proxy: Tap,
    core: Option<Tap>,
}

impl Watched {
    /// Without `core` the wallet reads names from the Electrum server.
    fn new(stack: &Stack, root: &IssuedRoot, label: &'static str, core: Option<&str>) -> Self {
        let electrum = Tap::new(stack.port(), stack.electrs());
        let proxy = Tap::new(stack.port(), &rgb_proxy());
        let core = core.map(|core| Tap::new(stack.port(), core));
        let servers =
            Servers { electrum: electrum.address(), core: core.as_ref().map(Tap::address), rgb_proxy: proxy.address() };
        Watched { home: Home::new(root, &servers), label, electrum, rgb_proxy: proxy, core }
    }

    fn attempt(&self) -> Attempt {
        self.home.open().state().names[self.label].attempt.clone().expect("an open registration")
    }

    /// The bytes that each server got, in the order Electrum server, RGB proxy, Bitcoin Core.
    fn seen(&self) -> [Vec<Vec<u8>>; 3] {
        let core = self.core.as_ref().map(Tap::seen).unwrap_or_default();
        [self.electrum.seen(), self.rgb_proxy.seen(), core]
    }
}

fn count(streams: &[Vec<u8>], form: &[u8]) -> usize {
    streams.iter().map(|stream| stream.windows(form.len()).filter(|part| *part == form).count()).sum()
}

fn sent_claim(news: &News) -> Option<(Txid, u64)> {
    match news {
        News::Did(Deed::Claim { txid, value, .. }) => Some((*txid, *value)),
        _ => None,
    }
}

fn import(news: &News) -> Option<(String, u64)> {
    match news {
        News::Did(Deed::Import { asset_id, expiry }) => Some((asset_id.clone(), *expiry)),
        _ => None,
    }
}

fn fee(stack: &Stack, tx: &Transaction) -> u64 {
    let spent = |outpoint: OutPoint| stack.transaction(&outpoint.txid).output[outpoint.vout as usize].value;
    let input: Amount = tx.input.iter().map(|input| spent(input.previous_output)).sum();
    (input - tx.output.iter().map(|output| output.value).sum()).to_sat()
}

/// REQ-63: no server gets the owner script or its address before the claim. The claim itself holds the script.
fn check_requests(watched: &[&Watched], claims: &[Transaction]) {
    let (mut facts, mut early, mut in_claims) = (vec![], 0, 0);
    for (wallet, claim) in watched.iter().zip(claims) {
        let owner = wallet.attempt().owner;
        let key = owner.as_bytes()[2..].to_vec();
        let script = owner.to_hex_string();
        let forms = [
            owner.to_bytes(),
            script.clone().into_bytes(),
            script.to_uppercase().into_bytes(),
            key.clone(),
            key.to_lower_hex_string().into_bytes(),
            key.to_upper_hex_string().into_bytes(),
            address(&owner).to_string().into_bytes(),
        ];
        let raw = serialize_hex(claim).into_bytes();
        let mut sizes = vec![];
        let mut hashes = 0;
        for mut streams in wallet.seen() {
            for stream in &mut streams {
                if let Some(at) = stream.windows(raw.len()).position(|part| part == raw) {
                    in_claims += count(std::slice::from_ref(stream), script.as_bytes());
                    stream.truncate(at);
                }
            }
            early += forms.iter().map(|form| count(&streams, form)).sum::<usize>();
            hashes += count(&streams, script_hash(&owner).as_bytes());
            sizes.push(streams.iter().map(Vec::len).sum::<usize>());
        }
        assert!(sizes[0] > 0, "the Electrum server got nothing");
        facts.push(format!(
            "{}: {} bytes to the Electrum server, {} to the RGB proxy, {} to Bitcoin Core, script hash {hashes} times",
            wallet.label, sizes[0], sizes[1], sizes[2],
        ));
    }
    let fact = format!("script, key and address {early} times before the {in_claims} claims; {}", facts.join("; "));
    holds("REQ-63", "owner-script-not-sent", early == 0 && in_claims == watched.len(), fact);
}

/// REQ-59: a claim that waits follows the estimate and the rate of the user, also above what its commit holds. Gives
/// the last version of the claim.
fn check_fee_rates(stack: &Stack, wallet: &Watched, first: Transaction, estimate: &dyn Fn(f64)) -> Transaction {
    let output = first.input[0].previous_output;
    let mut claims = vec![first];
    for (estimated, user) in [(Some(9.0), None), (None, Some(12)), (None, Some(60))] {
        estimated.into_iter().for_each(estimate);
        if user.is_some() {
            assert_eq!(wallet.home.open().register(wallet.label, user, now()), Ok(None));
        }
        wallet.home.advance(stack);
        let waiting = stack.mempool().into_iter().map(|txid| stack.transaction(&txid));
        claims.extend(waiting.filter(|tx| tx.input[0].previous_output == output));
    }
    let paid: Vec<_> = claims.iter().map(|claim| (fee(stack, claim), claim.vsize() as u64)).collect();
    let sizes = paid.iter().map(|(_, size)| *size).chain(std::iter::repeat(0));
    let expected: Vec<_> = [7, 9, 12, 60].into_iter().zip(sizes).map(|(rate, size)| (rate * size, size)).collect();
    let inputs: Vec<_> = claims.iter().map(|claim| claim.input.len()).collect();
    let fact = format!(
        "(sat, vB) of the versions of one claim: {paid:?} at the estimates 7 and 9 sat/vB for the next block, then at \
         12 and 60 sat/vB of the user; {inputs:?} inputs"
    );
    equal("REQ-59", "fee-from-next-block-estimate", paid, expected, fact);
    // the commit does not hold the last fee
    assert_eq!(inputs, [1, 1, 1, 2]);
    let first = claims.remove(0);
    assert!(claims.iter().all(|claim| claim.version == first.version && claim.output[..2] == first.output[..2]));
    // a second call at the same rate changes nothing
    assert!(wallet.home.advance(stack).iter().all(|news| matches!(news, News::Waits(Wait::Claim(_)))));
    claims.remove(claims.len() - 1)
}

fn check_alias(home: &Home) {
    let key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".parse().expect("a key");
    let alias = alias::encode(&key);
    let mut wallet = home.open();
    let result = wallet.register(&alias, Some(2), now());
    assert_eq!(result, Err(WalletError::Label(LabelError::AliasForm)));
    assert!(wallet.state().names.is_empty());
    refused("REQ-68", "alias-claim-refused", result, &LabelError::AliasForm.to_string());
}

fn main() {
    let stack = Stack::from_env();
    // both wallets get their coins before the first height at which a claim counts
    let start_height = stack.height() + 3;
    let root = IssuedRoot::new(Numbers { start_height, ..Numbers::regtest() });
    let node = Proxy::core(stack.port(), stack.core_url().trim_start_matches("http://"));
    let estimate = |sat: f64| {
        node.change(move |method, _, answer| match method {
            "estimatesmartfee" => Reply::Result(json!({ "feerate": sat / 1e5, "blocks": 2 })),
            _ => answer.into(),
        });
    };
    let alice = Watched::new(&stack, &root, "alice", Some(&node.address()));
    let bob = Watched::new(&stack, &root, "bobby", None);
    for wallet in [&alice, &bob] {
        wallet.home.fund(&stack, 2, 60_000);
    }
    check_alias(&alice.home);

    println!("no estimate and no rate: the wallet sends nothing");
    bob.home.open().register(bob.label, None, now()).expect("a free name");
    assert_eq!(bob.home.advance(&stack), [News::Waits(Wait::FeeRate)]);
    assert_eq!(stack.mempool(), []);
    assert_eq!(bob.home.open().register(bob.label, None, now()), Err(WalletError::Known));
    bob.home.open().register(bob.label, Some(3), now()).expect("a rate for the open registration");

    let commit = |wallet: &Watched, rate: u64| {
        let news = wallet.home.advance(&stack);
        let attempt = wallet.attempt();
        let (txid, paid) = (attempt.commit.txid(), attempt.commit.fee);
        assert_eq!(news, [News::Did(Deed::Commit { txid, fee: paid })]);
        let tx = stack.transaction(&txid);
        assert_eq!((stack.mempool(), &tx), (vec![txid], &attempt.commit.tx));
        assert_eq!((fee(&stack, &tx), paid), (rate * tx.vsize() as u64, paid));
        stack.mine(1);
        (tx, attempt)
    };
    commit(&bob, 3);
    estimate(5.0);
    alice.home.open().register(alice.label, None, now()).expect("a free name");
    let (tx, attempt) = commit(&alice, 5);
    assert_eq!(stack.height(), start_height + 1);

    let script = root.root.contract_id().to_lower_hex_string();
    let status = Command::new("python3")
        .args(["-I", "scripts/check_commit.py", &script, alice.label])
        .args([attempt.owner.to_hex_string(), serialize_hex(&tx)])
        .status();
    assert!(status.expect("python3 runs").success());

    println!("the claims");
    estimate(7.0);
    stack.mine(1);
    assert_eq!(alice.home.advance(&stack), [News::Waits(Wait::Age { from: start_height + 3 })]);
    let (bob_claim, bob_paid) = bob.home.advance(&stack).iter().find_map(sent_claim).expect("a claim");
    stack.mine(1);
    let (claim, paid) = alice.home.advance(&stack).iter().find_map(sent_claim).expect("a claim");
    let bob_claim = stack.transaction(&bob_claim);
    let claim = stack.transaction(&claim);
    equal("REQ-59", "version-3", claim.version.0, 3, format!("version {}", claim.version));
    // the premium halves between the tip and the next block
    let (now_premium, next_premium) = (4_000, 2_000);
    assert_eq!(root.root.numbers().premium_after(stack.height() - start_height), now_premium);
    let addresses = root.test.addresses(alice.label);
    assert_eq!((claim.output[0].value.to_sat(), &claim.output[0].script_pubkey), (paid, &addresses.claim));
    assert_eq!(claim.input[0].sequence, Sequence::from_height(root.root.numbers().commit_min as u16));
    let fact = format!("{paid} sat at height {}, which is {PRICE} and a premium of {next_premium}", stack.height() + 1);
    equal("REQ-59", "one-unit-plus-premium", (paid, bob_paid), (PRICE + next_premium, PRICE + now_premium), fact);
    let asked: Vec<_> = node.calls().into_iter().filter(|(method, _)| method == "estimatesmartfee").collect();
    assert!(!asked.is_empty() && asked.iter().all(|(_, params)| params[0] == 1), "{asked:?}");
    assert_eq!(fee(&stack, &bob_claim), 3 * bob_claim.vsize() as u64);
    check_requests(&[&alice, &bob], &[claim.clone(), bob_claim]);
    let claim = check_fee_rates(&stack, &alice, claim, &estimate);

    println!("the token");
    let (asset_id, expiry) = alice.home.advance_until(&stack, 3, import);
    let height = stack.height() + 1 - stack.confirmations(&claim.compute_txid());
    assert_eq!(expiry, height + root.root.numbers().term_unit);
    let mut wallet = alice.home.open();
    assert_eq!(wallet.state().names[alice.label].token.as_ref().map(|token| &token.asset_id), Some(&asset_id));
    let balance = wallet.token_balance(&asset_id).expect("a balance");
    equal("REQ-40", "balance-1-after-claim", balance, 1, format!("balance {balance} of {asset_id}"));
    drop(wallet);
    wallet = alice.home.open();
    let money = wallet.balance().expect("the consistency check passes");
    let balance = wallet.token_balance(&asset_id).expect("a balance");
    let fact = format!("balance {balance} after a start with the check, {} sat confirmed", money.confirmed);
    equal("REQ-40", "balance-1-after-restart", balance, 1, fact);
    let status = wallet.status(now()).expect("a status").remove(0);
    let holder = OutPoint { txid: claim.compute_txid(), vout: 1 };
    assert_eq!(
        (status.state, status.holder, status.own),
        (Ok(NameState::Held), Some((holder, expiry)), Some(asset_id))
    );
    drop(wallet);
    bob.home.advance_until(&stack, 3, import);

    late_claim(&stack, &root);
}

/// The output of the commit survives other payments, and the claim spends it with a relative lock.
fn late_claim(stack: &Stack, root: &IssuedRoot) {
    let mut home = Home::new(root, &Servers::of(stack));
    home.fund(stack, 3, 40_000);
    home.open().register("carol", Some(2), now()).expect("a free name");
    let sent = |news: &News| matches!(news, News::Did(Deed::Commit { .. })).then_some(());
    home.advance(stack).iter().find_map(sent).expect("a commit");
    let commit = home.open().state().names["carol"].attempt.clone().expect("a commit").commit.txid();
    let output = OutPoint { txid: commit, vout: 1 };

    let made = home.retry(|wallet| wallet.create_outputs(2, Some(2)));
    let to = address(&TestWallet::new(9).script()).to_string();
    let paid = home.retry(|wallet| wallet.send(&to, 5_000, Some(2), now())).txid();
    stack.mine(1);
    let committed = stack.height();
    assert_eq!((stack.confirmations(&commit), stack.confirmations(&paid)), (1, 1));
    let fact = format!("{output} is unspent after {made} new UTXOs and the payment {paid}");
    holds("RUN-06", "commit-output-survives", stack.is_unspent(&output), fact);

    println!("the relative lock");
    stack.mine(1);
    home.advance(stack);
    stack.mine(1);
    home.use_source(Some(Arc::new(StoppingSource::before(stack.core(), 1))));
    assert!(matches!(home.try_advance(stack)[..], [News::Failed(WalletError::Source(_))]));
    home.use_source(None);
    let claim =
        home.open().state().names["carol"].attempt.clone().and_then(|attempt| attempt.claim).expect("a claim").tx;
    assert_eq!((stack.mempool(), stack.height()), (vec![], committed + 2));
    stack.remove_blocks(stack.height());
    let send = || stack.try_rpc("sendrawtransaction", json!([serialize_hex(&claim)]));
    refused("REQ-58", "refused-one-block-early", send(), "non-BIP68-final");
    stack.mine(1);
    assert_eq!(send(), Ok(json!(claim.compute_txid())));
    let height = stack.block(&[&claim]);
    let fact = format!("commit at height {committed}, claim at height {height}");
    equal("REQ-58", "accepted-at-minimum-age", height - committed, root.root.numbers().commit_min, fact);
    home.advance_until(stack, 3, import);
}
