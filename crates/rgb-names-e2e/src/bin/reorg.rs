//! A reorganization removes a claim after the import of its token.
use bitcoin::OutPoint;
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::{Home, IssuedRoot, Servers, Stack, TestWallet};

const LABEL: &str = "alice";
/// One term unit of the label.
const PRICE: u64 = 1_000;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    home: Home,
}

impl Scenario {
    /// The state of the name and its holder, as the reader of the chain names them.
    fn read(&self) -> (NameState, Option<OutPoint>) {
        let standing = self.root.test.read(&self.stack.core(), LABEL).expect("a known state").standing;
        (standing.state, standing.settled.state.holder.map(|holder| holder.owner.outpoint))
    }

    /// The names that the program shows as own ones. The start of the program runs the consistency check.
    fn shown(&self) -> String {
        self.stack.wait_electrs();
        self.home.call("advance", &[]).expect("the wallet starts with the check");
        self.home.call("names", &[]).expect("the names")
    }

    /// Replaces the last blocks with one that has only these transactions, and mines two empty ones.
    fn reorganize(&self, height: u64, transactions: &[&bitcoin::Transaction]) {
        self.stack.remove_blocks(height);
        self.stack.block(transactions);
        self.stack.block(&[]);
        self.stack.block(&[]);
    }
}

fn main() {
    let stack = Stack::from_env();
    let root = IssuedRoot::new(Numbers { start_height: 100, ..Numbers::regtest() });
    let home = Home::new(&root, &Servers::of(&stack));
    let s = Scenario { stack, root, home };
    s.home.fund(&s.stack, 2, 40_000);
    let rival = TestWallet::new(0x61);
    let coin = rival.fund(&s.stack, 1, 20_000).remove(0);
    let (commit, coin) = rival.commit(&coin, &s.root.test.commit_value(LABEL, &rival.script()));
    s.stack.mine_until(116);
    s.home.commit(&s.stack, LABEL);
    s.stack.rpc("sendrawtransaction", serde_json::json!([bitcoin::consensus::encode::serialize_hex(&commit)]));
    s.stack.mine(3);
    s.home.claim(&s.stack);
    let claimed = s.stack.height() + 1;
    let (asset_id, _) = s.home.import(&s.stack);
    let first = s.read();
    let line = format!("token {asset_id}");
    assert!(first.0 == NameState::Held && s.shown().contains(&line));

    println!("the claim leaves the chain and comes back later");
    s.reorganize(claimed, &[]);
    assert_eq!((s.read().0, s.shown().as_str()), (NameState::Free, ""));
    s.stack.mine(1);
    s.stack.block(&[]);
    assert_eq!(s.read(), first);
    assert!(s.shown().contains(&line));

    println!("the claim of a rival takes its place");
    let claim = rival.claim(&coin, &s.root.test.addresses(LABEL), PRICE, &rival.script());
    let height = s.stack.height();
    s.reorganize(claimed, &[&claim]);
    // the new chain is longer than the old one
    while s.stack.height() <= height {
        s.stack.block(&[]);
    }
    let holder = OutPoint { txid: claim.compute_txid(), vout: 1 };
    let (names, balance) = (s.shown(), s.home.open().token_balance(&asset_id).expect("a balance"));
    let fact = format!("no name in the wallet, although rgb-lib still has the balance {balance} of {asset_id}");
    holds("RUN-07", "wallet-drops-name", names.is_empty() && balance == 1, fact);
    let before = first.1.expect("the first holder");
    let fact = format!("{holder} holds the name in place of {before}");
    equal("RUN-07", "verifier-names-rival", s.read(), (NameState::Held, Some(holder)), fact);
    let status = s.home.call("status", &[]).expect("a status");
    assert!(status.contains(&format!("held by {holder}")) && !status.contains("this wallet holds"), "{status}");

    println!("the first claim confirms again without an effect");
    s.stack.mine(2);
    assert_eq!((s.stack.mempool(), s.read().1, s.shown().as_str()), (vec![], Some(holder), ""));
}
