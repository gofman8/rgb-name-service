//! A reorganization removes a claim after the import of its token and the publication of its record.
use bitcoin::OutPoint;
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::program::field;
use rgb_names_e2e::test_dns::DOMAINS;
use rgb_names_e2e::test_publisher::core_source;
use rgb_names_e2e::trade::{last_uri, record};
use rgb_names_e2e::{DnsProxy, Home, IssuedRoot, Servers, Stack, TestDns, TestPublisher, TestUser, TestWallet};
use rgb_names_resolver::ResolveError;
use serde_json::json;

const LABEL: &str = "alice";
/// One term unit of the label.
const PRICE: u64 = 1_000;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    home: Home,
    publisher: TestPublisher,
    user: TestUser,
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

    /// The URI that everybody finds under the name, or the error of the resolver.
    fn resolved(&self) -> Result<String, String> {
        let printed = self.user.light(&format!("{LABEL}@{}", self.publisher.domain))?;
        Ok(field(&printed, "URI").expect("a URI").to_owned())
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
    let (stack, dns) = (Stack::from_env(), TestDns::from_env());
    let root = IssuedRoot::new(Numbers { start_height: 100, ..Numbers::regtest() });
    let servers = Servers::of(&stack);
    let [(domain, _), _] = DOMAINS;
    let source = core_source(servers.core.as_ref().expect("a node"));
    let mut publisher = TestPublisher::new((&stack, &dns), domain, &root.test, &root.contract, source, json!({}));
    publisher.start();
    let home = Home::publishing(&root, &servers, &[publisher.url("")]);
    let recursive = DnsProxy::recursive(stack.port(), dns.server);
    let user = TestUser::new(recursive.address(), &dns.anchor);
    let mut s = Scenario { stack, root, home, publisher, user };
    s.home.fund(&s.stack, 2, 40_000);
    let rival = TestWallet::new(0x61);
    let coin = rival.fund(&s.stack, 1, 20_000).remove(0);
    let (commit, coin) = rival.commit(&coin, &s.root.test.commit_value(LABEL, &rival.script()));
    s.stack.mine_until(116);
    s.home.commit(&s.stack, LABEL);
    s.stack.rpc("sendrawtransaction", json!([bitcoin::consensus::encode::serialize_hex(&commit)]));
    s.stack.mine(3);
    s.home.claim(&s.stack);
    let claimed = s.stack.height() + 1;
    let (asset_id, _) = s.home.import(&s.stack);
    let first = s.read();
    let line = format!("token {asset_id}");
    assert!(first.0 == NameState::Held && s.shown().contains(&line));
    s.publisher.follow(&s.stack);
    s.home.call("record publish", &[LABEL]).expect("a record");
    let uri = last_uri(&record(&s.home, LABEL));
    s.publisher.wait_uri(LABEL, &uri);

    println!("the claim leaves the chain and comes back later");
    s.reorganize(claimed, &[]);
    assert_eq!((s.read().0, s.shown().as_str()), (NameState::Free, ""));
    assert!(s.publisher.loses(LABEL));
    s.stack.mine(1);
    s.stack.block(&[]);
    assert_eq!(s.read(), first);
    assert!(s.shown().contains(&line));

    s.publisher.wait_uri(LABEL, &uri);
    let served = s.resolved();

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

    let printed = s.home.call("advance", &[]).expect("a state on the disk");
    assert!(!printed.contains("the record 1 is "), "{printed}");

    let gone = (s.publisher.loses(LABEL), s.resolved());
    let (state, reason) = s.publisher.state(LABEL);
    let why = gone.1.as_ref().err().map_or("a record", String::as_str);
    let fact =
        format!("{LABEL}@{domain} had the record of {before}, now the DNS says: {why}; the name is {state}: {reason}");
    let expected = (Ok(uri), (true, Err(ResolveError::NoRecord.to_string())), "not-good");
    equal("RUN-07", "dns-record-gone", (served, gone, state.as_str()), expected, fact);

    println!("the first claim confirms again without an effect");
    s.stack.mine(2);
    assert_eq!((s.stack.mempool(), s.read().1, s.shown().as_str()), (vec![], Some(holder), ""));
    s.publisher.follow(&s.stack);
    assert_eq!(s.publisher.uri(LABEL), None);
    s.publisher.stop();
}
