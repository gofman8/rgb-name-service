//! A thief has two offline keys and ends the log with a link to a log of its own. It can drop the newest append and no
//! other term. The registrar program raises an alarm and writes nothing more.
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, OutPoint, Txid};
use rgb_names::audit_log::writer::{append, genesis, link};
use rgb_names::audit_log::{Held, Leaf, Line};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::Stack;
use rgb_names_e2e::test_office::{DEPTH, FEE, LOG_COINS, NEXT_COINS, TestOffice, keys_of};
use rgb_names_e2e::test_registrar::paid;
use rgb_names_registrar::writer::Step;
use rgb_names_testkit::{NETWORK, TestKeys, entry, renewal, sale};
use rgb_names_verify::log_files::LogFiles;
use rgbstd::ContractId;
use serde_json::json;

/// The blocks until the end of each name.
const TERM: u32 = 50;
/// The number of the keys of the thief.
const THIEF: u8 = 9;
/// The secret offer key of a line of a person in the log repeats this byte.
const NEW_KEY: u8 = 71;
/// The same for a line that the program must not write.
const LATE_KEY: u8 = 72;

/// The logs with the log of a thief.
struct Thief {
    files: LogFiles,
    log: ContractId,
    keys: TestKeys,
}

fn main() {
    let stack = Stack::from_env();
    every_append_stays(&stack);
    the_newest_append_goes(&stack);
}

/// A registrar with three sold names in the chain, each one in an append of its own.
fn office(stack: &Stack) -> TestOffice<'_> {
    let mut office = TestOffice::new(stack, LOG_COINS);
    let end = stack.height() as u32 + TERM;
    let names = [("alice", 1), ("bob", 2), ("carol", 3)];
    names.iter().for_each(|(name, token)| _ = office.sell(sale(name, *token, end)));
    office.mine(DEPTH);
    office
}

fn all_held(office: &TestOffice) -> [Option<Held>; 3] {
    ["alice", "bob", "carol"].map(|name| office.held(name))
}

impl Thief {
    /// A log with the rules of the root, whose keys only the thief has.
    fn new(office: &TestOffice) -> Self {
        let (stack, keys, mut files) = (office.stack, keys_of(THIEF), office.files(0));
        let rules = *files.log(office.root).expect("the first log").rules();
        let (address, link) = (keys.public().log_address(), keys.public().link_address());
        let coins = [paid(stack, &address, NEXT_COINS[0]).0, paid(stack, &link, NEXT_COINS[1]).0];
        office.mine(DEPTH);
        let genesis = genesis(NETWORK, &rules, Some(office.root), &address, coins[0], coins[1], 0).expect("a log");
        let log = files.add_log(&genesis).expect("a log with the rules of the root");
        Thief { files, log, keys }
    }

    /// Two offline keys of the registrar sign a link to the log of the thief. It keeps the newest append or drops it.
    fn link(&mut self, office: &TestOffice, keeps: bool) -> Txid {
        let first = self.files.log(office.root).expect("the first log");
        let coins = [first.link_coin(), first.append_coin()].map(|coin| coin.expect("a coin"));
        let spent = coins.map(|coin| office.output(coin));
        let value = spent.iter().map(|output| output.value).sum::<Amount>() - FEE;
        let address = self.keys.public().log_address();
        let mut witness = link(first, self.log, keeps, &coins[1..], &address, value).expect("a link");
        let secp = Secp256k1::new();
        office.keys.sign(&secp, &mut witness.tx, &spent, 0, Leaf::Link);
        office.keys.sign(&secp, &mut witness.tx, &spent, 1, Leaf::Offline);
        self.files.add(office.root, &witness).expect("the log takes the link");
        office.stack.send(&witness.tx);
        witness.tx.compute_txid()
    }

    /// The thief writes these lines into its log, and both nameservers get them.
    fn write(&mut self, office: &TestOffice, lines: Vec<Line>) -> Txid {
        for line in lines {
            let log = self.files.log(self.log).expect("the log of the thief");
            let spent = office.output(log.append_coin().expect("a log coin"));
            let (value, height) = (spent.value - FEE, office.stack.height() as u32);
            let mut witness = append(log, &[entry(&[line])], &[], value, height).expect("an append");
            self.keys.sign(&Secp256k1::new(), &mut witness.tx, &[spent], 0, Leaf::Daily);
            self.files.add(self.log, &witness).expect("the log takes the append");
            office.stack.send(&witness.tx);
        }
        self.upload(office);
        self.files.log(self.log).and_then(|log| log.txs().last()).expect("an append").id()
    }

    fn upload(&self, office: &TestOffice) {
        office.nameservers.iter().for_each(|nameserver| _ = nameserver.add_logs(&self.files));
    }
}

/// A person orders a line, and the program does not write it. Gives what the program says.
fn writes_nothing(office: &TestOffice, link: Txid) -> String {
    let before = (office.stack.mempool(), office.operations(office.root));
    office.key_line(LATE_KEY);
    let step = office.step();
    assert!(step.contains(&link.to_string()), "{step}");
    assert_eq!((office.stack.mempool(), office.operations(office.root)), before);
    step
}

fn every_append_stays(stack: &Stack) {
    let office = office(stack);
    // nobody can prove the newest append behind a link that only the thief has, so it is not the one of a buyer
    office.key_line(NEW_KEY);
    assert_eq!(office.sent().len(), 1);
    office.mine(DEPTH);
    let before = all_held(&office);
    assert!(before.iter().all(Option::is_some));
    let mut thief = Thief::new(&office);
    let link = thief.link(&office, true);
    let waits = writes_nothing(&office, link);
    office.mine(1);
    let has_block = writes_nothing(&office, link);
    office.mine(DEPTH);
    let ended = writes_nothing(&office, link);
    let is_alarm = [&waits, &has_block].iter().all(|step| step.starts_with("ALARM: "));
    let is_alarm = is_alarm && ended.starts_with("the log has ended: ");
    holds("REQ-98", "foreign-link-raises-an-alarm", is_alarm, format!("{waits} / {has_block} / {ended}"));

    // the thief takes the names for tokens of its own, and renews them with these tokens
    let end = stack.height() as u32 + TERM;
    let sales = [("alice", 11), ("bob", 12), ("carol", 13), ("mallory", 14)];
    let mut lines: Vec<_> = sales.iter().map(|(name, token)| sale(name, *token, end)).collect();
    lines.extend(sales[..3].iter().map(|(name, token)| renewal(office.root, name, *token, end)));
    let last = thief.write(&office, lines);
    office.mine(DEPTH);
    let names = office.names(1);
    let found = (names.links, names.log, office.held("mallory").is_some(), names.deep);
    let text = format!("behind the link {link} the log of the thief goes on up to {last}");
    equal("REQ-98", "thief-links-to-a-log-of-its-own", found, (1, Some(thief.log), true, 11), text);
    assert_eq!(all_held(&office), before);
}

fn the_newest_append_goes(stack: &Stack) {
    let mut office = office(stack);
    let before = all_held(&office);
    let appends = office.operations(office.root)[0].clone();
    let mut thief = Thief::new(&office);

    // the coin behind the second append is spent, so no link can drop it
    let first = thief.files.log(office.root).expect("the first log");
    let older = OutPoint::new(appends[1], 1);
    let coins = [first.link_coin().expect("a link coin"), older];
    let spent = coins.map(|coin| office.output(coin));
    let address = thief.keys.public().log_address();
    let mut bad = link(first, thief.log, false, &coins[1..], &address, Amount::from_sat(100_000)).expect("a link").tx;
    let secp = Secp256k1::new();
    [Leaf::Link, Leaf::Offline]
        .iter()
        .enumerate()
        .for_each(|(n, leaf)| office.keys.sign(&secp, &mut bad, &spent, n, *leaf));
    let refused = stack.try_rpc("sendrawtransaction", json!([serialize_hex(&bad), 0])).expect_err("a spent coin");
    assert!(refused.contains("bad-txns-inputs-missingorspent"), "{refused}");

    let link = thief.link(&office, false);
    office.mine(1);
    writes_nothing(&office, link);
    let end = stack.height() as u32 + TERM;
    let lines = [("alice", 11), ("bob", 12), ("carol", 13)].map(|(name, token)| sale(name, token, end));
    thief.write(&office, lines.to_vec());
    office.mine(DEPTH);
    let steps = [office.step_for_buyers(), office.step_for_buyers()];
    assert!(matches!(&steps, [Step::GaveBack { .. }, Step::Ended(_)]), "{steps:?}");
    assert_eq!(office.returned(), [2], "only the payment for carol goes back");
    let after = all_held(&office);
    let ends = before.map(|held| held.map(|held| held.end));
    let text = format!("alice and bob keep their tokens up to {:?} behind the link {link}", &ends[..2]);
    equal("REQ-98", "terms-behind-another-append-stay", &after[..2], &before[..2], text);
    let of_thief = after[2].map(|held| held.first.random_number);
    let text = format!("the link {link} drops {}, and then the thief sells the name carol", appends[2]);
    equal("REQ-98", "newest-append-can-be-dropped", (before[2] == after[2], of_thief), (false, Some(13)), text);
}
