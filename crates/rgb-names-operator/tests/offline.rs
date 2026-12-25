//! REQ-96, REQ-99: the operator program and the offline program with their files, two signer programs, two publishers,
//! and a node whose chain the check makes. Then every form of a link, with a seller in the memory of the check.
mod common;

use std::fs;
use std::path::PathBuf;

use bitcoin::absolute::LockTime;
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, Txid};
use common::office::{DEPTH, Office, TestSales, first_input};
use common::{DAILY, FEE, OFFLINE, OneLog, VALUE, body, key_text, pays, rules, run, secret_file};
use rgb_names::audit_log::Leaf;
use rgb_names::audit_log::writer::{append, link, move_link};
use rgb_names_check::{equal, holds, refused};
use rgb_names_operator::offline::{RequestForm, check};
use rgb_names_operator::writer::Step;
use rgb_names_testkit::{Dice, NETWORK, TestKeys, entry, public_key, sale};
use rgbstd::containers::WitnessBundle;

/// The first bytes of the daily keys of the next log.
const NEXT: [u8; 3] = [7, 8, 9];
/// The values of its coins. The link coin has room for the money of the first log.
const NEXT_VALUES: [u64; 2] = [VALUE / 2, 4 * VALUE];

/// The machine with one offline key, and the files that go there and back.
struct Desk {
    folder: PathBuf,
    root: String,
}

impl Desk {
    fn new(office: &Office) -> Self {
        let desk = Desk { folder: office.lab.path("offline"), root: office.lab.root() };
        desk.machine(OFFLINE[0]);
        desk.machine(OFFLINE[1]);
        desk
    }

    /// The folder of the program with this key.
    fn machine(&self, key: u8) -> PathBuf {
        let folder = self.folder.join(key.to_string());
        if !folder.exists() {
            fs::create_dir_all(&folder).unwrap();
            secret_file(&folder.join("key"), &key_text(key));
            let settings = serde_json::json!({ "network": "regtest", "root": self.root, "keyFile": "key" });
            fs::write(folder.join("settings.json"), settings.to_string()).unwrap();
        }
        folder
    }

    fn file(&self, name: &str) -> String {
        self.folder.join(name).to_str().unwrap().to_owned()
    }

    /// The program shows the request.
    fn show(&self, request: &str, key: u8) -> Result<String, String> {
        let folder = self.machine(key);
        run(&["offline", "--folder", folder.to_str().unwrap(), "--request", request])
    }

    /// The program shows and signs the request. Gives the file with the signatures.
    fn sign(&self, request: &str, key: u8) -> Result<String, String> {
        let (folder, out) = (self.machine(key), format!("{request}.{key}"));
        let words = ["offline", "--folder", folder.to_str().unwrap(), "--request", request, "--yes", "--out", &out];
        let result = run(&words).map(|_| out.clone());
        assert_eq!(result.is_ok(), fs::exists(&out).unwrap());
        result
    }

    /// Writes a request of the check, and the program with the first key signs it or not.
    fn try_form(&self, name: &str, form: &RequestForm) -> Result<String, String> {
        let path = self.file(name);
        fs::write(&path, serde_json::to_vec(form).unwrap()).unwrap();
        self.sign(&path, OFFLINE[0])
    }

    /// The operator makes a request, two offline keys sign it, and the operator sends it. Gives what the operator says
    /// about the request, and what it says at the end.
    fn carry(&self, office: &Office, command: &str, name: &str) -> (String, Result<String, String>) {
        let request = self.file(name);
        let text = office.run(command, &["--out", &request]).unwrap();
        let [first, second] = [0, 1].map(|n| self.sign(&request, OFFLINE[n]).unwrap());
        (text, office.run("finish", &["--request", &request, "--signatures", &first, &second]))
    }
}

/// The request with this operation as the last one of the log, as the operator would write it.
fn form(office: &Office, new: &WitnessBundle, next: Option<&OneLog>, spent: &[OutPoint]) -> RequestForm {
    let log = office.lab.log();
    let payment = |log: &OneLog| {
        let coin = log.read().append_coin().unwrap();
        let block = office.lab.core.block(office.lab.core.place(&coin.txid).unwrap());
        block.txdata.into_iter().find(|tx| tx.compute_txid() == coin.txid).unwrap()
    };
    RequestForm {
        logs: vec![BASE64_STANDARD.encode(log.file(Some(new)))],
        others: vec![],
        next: next.map(|next| BASE64_STANDARD.encode(next.file(None))),
        coins: next.iter().map(|next| encode::serialize_hex(&payment(next))).collect(),
        keys: log.keys.public().into(),
        spent: spent.iter().map(|coin| office.lab.output(*coin)).collect(),
        height: office.lab.core.height(),
    }
}

/// A person orders the next offer key, and a block has its append.
fn write(office: &Office, key: u8) -> Transaction {
    office.order(&["key", &public_key(key).to_string()]);
    let text = office.run("step", &[]).unwrap();
    assert!(text.contains("is in the network"), "{text}");
    let tx = office.lab.core.waiting().pop().unwrap();
    office.lab.core.mine();
    tx
}

#[test]
fn the_offline_program_signs_a_link_and_a_move() {
    let office = Office::usual();
    let desk = Desk::new(&office);
    let last = write(&office, 11).compute_txid();
    office.next_log(NEXT, NEXT_VALUES);
    let (moved, linked) = (desk.file("move"), desk.file("link"));
    let made =
        [("move", &moved), ("link", &linked)].map(|(command, out)| office.run(command, &["--out", out]).unwrap());

    let before = fs::read_dir(&desk.folder).unwrap().count();
    let text = desk.show(&linked, OFFLINE[0]).unwrap();
    let lines: Vec<_> = text.lines().collect();
    let shown = lines[1].starts_with("LINK: this log ends for ever and goes on in the log ")
        && lines[2] == "It keeps every append."
        && lines[3].starts_with("The fee is 644 sat, and 2998928 sat go to the log address of the next log.")
        && lines[4] == "nothing is signed: --yes signs it";
    let is_new = fs::read_dir(&desk.folder).unwrap().count() != before;
    holds(
        "REQ-96",
        "text-shown-and-nothing-signed",
        shown && !is_new && !text.contains("signed with"),
        lines.join(" / "),
    );
    // the operator has shown the same words
    assert!(made[1].starts_with(&lines[..4].join("\n")), "{}", made[1]);

    let sign = |request: &str| [0, 1].map(|n| desk.sign(request, OFFLINE[n]));
    holds("REQ-96", "move-signed", sign(&moved).iter().all(Result::is_ok), made[0].lines().nth(1).unwrap());
    let files = sign(&linked).map(Result::unwrap);
    holds("REQ-96", "link-signed", files.iter().all(|file| fs::exists(file).unwrap()), lines[1]);

    // a key of another person, and the signatures of another request
    assert!(desk.sign(&linked, DAILY[0]).unwrap_err().contains("offline"));
    let other = [format!("{moved}.4"), files[1].clone()];
    let mixed = office.run("finish", &["--request", &linked, "--signatures", &other[0], &other[1]]);
    assert!(mixed.unwrap_err().contains("belong to another transaction"));
    let twice = office.run("finish", &["--request", &linked, "--signatures", &files[0], &files[0]]);
    assert!(twice.is_err());
    assert_eq!(office.lab.core.waiting(), []);

    let sent = office.run("finish", &["--request", &linked, "--signatures", &files[0], &files[1]]).unwrap();
    assert!(sent.contains("is in the network with a fee of 644 sat"), "{sent}");
    let waiting = office.lab.core.waiting();
    assert_eq!((waiting.len(), waiting[0].input.len()), (1, 2));
    assert_eq!(waiting[0].input[1].previous_output, OutPoint::new(last, 1));
}

/// Each refusal has the same request beside it without its fault, which the program signs.
#[test]
fn the_offline_program_refuses_everything_else() {
    let mut office = Office::usual();
    let desk = Desk::new(&office);
    write(&office, 11);
    office.sync();
    let next = office.next_log(NEXT, NEXT_VALUES);
    let log = office.lab.log().read();
    let (coin, link_coin) = (log.append_coin().unwrap(), log.link_coin().unwrap());
    let coins = [link_coin, coin];
    let value = |coins: &[OutPoint]| {
        let sum: Amount = coins.iter().map(|coin| office.lab.output(*coin).value).sum();
        sum - Amount::from_sat(1_000)
    };
    let to_next = |next: &OneLog, to: &ScriptBuf| {
        let witness = link(&log, next.id(), true, &[coin], to, value(&coins)).unwrap();
        form(&office, &witness, Some(next), &coins)
    };
    let address = next.read().address().clone();
    let good = to_next(&next, &address);
    desk.try_form("good", &good).unwrap();

    // an append with the same coins
    let output = office.lab.output(coin).value - Amount::from_sat(1_000);
    let entries = [entry(&[sale("alice", 1, 140)])];
    let height = office.lab.core.height();
    let new = append(&log, &entries, &[], output, height).unwrap();
    let bad = form(&office, &new, None, &[coin]);
    refused("REQ-96", "append-refused", desk.try_form("append", &bad), "only a link or a move");

    // a link with another lock time, another sequence or one more output, and a move with another lock time
    let witness = link(&log, next.id(), true, &[coin], &address, value(&coins)).unwrap();
    let changes: [fn(&mut Transaction); 3] = [
        |tx| tx.lock_time = LockTime::from_consensus(1),
        |tx| tx.input[1].sequence = bitcoin::Sequence::MAX,
        |tx| tx.output.push(pays(&ScriptBuf::new(), 0)),
    ];
    for (n, change) in changes.into_iter().enumerate() {
        let mut witness = witness.clone();
        change(&mut witness.tx);
        let bad = form(&office, &witness, Some(&next), &coins);
        let result = desk.try_form(&format!("other-{n}"), &bad);
        refused("REQ-96", "other-transaction-refused", result, "not the one that this program builds");
    }
    let own = office.lab.log().keys.public().link_address();
    let mut moved = move_link(&log, &[], &own, value(&[link_coin])).unwrap();
    desk.try_form("good-move", &form(&office, &moved, None, &[link_coin])).unwrap();
    moved.tx.lock_time = LockTime::from_consensus(1);
    let result = desk.try_form("other-move", &form(&office, &moved, None, &[link_coin]));
    refused("REQ-96", "other-transaction-refused", result, "not the one that this program builds");

    let one = |keys: TestKeys, depth: u8| OneLog::new(&office.lab.core, keys, &rules(depth), NEXT_VALUES);
    let new_keys = || TestKeys::new([17, 18, 19], OFFLINE);
    let other_rules = one(new_keys(), DEPTH + 1);
    let bad = to_next(&other_rules, &other_rules.read().address().clone());
    refused("REQ-96", "next-log-with-other-rules-refused", desk.try_form("rules", &bad), "has other rules");
    let same_rules = one(new_keys(), DEPTH);
    desk.try_form("same-rules", &to_next(&same_rules, &same_rules.read().address().clone())).unwrap();

    let same_address = one(TestKeys::new(DAILY, OFFLINE), DEPTH);
    // the writer itself refuses to build this one
    let mut same = link(&log, same_address.id(), true, &[coin], &address, value(&coins)).unwrap();
    same.tx.output[1].script_pubkey = log.address().clone();
    let result = desk.try_form("address", &form(&office, &same, Some(&same_address), &coins));
    refused("REQ-96", "next-log-with-the-same-address-refused", result, "has the same log address");

    let elsewhere = [log.address().clone(), own.clone(), new_keys().public().log_address()];
    for (n, to) in elsewhere.into_iter().enumerate() {
        let mut witness = witness.clone();
        witness.tx.output[1].script_pubkey = to;
        let result = desk.try_form(&format!("money-{n}"), &form(&office, &witness, Some(&next), &coins));
        refused("REQ-96", "money-to-another-address-refused", result, "to another address");
    }
    let foreign = TestKeys::new(DAILY, NEXT).public().link_address();
    let foreign = move_link(&log, &[], &foreign, value(&[link_coin])).unwrap();
    let result = desk.try_form("money-move", &form(&office, &foreign, None, &[link_coin]));
    refused("REQ-96", "money-to-another-address-refused", result, "to another address");

    // no transaction shows that the log coin is spent, so the money in it would be lost
    let without = link(&log, next.id(), false, &[], &address, value(&[link_coin])).unwrap();
    let result = desk.try_form("without", &form(&office, &without, Some(&next), &[link_coin]));
    assert!(result.unwrap_err().contains("spends other coins"));

    // a form with something missing or too much ends no program with a panic
    let refusal = |name: &str, change: &dyn Fn(&mut RequestForm)| {
        let mut bad = good.clone();
        change(&mut bad);
        desk.try_form(name, &bad).unwrap_err()
    };
    assert!(refusal("no-next", &|form| form.next = None).contains("the next log is missing"));
    assert!(refusal("no-coins", &|form| form.coins.clear()).contains("makes the log coin"));
    assert!(refusal("no-log", &|form| form.logs.clear()).contains("wrong form"));
    assert!(
        refusal("two-logs", &|form| form.logs.push(form.next.clone().unwrap())).contains("the offline keys sign only")
    );
    assert!(refusal("other-root", &|form| form.logs[0] = form.next.clone().unwrap()).contains("not the root"));
    assert!(refusal("no-outputs", &|form| form.spent.clear()).contains("output"));
    assert!(refusal("small", &|form| form.spent[0].value = Amount::ZERO).contains("more than the inputs"));
    assert!(refusal("huge", &|form| form.spent[0].value = Amount::from_sat(u64::MAX)).contains("more than the inputs"));
    let mut keys = good.clone();
    keys.keys.daily.swap(0, 1);
    assert!(desk.try_form("keys", &keys).unwrap_err().contains("do not belong to the address"));
}

/// Changed bytes give a refusal, or the same transaction.
#[test]
fn a_damaged_request_ends_no_program() {
    let mut office = Office::usual();
    write(&office, 11);
    office.sync();
    let next = office.next_log(NEXT, NEXT_VALUES);
    let log = office.lab.log().read();
    let coins = [log.link_coin().unwrap(), log.append_coin().unwrap()];
    let value = Amount::from_sat(VALUE);
    let witness = link(&log, next.id(), true, &coins[1..], next.read().address(), value).unwrap();
    let good = form(&office, &witness, Some(&next), &coins);
    let is_good = |form: &RequestForm| match check(form, NETWORK, office.root()) {
        Ok(checked) => assert_eq!(checked.witness.tx.compute_txid(), witness.tx.compute_txid()),
        Err(e) => assert!(!e.to_string().is_empty()),
    };
    is_good(&good);
    let mut dice = Dice(1);
    let change = |dice: &mut Dice, bytes: &mut Vec<u8>| {
        let at = dice.below(bytes.len() as u32) as usize;
        match dice.below(4) {
            0 => bytes.truncate(at),
            1 => bytes.insert(at, dice.below(256) as u8),
            _ => bytes[at] ^= 1 << dice.below(8),
        }
    };
    for _ in 0..1_500 {
        let mut bad = good.clone();
        let text = if dice.one_in(3) { bad.next.as_mut().unwrap() } else { &mut bad.logs[0] };
        let mut bytes = BASE64_STANDARD.decode(&*text).unwrap();
        change(&mut dice, &mut bytes);
        *text = BASE64_STANDARD.encode(bytes);
        is_good(&bad);
        let mut json = serde_json::to_vec(&good).unwrap();
        change(&mut dice, &mut json);
        if let Ok(form) = serde_json::from_slice(&json) {
            is_good(&form);
        }
    }
}

#[test]
fn two_offline_keys_move_the_link_right() {
    let mut office = Office::usual();
    let desk = Desk::new(&office);
    write(&office, 11);
    office.sync();
    let old = office.lab.log().read().link_coin().unwrap();
    let (_, sent) = desk.carry(&office, "move", "move");
    let tx = office.lab.core.waiting().pop().unwrap();
    office.lab.core.mine();
    let address = office.lab.log().keys.public().link_address();
    let is_moved = first_input(&tx) == old && tx.output[1].script_pubkey == address;
    holds("REQ-99", "link-coin-moved", sent.is_ok() && is_moved, sent.unwrap().trim_end());

    let appends = [write(&office, 12), write(&office, 13)];
    let is_line = first_input(&appends[1]) == OutPoint::new(appends[0].compute_txid(), 1);
    let text = office.run("look", &[]).unwrap();
    holds("REQ-99", "appends-go-on", is_line && text.contains("is open"), "two more appends behind the move");
    assert_eq!(office.publishers[0].txs(office.root()).len(), 4);

    let next = office.next_log(NEXT, NEXT_VALUES);
    let (_, sent) = desk.carry(&office, "link", "link");
    sent.unwrap();
    let link = office.lab.core.waiting().pop().unwrap();
    office.lab.core.mine();
    go_on(&mut office, next);
    write(&office, 14);
    let found =
        (first_input(&link), office.publishers.each_ref().map(|publisher| publisher.txs(office.lab.log().id()).len()));
    let new = OutPoint::new(tx.compute_txid(), 1);
    equal(
        "REQ-99",
        "link-from-the-new-coin",
        found,
        (new, [1, 1]),
        "the log goes on behind the link from the new coin",
    );
}

/// The next log has signers of its own.
fn go_on(office: &mut Office, next: OneLog) {
    office.sync();
    office.lab.logs.push(next);
    office.lab.signers.clear();
    office.lab.start_signer(3, NEXT[0]);
    office.lab.start_signer(4, NEXT[1]);
    office.write_settings();
}

/// The request keeps or drops what this text says. The next log takes the lost lines, new lines and the money.
fn goes_on(office: &mut Office, sales: &mut TestSales, next: OneLog, words: &str, inputs: usize, lost: &[&str]) {
    let desk = Desk::new(office);
    let (text, sent) = desk.carry(office, "link", "link");
    assert!(text.contains(words), "{text}");
    let id = sent.unwrap().split(' ').nth(2).unwrap().parse::<Txid>().unwrap();
    let link = office.lab.core.waiting().into_iter().find(|tx| tx.compute_txid() == id).unwrap();
    assert_eq!(link.input.len(), inputs);
    assert!(matches!(office.step(sales), Ok(Step::Waits(why)) if why.contains("first block")));
    office.lab.core.mine();
    go_on(office, next);
    let old: Vec<_> = office.labels();
    sales.pay(sale("later", 40, 160), 1_000);
    let new: Vec<_> = (0..=lost.len()).map(|_| office.sent(sales)).collect();
    assert_eq!(office.step(sales), Ok(Step::Nothing));
    // the first append of the next log takes the money of the old one
    let waiting = office.lab.core.waiting();
    assert_eq!(waiting.iter().map(|tx| tx.compute_txid()).collect::<Vec<_>>(), new);
    assert_eq!(waiting[0].input[1].previous_output, OutPoint::new(id, 1));
    let expected: Vec<_> =
        old.into_iter().chain(lost.iter().map(|&lost| lost.to_owned())).chain(["later".into()]).collect();
    assert_eq!(office.labels(), expected);
    assert_eq!(sales.returned, []);
    office.lab.core.mine();
    assert_eq!(office.step(sales), Ok(Step::Nothing));
}

/// Three sales in the log, two of them with a block.
fn three_sales() -> (Office, TestSales) {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 3);
    office.sent(&mut sales);
    office.sent(&mut sales);
    office.lab.core.mine();
    office.step(&mut sales).unwrap();
    office.sync();
    (office, sales)
}

#[test]
fn a_link_after_the_loss_of_the_daily_keys() {
    let (mut office, mut sales) = three_sales();
    let next = office.next_log(NEXT, NEXT_VALUES);
    goes_on(&mut office, &mut sales, next, "It keeps every append.", 2, &[]);
    assert_eq!(office.labels().len(), 4);
}

#[test]
fn a_link_after_a_wrong_payment() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    office.sent(&mut sales);
    office.lab.core.mine();
    let (coin, output) = office.coin();
    office.sent(&mut sales);
    office.lab.core.forget();
    let elsewhere = TestKeys::new([71, 72, 73], OFFLINE).public().log_address();
    office.steal_coin(coin, output, &elsewhere, Leaf::Daily);
    office.lab.core.mine();
    let words = "It keeps every append, because a wrong payment spent the log coin.";
    lose_append(&office);
    let next = office.next_log(NEXT, NEXT_VALUES);
    goes_on(&mut office, &mut sales, next, words, 1, &["name1"]);
}

/// Each signer has another append on the last log coin, so both refuse for ever.
#[test]
fn a_link_after_two_different_records() {
    let (mut office, mut sales) = three_sales();
    sales.sell("other", 1);
    office.sync();
    let new = office.lab.append(&[entry(&[sale("else", 30, 150)])], &[], FEE);
    office.lab.signers[1].sign(&body(&office.lab.request(&new))).unwrap();
    for _ in 0..2 {
        assert!(matches!(office.step(&mut sales), Ok(Step::Waits(why)) if why.contains("signed another append")));
    }
    let next = office.next_log(NEXT, NEXT_VALUES);
    goes_on(&mut office, &mut sales, next, "It keeps every append.", 2, &["other0"]);
}

/// The publishers lose the second append, because their node has another transaction in its place.
fn lose_append(office: &Office) {
    office.publishers.iter().for_each(|publisher| publisher.cut(office.root(), 1));
}

#[test]
fn a_link_drops_an_append_that_nobody_can_read() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 2);
    office.sent(&mut sales);
    office.lab.core.mine();
    let (coin, output) = office.coin();
    office.sent(&mut sales);
    office.lab.core.forget();
    let address = office.lab.log().keys.public().log_address();
    let foreign = office.steal_coin(coin, output, &address, Leaf::Daily).compute_txid();
    office.lab.core.mine();
    lose_append(&office);
    let words = format!("It DROPS the transaction {foreign}, which nobody can read.");
    let next = office.next_log(NEXT, NEXT_VALUES);
    goes_on(&mut office, &mut sales, next, &words, 2, &["name1"]);
}

#[test]
fn a_link_in_the_place_of_a_foreign_append() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    sales.sell("name", 1);
    office.sent(&mut sales);
    let next = office.next_log(NEXT, NEXT_VALUES);
    let (coin, output) = office.coin();
    let address = office.lab.log().keys.public().log_address();
    // two waiting transactions of a thief
    let first = office.steal_coin(coin, output, &address, Leaf::Daily);
    office.steal_coin(OutPoint::new(first.compute_txid(), 1), first.output[1].clone(), &address, Leaf::Daily);
    assert!(matches!(office.step(&mut sales), Ok(Step::Alarm(_))));
    goes_on(&mut office, &mut sales, next, "It keeps every append.", 2, &[]);
}

/// The next link coin is too small, a link with a low fee is refused, and a link that the network lost is sent again.
#[test]
fn a_link_that_waits_too_long() {
    let (office, mut sales) = three_sales();
    let desk = Desk::new(&office);
    let next = office.next_log(NEXT, [VALUE / 2, VALUE / 2]);
    sales.sell("other", 1);
    office.sent(&mut sales);
    let request = desk.file("low");
    let text = office.run("link", &["--fee", "300", "--out", &request]).unwrap();
    assert!(text.contains("sat too little for the money of both logs"), "{text}");
    let [first, second] = [0, 1].map(|n| desk.sign(&request, OFFLINE[n]).unwrap());
    let refused = office.run("finish", &["--request", &request, "--signatures", &first, &second]);
    assert!(refused.unwrap_err().contains("the node refuses the transaction"));
    assert_eq!(office.journal().iter().filter(|built| built.behind.is_some()).count(), 0);

    office.publishers[1].shut(true);
    let (_, sent) = desk.carry(&office, "link", "link");
    assert!(sent.unwrap().contains("fewer than 2 publishers"));
    let is_link = |tx: &Transaction| tx.output[1].script_pubkey == *next.read().address();
    assert!(!office.lab.core.waiting().iter().any(is_link));
    office.publishers[1].shut(false);
    let link = office.sent(&mut sales);
    assert!(office.lab.core.waiting().iter().any(|tx| tx.compute_txid() == link && is_link(tx)));
    assert!(office.publishers.iter().all(|publisher| publisher.has_log(next.id())));
    office.lab.core.forget();
    // the append in front of the link is lost too
    let again = [office.sent(&mut sales), office.sent(&mut sales)];
    assert_eq!((again[1], sales.answer_of(&sales.paid[3].offer)), (link, Some(again[0])));
    assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
}
