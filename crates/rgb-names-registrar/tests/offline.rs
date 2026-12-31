//! REQ-96, REQ-99: the registrar program and the offline program with their files, two signer programs, a nameserver,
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
use rgb_names::audit_log::Tx;
use rgb_names::audit_log::writer::{append, genesis, link, move_link};
use rgb_names_check::{equal, holds, refused};
use rgb_names_registrar::offline::{RequestForm, check};
use rgb_names_registrar::writer::Step;
use rgb_names_resolver::logs::id_text;
use rgb_names_testkit::{Dice, NETWORK, TestKeys, entry, public_key, sale};
use rgb_names_verify::log_files::OtherForm;
use rgbstd::ContractId;
use rgbstd::containers::WitnessBundle;

/// The first bytes of the daily keys of the next log.
const NEXT: [u8; 3] = [7, 8, 9];
/// The values of its coins. The link coin has room for the money of the first log.
const NEXT_VALUES: [u64; 2] = [VALUE / 2, 4 * VALUE];

/// The machine with one offline key, and the files that go there and back.
struct Desk {
    folder: PathBuf,
    root: String,
    /// More words for each call of the program.
    more: &'static [&'static str],
}

impl Desk {
    fn new(office: &Office) -> Self {
        let desk = Desk { folder: office.lab.path("offline"), root: office.lab.root(), more: &[] };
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
        run(&[&["offline", "--folder", folder.to_str().unwrap(), "--request", request], self.more].concat())
    }

    /// The program shows the request, and then it signs the transaction that it has shown. Gives the file with the
    /// signatures.
    fn sign(&self, request: &str, key: u8) -> Result<String, String> {
        let shown = self.show(request, key).map_or("00".repeat(32), |text| shown_id(&text));
        self.say_yes(request, key, &shown)
    }

    fn say_yes(&self, request: &str, key: u8, tx: &str) -> Result<String, String> {
        let (folder, out) = (self.machine(key), format!("{request}.{key}"));
        let words = ["offline", "--folder", folder.to_str().unwrap(), "--request", request, "--yes", tx, "--out", &out];
        let result = run(&[&words, self.more].concat()).map(|_| out.clone());
        assert_eq!(result.is_ok(), fs::exists(&out).unwrap());
        result
    }

    /// Writes a request of the check, and the program with the first key signs it or not.
    fn try_form(&self, name: &str, form: &RequestForm) -> Result<String, String> {
        let path = self.file(name);
        fs::write(&path, serde_json::to_vec(form).unwrap()).unwrap();
        self.sign(&path, OFFLINE[0])
    }

    /// The registrar makes a request, two offline keys sign it, and the registrar sends it. Gives what the registrar
    /// says about the request, and what it says at the end.
    fn carry(&self, office: &Office, command: &str, name: &str) -> (String, Result<String, String>) {
        let request = self.file(name);
        let text = office.run(command, &["--out", &request]).unwrap();
        let [first, second] = [0, 1].map(|n| self.sign(&request, OFFLINE[n]).unwrap());
        (text, office.run("finish", &["--request", &request, "--signatures", &first, &second]))
    }
}

/// The transaction ID in the text of the offline program.
fn shown_id(text: &str) -> String {
    let id = text.lines().find_map(|line| line.strip_prefix("The transaction is ")).unwrap();
    id.trim_end_matches('.').to_owned()
}

/// The request with this operation as the last one of the log, as the registrar would write it.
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
        next_keys: next.map(|next| next.keys.public().into()),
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
    let next = office.next_log(NEXT, NEXT_VALUES);
    let (moved, linked) = (desk.file("move"), desk.file("link"));
    let made =
        [("move", &moved), ("link", &linked)].map(|(command, out)| office.run(command, &["--out", out]).unwrap());

    let before = fs::read_dir(&desk.folder).unwrap().count();
    let text = desk.show(&linked, OFFLINE[0]).unwrap();
    let lines: Vec<_> = text.lines().collect();
    let log = next.read();
    let coins = [("log", log.append_coin(), NEXT_VALUES[0]), ("link", log.link_coin(), NEXT_VALUES[1])]
        .map(|(name, coin, value)| format!("The {name} coin of the next log is {} with {value} sat.", coin.unwrap()));
    // the program cannot check the payment that makes both coins, so the person has to
    let look_up = format!(
        "This program cannot see if the transaction {}, which makes a coin of the next log, has a block, so look it up \
         before you sign: without it nobody can write into the next log.",
        next.read().link_coin().unwrap().txid
    );
    let [first, second, third] = next.keys.public().daily;
    let keys = [first.to_string(), format!("{second} and {third}")];
    let shown = lines[1].starts_with("LINK: this log ends for ever and goes on in the log ")
        && lines[2] == "It keeps every append."
        && lines[3..5] == coins
        && lines[5] == look_up
        && lines[6] == format!("Its daily keys are {}. Its offline keys are the same as now.", keys.join(", "))
        && lines[7].starts_with("The fee is 644 sat, and 2998928 sat go to the log address of the next log.")
        && lines[8].starts_with("The transaction is ")
        && lines[9] == "nothing is signed: --yes with the transaction ID signs it";
    let is_new = fs::read_dir(&desk.folder).unwrap().count() != before;
    holds(
        "REQ-96",
        "text-shown-and-nothing-signed",
        shown && !is_new && !text.contains("signed with"),
        lines.join(" / "),
    );
    // the registrar has shown the same words
    assert!(made[1].starts_with(&lines[..9].join("\n")), "{}", made[1]);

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

    let one = |keys: TestKeys, depth: u8| {
        OneLog::new(&office.lab.core, Some(office.lab.log().id()), keys, &rules(depth), NEXT_VALUES)
    };
    let new_keys = || TestKeys::new([17, 18, 19], OFFLINE);
    let other_rules = one(new_keys(), DEPTH + 1);
    let bad = to_next(&other_rules, &other_rules.read().address().clone());
    refused("REQ-96", "next-log-with-other-rules-refused", desk.try_form("rules", &bad), "has other rules");
    let same_rules = one(new_keys(), DEPTH);
    desk.try_form("same-rules", &to_next(&same_rules, &same_rules.read().address().clone())).unwrap();
    let other_places = [None, Some(ContractId::from([7; 32]))];
    for (n, before) in other_places.into_iter().enumerate() {
        let other = OneLog::new(&office.lab.core, before, new_keys(), &rules(DEPTH), NEXT_VALUES);
        let bad = to_next(&other, &other.read().address().clone());
        let result = desk.try_form(&format!("place-{n}"), &bad);
        refused("REQ-96", "next-log-behind-another-log-refused", result, "made to follow another log than this one");
    }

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

/// The next log and its link coin have to belong to the keys that the person reads.
#[test]
fn the_next_log_has_the_keys_of_the_text() {
    let mut office = Office::usual();
    let desk = Desk::new(&office);
    write(&office, 11);
    office.sync();
    let log = office.lab.log().read();
    let coins = [log.link_coin().unwrap(), log.append_coin().unwrap()];
    let value = coins.iter().map(|coin| office.lab.output(*coin).value).sum::<Amount>() - Amount::from_sat(1_000);
    let to = |next: &OneLog| {
        let witness = link(&log, next.id(), true, &coins[1..], next.read().address(), value).unwrap();
        form(&office, &witness, Some(next), &coins)
    };
    let one =
        |keys: TestKeys| OneLog::new(&office.lab.core, Some(office.lab.log().id()), keys, &rules(DEPTH), NEXT_VALUES);
    const THIEF: [u8; 3] = [91, 92, 93];
    let refusal = |name: &str, form: &RequestForm| desk.try_form(name, form).unwrap_err();

    // the link coin of a next log with the right log address stands at an address of the thief
    let (keys, thief) = (TestKeys::new(NEXT, OFFLINE), TestKeys::new(THIEF, [94, 95, 96]));
    let address = keys.public().log_address();
    let outputs = [pays(&address, VALUE), pays(&thief.public().link_address(), 4 * VALUE)];
    let payment = office.lab.core.pay(&outputs);
    let [first, second] = [0, 1].map(|vout| OutPoint::new(payment, vout));
    let genesis = genesis(NETWORK, &rules(DEPTH), Some(log.id()), &address, first, second, 0).unwrap();
    let bad = to(&OneLog { genesis, keys, bundles: vec![] });
    assert!(refusal("link-coin", &bad).contains("the link coin of the next log is not at its address"));

    // all keys of the next log belong to the thief, and the request says so or not
    let stolen = one(thief);
    let mut bad = to(&stolen);
    assert!(refusal("all-keys", &bad).contains("has other offline keys"));
    bad.next_keys = Some(TestKeys::new(NEXT, OFFLINE).public().into());
    assert!(refusal("false-keys", &bad).contains("do not belong to the address of the next log"));
    bad.next_keys = None;
    assert!(refusal("no-keys", &bad).contains("do not belong to the address of the next log"));

    // the journal does not take it either
    office.lab.core.mine();
    assert!(office.try_new_log(&stolen, &[]).unwrap_err().contains("has other offline keys than the one before"));

    // the journal takes a next log only behind a log that it has, and one first log
    let next = OneLog::new(&office.lab.core, Some(log.id()), TestKeys::new(NEXT, OFFLINE), &rules(DEPTH), NEXT_VALUES);
    office.lab.core.mine();
    let empty = office.lab.path("empty");
    fs::create_dir(&empty).unwrap();
    let result = office.try_new_log_in(&empty, &next, &[]);
    refused("REQ-63", "next-log-in-an-empty-folder-refused", result, "a first log needs an empty folder");
    for before in [None, Some(ContractId::from([7; 32]))] {
        let other = OneLog::new(&office.lab.core, before, TestKeys::new(NEXT, OFFLINE), &rules(DEPTH), NEXT_VALUES);
        office.lab.core.mine();
        let result = office.try_new_log(&other, &[]);
        let (is_refused, file) = (result.is_err(), office.lab.path(&format!("{}.rgb", id_text(other.id()))));
        refused("REQ-63", "log-without-a-place-refused", result, "a next log needs `--after` with the ID of a log of");
        let fact = format!("the folder refuses the log: {is_refused}, the file is there: {}", file.exists());
        holds("REQ-63", "refused-log-leaves-no-file", !(is_refused && file.exists()), fact);
    }

    // the daily keys can be new ones, so the person has to read them
    let new = one(TestKeys::new(THIEF, OFFLINE));
    let path = desk.try_form("daily-keys", &to(&new)).unwrap();
    let text = desk.show(path.trim_end_matches(".4"), OFFLINE[1]).unwrap();
    assert!(new.keys.public().daily.iter().all(|key| text.contains(&key.to_string())), "{text}");
}

/// A person who has lost an offline key asks for new ones, and then only these decide about the next log.
#[test]
fn a_next_log_with_new_offline_keys() {
    const ASKED: &[&str] = &["--new-offline-keys"];
    const NEW: [u8; 3] = [OFFLINE[0], 52, 53];
    let office = Office::usual();
    let desk = Desk::new(&office);
    write(&office, 11);
    let log = |office: &Office, before: ContractId, daily: [u8; 3], more: &[&str]| {
        let log =
            OneLog::new(&office.lab.core, Some(before), TestKeys::new(daily, NEW), &rules(DEPTH), [VALUE, 16 * VALUE]);
        office.lab.core.mine();
        office.try_new_log(&log, more).map(|_| log)
    };
    let root = office.lab.log().id();
    let useless = log(&office, root, [61, 62, 63], ASKED).unwrap();
    // the offline keys of the log before it count, and not the ones of another log that lies ready
    assert!(log(&office, root, NEXT, &[]).err().unwrap().contains("nobody asked for new ones"));
    let next = log(&office, root, NEXT, ASKED).unwrap();
    let path = desk.file("link");
    office.run("link", &["--out", &path]).unwrap();
    assert!(desk.show(&path, OFFLINE[1]).unwrap_err().contains("nobody asked for new ones"));

    let desk = Desk { more: ASKED, ..desk };
    let text = desk.show(&path, OFFLINE[1]).unwrap();
    assert!(text.contains("NEW OFFLINE KEYS"), "{text}");
    assert!(next.keys.public().offline.iter().all(|key| text.contains(&key.to_string())), "{text}");
    // a new key has no vote yet
    assert!(desk.show(&path, NEW[1]).unwrap_err().contains("offline"));
    let [first, second] = [OFFLINE[0], OFFLINE[1]].map(|key| desk.sign(&path, key).unwrap());
    office.run("finish", &["--request", &path, "--signatures", &first, &second]).unwrap();
    // the command looks at the chain itself, and nobody has looked since the link was sent
    let result = log(&office, root, [71, 72, 73], ASKED).map(|_| "taken");
    refused("REQ-63", "log-behind-an-ended-log-refused", result, "so no other log can follow it");

    // the log after it has the same offline keys as the next one, so nobody has to ask again
    let (desk, path) = (Desk { more: &[], ..desk }, format!("{path}-2"));
    // the other log that lies ready was made to follow the first one, and no link can lead to it any more
    let refusal = office.run("link", &["--out", &path]).unwrap_err();
    assert!(refusal.contains(&format!("new-log --after {}", id_text(next.id()))), "{refusal}");
    // the same payment makes the right one
    let (read, time) = (useless.read(), useless.genesis.timestamp);
    let [first, second] = [read.append_coin().unwrap(), read.link_coin().unwrap()];
    let genesis = genesis(NETWORK, read.rules(), Some(next.id()), read.address(), first, second, time).unwrap();
    office.new_log(&OneLog { genesis, ..useless });
    office.run("link", &["--out", &path]).unwrap();
    assert!(desk.show(&path, NEW[2]).unwrap().contains("offline keys are the same as now"));
    assert!(desk.show(&path, OFFLINE[1]).unwrap_err().contains("offline"));
    let [first, second] = [NEW[1], NEW[2]].map(|key| desk.sign(&path, key).unwrap());
    office.run("finish", &["--request", &path, "--signatures", &first, &second]).unwrap();
}

/// The command that makes a next log looks at the chain itself.
#[test]
fn a_link_that_has_left_the_chain_ends_no_log() {
    let office = Office::usual();
    let desk = Desk::new(&office);
    write(&office, 11);
    office.next_log(NEXT, NEXT_VALUES);
    let one = |daily| {
        let (before, keys) = (Some(office.lab.log().id()), TestKeys::new(daily, OFFLINE));
        let log = OneLog::new(&office.lab.core, before, keys, &rules(DEPTH), NEXT_VALUES);
        office.lab.core.mine();
        log
    };
    let (early, later) = (one([61, 62, 63]), one([71, 72, 73]));
    let height = office.lab.core.height();
    desk.carry(&office, "link", "link").1.unwrap();
    assert_eq!(office.try_new_log(&early, &[]).map(|_| ()), Ok(()), "the link has no block yet");
    office.lab.core.mine();
    assert!(office.try_new_log(&later, &[]).unwrap_err().contains("a link has ended the log"));
    office.lab.core.remove(height + 1);
    office.lab.core.forget();
    (0..2).for_each(|_| _ = office.lab.core.mine());
    let result = office.try_new_log(&later, &[]).map(|_| "taken");
    let fact = "a new next log behind the first one, after a reorganization without the link";
    equal("REQ-63", "log-behind-a-link-without-a-block-ok", result, Ok("taken"), fact);
}

/// The person says yes to one transaction, and not to what stands in the file by then.
#[test]
fn a_yes_belongs_to_one_transaction() {
    let office = Office::usual();
    let desk = Desk::new(&office);
    office.next_log(NEXT, NEXT_VALUES);
    let (path, other) = (desk.file("link"), desk.file("other"));
    office.run("link", &["--out", &path]).unwrap();
    office.run("link", &["--fee", "5000", "--out", &other]).unwrap();
    let read = shown_id(&desk.show(&path, OFFLINE[0]).unwrap());
    fs::rename(&other, &path).unwrap();
    let refusal = desk.say_yes(&path, OFFLINE[0], &read).unwrap_err();
    assert!(refusal.contains(&format!("and the person has read {read}")), "{refusal}");
    desk.sign(&path, OFFLINE[0]).unwrap();
}

/// The log coin is unspent, and the request holds a payment that nobody made.
#[test]
fn a_payment_that_the_program_cannot_check() {
    let mut office = Office::usual();
    let desk = Desk::new(&office);
    write(&office, 11);
    office.sync();
    let next = office.next_log(NEXT, NEXT_VALUES);
    let log = office.lab.log().read();
    let (link_coin, coin) = (log.link_coin().unwrap(), log.append_coin().unwrap());
    let mut payment = office.lab.core.block(2).txdata[0].clone();
    payment.input[0].previous_output = coin;
    payment.output = vec![pays(&ScriptBuf::new(), 5_000)];
    let id = payment.compute_txid();
    let value = office.lab.output(link_coin).value - Amount::from_sat(1_000);
    let witness = link(&log, next.id(), false, &[], next.read().address(), value).unwrap();
    let mut request = form(&office, &witness, Some(&next), &[link_coin]);
    request.others = vec![OtherForm::from(&Tx::new(payment, None))];
    let path = desk.try_form("payment", &request).unwrap();
    let text = desk.show(path.trim_end_matches(".4"), OFFLINE[0]).unwrap();
    let warning = format!("The payment is {id}. This program cannot see if it has a block, so look it up");
    assert!(text.contains(&warning), "{text}");
}

/// The journal does not hold the next log of the request, so it does not get the link.
#[test]
fn a_link_to_an_unknown_log() {
    let mut office = Office::usual();
    let desk = Desk::new(&office);
    write(&office, 11);
    office.sync();
    let next = OneLog::new(
        &office.lab.core,
        Some(office.lab.log().id()),
        TestKeys::new(NEXT, OFFLINE),
        &rules(DEPTH),
        NEXT_VALUES,
    );
    office.lab.core.mine();
    let log = office.lab.log().read();
    let coins = [log.link_coin().unwrap(), log.append_coin().unwrap()];
    let value = coins.iter().map(|coin| office.lab.output(*coin).value).sum::<Amount>() - Amount::from_sat(1_000);
    let witness = link(&log, next.id(), true, &coins[1..], next.read().address(), value).unwrap();
    let path = desk.file("other");
    fs::write(&path, serde_json::to_vec(&form(&office, &witness, Some(&next), &coins)).unwrap()).unwrap();
    let files = [0, 1].map(|n| desk.sign(&path, OFFLINE[n]).unwrap());
    let finish = || office.run("finish", &["--request", &path, "--signatures", &files[0], &files[1]]);
    assert!(finish().unwrap_err().contains("the journal does not hold the log"));
    assert_eq!(office.run("step", &[]).unwrap(), "nothing to do\n");
    // as soon as the journal has it, the same signatures are good
    office.new_log(&next);
    assert!(finish().unwrap().contains("is in the network"));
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
    let is_good = |form: &RequestForm| match check(form, NETWORK, office.root(), 1) {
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
    assert_eq!(office.nameserver.txs(office.root()).len(), 4);

    let next = office.next_log(NEXT, NEXT_VALUES);
    let (_, sent) = desk.carry(&office, "link", "link");
    sent.unwrap();
    let link = office.lab.core.waiting().pop().unwrap();
    office.lab.core.mine();
    go_on(&mut office, next);
    write(&office, 14);
    let found = (first_input(&link), office.nameserver.txs(office.lab.log().id()).len());
    let new = OutPoint::new(tx.compute_txid(), 1);
    let fact = "the log goes on behind the link from the new coin";
    equal("REQ-99", "link-from-the-new-coin", found, (new, 1), fact);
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

/// Only the same link with a higher fee takes the place of a waiting one.
#[test]
fn a_link_with_a_higher_fee() {
    let (mut office, mut sales) = three_sales();
    let desk = Desk::new(&office);
    let other = office.next_log([17, 18, 19], NEXT_VALUES);
    let next = office.next_log(NEXT, NEXT_VALUES);
    let (_, sent) = desk.carry(&office, "link", "link");
    sent.unwrap();
    let first = office.lab.core.waiting().pop().unwrap();
    assert!(office.run("look", &[]).unwrap().contains("waits for its first block"));

    // another next log, and the link right on another coin
    let log = office.lab.log().read();
    let coins = [log.link_coin().unwrap(), log.append_coin().unwrap()];
    assert_eq!(coins.to_vec(), first.input.iter().map(|input| input.previous_output).collect::<Vec<_>>());
    let value = first.output[1].value - Amount::from_sat(50_000);
    let to_other = link(&log, other.id(), true, &coins[1..], other.read().address(), value).unwrap();
    let own = office.lab.log().keys.public().link_address();
    let moved = move_link(&log, &[], &own, office.lab.output(coins[0]).value - Amount::from_sat(50_000)).unwrap();
    let forms = [form(&office, &to_other, Some(&other), &coins), form(&office, &moved, None, &coins[..1])];
    for (name, bad) in ["other", "move"].into_iter().zip(forms) {
        let path = desk.file(name);
        fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        let files = [0, 1].map(|n| desk.sign(&path, OFFLINE[n]).unwrap());
        let refused = office.run("finish", &["--request", &path, "--signatures", &files[0], &files[1]]).unwrap_err();
        assert!(refused.contains("only the same link with a higher fee can take its place"), "{refused}");
    }
    assert!(office.run("move", &["--out", &desk.file("no-move")]).is_err());
    assert_eq!(office.lab.core.waiting().pop(), Some(first.clone()));

    // the old signatures belong to the old fee
    let path = desk.file("higher");
    let text = office.run("link", &["--fee", "9000", "--out", &path]).unwrap();
    assert!(text.contains("It keeps every append.") && text.contains("The fee is 9000 sat"), "{text}");
    let files = [0, 1].map(|n| desk.sign(&path, OFFLINE[n]).unwrap());
    let finish =
        |files: &[String; 2]| office.run("finish", &["--request", &path, "--signatures", &files[0], &files[1]]);
    let old = [0, 1].map(|n| format!("{}.{}", desk.file("link"), OFFLINE[n]));
    assert!(finish(&old).unwrap_err().contains("belong to another transaction"));
    assert!(finish(&files).unwrap().contains("with a fee of 9000 sat"));
    let second = office.lab.core.waiting().pop().unwrap();
    assert_eq!((office.lab.core.waiting().len(), &second.input[0].previous_output), (1, &coins[0]));
    assert_ne!(second.compute_txid(), first.compute_txid());
    assert_eq!(office.nameserver.txs(office.root()).pop(), Some(second.compute_txid()));
    assert!(matches!(office.step(&mut sales), Ok(Step::Waits(why)) if why.contains("first block")));

    // a block takes the older one, and the log goes on behind it
    office.lab.core.mine_these(&[first]);
    go_on(&mut office, next);
    sales.sell("later", 1);
    office.sent(&mut sales);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
    assert_eq!(office.labels(), ["name0", "name1", "name2", "later0"]);
}

/// A block takes the older of two versions. The program finds it once, and later steps read no block for it.
#[test]
fn the_older_version_gets_the_block() {
    for command in ["move", "link"] {
        let (mut office, mut sales) = (Office::usual(), TestSales::default());
        let desk = Desk::new(&office);
        let next = office.next_log(NEXT, NEXT_VALUES);
        desk.carry(&office, command, "first").1.unwrap();
        let first = office.lab.core.waiting();
        let path = desk.file("second");
        office.run(command, &["--fee", "9000", "--out", &path]).unwrap();
        let files = [0, 1].map(|n| desk.sign(&path, OFFLINE[n]).unwrap());
        office.run("finish", &["--request", &path, "--signatures", &files[0], &files[1]]).unwrap();
        office.lab.core.mine_these(&first);
        if command == "link" {
            go_on(&mut office, next);
        }
        let mut writer = office.writer();
        for _ in 0..3 {
            assert_eq!(writer.step(&mut sales).unwrap(), Step::Nothing);
            let size = office.journal_size();
            office.lab.core.calls();
            for _ in 0..3 {
                assert_eq!(writer.step(&mut sales).unwrap(), Step::Nothing);
            }
            let calls = office.lab.core.calls();
            assert_eq!(calls.iter().filter(|call| *call == "getblock").count(), 0, "{command}");
            assert_eq!(office.journal_size(), size, "{command}");
            office.lab.core.mine_to(office.lab.core.height() + 10);
        }
    }
}

/// The money of the old log comes into the next one without a person, and only once.
#[test]
fn the_money_of_the_old_log_is_no_refill() {
    let (mut office, mut sales) = three_sales();
    let desk = Desk::new(&office);
    // the link coin has room for this money twice
    let next = office.next_log(NEXT, [VALUE / 2, 8 * VALUE]);
    let (_, sent) = desk.carry(&office, "link", "link");
    let id = sent.unwrap().split(' ').nth(2).unwrap().to_owned();
    office.lab.core.mine();
    go_on(&mut office, next);
    let refusal = office.run("refill", &["--coin", &format!("{id}:1")]).unwrap_err();
    assert!(refusal.contains("is the money of the log before this one"), "{refusal}");
    // a file that somebody made by hand changes nothing
    fs::create_dir_all(office.folder.join("refills")).unwrap();
    fs::write(office.folder.join("refills").join(format!("{id}-1")), "").unwrap();
    sales.sell("later", 1);
    office.sent(&mut sales);
    assert_eq!(office.lab.core.waiting().pop().unwrap().input.len(), 2);
    assert_eq!(office.step(&mut sales), Ok(Step::Nothing));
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

/// The nameserver loses the second append, because its node has another transaction in its place.
fn lose_append(office: &Office) {
    office.nameserver.cut(office.root(), 1);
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

/// The link keeps the waiting appends in front of the foreign one, which burns the log coin.
#[test]
fn a_link_behind_waiting_appends() {
    let mut office = Office::usual();
    let mut sales = TestSales::default();
    office.next_log(NEXT, NEXT_VALUES);
    sales.sell("name", 5);
    let own: Vec<_> = (0..5).map(|_| office.sent(&mut sales)).collect();
    let (coin, output) = office.coin();
    let address = office.lab.log().keys.public().log_address();
    let burned = office.steal_with_fee(coin, output, &address, Amount::from_sat(1_000), Leaf::Daily);
    let (_, sent) = Desk::new(&office).carry(&office, "link", "link");
    sent.unwrap();
    let waiting: Vec<_> = office.lab.core.waiting().iter().map(Transaction::compute_txid).collect();
    assert!(waiting.starts_with(&own) && waiting.len() == 6 && !waiting.contains(&burned.compute_txid()));
}

/// The node of a nameserver wants a higher fee for a link. When the program starts, its own nameserver can still take the
/// link, and nobody has to make it again.
#[test]
fn a_link_that_a_nameserver_refuses() {
    let office = Office::usual();
    let (desk, mut sales) = (Desk::new(&office), TestSales::default());
    office.next_log(NEXT, NEXT_VALUES);
    let request = desk.file("link");
    office.run("link", &["--out", &request]).unwrap();
    let link: Txid = shown_id(&desk.show(&request, OFFLINE[0]).unwrap()).parse().unwrap();
    office.nameserver.refuse(link);
    let [first, second] = [0, 1].map(|n| desk.sign(&request, OFFLINE[n]).unwrap());
    let said = office.run("finish", &["--request", &request, "--signatures", &first, &second]).unwrap();
    let step = office.step(&mut sales);
    let is_told = said.contains("refused-by-node")
        && matches!(&step, Ok(Step::Alarm(why)) if why.contains("refused-by-node") && why.contains("make it again"));
    holds("REQ-69", "refused-link-needs-a-person", is_told, format!("{}, and the next step: {step:?}", said.trim()));

    let (mut writer, own) = office.writer_that_starts();
    let first = writer.step(&mut sales).map_err(|e| e.to_string());
    let _tasks = own.start().unwrap();
    let then = writer.step(&mut sales).map_err(|e| e.to_string());
    let is_good = matches!(first, Ok(Step::Waits(_))) && matches!(then, Ok(Step::Sent { tx, .. }) if tx == link);
    let fact = format!("{first:?}, and behind the first look {then:?}");
    holds("REQ-69", "no-alarm-before-the-first-look", is_good, fact);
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

    office.nameserver.mute(true);
    let (_, sent) = desk.carry(&office, "link", "link");
    assert!(sent.unwrap().contains("no nameserver has the operation"));
    // the link is good, so nobody has to make another one
    assert!(matches!(office.step(&mut sales), Ok(Step::Waits(why)) if why.contains("no nameserver has the operation")));
    let is_link = |tx: &Transaction| tx.output[1].script_pubkey == *next.read().address();
    assert!(!office.lab.core.waiting().iter().any(is_link));
    office.nameserver.mute(false);
    let link = office.sent(&mut sales);
    assert!(office.lab.core.waiting().iter().any(|tx| tx.compute_txid() == link && is_link(tx)));
    assert!(office.nameserver.has_log(next.id()));
    office.lab.core.forget();
    // the append in front of the link is lost too
    let again = [office.sent(&mut sales), office.sent(&mut sales)];
    assert_eq!((again[1], sales.answer_of(&sales.paid[3].offer)), (link, Some(again[0])));
    assert!(matches!(office.step(&mut sales), Ok(Step::Waits(_))));
}
