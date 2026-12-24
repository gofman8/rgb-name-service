//! The published record of a name: its signed texts at the publishers, its invoice, and what a thief, a former holder
//! and an old copy of the wallet can do.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin::NetworkKind;
use bitcoin::key::Keypair;
use rgb_lib::Assignment::Fungible;
use rgb_names::clock::UnixTime;
use rgb_names::keys::NameKeys;
use rgb_names::numbers::Numbers;
use rgb_names::select::{Context, MAX_STEP, NoAnswer, NoNumber, Selected};
use rgb_names::spec::free_root_id;
use rgb_names::text::{Body, MAX_NUMBER, RecordKey, Signed, Signer, Statement};
use rgb_names::{alias, uri};
use rgb_names_check::equal;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::trade::{last_uri, record};
use rgb_names_e2e::{AssetWallet, Home, IssuedRoot, Servers, Stack, WriteStop};
use rgb_names_wallet::{
    Deed, End, News, Proof, PublishRequest, Publisher, PublisherError, Report, Wait, Wallet, WalletError,
};
use tempfile::TempDir;

const FUNDS: u64 = 40_000;
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
/// The life of one invoice in days, and the same for the program in hours.
const LIFE: u64 = 10;
const HOURS: &str = "240";
/// The units of the other asset in one transfer to a wallet.
const TAKEN: u64 = 100;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    servers: Servers,
    other: AssetWallet,
    asset: String,
    files: TempDir,
}

fn main() {
    let stack = Stack::from_env();
    let numbers = Numbers { start_height: 100, term_unit: 200, max_ahead: 450, ..Numbers::regtest() };
    let (root, servers) = (IssuedRoot::new(numbers), Servers::of(&stack));
    let other = AssetWallet::new(&stack, &servers);
    let asset = other.issue(&[TAKEN; 10]);
    let mut s = Scenario { stack, root, servers, other, asset, files: tempfile::tempdir().expect("a folder") };
    let holder = published_invoice(&mut s);
    later_clock(&s, &holder);
    stolen_record_key(&mut s, &holder);
    withdrawal(&mut s, &holder);
    new_holder(&mut s, &holder);
    restored_wallets(&s);
    free_name(&s);
    silent_publishers(&s);
    stops(&s);
}

impl Scenario {
    /// Two new folders of publishers.
    fn publishers(&self, name: &str) -> [PathBuf; 2] {
        ["one", "two"].map(|number| {
            let folder = self.files.path().join(format!("{name}-{number}"));
            fs::create_dir(&folder).expect("a folder");
            folder
        })
    }

    fn home(&self, publishers: &[PathBuf]) -> Home {
        let home = Home::publishing(&self.root, &self.servers, publishers);
        home.fund(&self.stack, 3, FUNDS);
        home
    }

    fn register(&self, home: &Home, label: &str) {
        home.register(&self.stack, label);
    }

    /// The one proof that all publishers of the wallet have, and the holder that it shows.
    fn published(&self, home: &Home, name: &str) -> (Proof, Context) {
        let proofs: Vec<Proof> = home.publishers().iter().map(|folder| read(Path::new(folder), name)).collect();
        assert!(!proofs.is_empty() && proofs.iter().all(|proof| *proof == proofs[0]), "{proofs:?}");
        let checked = self.root.check_proof(&self.stack, proofs[0].clone());
        (checked.proof, checked.context)
    }

    /// What the thief of a record key signs under the delegation of the holder: the last number, and an own invoice.
    fn theft(&mut self, own: &Selected, stolen: &Keypair, expires: u64) -> Signed {
        let delegation = own.delegation.as_ref().expect("a delegation").statement().digest();
        let uri = uri::from_invoice(&self.other.invoice_for(&self.asset, 1, 20 * DAY)).expect("a URI");
        let statement = Statement {
            signer: Signer::Delegation(delegation),
            seq: MAX_NUMBER,
            expires,
            body: Body::Record { uri },
            ..own.record.statement().clone()
        };
        statement.sign_bip340(stolen).expect("a text")
    }

    /// The answer to everybody who asks for the name: a record of a record key with the last invoice of the wallet.
    fn answer(&self, home: &Home, name: &str, at: u64) -> (Selected, Vec<String>) {
        let (proof, context) = self.published(home, name);
        let selected = context.select(&proof.texts, at).expect("an answer");
        assert_eq!(selected.uri, last_uri(&record(home, name)));
        assert!(selected.delegation.is_some());
        (selected, proof.texts)
    }
}

fn file(publisher: &Path, name: &str) -> PathBuf {
    publisher.join(format!("{name}.json"))
}

fn read(publisher: &Path, name: &str) -> Proof {
    Proof::from_json(&fs::read(file(publisher, name)).expect("the file of the name")).expect("a proof")
}

/// Another person sends a text to the publisher.
fn add(publisher: &Path, name: &str, text: &Signed) -> Vec<String> {
    let mut proof = read(publisher, name);
    proof.texts.push(text.encode());
    fs::write(file(publisher, name), proof.to_json().expect("a proof")).expect("a file");
    proof.texts
}

/// The keys of a wallet, from its folder.
fn keys(home: &Home) -> NameKeys {
    let seed = fs::read_to_string(home.folder().join("seed")).expect("a seed");
    NameKeys::from_mnemonic(seed.trim(), NetworkKind::Test).expect("keys")
}

fn public(key: &Keypair) -> RecordKey {
    RecordKey::Bip340(key.x_only_public_key().0)
}

/// Advances the wallet at a later time.
fn advance_at(home: &Home, at: u64) -> Vec<News> {
    let reports = home.open().advance(at).expect("a state on the disk");
    reports.iter().for_each(|report| println!("  at {at}, {report}"));
    reports.into_iter().map(|Report { news, .. }| news).collect()
}

/// The number of the record that the wallet published in this step.
fn new_record(news: &[News]) -> Option<u64> {
    news.iter().find_map(|news| match news {
        News::Did(Deed::Published { seq, .. }) => Some(*seq),
        _ => None,
    })
}

/// The program publishes the invoice of a name that never moved, and two payers use it.
fn published_invoice(s: &mut Scenario) -> Home {
    println!("a published invoice and two payments to it");
    let home = s.home(&s.publishers("holder"));
    s.register(&home, "signed");
    home.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let printed = home.call("record publish", &["signed", "--asset", &s.asset, "--hours", HOURS]).expect("a record");
    assert!(printed.contains("signed: published the record 1, "), "{printed}");
    let (selected, texts) = s.answer(&home, "signed", now());
    assert_eq!(texts.len(), 2);
    assert_eq!(selected.invoice.asset.map(|asset| asset.to_string()), Some(s.asset.clone()));
    let (seq, expires) = (selected.record.statement().seq, selected.record.statement().expires);
    assert!(seq == 1 && (LIFE * DAY - HOUR..=LIFE * DAY).contains(&(expires - now())), "{seq} {expires}");
    let status = home.call("status", &[]).expect("the state");
    assert!(
        status.contains(&format!("signed: record 1, valid before the Unix time {}", UnixTime(expires.into()))),
        "{status}"
    );

    let invoice = record(&home, "signed").invoices[0].text.clone();
    let payments = [3, 4].map(|units| s.other.send(&s.asset, Fungible(units), &invoice));
    home.advance(&s.stack);
    s.other.refresh();
    let mempool = s.stack.mempool();
    assert!(payments.iter().all(|txid| mempool.contains(txid)), "{mempool:?}");
    s.stack.mine(1);
    let news = home.advance(&s.stack);
    let complete = news.iter().filter(|news| news.moves_asset()).count();
    s.other.refresh();
    assert_eq!((complete, home.open().token_balance(&s.asset)), (2, Ok(TAKEN + 7)));
    // the payments change nothing in the record
    assert_eq!(s.answer(&home, "signed", now()).1, texts);
    home
}

/// The wallet replaces the invoice before it ends, under the same delegation.
fn later_clock(s: &Scenario, home: &Home) {
    println!("a clock near the end of the invoice");
    let ((old, _), before) = (s.answer(home, "signed", now()), record(home, "signed"));
    let at = now() + (LIFE - 3) * DAY;
    assert_eq!(new_record(&advance_at(home, at)), None);
    let at = now() + (LIFE - 2) * DAY;
    assert_eq!(new_record(&advance_at(home, at)), Some(2));
    let ((new, _), after) = (s.answer(home, "signed", at), record(home, "signed"));
    assert_eq!((&new.delegation, new.record.statement().expires), (&old.delegation, at + LIFE * DAY));
    // a payer can still have the old invoice
    assert_eq!((after.invoices.len(), &after.invoices[0]), (2, &before.invoices[0]));
    assert_ne!(new.uri, old.uri);
    assert_eq!(after.record_keys, before.record_keys);
}

/// A thief has the folder of the wallet as it was, and with it a record key, but the holder signs a new delegation.
fn stolen_record_key(s: &mut Scenario, home: &Home) {
    println!("a thief of a record key");
    let at = now() + (LIFE - 2) * DAY + 2 * HOUR;
    let before = record(home, "signed");
    let stolen = keys(home).record(before.record_keys[0]).expect("a record key");
    let (own, texts) = s.answer(home, "signed", at);
    let theft = s.theft(&own, &stolen, at + DAY);
    let [one, _] = home.publishers() else { panic!("two publishers") };
    let with_theft = add(Path::new(one), "signed", &theft);
    let (_, context) = s.published_by(one, "signed");
    assert_eq!(context.select(&with_theft, at).map(|selected| selected.record), Ok(theft.clone()));

    assert_eq!(new_record(&advance_at(home, at)), Some(1));
    let (selected, new_texts) = s.answer(home, "signed", at);
    let after = record(home, "signed");
    assert_ne!(after.record_keys, before.record_keys);
    let new = selected.delegation.as_ref().expect("a delegation").statement().clone();
    let measured = (new.seq, new.body == Body::Delegation { record_key: public(&stolen) }, selected.record.statement());
    let fact = format!(
        "after a theft with the number {MAX_NUMBER} the program signs the delegation {} and the record {}, which counts",
        new.seq, measured.2.seq
    );
    equal("REQ-47", "stolen-key-shut-out", (measured.0, measured.1, measured.2.seq), (2, false, 1), fact);
    // the invoice stays, because the thief did not have its key
    assert_eq!(after.invoices, before.invoices);
    // the old key signs also under the new delegation
    let again = s.theft(&selected, &stolen, at + DAY);
    let all = [texts, new_texts, vec![theft.encode(), again.encode()]].concat();
    let fact = "the record of the program also counts after the thief signs again";
    equal("REQ-47", "stolen-key-shut-out", context.select(&all, at), Ok(selected), fact);
}

impl Scenario {
    fn published_by(&self, publisher: &str, name: &str) -> (Proof, Context) {
        let checked = self.root.check_proof(&self.stack, read(Path::new(publisher), name));
        (checked.proof, checked.context)
    }
}

/// The user withdraws because of a thief, who also gets the next record key.
fn withdrawal(s: &mut Scenario, home: &Home) {
    println!("a withdrawn record");
    let (own, old) = s.answer(home, "signed", now());
    let stolen = keys(home).record(record(home, "signed").record_keys[0]).expect("a record key");
    let printed = home.call("record withdraw", &["signed"]).expect("a withdrawal");
    assert!(printed.contains("signed: withdrew all records with the record 1"), "{printed}");
    let theft = s.theft(&own, &stolen, now() + 300 * DAY);
    let folders: Vec<PathBuf> = home.publishers().iter().map(PathBuf::from).collect();
    folders.iter().for_each(|folder| _ = add(folder, "signed", &theft));
    let (proof, context) = s.published(home, "signed");
    for at in [0, now()] {
        assert_eq!(context.select(&proof.texts, at), Err(NoAnswer::Expired));
        assert_eq!(context.select(&[old.clone(), proof.texts.clone()].concat(), at), Err(NoAnswer::Expired));
    }
    // the wallet leaves it so
    let quiet = advance_at(home, now() + 30 * DAY);
    assert_eq!((new_record(&quiet), withdrawn(&quiet)), (None, None));
    assert_eq!(s.published(home, "signed").0, proof);
    let status = home.call("status", &[]).expect("the state");
    assert!(status.contains("signed: withdrawn with the record 1"), "{status}");

    println!("a thief of the record key of the withdrawal");
    let stolen = keys(home).record(record(home, "signed").record_keys[0]).expect("a record key");
    let texts: Vec<Signed> = proof.texts.iter().filter_map(|text| Signed::parse(text).ok()).collect();
    let delegation = context.delegation_in_force(&texts, now()).expect("a delegation").clone();
    let theft = s.theft(&Selected { delegation: Some(delegation), ..own }, &stolen, now() + 300 * DAY);
    folders.iter().for_each(|folder| _ = add(folder, "signed", &theft));
    let (proof, _) = s.published(home, "signed");
    assert_eq!(context.select(&proof.texts, now()).map(|selected| selected.record), Ok(theft));
    assert_eq!(withdrawn(&advance_at(home, now() + 31 * DAY)), Some(1));
    let (proof, _) = s.published(home, "signed");
    assert_eq!(context.select(&proof.texts, now()), Err(NoAnswer::Expired));

    println!("another copy of the wallet publishes the name again");
    let (copy, printed) = home.restore(&s.root, &s.servers, &["signed"], None);
    printed.expect("a restored wallet");
    copy.call("record publish", &["signed", "--hours", HOURS]).expect("a record");
    let (selected, _) = s.answer(&copy, "signed", now());
    assert_eq!(withdrawn(&advance_at(home, now() + 32 * DAY)), None);
    assert_eq!(s.answer(&copy, "signed", now()).0, selected);
    copy.call("record withdraw", &["signed"]).expect("a withdrawal");
}

/// The number of the record with which the wallet withdrew all others in this step.
fn withdrawn(news: &[News]) -> Option<u64> {
    news.iter().find_map(|news| match news {
        News::Did(Deed::Withdrawn { seq }) => Some(*seq),
        _ => None,
    })
}

/// The buyer of a name starts with its own numbers, whatever the former holder signed.
fn new_holder(s: &mut Scenario, seller: &Home) {
    println!("the texts of a former holder");
    seller.call("record publish", &["signed", "--hours", HOURS]).expect("a record");
    let (selected, former) = s.answer(seller, "signed", now());
    let (_, context) = s.published(seller, "signed");
    let key = keys(seller).record(record(seller, "signed").record_keys[0]).expect("a record key");
    let folders: Vec<PathBuf> = seller.publishers().iter().map(PathBuf::from).collect();
    let buyer = s.home(&folders);
    let invoice = buyer.ask_for("signed", &[]).expect("an invoice");
    seller.sell_to(&s.stack, &buyer, "signed", &invoice);
    let left = record(seller, "signed");
    assert!(!left.live && left.texts.is_empty() && !left.invoices.is_empty(), "{left:?}");

    // the former holder signs a record and a delegation with the last number, this one with the output of its claim
    let last_record = s.theft(&selected, &key, now() + DAY);
    let delegation = selected.delegation.expect("a delegation");
    let last = Statement { seq: MAX_NUMBER, ..delegation.statement().clone() };
    let rgb_names::select::Holder::Output { script, .. } = context.holder() else { panic!("a paid name") };
    let last = AssetWallet::of(seller, &s.servers).sign(script, last);
    assert_eq!(context.check_delegation(&last), Ok(()));
    for folder in &folders {
        add(folder, "signed", &last_record);
        add(folder, "signed", &last);
    }
    // no text of the former holder is a record of the buyer
    let printed = buyer.call("record withdraw", &["signed"]).expect("an answer");
    assert!(printed.contains(&format!("signed: ended: {}", End::NoRecord)), "{printed}");
    let printed = buyer.call("record publish", &["signed", "--hours", HOURS]).expect("a record of the buyer");
    assert!(printed.contains("signed: published the record 1, "), "{printed}");
    let (selected, texts) = s.answer(&buyer, "signed", now());
    assert_eq!(selected.delegation.as_ref().map(|text| text.statement().seq), Some(1));
    let (_, context) = s.published(&buyer, "signed");
    let all = [former, vec![last_record.encode(), last.encode()], texts].concat();
    assert_eq!(context.select(&all, now()), Ok(selected));
    // what the program exports is what it published
    assert_eq!(buyer.proof("signed"), s.published(&buyer, "signed").0);
}

/// A restored wallet has no record key, so it signs a delegation first, with the next number of the publishers.
fn restored_wallets(s: &Scenario) {
    println!("records after a restore");
    let lost = s.home(&s.publishers("lost"));
    s.register(&lost, "again");
    lost.call("record publish", &["again", "--hours", HOURS]).expect("a record");
    let backup = lost.backup("records");
    let mut texts = s.answer(&lost, "again", now()).1;
    let mut used = record(&lost, "again").record_keys;
    for (number, file) in [(2, None), (3, Some(backup.as_path()))] {
        let (home, printed) = lost.restore(&s.root, &s.servers, &["again"], file);
        let printed = printed.expect("a restored wallet");
        assert_eq!(printed.contains(&format!("again: {}", End::OldRecord)), file.is_some(), "{printed}");
        assert_eq!(new_record(&advance_at(&home, now() + HOUR)), None);
        home.call("record publish", &["again", "--hours", HOURS]).expect("a record");
        let (selected, new) = s.answer(&home, "again", now());
        let numbers = [selected.delegation.as_ref().expect("a delegation"), &selected.record];
        assert_eq!(numbers.map(|text| text.statement().seq), [number, 1]);
        texts.extend(new);
        let (_, context) = s.published(&home, "again");
        assert_eq!(context.select(&texts, now()), Ok(selected));
        let keys = record(&home, "again").record_keys;
        assert!(keys.len() == 1 && !used.contains(&keys[0]));
        used.extend(keys);
    }
}

/// The context of a free name, whose holder is its key.
fn free(s: &Scenario, name: &str) -> Context {
    let network = s.root.root.network();
    Context::free(free_root_id(network).expect("the free root"), network, alias::decode(name).expect("a free name"))
}

fn free_name(s: &Scenario) {
    println!("a free name, a number far above the last one, and the last number");
    let home = s.home(&s.publishers("free"));
    let names = ["0", "1"].map(|index| home.call("alias", &["--index", index]).expect("a name").trim().to_owned());
    let name = names[1].as_str();
    assert_ne!(names[0], names[1]);
    assert_eq!(home.open().alias(100), Err(WalletError::AliasIndex(100)));
    let other = Home::new(&s.root, &s.servers).open().alias(0).expect("a name");
    assert_eq!(home.open().withdraw(&other, false, now()), Err(WalletError::OtherAlias(100)));
    home.open().withdraw(name, false, now()).expect("an order");
    assert!(advance_at(&home, now()).contains(&News::Ended(End::NoRecord)));

    home.call("record publish", &[name, "--hours", HOURS]).expect("a record");
    let context = free(s, name);
    let [one, two] = [0, 1].map(|index| read(Path::new(&home.publishers()[index]), name));
    assert_eq!((one.root, one.consignment.as_ref(), &one), (*context.root(), None, &two));
    let selected = context.select(&one.texts, now()).expect("an answer");
    assert_eq!(selected.uri, last_uri(&record(&home, name)));
    assert_eq!(home.proof(name), one);

    // another copy of the wallet signed a delegation with a high number
    let key = keys(&home).name(1).expect("a name key");
    let delegation = selected.delegation.expect("a delegation");
    let [far, last] = [MAX_STEP + 5, MAX_NUMBER].map(|seq| {
        let body = Body::Delegation { record_key: public(&key) };
        Statement { seq, body, ..delegation.statement().clone() }.sign_bip340(&key).expect("a text")
    });
    let publisher = PathBuf::from(&home.publishers()[0]);
    let texts = add(&publisher, name, &far);
    assert_eq!(context.select(&texts, now()), Err(NoAnswer::NoRecord));
    let (at, before) = (now() + 2 * HOUR, record(&home, name));
    let jump = News::Waits(Wait::Jump { seq: MAX_STEP + 6 });
    assert!(advance_at(&home, at).contains(&jump));
    assert_eq!(record(&home, name), before);
    let printed = home.call("record publish", &[name, "--hours", HOURS]).expect("a question");
    assert!(printed.contains(&jump.to_string()), "{printed}");
    assert_eq!(read(&publisher, name).texts, texts);
    home.call("record publish", &[name, "--hours", HOURS, "--accept-jump"]).expect("a record");
    let new = read(&publisher, name).texts;
    let selected = context.select(&[texts, new].concat(), now()).expect("an answer");
    assert_eq!(selected.delegation.map(|text| text.statement().seq), Some(MAX_STEP + 6));
    assert_eq!(selected.uri, last_uri(&record(&home, name)));

    add(&publisher, name, &last);
    home.open().publish(&request(name, true), now()).expect("an order");
    assert!(advance_at(&home, now()).contains(&News::Ended(End::Number(NoNumber::Delegation))));
    assert!(!record(&home, name).live);
}

fn request(name: &str, accept_jump: bool) -> PublishRequest<'_> {
    PublishRequest { name, asset_id: None, valid: LIFE * DAY, accept_jump }
}

/// A publisher that answers but keeps nothing.
struct Refusing;

impl Publisher for Refusing {
    fn address(&self) -> &str {
        "refusing"
    }

    fn texts(&self, _: &str) -> Result<Vec<String>, PublisherError> {
        Ok(vec![])
    }

    fn send(&self, _: &Proof) -> Result<(), PublisherError> {
        Err(PublisherError::NotKept)
    }
}

/// The wallet waits a day for the texts of a silent publisher, and nothing counts as published that none keeps.
fn silent_publishers(s: &Scenario) {
    println!("publishers that do not answer or do not keep the texts");
    let home = s.home(&s.publishers("silent"));
    let name = home.open().alias(0).expect("a name");
    let [one, two] = home.publishers() else { panic!("two publishers") };
    let away = s.files.path().join("away");
    fs::rename(two, &away).expect("the folder moves");
    home.open().publish(&request(&name, false), now()).expect("an order");
    let news = advance_at(&home, now());
    let silent = |news: &News| matches!(news, News::Waits(Wait::Publisher { address, why: PublisherError::NoAnswer(_) }) if address == two);
    assert!(news.iter().any(silent) && new_record(&news).is_none(), "{news:?}");
    assert!(record(&home, &name).texts.is_empty() && !file(Path::new(one), &name).exists());
    fs::rename(&away, two).expect("the folder returns");
    assert_eq!(new_record(&advance_at(&home, now())), Some(1));
    let kept = read(Path::new(two), &name);
    assert_eq!(read(Path::new(one), &name), kept);

    println!("a publisher that does not come back");
    let count = |publisher: &str, at| {
        let selected = free(s, &name).select(&read(Path::new(publisher), &name).texts, at);
        selected.map(|selected| selected.record.statement().seq)
    };
    fs::rename(two, &away).expect("the folder moves");
    // the invoice comes near its end, and the wallet waits for the texts of the silent publisher
    let worn = now() + (LIFE - 2) * DAY;
    let news = advance_at(&home, worn);
    assert!(news.iter().any(silent) && new_record(&news).is_none(), "{news:?}");
    let later = worn + DAY + HOUR;
    let news = advance_at(&home, later);
    assert!(news.iter().any(silent) && new_record(&news) == Some(2), "{news:?}");
    assert_eq!(count(one, now() + LIFE * DAY), Ok(2));
    // a withdrawal waits for nobody
    home.open().withdraw(&name, false, now()).expect("an order");
    assert_eq!(withdrawn(&advance_at(&home, now())), Some(1));
    assert_eq!((count(one, now()), read(Path::new(&away), &name)), (Err(NoAnswer::Expired), kept));
    fs::rename(&away, two).expect("the folder returns");
    assert_eq!(count(two, now()), Ok(1));
    advance_at(&home, now() + 2 * HOUR);
    assert_eq!(count(two, now()), Err(NoAnswer::Expired));
    let kept = read(Path::new(two), &name);

    // a publisher that lost its file gets the same texts again
    fs::remove_file(file(Path::new(two), &name)).expect("the file");
    advance_at(&home, now() + 4 * HOUR);
    assert_eq!(read(Path::new(two), &name), kept);

    let refused = |wallet: &mut Wallet, at| {
        wallet.use_publishers(vec![Box::new(Refusing)]);
        let reports = wallet.advance(at).expect("a state on the disk");
        reports.into_iter().map(|report| report.news).collect::<Vec<_>>()
    };
    let not_kept = News::Waits(Wait::Publisher { address: "refusing".into(), why: PublisherError::NotKept });
    let other = home.open().alias(1).expect("a name");
    let mut wallet = home.open();
    wallet.use_publishers(vec![Box::new(Refusing)]);
    wallet.publish(&request(&other, false), now()).expect("an order");
    let news = refused(&mut wallet, now());
    assert!(news.contains(&not_kept) && new_record(&news).is_none(), "{news:?}");
    let state = wallet.records().into_iter().find(|record| record.name == other).expect("the record");
    assert_eq!((state.kept_by, state.missing), (vec![], vec!["refusing".to_owned()]));
}

/// The wallet stops at each of its writes, and the next start publishes one record that counts. A copy of the wallet
/// from its seed then stops at each write of the withdrawal.
fn stops(s: &Scenario) {
    println!("a stop at each write of a new record, and of its withdrawal by a restored wallet");
    let mut home = s.home(&s.publishers("stops"));
    let (mut copy, printed) = home.restore(&s.root, &s.servers, &[], None);
    printed.expect("a restored wallet");
    let publisher = PathBuf::from(&home.publishers()[0]);
    let mut index = 0;
    for stop in [WriteStop::before as fn(usize) -> Arc<WriteStop>, WriteStop::after] {
        for at in 1.. {
            let name = home.open().alias(index).expect("a name");
            index += 1;
            home.open().publish(&request(&name, false), now()).expect("an order");
            let stopped = advance_with(&mut home, stop(at));
            let (record, texts) = (record(&home, &name), read(&publisher, &name).texts);
            let selected = free(s, &name).select(&texts, now()).expect("an answer");
            assert_eq!(selected.uri, last_uri(&record));
            let key = keys(&home).record(record.record_keys[0]).expect("a record key");
            let body = selected.delegation.expect("a delegation").statement().body.clone();
            assert_eq!(body, Body::Delegation { record_key: public(&key) });

            copy.open().withdraw(&name, false, now()).expect("an order");
            let stopped_again = advance_with(&mut copy, stop(at));
            let all = [texts, read(&publisher, &name).texts].concat();
            assert_eq!(free(s, &name).select(&all, now()), Err(NoAnswer::Expired));
            if !stopped && !stopped_again {
                assert!(at > 3, "{at}");
                break;
            }
        }
    }
}

/// Advances the wallet up to the stop, and then without one. Gives true if the stop came.
fn advance_with(home: &mut Home, stop: Arc<WriteStop>) -> bool {
    home.stop_at(Some(stop));
    let stopped = home.open().advance(now()).is_err();
    home.stop_at(None);
    home.open().advance(now()).expect("a state on the disk");
    stopped
}
