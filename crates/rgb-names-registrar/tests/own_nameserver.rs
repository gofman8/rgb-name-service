//! The real program with the part `names`: one address sells names and shows the log to everybody, and no other
//! nameserver is there.
mod common;

use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::Txid;
use common::stand::{Stand, TERM, wait};
use rgb_names::spec::RULE_SET;
use rgb_names_check::{equal, holds};
use rgb_names_resolver::http::{Client, HttpError};
use rgb_names_testkit::uploads::Uploads;
use rgb_names_testkit::{NETWORK, public_key};
use rgb_names_verify::log_files::LogFiles;
use rgbstd::ContractId;
use serde_json::{Value, json};

const DATABASE: &str = "names.db";
/// What the program does without a new block comes within this time.
const SOON: Duration = Duration::from_secs(20);

/// A free address that no connection of another program takes before the start: its port is below those of outgoing
/// connections.
fn free_address() -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + u16::try_from(std::process::id() % 100).unwrap() * 100;
    let mut all = (0..100).map(|_| (Ipv4Addr::LOCALHOST, first + NEXT.fetch_add(1, Ordering::Relaxed)).into());
    all.find(|address: &SocketAddr| TcpListener::bind(address).is_ok()).expect("a free port")
}

/// A program that does not run yet.
fn stand() -> Stand {
    stand_with(json!({}))
}

fn stand_with(limits: Value) -> Stand {
    // the other commands of the program ask at this address too, so its port is known before the start
    let listen = free_address();
    let url = format!("http://{listen}");
    Stand::new(|settings| {
        settings["names"] = json!({ "url": url, "freeRoot": false, "pollSeconds": 1, "limits": limits });
        settings["sales"]["listen"] = json!(listen);
        settings["log"].as_object_mut().unwrap().remove("nameservers");
    })
}

/// What the program shows when it is this, or behind a time in which it would come.
fn shown_soon(stand: &Stand, is_good: impl Fn(&[Txid]) -> bool) -> Vec<Txid> {
    let start = Instant::now();
    loop {
        let shown = shown(stand).unwrap_or_default();
        if is_good(&shown) || start.elapsed() > SOON {
            return shown;
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// The operations of the log that everybody gets at the address of the program. None: it does not have the log.
fn shown(stand: &Stand) -> Option<Vec<Txid>> {
    let root = stand.office.root();
    let address = stand.url().parse().unwrap();
    let files = Client::new(Duration::from_secs(5)).fetch_logs(&address, &LogFiles::new(NETWORK, RULE_SET, root, 1));
    Some(files.ok()?.file(root)?.bundles.iter().map(|witness| witness.tx.compute_txid()).collect())
}

/// The program gets the line of a person, which both signers allow.
fn order_key(stand: &Stand, key: u8) {
    stand.office.order(&["key", &public_key(key).to_string()]);
}

#[test]
fn one_address_sells_and_shows_the_log() {
    let mut stand = stand();
    stand.start();
    let first = wait("the log at a new nameserver", || shown(&stand));
    equal("REQ-145", "new-log-shown", first, vec![], "the program shows a log that has no operation yet");
    let price = json!({ "root": stand.office.lab.root(), "name": "alice", "term": TERM, "renewal": false });
    let answer = stand.ask("price", &price).unwrap();
    let is_priced = answer["amounts"]["bitcoin"].is_string();
    holds("REQ-145", "one-address-for-both", is_priced, format!("{} shows the log and says {answer}", stand.url()));

    order_key(&stand, 11);
    let sent = wait("an append", || {
        stand.core().mine();
        stand.office.journal().last().filter(|built| stand.core().place(&built.id()).is_some()).map(|built| built.id())
    });
    let own = shown(&stand);
    equal("REQ-145", "no-other-nameserver-needed", own, Some(vec![sent]), format!("the log has the append {sent}"));
}

#[test]
fn nothing_goes_to_bitcoin_before_everybody_can_see_it() {
    let mut stand = stand();
    order_key(&stand, 11);
    let said = stand.office.run("step", &[]).unwrap();
    let step = said.lines().find(|line| line.starts_with("waits: no nameserver has the operation"));
    let is_waiting = step.is_some() && stand.core().waiting().is_empty();
    holds("REQ-145", "nothing-sent-while-nobody-shows-it", is_waiting, step.unwrap_or(&said));
    let id = stand.office.journal().pop().unwrap().id();
    stand.start();
    wait("the append", || stand.core().waiting().iter().any(|tx| tx.compute_txid() == id).then_some(()));
    assert_eq!(shown(&stand), Some(vec![id]));
}

/// A move of the link right stands behind the first append. The program has to show both again before it sells on.
#[test]
fn a_lost_database_comes_back() {
    let mut stand = stand();
    stand.start();
    order_key(&stand, 11);
    wait("the append", || {
        stand.core().mine();
        shown(&stand).filter(|shown| !shown.is_empty())
    });
    stand.office.carry("move");
    stand.core().mine();
    let all = shown(&stand).unwrap();
    assert_eq!(all.len(), 2);
    stand.stop();
    let files = fs::read_dir(&stand.office.folder).unwrap().map(|file| file.unwrap().path());
    let own = |path: &std::path::PathBuf| path.file_name().unwrap().to_str().unwrap().starts_with(DATABASE);
    let files: Vec<_> = files.filter(own).collect();
    assert!(!files.is_empty());
    files.iter().for_each(|file| fs::remove_file(file).unwrap());
    stand.start();
    let again = shown_soon(&stand, |shown| shown == all);
    let fact = "the program shows the append and the move again without a new append";
    equal("REQ-145", "lost-database-filled-again", &again, &all, fact);
    order_key(&stand, 12);
    stand.core().mine();
    let next = shown_soon(&stand, |shown| shown.len() > all.len());
    equal("REQ-145", "sales-go-on-behind-a-lost-database", next.len(), 3, "the next append comes");
}

/// Somebody else runs a copy that is off for a while. The program sells on, and it says what happens to the copy.
#[test]
fn a_copy_that_stays_behind_is_told() {
    const BEHIND: &str = "does not have everything yet";
    let mut stand = stand();
    let copy = Uploads::new(LogFiles::new(NETWORK, RULE_SET, stand.office.root(), 1));
    copy.shut(true);
    stand.change(|settings| settings["log"]["nameservers"] = json!([copy.address]));
    stand.start();
    stand.told(BEHIND);
    order_key(&stand, 11);
    let sent = wait("the append", || {
        stand.core().mine();
        stand.office.journal().last().filter(|built| stand.core().place(&built.id()).is_some()).map(|built| built.id())
    });
    copy.shut(false);
    stand.told(&format!("the nameserver at {} has everything again", copy.address));
    let count = stand.lines().iter().filter(|line| line.contains(BEHIND)).count();
    let found = (count, copy.txs(stand.office.root()));
    equal(
        "REQ-69",
        "nameserver-behind-is-told",
        found,
        (1, vec![sent]),
        "once that it is behind, and once the end of it",
    );
}

/// The program does not go through its own public door, where strangers have used everything up.
#[test]
fn strangers_stop_no_append() {
    const CONNECTIONS: usize = 40;
    let mut stand = stand_with(json!({ "connections": CONNECTIONS }));
    stand.start();
    wait("the log at a new nameserver", || shown(&stand));
    let address = stand.url().parse().unwrap();
    let upload = |_| match Client::new(SOON).add_log_part(&address, ContractId::from([0; 32]), b"no log") {
        Err(HttpError::Status { status, .. }) => status,
        other => panic!("{other:?}"),
    };
    let answers: Vec<_> = (0..=30).map(upload).collect();
    let held: Vec<_> =
        (0..CONNECTIONS + 20).map(|_| TcpStream::connect(stand.url().trim_start_matches("http://")).unwrap()).collect();
    order_key(&stand, 11);
    stand.core().mine();
    let start = Instant::now();
    while stand.core().waiting().is_empty() && start.elapsed() < SOON {
        thread::sleep(Duration::from_millis(100));
    }
    let (sent, time) = (stand.core().waiting().len(), start.elapsed());
    let fact = format!("{} connections held and no upload free, {sent} append after {time:?}", held.len());
    equal("REQ-145", "strangers-stop-no-append", (answers.last(), sent), (Some(&429), 1), fact);
}

/// Strangers fill the room for payments with bodies that do not end.
#[test]
fn payments_leave_room_for_questions() {
    const PAYMENT: usize = 2 << 20;
    const MOST: usize = 200;
    let mut stand = stand();
    stand.change(|settings| settings["sales"]["clientHeader"] = json!("x-client"));
    stand.start();
    let price = json!({ "root": stand.office.lab.root(), "name": "alice", "term": TERM, "renewal": false });
    let is_full = || stand.ask("payment", &json!({})) == Err(503);
    let (body, mut held) = (vec![b' '; PAYMENT], vec![]);
    let answer = loop {
        if is_full() {
            let answer = stand.ask("price", &price);
            if is_full() {
                break answer;
            }
        }
        assert!(held.len() < MOST, "{MOST} payments do not fill the room");
        let mut stream = TcpStream::connect(stand.url().trim_start_matches("http://")).unwrap();
        let client = format!("x-client: 192.0.2.{}", held.len() / 16 + 1);
        let head =
            format!("POST /v1/payment HTTP/1.1\r\nHost: a\r\n{client}\r\nContent-Length: {}\r\n\r\n", PAYMENT + 1);
        // the next one replaces a body that gets lost, or whose last bytes find no room beside the question above
        let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body));
        held.push(stream);
    };
    let fact = format!("{} payments that do not end, and a price: {answer:?}", held.len());
    holds("REQ-145", "payments-leave-room-for-questions", answer.is_ok(), fact);
}

/// The database takes the first root for good, so a slip of the pen in the settings must not get into it.
#[test]
fn a_wrong_root_leaves_no_database() {
    let stand = stand();
    let wrong = "ab".repeat(32);
    stand.change(|settings| settings["log"]["root"] = json!(wrong));
    let mut command = Command::new(env!("CARGO_BIN_EXE_rgb-names-registrar"));
    let command = command.arg("serve").arg("--folder").arg(&stand.office.folder);
    let mut program = command.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let start = Instant::now();
    while program.try_wait().unwrap().is_none() && start.elapsed() < SOON {
        thread::sleep(Duration::from_millis(100));
    }
    // it has ended, or it never will
    let _ = program.kill();
    let error = String::from_utf8(program.wait_with_output().unwrap().stderr).unwrap();
    let found = (error.contains(&wrong), stand.office.folder.join(DATABASE).exists());
    equal("REQ-145", "wrong-root-leaves-no-database", found, (true, false), error.trim());
}
