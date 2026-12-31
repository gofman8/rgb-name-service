//! The real program with the part `names`: one address sells names and shows the log to everybody, and no other
//! nameserver is there.
mod common;

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::Txid;
use common::stand::{Stand, TERM, wait};
use rgb_names::spec::RULE_SET;
use rgb_names_check::{equal, holds};
use rgb_names_resolver::http::{Client, HttpError};
use rgb_names_testkit::{NETWORK, public_key};
use rgb_names_verify::log_files::LogFiles;
use rgbstd::ContractId;
use serde_json::{Value, json};

const DATABASE: &str = "names.db";
/// What the program does without a new block comes within this time.
const SOON: Duration = Duration::from_secs(20);

/// A program that does not run yet.
fn stand() -> Stand {
    stand_with(json!({}))
}

fn stand_with(limits: Value) -> Stand {
    // the other commands of the program ask at this address too, so its port is known before the start
    let listen = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let url = format!("http://{listen}");
    Stand::new(|settings| {
        settings["names"] = json!({ "url": url, "freeRoot": false, "pollSeconds": 1, "limits": limits });
        settings["sales"]["listen"] = json!(listen);
        settings["log"].as_object_mut().unwrap().remove("nameservers");
    })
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
    let is_waiting = said.starts_with("waits: no nameserver has the operation") && stand.core().waiting().is_empty();
    holds("REQ-145", "nothing-sent-while-nobody-shows-it", is_waiting, said.lines().next().unwrap_or_default());
    let id = stand.office.journal().pop().unwrap().id();
    stand.start();
    wait("the append", || stand.core().waiting().iter().any(|tx| tx.compute_txid() == id).then_some(()));
    assert_eq!(shown(&stand), Some(vec![id]));
}

#[test]
fn a_lost_database_comes_back() {
    let mut stand = stand();
    stand.start();
    order_key(&stand, 11);
    let all = wait("the append", || {
        stand.core().mine();
        shown(&stand).filter(|shown| !shown.is_empty())
    });
    stand.stop();
    let files = fs::read_dir(&stand.office.folder).unwrap().map(|file| file.unwrap().path());
    let own = |path: &std::path::PathBuf| path.file_name().unwrap().to_str().unwrap().starts_with(DATABASE);
    let files: Vec<_> = files.filter(own).collect();
    assert!(!files.is_empty());
    files.iter().for_each(|file| fs::remove_file(file).unwrap());
    stand.start();
    let start = Instant::now();
    let mut again = shown(&stand);
    while again.as_ref() != Some(&all) && start.elapsed() < SOON {
        thread::sleep(Duration::from_millis(100));
        again = shown(&stand);
    }
    let fact = "the program shows the log again without a new append";
    equal("REQ-145", "lost-database-filled-again", again, Some(all), fact);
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
