//! What anybody can send to the published invoice of a wallet: payments whose sender never answers or lies, and assets
//! that look like the tokens of names.
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use bitcoin::Txid;
use rgb_lib::Assignment::{Fungible, NonFungible};
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names::token::details;
use rgb_names_e2e::home::program;
use rgb_names_e2e::hostile::stop_when;
use rgb_names_e2e::{AssetWallet, Gate, Home, IssuedRoot, Mode, Proxy, Servers, Stack};
use rgb_names_wallet::WalletError;
use serde_json::{Value, json};
use tempfile::TempDir;

const FUNDS: u64 = 40_000;
const DAY: u64 = 24 * 60 * 60;
/// The payments of the stranger to one invoice. One step does not wait for all of them if nobody answers.
const PAYMENTS: usize = 8;
/// The requests without an answer that fit into the time of one step.
const ASKED: usize = 6;
/// The wallet ends a payment after this number of requests that the RGB proxy of its sender did not answer.
const REQUESTS: usize = 5;
/// The longest time for one step of the wallet, whatever the RGB proxies of strangers do.
const LIMIT: Duration = Duration::from_secs(60);
/// More bytes than the wallet takes from an RGB proxy in one answer, with those that wait in the connection.
const LONGEST: usize = 1 << 24;
/// The RGB proxy has no such transfer any more, so it uses no place of the invoice.
const DELETED: i64 = -400;
/// The wallet has the consignment, and the transfer keeps its place.
const RETRIEVED: i64 = -403;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    servers: Servers,
    files: TempDir,
}

fn main() {
    let stack = Stack::from_env();
    let root = IssuedRoot::new(Numbers { start_height: 100, term_unit: 1_000, max_ahead: 2_500, ..Numbers::regtest() });
    let servers = Servers::of(&stack);
    let s = Scenario { stack, root, servers, files: tempfile::tempdir().expect("a folder") };
    for mode in [Mode::Silent, Mode::Closed] {
        payments_without_an_answer(&s, mode);
    }
    lying_proxy(&s);
    tokens_of_strangers(&s);
    received_name(&s);
}

impl Scenario {
    /// A wallet with one publisher.
    fn home(&self, name: &str, servers: &Servers) -> Home {
        let publisher: PathBuf = self.files.path().join(name);
        fs::create_dir(&publisher).expect("a folder");
        let home = Home::publishing(&self.root, servers, &[publisher]);
        home.fund(&self.stack, 2, FUNDS);
        home
    }

    /// The code with which the RGB proxy refuses to give the consignment of a transfer again.
    fn refusal(&self, transfer_id: &str) -> i64 {
        let request =
            json!({ "jsonrpc": "2.0", "id": 1, "method": "consignment.get", "params": { "transfer_id": transfer_id } });
        let answer = match ureq::post(&format!("http://{}/json-rpc", self.servers.rgb_proxy)).send_json(request) {
            // an error of the call has a status of HTTP too
            Ok(answer) | Err(ureq::Error::Status(_, answer)) => answer,
            Err(e) => panic!("{e}"),
        };
        let answer: Value = answer.into_json().expect("an answer in JSON");
        answer["error"]["code"].as_i64().unwrap_or_else(|| panic!("{answer}"))
    }
}

/// Publishes the first free name of the wallet and gives its invoice.
fn publish(home: &Home) -> String {
    let name = home.open().alias(0).expect("a name");
    home.call("record publish", &[&name, "--hours", "240"]).expect("a record");
    home.open().state().records[&name].invoices[0].text.clone()
}

/// The transfer of a payment at the RGB proxy of the wallet, which has it only after the wallet accepted the payment.
fn transfer(home: &Home, payment: &Txid) -> Option<String> {
    let query = format!(
        "select transfer.proxy_transfer_id from transfer join asset_transfer on asset_transfer_idx = asset_transfer.idx \
         join batch_transfer on batch_transfer_idx = batch_transfer.idx where txid = '{payment}'"
    );
    home.rgb_database(&[query]).pop()
}

/// The RGB proxy of the sender takes the connection and does not answer, or closes it.
fn payments_without_an_answer(s: &Scenario, mode: Mode) {
    println!("payments whose sender proxy does not answer: {mode:?}");
    let home = s.home(&format!("{mode:?}"), &s.servers);
    let invoice = publish(&home);
    let gate = Gate::new(&s.stack, &s.servers.rgb_proxy);
    let mut stranger = AssetWallet::new(&s.stack, &Servers { rgb_proxy: gate.address(), ..Servers::of(&s.stack) });
    let mut honest = AssetWallet::new(&s.stack, &s.servers);
    let (worthless, asset) = (stranger.issue(&[1; PAYMENTS]), honest.issue(&[1]));
    let hostile: Vec<Txid> = (0..PAYMENTS).map(|_| stranger.send(&worthless, Fungible(1), &invoice)).collect();
    let payment = honest.send(&asset, Fungible(1), &invoice);

    gate.set(mode);
    let start = Instant::now();
    home.call("advance", &[]).expect("a state on the disk");
    println!("  the step took {} seconds", start.elapsed().as_secs());
    assert!(start.elapsed() < LIMIT);
    assert!(mode != Mode::Silent || gate.connections() <= ASKED, "{}", gate.connections());
    // the wallet has accepted each payment, so each one counts for the invoice
    let accepted = |txid| transfer(&home, txid).unwrap_or_else(|| panic!("the wallet has not accepted {txid}"));
    let (hostile, honest_one): (Vec<String>, String) = (hostile.iter().map(accepted).collect(), accepted(&payment));

    // the next step asks the others, and the one after it asks none again
    home.call("advance", &[]).expect("a state on the disk");
    honest.refresh();
    assert!(s.stack.mempool().contains(&payment));
    let asked = gate.connections();
    home.call("advance", &[]).expect("a state on the disk");
    assert_eq!((asked >= PAYMENTS, gate.connections()), (true, asked));
    for _ in 0..REQUESTS * PAYMENTS.div_ceil(ASKED) {
        home.rgb_later(DAY);
        home.call("advance", &[]).expect("a state on the disk");
    }
    let asked = gate.connections();
    home.rgb_later(DAY);
    let printed = home.call("advance", &[]).expect("a state on the disk");
    assert_eq!(gate.connections(), asked, "{printed}");
    // the invoice has the places of the ended payments again
    let codes: Vec<i64> = hostile.iter().chain([&honest_one]).map(|id| s.refusal(id)).collect();
    println!("  the RGB proxy answers with {codes:?}");
    assert_eq!(codes, [vec![DELETED; PAYMENTS], vec![RETRIEVED]].concat());
    assert_eq!(s.stack.mempool(), vec![payment]);
    s.stack.mine(1);
    home.settle(&s.stack, &mut honest);
    assert_eq!(home.open().token_balance(&asset), Ok(1));
}

/// The RGB proxy of a sender answers with lines of its own, with a text that has no end, or never.
fn lying_proxy(s: &Scenario) {
    println!("a sender proxy that writes into the output, and one whose answer does not end");
    let home = s.home("lies", &s.servers);
    let gate = Gate::new(&s.stack, &s.servers.rgb_proxy);
    let mut stranger = AssetWallet::new(&s.stack, &Servers { rgb_proxy: gate.address(), ..Servers::of(&s.stack) });
    let asset = stranger.issue(&[1; 2]);
    let invoice = home.call("receive", &[]).expect("an invoice");
    let payment = stranger.send(&asset, Fungible(1), &invoice);
    gate.set(Mode::Forges);
    home.call("advance", &[]).expect("the wallet accepts the transfer");
    let printed = home.call("advance", &[]).expect("a state on the disk");
    assert!(printed.contains("busy wallet: the incoming transfer is complete"), "{printed}");
    let forged = |line: &str| line == "wallet: the incoming transfer is complete" || line.contains(char::is_control);
    assert!(!printed.lines().any(forged), "{printed}");
    gate.set(Mode::Floods);
    home.call("advance", &[]).expect("a state on the disk");
    println!("  the wallet took {} bytes", gate.longest());
    assert!((1..LONGEST).contains(&gate.longest()));
    gate.set(Mode::Open);
    home.call("advance", &[]).expect("a state on the disk");
    stranger.refresh();
    assert_eq!(s.stack.mempool(), [payment]);

    println!("a stop during a question to a sender proxy");
    stranger.send(&asset, Fungible(1), &publish(&home));
    gate.set(Mode::Silent);
    let mut advance = program();
    advance.args(["wallet", "advance", "--wallet"]).arg(home.folder());
    stop_when(&mut advance, || gate.connections() > 0);
    let asked = gate.connections();
    home.call("advance", &[]).expect("a state on the disk");
    assert_eq!(gate.connections(), asked);
    s.stack.mine(1);
}

/// Assets with the details of name tokens come to the published invoice.
fn tokens_of_strangers(s: &Scenario) {
    println!("assets that look like tokens of names");
    let core = Proxy::core(s.stack.port(), s.stack.core_url().trim_start_matches("http://"));
    let home = s.home("tokens", &Servers { core: Some(core.address()), ..Servers::of(&s.stack) });
    let invoice = publish(&home);
    let mut stranger = AssetWallet::new(&s.stack, &s.servers);
    let labels = ["junk0", "junk1", "junk2"];
    for label in labels {
        let asset = stranger.issue_single(&details(&s.root.root.contract_id(), label));
        stranger.send(&asset, NonFungible, &invoice);
    }
    home.call("advance", &[]).expect("a state on the disk");
    stranger.refresh();
    s.stack.mine(1);
    home.settle(&s.stack, &mut stranger);
    core.honest();
    let names = home.call("names", &[]).expect("the names");
    assert_eq!((names.contains("junk"), core.calls().len()), (false, 0), "{names}");
    let status = home.call("status", &[]).expect("the state");
    assert!(status.contains("received assets look like the tokens of junk0, junk1, junk2: "), "{status}");
    assert!(!status.contains("junk0: "), "{status}");
    let refusal = home.call("name accept", &["junk0"]).expect_err("no token");
    assert!(refusal.contains(&WalletError::NotHeld(NameState::Free).to_string()), "{refusal}");
    assert_eq!(home.open().unchecked_labels().expect("the labels").len(), labels.len());
}

/// The token of a name comes to an invoice for any asset.
fn received_name(s: &Scenario) {
    println!("a name that comes without a purchase");
    let (giver, home) = (s.home("giver", &s.servers), s.home("given", &s.servers));
    giver.commit(&s.stack, "given");
    s.stack.mine(1);
    giver.claim(&s.stack);
    let (token, _) = giver.import(&s.stack);
    s.stack.mine(1);
    s.stack.wait_electrs();
    let invoice = home.call("receive", &[]).expect("an invoice");
    let txid = AssetWallet::of(&giver, &s.servers).send(&token, NonFungible, &invoice);
    home.call("advance", &[]).expect("the wallet accepts the transfer");
    giver.call("advance", &[]).expect("the giver sends the transaction");
    assert!(s.stack.mempool().contains(&txid));
    s.stack.mine(1);
    s.stack.wait_electrs();
    for wallet in [&giver, &home] {
        wallet.call("advance", &[]).expect("the wallet sees the block");
    }
    let status = home.call("status", &[]).expect("the state");
    assert!(status.contains("look like the tokens of given: "), "{status}");
    // the check waits for the confirmation depth, as for a purchase
    let at = s.stack.height() + 1;
    let refusal = home.call("name accept", &["given"]).expect_err("the depth is missing");
    assert!(refusal.contains(&WalletError::Shallow { at }.to_string()), "{refusal}");
    s.stack.mine(1);
    s.stack.wait_electrs();
    home.call("name accept", &["given"]).expect("the wallet holds the name");
    let names = home.call("names", &[]).expect("the names");
    assert!(names.starts_with("given: until height "), "{names}");
    home.call("record publish", &["given", "--hours", "240"]).expect("a record");

    // the record ends with the sale
    home.open().create_outputs(1, Some(2)).expect("a free output");
    let invoice = giver.ask_for("given", &[]).expect("an invoice");
    home.sell_to(&s.stack, &giver, "given", &invoice);
    let status = home.call("status", &[]).expect("the state");
    assert!(status.contains("given: the name is sold") && !status.contains("given: record"), "{status}");
    let printed = home.call("advance", &[]).expect("no open work");
    assert!(!printed.contains("given"), "{printed}");
}
