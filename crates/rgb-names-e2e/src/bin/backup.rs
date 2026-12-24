//! Backup files of different age: what comes back, and which file the wallet refuses.
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin::{OutPoint, Txid};
use rgb_lib::Assignment::{Fungible, NonFungible};
use rgb_lib::ConsignmentExt;
use rgb_names::numbers::Numbers;
use rgb_names::token::name_token;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::stack::now;
use rgb_names_e2e::{AssetWallet, Home, IssuedRoot, Proxy, Servers, Stack};
use rgb_names_wallet::{End, News, ReceiveRequest, WalletError};

const FUNDS: u64 = 40_000;
/// The units of the other asset in one transfer to a wallet, and in one from it.
const TAKEN: u64 = 100;
const SENT: u64 = 5;
/// More scripts in a row that nobody pays than the scan at each start skips.
const UNPAID: usize = 25;

/// A case of RUN-08, and the restore from a file that shows it.
type Variant<'a> = (&'a str, &'a str);

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
    servers: Servers,
    other: AssetWallet,
    asset: String,
}

fn main() {
    let stack = Stack::from_env();
    let numbers = Numbers { start_height: 100, term_unit: 200, max_ahead: 450, ..Numbers::regtest() };
    let (root, servers) = (IssuedRoot::new(numbers), Servers::of(&stack));
    let other = AssetWallet::new(&stack, &servers);
    let asset = other.issue(&[TAKEN; 10]);
    let mut s = Scenario { stack, root, servers, other, asset };
    bought_name(&mut s);
    registration(&mut s);
    claims(&mut s);
    given_up(&mut s);
    old_file(&mut s);
    open_send(&mut s);
    late_server(&mut s);
}

impl Scenario {
    fn home(&self) -> Home {
        let home = Home::new(&self.root, &self.servers);
        home.fund(&self.stack, 3, FUNDS);
        home
    }

    fn restore(&self, home: &Home, labels: &[&str], file: &Path) -> (Home, Result<String, String>) {
        home.restore(&self.root, &self.servers, labels, Some(file))
    }

    /// The wallet gives out scripts that nobody pays.
    fn unpaid(&self, home: &Home) {
        let mut wallet = home.open();
        for _ in 0..UNPAID {
            wallet.receive_asset(&ReceiveRequest { valid: 2, ..ReceiveRequest::default() }, now()).expect("an invoice");
        }
    }

    /// The restored wallet and each of its calls refuse the file, and the newest file shows the units of the asset.
    fn refuses(&mut self, lost: &Home, (old, newest): (&Path, &Path), units: u64, variant: &str) {
        let mempool = self.stack.mempool();
        let (home, restored) = self.restore(lost, &[], old);
        let mut answers = vec![restored, home.call("advance", &[])];
        answers.push(home.order(&mut self.other, &self.asset, SENT).map(|txid| txid.to_string()));
        answers.push(home.call("receive", &[]));
        let calls = answers.len();
        let found = (others(answers, &WalletError::OldBackup), self.stack.mempool());
        let (home, printed) = self.restore(lost, &[], newest);
        printed.expect("the newest file");
        let balance = home.open().token_balance(&self.asset);
        let shown = balance.as_ref().map_or_else(ToString::to_string, |units| format!("{units} units"));
        let fact =
            format!("{variant}: \"{}\" at {calls} calls, and {shown} from the newest file", WalletError::OldBackup);
        equal("RUN-08", "older-backup-refused", (found, balance), ((vec![], mempool), Ok(units)), fact);
    }

    /// The program shows the name with its token, which is on an unspent output. Gives this output.
    fn shown(&self, home: &Home, label: &str) -> Option<OutPoint> {
        let reading = self.root.test.read(&self.stack.core(), label).expect("a known state");
        let claim = reading.standing.settled.state.holder.expect("a holder").owner.outpoint;
        let id = name_token(&self.root.root, label, claim).expect("a token").contract_id().to_string();
        let names = home.call("names", &[]).expect("the names");
        let line = names.lines().find(|line| line.starts_with(&format!("{label}: until height ")))?;
        let output = home.open().token_output(&id).expect("an answer")?;
        (line.ends_with(&id) && self.stack.is_unspent(&output)).then_some(output)
    }

    /// Registers a name until its token is in the wallet.
    fn register(&self, home: &Home, label: &str) -> String {
        home.register(&self.stack, label).0
    }

    /// A wallet with units of the other asset and free outputs, and its file from between commit and claim.
    fn committed(&mut self, label: &str) -> (Home, PathBuf) {
        let lost = self.home();
        lost.receive(&self.stack, &mut self.other, &self.asset, Fungible(TAKEN));
        lost.retry(|wallet| wallet.create_outputs(2, Some(2)));
        lost.commit(&self.stack, label);
        self.stack.mine(1);
        let file = lost.backup(label);
        (lost, file)
    }

    /// What the program answers to the acceptance of a loss, a send, and a blind receive for an asset and for a name of
    /// another wallet. Each call starts it again.
    fn answers(&mut self, home: &Home) -> [Result<String, String>; 4] {
        let accepted = home.call("accept-loss", &[]);
        let sent = home.order(&mut self.other, &self.asset, SENT).map(|txid| txid.to_string());
        [accepted, sent, home.call("receive", &["--blind"]), home.ask_for("bought", &["--blind"])]
    }

    /// The wallet from the file refuses all of them because of its claim.
    fn waits(&mut self, home: &Home, (case, variant): Variant, claim: Txid) {
        let mempool = self.stack.mempool();
        let answers = self.answers(home);
        let calls = answers.len();
        let passed = others(answers, &WalletError::ClaimOnItsWay(claim));
        let (depth, whole) = (self.stack.confirmations(&claim), self.root.root.numbers().confirmations);
        let fact = format!("{variant}: {calls} new processes refuse at {depth} of {whole} confirmations of {claim}");
        equal("RUN-08", case, (passed, self.stack.mempool()), (vec![], mempool), fact);
    }

    /// At the confirmation depth the wallet imports the token and does all of them.
    fn moves(&mut self, home: &Home, (case, variant): Variant, label: &str) {
        let refused: Vec<String> = self.answers(home).into_iter().filter_map(Result::err).collect();
        let output = self.shown(home, label);
        let at = output.map_or("no output".into(), |output| output.to_string());
        let fact = format!("{variant}: a send and two blind receives after the import of the token at {at}");
        equal("RUN-08", case, (refused, output.is_some()), (vec![], true), fact);
    }
}

/// The answers of the program that are not this refusal. An answer without an error is none.
fn others(answers: impl IntoIterator<Item = Result<String, String>>, refusal: &WalletError) -> Vec<String> {
    let other = |answer: Result<String, String>| match answer {
        Err(error) if error.contains(&refusal.to_string()) => None,
        Ok(text) | Err(text) => Some(text),
    };
    answers.into_iter().filter_map(other).collect()
}

/// The claim that the wallet has on its disk.
fn claim_of(home: &Home, label: &str) -> Txid {
    let attempt = home.open().state().names[label].attempt.clone().expect("a registration");
    attempt.claim.expect("a claim").txid()
}

fn bought_name(s: &mut Scenario) {
    println!("a wallet buys a name between two backups, and registers another one after them");
    let (seller, buyer) = (s.home(), s.home());
    buyer.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let before = buyer.backup("before");
    s.unpaid(&buyer);
    let token = s.register(&seller, "bought");
    s.stack.mine(1);
    seller.sell(&s.stack, &s.servers, &token, &mut s.other);
    buyer.receive(&s.stack, &mut s.other, &token, NonFungible);
    // the wallet checks a name that came without a purchase at the confirmation depth
    s.stack.mine(1);
    s.stack.wait_electrs();
    buyer.call("name accept", &["bought"]).expect("the name of the buyer");
    let bought = s.shown(&buyer, "bought").expect("the name in the wallet of the buyer");
    let after = buyer.backup("after");
    s.register(&buyer, "later");
    let later = s.shown(&buyer, "later").expect("the registered name");

    println!("the file from before the purchase");
    let (home, printed) = s.restore(&buyer, &["bought", "later"], &before);
    let printed = printed.expect("a restored wallet");
    let unknown = home.open().unknown_outputs().expect("the outputs");
    let mempool = s.stack.mempool();
    let sent = home.order(&mut s.other, &s.asset, SENT).map(|txid| txid.to_string());
    let passed = others([sent, home.call("receive", &["--blind"])], &WalletError::Locked(unknown.clone()));
    let listed = unknown.contains(&bought) && unknown.iter().all(|output| printed.contains(&output.to_string()));
    let fact = format!("{} outputs listed, {bought} with the bought name too, and no send", unknown.len());
    let found = (passed, s.stack.mempool(), listed);
    equal("RUN-08", "unknown-output-locks-sends", found, (vec![], mempool, true), fact);
    assert_eq!((s.shown(&home, "bought"), s.shown(&home, "later")), (None, Some(later)));
    assert!(!unknown.contains(&later), "{unknown:?}");

    println!("the file from after the purchase");
    let (home, _) = s.restore(&buyer, &["bought", "later"], &after);
    let names = [s.shown(&home, "bought"), s.shown(&home, "later")];
    let fact = format!("the program shows the bought name on {bought}");
    equal("RUN-08", "bought-name-restored-from-backup", names[0], Some(bought), fact);
    // the file has free outputs, so the user accepts once
    home.call("accept-loss", &[]).expect("the user accepts the loss");
    let txid = home.order(&mut s.other, &s.asset, SENT).expect("a transfer");
    home.finish(&s.stack, &mut s.other, &txid);
    let kept = [s.shown(&home, "bought"), s.shown(&home, "later")];
    let fact = format!("{bought} and {later} are unspent after {SENT} units left with {txid}");
    holds("RUN-08", "later-name-imported-after-backup", names == kept && kept[1] == Some(later), fact);
}

/// A file from between commit and claim holds the open receive of the owner script.
fn registration(s: &mut Scenario) {
    println!("a file from between commit and claim, and a claim that the lost wallet sent");
    let lost = s.home();
    lost.commit(&s.stack, "during");
    s.stack.mine(1);
    let file = lost.backup("during");
    lost.claim(&s.stack);
    s.stack.mine(2);
    s.stack.wait_electrs();
    let (home, printed) = s.restore(&lost, &[], &file);
    printed.expect("a restored wallet");
    let output = s.shown(&home, "during");
    let fact = output.map_or("no name".into(), |output| format!("the program shows the name on {output}"));
    holds("RUN-08", "file-from-registration-restored", output.is_some(), fact);

    println!("the restored wallet sells the name before the lost one imports its token");
    let token = home.open().state().names["during"].token.clone().expect("a token").asset_id;
    home.retry(|wallet| wallet.create_outputs(1, Some(2)));
    s.stack.mine(1);
    s.stack.wait_electrs();
    home.sell(&s.stack, &s.servers, &token, &mut s.other);
    let news = lost.advance(&s.stack);
    assert!(news.contains(&News::Ended(End::Moved)), "{news:?}");
    assert_eq!(lost.open().state().names["during"].attempt, None);

    println!("the same file after the sale");
    let (home, printed) = s.restore(&lost, &[], &file);
    let printed = printed.expect("a restored wallet");
    assert!(printed.contains(&format!("during: ended: {}", End::Moved)), "{printed}");
    let again = home.call("advance", &[]).expect("no step is left");
    assert!(!again.contains("during"), "{again}");
    let to = home.open().address().expect("an address");
    home.call("send", &[&to, "--amount", "1000", "--fee-rate", "2"]).expect("bitcoin moves");
    s.stack.mine(1);
}

/// The claim of a registration from the file is on its way, so no asset moves before the import of its token.
fn claims(s: &mut Scenario) {
    let waiting = ("unconfirmed-claim-imported-before-send", "a file, restored with the claim in the mempool");
    let shallow = ("shallow-claim-imported-before-send", "a file, restored with the claim below the depth");
    let resumed = (waiting.0, "a file, restored before the claim, with the loss accepted");
    println!("a claim that the lost wallet sent is on its way");
    let (lost, file) = s.committed("sent");
    let (other, other_file) = s.committed("resumed");
    lost.claim(&s.stack);
    let claim = claim_of(&lost, "sent");
    let (first, _) = s.restore(&lost, &[], &file);
    s.waits(&first, waiting, claim);
    s.stack.mine(1);
    s.stack.wait_electrs();
    let (second, printed) = s.restore(&lost, &[], &file);
    s.waits(&second, shallow, claim);
    s.waits(&first, waiting, claim);
    let printed = printed.expect("a restored wallet");
    let work = format!("sent: claim {claim}\nsent: the wallet waits for the token of the name\n");
    assert!(printed.contains(&work) && !printed.contains("no commit"), "{printed}");
    assert_eq!(printed.matches("sent: waits: the confirmation depth is reached").count(), 1, "{printed}");
    assert_eq!(second.open().balance().expect("a balance").commits, 0);

    println!("a claim that nobody sent before the restore, and a registration that begins after it");
    let (home, printed) = s.restore(&other, &[], &other_file);
    printed.expect("a restored wallet");
    home.call("accept-loss", &[]).expect("no claim is on its way");
    home.commit(&s.stack, "fresh");
    s.stack.mine(1);
    s.stack.wait_electrs();
    s.moves(&second, shallow, "sent");
    first.call("advance", &[]).expect("the token of the first wallet");
    let fact = format!("{}: the token is imported after the refusals", waiting.1);
    let output = OutPoint { txid: claim, vout: 1 };
    equal("RUN-08", waiting.0, s.shown(&first, "sent"), Some(output), fact);
    home.claim(&s.stack);
    let claim = claim_of(&home, "resumed");
    s.waits(&home, resumed, claim);
    s.stack.mine(1);
    s.stack.wait_electrs();
    s.waits(&home, resumed, claim);
    s.stack.mine(1);
    home.claim(&s.stack);
    assert_eq!(s.stack.confirmations(&claim_of(&home, "fresh")), 0);
    s.moves(&home, resumed, "resumed");
    home.import(&s.stack);
    assert!(s.shown(&home, "resumed").is_some() && s.shown(&home, "fresh").is_some());
}

/// The user gives a registration from the file up while its claim is in the mempool.
fn given_up(s: &mut Scenario) {
    println!("a cancel takes the place of a claim from the file");
    let (lost, _) = s.committed("given");
    lost.claim(&s.stack);
    let (claim, file) = (claim_of(&lost, "given"), lost.backup("claimed"));
    let (home, printed) = s.restore(&lost, &[], &file);
    printed.expect("a restored wallet");
    home.call("give-up", &["given", "--fee-rate", "20"]).expect("a cancel");
    assert!(!s.stack.mempool().contains(&claim));
    s.stack.wait_electrs();
    home.call("advance", &[]).expect("a start with the cancel in the mempool");
    s.stack.mine(2);
    s.stack.wait_electrs();
    home.call("advance", &[]).expect("a start with the confirmed cancel");
    home.call("accept-loss", &[]).expect("the user accepts the loss");
    let txid = home.order(&mut s.other, &s.asset, SENT).expect("a transfer");
    home.finish(&s.stack, &mut s.other, &txid);
}

fn old_file(s: &mut Scenario) {
    println!("a file that is older than a payment and a send, with the units behind scripts that nobody paid");
    let lost = s.home();
    let before = lost.backup("before");
    s.unpaid(&lost);
    lost.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let units = lost.open().token_output(&s.asset).expect("an answer").expect("the units");
    let (home, printed) = s.restore(&lost, &[], &before);
    let printed = printed.expect("a restored wallet");
    let unknown = home.open().unknown_outputs().expect("the outputs");
    let answers = [home.call("receive", &["--blind"]), home.ask_for("bought", &["--blind"])];
    let passed = others(answers, &WalletError::Locked(unknown.clone()));
    let listed = unknown.contains(&units) && printed.contains(&units.to_string());
    let fact = format!("{units} listed, which a payment behind {UNPAID} unused scripts has brought");
    equal("RUN-08", "unknown-output-locks-sends", (passed, listed), (vec![], true), fact);

    let old = lost.backup("old");
    lost.retry(|wallet| wallet.create_outputs(2, Some(2)));
    s.stack.mine(1);
    s.stack.wait_electrs();
    let txid = lost.order(&mut s.other, &s.asset, SENT).expect("a transfer");
    lost.finish(&s.stack, &mut s.other, &txid);
    let newest = lost.backup("newest");
    s.refuses(&lost, (&old, &newest), TAKEN - SENT, "a file from before the send");
}

/// The file holds a send whose receiver has not answered yet.
fn open_send(s: &mut Scenario) {
    println!("a file with an open send");
    let lost = s.home();
    lost.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    lost.retry(|wallet| wallet.create_outputs(3, Some(2)));
    s.stack.mine(1);
    s.stack.wait_electrs();
    let txid = lost.order(&mut s.other, &s.asset, SENT).expect("a transfer");
    let file = lost.backup("open");
    let (home, printed) = s.restore(&lost, &[], &file);
    printed.expect("a restored wallet");
    home.finish(&s.stack, &mut s.other, &txid);
    assert_eq!(home.open().token_balance(&s.asset), Ok(TAKEN - SENT));

    println!("the same file after one more send from the change of the open one");
    home.call("accept-loss", &[]).expect("the user accepts the loss");
    let txid = home.order(&mut s.other, &s.asset, SENT).expect("a transfer");
    home.finish(&s.stack, &mut s.other, &txid);
    let newest = home.backup("newest");
    s.refuses(&lost, (&file, &newest), TAKEN - 2 * SENT, "a file with an open send that is over");
}

/// The Electrum server gets the last block while the wallet looks for its commits, which is after the scan.
fn late_server(s: &mut Scenario) {
    println!("a file that is older than a payment, whose block the Electrum server gets during the restore");
    let lost = s.home();
    let file = lost.backup("late");
    s.unpaid(&lost);
    let height = s.stack.height();
    lost.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let units = lost.open().token_output(&s.asset).expect("an answer").expect("the units");
    let electrum = Arc::new(Proxy::electrum(s.stack.port(), s.stack.electrs()));
    electrum.end_at(s.stack.electrs(), height);
    let (node, late) = (Proxy::core(s.stack.port(), s.servers.core.as_deref().expect("a node")), electrum.clone());
    node.change(move |method, _, answer| {
        if method == "scantxoutset" {
            late.honest();
        }
        answer.into()
    });
    let servers = Servers { electrum: electrum.address(), core: Some(node.address()), ..Servers::of(&s.stack) };
    let (home, printed) = lost.restore(&s.root, &servers, &[], Some(&file));
    let (printed, tip) = (printed.expect("a restored wallet"), s.stack.height());
    let error = WalletError::ServerLate { server: height, tip }.to_string();
    let refused = home.call("receive", &["--blind"]).expect_err("a refused step");
    assert!(printed.contains(&error) && refused.contains(&error), "{printed}");
    electrum.honest();
    let listed = home.call("advance", &[]).expect("a step").contains(&units.to_string());
    let unknown = home.open().unknown_outputs().expect("the outputs");
    let answers = [home.call("receive", &["--blind"]), home.ask_for("bought", &["--blind"])];
    let passed = others(answers, &WalletError::Locked(unknown));
    let fact = format!("{units} listed after the server came from height {height} to {tip}");
    equal("RUN-08", "unknown-output-locks-sends", (passed, listed), (vec![], true), fact);
}
