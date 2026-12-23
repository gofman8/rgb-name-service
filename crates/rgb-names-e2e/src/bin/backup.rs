//! Backup files of different age: what comes back, and which file the wallet refuses.
use std::path::Path;

use bitcoin::OutPoint;
use rgb_lib::Assignment::{Fungible, NonFungible};
use rgb_lib::ConsignmentExt;
use rgb_names::numbers::Numbers;
use rgb_names::token::name_token;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::{AssetWallet, Home, IssuedRoot, Servers, Stack};
use rgb_names_wallet::{End, WalletError};

const FUNDS: u64 = 40_000;
/// The units of the other asset in one transfer to a wallet, and in one from it.
const TAKEN: u64 = 100;
const SENT: u64 = 5;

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
    old_file(&mut s);
    open_send(&mut s);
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
}

fn bought_name(s: &mut Scenario) {
    println!("a wallet buys a name between two backups, and registers another one after them");
    let (seller, buyer) = (s.home(), s.home());
    buyer.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let before = buyer.backup("before");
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
    let locked = WalletError::Locked(unknown.clone()).to_string();
    let mempool = s.stack.mempool();
    let send = home.order(&mut s.other, &s.asset, SENT).expect_err("a refused send");
    let blind = home.call("receive", &["--blind"]).expect_err("a refused receive");
    assert_eq!((s.shown(&home, "bought"), s.shown(&home, "later")), (None, Some(later)));
    assert!(!unknown.contains(&later), "{unknown:?}");
    let refused = send.contains(&locked) && blind.contains(&locked) && s.stack.mempool() == mempool;
    let listed = unknown.contains(&bought) && unknown.iter().all(|output| printed.contains(&output.to_string()));
    let fact = format!("{} outputs listed, {bought} with the bought name too, and no send", unknown.len());
    holds("RUN-08", "unknown-output-locks-sends", refused && listed, fact);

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

    println!("the same file after the lost wallet sold the name");
    let (token, _) = lost.import(&s.stack);
    s.stack.mine(1);
    lost.sell(&s.stack, &s.servers, &token, &mut s.other);
    let (home, printed) = s.restore(&lost, &[], &file);
    let printed = printed.expect("a restored wallet");
    assert!(printed.contains(&format!("during: ended: {}", End::Moved)), "{printed}");
    let again = home.call("advance", &[]).expect("no step is left");
    assert!(!again.contains("during"), "{again}");
    let to = home.open().address().expect("an address");
    home.call("send", &[&to, "--amount", "1000", "--fee-rate", "2"]).expect("bitcoin moves");
    s.stack.mine(1);

    println!("a claim that nobody sent");
    let lost = s.home();
    lost.commit(&s.stack, "resumed");
    s.stack.mine(1);
    let file = lost.backup("resumed");
    let (home, printed) = s.restore(&lost, &[], &file);
    printed.expect("a restored wallet");
    home.claim(&s.stack);
    home.import(&s.stack);
    assert!(s.shown(&home, "resumed").is_some());
}

fn old_file(s: &mut Scenario) {
    println!("a file that is older than a send");
    let lost = s.home();
    lost.receive(&s.stack, &mut s.other, &s.asset, Fungible(TAKEN));
    let old = lost.backup("old");
    lost.retry(|wallet| wallet.create_outputs(2, Some(2)));
    s.stack.mine(1);
    s.stack.wait_electrs();
    let txid = lost.order(&mut s.other, &s.asset, SENT).expect("a transfer");
    lost.finish(&s.stack, &mut s.other, &txid);
    let newest = lost.backup("newest");

    let (home, refusal) = s.restore(&lost, &[], &old);
    let mut refusals = vec![refusal.expect_err("a refused file")];
    refusals.push(home.call("advance", &[]).expect_err("a refused file"));
    refusals.push(home.order(&mut s.other, &s.asset, SENT).expect_err("a refused send"));
    refusals.push(home.call("receive", &[]).expect_err("a refused receive"));
    let asked = refusals.iter().all(|text| text.contains(&WalletError::OldBackup.to_string()));
    let quiet = s.stack.mempool().is_empty();
    let (home, printed) = s.restore(&lost, &[], &newest);
    printed.expect("the newest file");
    let units = home.open().token_balance(&s.asset).expect("a balance");
    let fact = format!("\"{}\" at {} calls, and {units} units from the newest file", WalletError::OldBackup, 4);
    holds("RUN-08", "older-backup-refused", asked && quiet && units == TAKEN - SENT, fact);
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
}
