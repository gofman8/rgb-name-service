//! The real program is ended during its work and started again. It goes on with the registration and the renewal.
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};

use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, OutPoint, Transaction, TxOut, Txid};
use rgb_names::numbers::Numbers;
use rgb_names::replay::Kind;
use rgb_names_chain::Limits;
use rgb_names_check::equal;
use rgb_names_e2e::home::{program, script};
use rgb_names_e2e::stack::{reaches, wait};
use rgb_names_e2e::{IssuedRoot, Proxy, Reply, Stack};
use rgb_names_wallet::Wallet;
use tempfile::TempDir;

const LABEL: &str = "alice";
/// One term unit of a label with five or more characters.
const PRICE: u64 = 1_000;
const RATE: [&str; 2] = ["--fee-rate", "2"];

/// The program with one wallet.
struct Program {
    files: TempDir,
}

/// A process of the program, which ends with this value.
struct Process {
    child: Child,
    output: PathBuf,
}

impl Process {
    fn end(mut self) {
        assert_eq!(self.child.try_wait().expect("a process"), None, "the program ended itself: {}", self.text());
        self.child.kill().expect("the process ends");
        assert!(!self.child.wait().expect("a process").success());
        println!("  ended a process that printed:\n{}", self.text());
    }

    fn text(&self) -> String {
        fs::read_to_string(&self.output).expect("the output")
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // after end() both calls do nothing
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

impl Program {
    fn path(&self, name: &str) -> PathBuf {
        self.files.path().join(name)
    }

    fn command(&self, command: &str, arguments: &[&str]) -> std::process::Command {
        let mut program = program();
        program.args(["wallet", command, "--wallet"]).arg(self.path("wallet")).args(arguments);
        program
    }

    /// What the program prints, or its error.
    fn call(&self, command: &str, arguments: &[&str]) -> Result<String, String> {
        let output = self.command(command, arguments).output().expect("the program runs");
        let text = |bytes| String::from_utf8(bytes).expect("a text");
        if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
    }

    fn start(&self, command: &str, arguments: &[&str]) -> Process {
        let output = self.path("output");
        let file = File::create(&output).expect("a file");
        let errors = file.try_clone().expect("a file");
        let mut command = self.command(command, arguments);
        let child = command.stdin(Stdio::null()).stdout(file).stderr(errors).spawn().expect("the program runs");
        Process { child, output }
    }

    fn run(&self) -> Process {
        self.start("run", &["--pause", "1"])
    }

    /// The commit output and the claim of the open registration, and the signed renewal, as the disk holds them.
    fn on_disk(&self) -> (Option<OutPoint>, Option<Txid>, Option<Txid>) {
        let wallet = Wallet::open(&self.path("wallet"), Limits::default()).expect("the wallet opens");
        let name = &wallet.state().names[LABEL];
        let attempt = name.attempt.as_ref();
        let payment = name.renewal.as_ref().and_then(|renewal| renewal.payment.as_ref());
        (
            attempt.and_then(|attempt| attempt.coin()).map(|coin| coin.outpoint),
            attempt.and_then(|attempt| attempt.claim.as_ref()).map(|claim| claim.txid()),
            payment.map(|payment| payment.tx.txid()),
        )
    }
}

fn write_private(path: &Path, text: &str) {
    let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path);
    file.expect("a new file").write_all(text.as_bytes()).expect("a file");
}

/// The one transaction in the mempool.
fn sent(stack: &Stack) -> Txid {
    wait("one transaction in the mempool", || stack.mempool().len() == 1);
    stack.mempool()[0]
}

/// The server takes the transaction, and the program never gets the answer.
fn hold(server: &Proxy, broadcast: &'static str) {
    server.change(move |method, _, answer| if method == broadcast { Reply::Silence } else { answer.into() });
}

fn main() {
    let stack = Stack::from_env();
    let root = IssuedRoot::new(Numbers { start_height: 100, ..Numbers::regtest() });
    let numbers = root.root.numbers();
    let electrum = Proxy::electrum(stack.port(), stack.electrs());
    let node = Proxy::core(stack.port(), stack.core_url().trim_start_matches("http://"));
    let program = Program { files: tempfile::tempdir().expect("a folder") };
    create(&program, &root, &electrum, &node);

    let address = program.call("address", &[]).expect("an address");
    for _ in 0..2 {
        stack.pay(&script(address.trim()), Amount::from_sat(60_000));
    }
    stack.mine(1);
    stack.wait_electrs();
    let balance = program.call("balance", &[]).expect("a balance");
    assert!(balance.starts_with("confirmed: 120000 sat\n"), "{balance}");
    // the confirmed claims and renewals
    let payments = || -> (Vec<_>, Vec<_>) {
        let reading = root.test.read(&stack.core(), LABEL).expect("a known state");
        reading.payments.into_iter().partition(|payment| payment.kind != Kind::Renewal)
    };
    let holder = || {
        let state = root.test.read(&stack.core(), LABEL).expect("a known state").standing.confirmed.state;
        state.holder.map(|holder| (holder.owner.outpoint, holder.expiry))
    };

    println!("the program ends after it sent the commit");
    hold(&node, "sendrawtransaction");
    let process = program.start("register", &[&[LABEL], &RATE[..]].concat());
    let commit = sent(&stack);
    process.end();
    node.honest();
    let output = program.on_disk().0.expect("the commit on the disk");
    assert_eq!(output.txid, commit);
    stack.mine(1);
    let committed = stack.height();
    let process = program.run();
    stack.mine(numbers.commit_min - 2);
    // other calls take their turn between the rounds of the running program
    let status = program.call("status", &[]).expect("a status");
    assert!(status.starts_with("alice: free\nalice: "), "{status}");
    let early = stack.mempool();
    hold(&node, "sendrawtransaction");
    stack.mine(1);
    let claim = reaches(|| stack.mempool().len() == 1).then(|| stack.transaction(&stack.mempool()[0]));
    let parts = |tx: &Transaction| (tx.input[0].previous_output, tx.output[0].clone());
    let txid = claim.as_ref().map(Transaction::compute_txid);
    let shown = txid.map_or("no claim".into(), |txid| format!("the claim {txid}"));
    let fact = format!("a new process sent {shown}, which spends the commit output {output}");
    let payment = TxOut { value: Amount::from_sat(PRICE), script_pubkey: root.test.addresses(LABEL).claim };
    let found = (early, claim.as_ref().map(parts));
    equal("RUN-13", "stopped-after-commit", found, (vec![], Some((output, payment))), fact);
    let claim = txid.expect("a claim");

    println!("the program ends after it sent the claim");
    process.end();
    node.honest();
    assert_eq!(program.on_disk().1, Some(claim));
    stack.mine(numbers.confirmations);
    let process = program.run();
    reaches(|| process.text().contains("the wallet holds its token"));
    process.end();
    let wallet = Wallet::open(&program.path("wallet"), Limits::default()).expect("the wallet opens");
    let token = wallet.state().names[LABEL].token.clone();
    let token = token.map(|token| (token.holder, wallet.token_balance(&token.asset_id)));
    drop(wallet);
    let claims = payments().0.len();
    let owner = OutPoint { txid: claim, vout: 1 };
    let expiry = committed + numbers.commit_min + numbers.term_unit;
    let fact = format!("a new process imported the token at {owner}, {claims} claim is in the chain");
    let expected = (Some((owner, Ok(1))), 1, Some((owner, expiry)));
    equal("RUN-13", "stopped-after-claim", (token, claims, holder()), expected, fact);

    println!("the program ends after it sent the payment of a renewal");
    // the block takes the free coloured output of the wallet
    stack.mine(1);
    stack.wait_electrs();
    assert_eq!(stack.mempool(), []);
    hold(&node, "sendrawtransaction");
    let process = program.start("renew", &[&[LABEL, "--units", "1"], &RATE[..]].concat());
    let renewal = sent(&stack);
    process.end();
    node.honest();
    assert_eq!(program.on_disk().2, Some(renewal));
    let process = program.run();
    let known = reaches(|| process.text().contains(&renewal.to_string()));
    let waiting = stack.mempool();
    stack.mine(numbers.confirmations);
    let ended = reaches(|| process.text().contains("the renewal took effect"));
    stack.mine(1);
    process.end();
    let renewals: Vec<Txid> = payments().1.iter().map(|payment| payment.txid).collect();
    let (_, after) = holder().expect("a holder");
    let fact = format!("{} renewal in the chain, expiry height {expiry} before and {after} after", renewals.len());
    let found = (known, waiting, ended, renewals, stack.mempool(), after);
    let expected = (true, vec![renewal], true, vec![renewal], vec![], expiry + numbers.term_unit);
    equal("RUN-13", "stopped-during-renewal", found, expected, fact);
}

/// Creates the wallet from the seed file of another wallet.
fn create(program: &Program, root: &IssuedRoot, electrum: &Proxy, node: &Proxy) {
    let root_file = program.path("root.rgb");
    fs::write(&root_file, &root.contract).expect("a file");
    write_private(&program.path("login"), "user:default_password");
    let id = root.root.contract_id().to_lower_hex_string();
    let (url, server) = (format!("http://{}", node.address()), electrum.address());
    let [root_file, login] = [&root_file, &program.path("login")].map(|path| path.to_str().expect("a path").to_owned());
    let settings = ["--root", &root_file, "--root-id", &id, "--network", "regtest", "--electrum", &server];
    let settings = [&settings[..], &["--core", &url, "--core-login", &login]].concat();

    let first = Program { files: tempfile::tempdir().expect("a folder") };
    first.call("create", &settings).expect("a wallet with a new seed");
    let seed = first.path("wallet").join("seed");
    let mode = |path: &Path| fs::metadata(path).expect("a file").permissions().mode() & 0o777;
    assert_eq!(mode(&seed), 0o600);
    let given = [&settings[..], &["--seed", seed.to_str().expect("a path")]].concat();
    fs::set_permissions(&seed, Permissions::from_mode(0o644)).expect("a mode");
    let refusal = program.call("create", &given).expect_err("others can read the seed");
    assert!(refusal.contains("seed"), "{refusal}");
    assert!(!program.path("wallet").join("seed").exists());
    fs::set_permissions(&seed, Permissions::from_mode(0o600)).expect("a mode");
    let printed = program.call("create", &given).expect("a wallet with the given seed");
    let own = program.path("wallet").join("seed");
    let words = fs::read_to_string(&seed).expect("a seed");
    assert_eq!((fs::read_to_string(&own).expect("a seed"), mode(&own)), (words.clone(), 0o600));
    assert!(!printed.contains(words.trim()), "the program prints the seed");
    assert_eq!(program.call("address", &[]), first.call("address", &[]));
    let again = program.call("create", &given).expect_err("the folder has a wallet");
    println!("the program refuses: {}  and: {}", refusal.trim(), again.trim());
}
