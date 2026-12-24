//! New wallets, backup files and restored wallets, made by the real program.
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use bitcoin::hex::DisplayHex;
use rgb_names_wallet::{Deed, News};

use crate::home::{Home, IssuedRoot, Servers, program};
use crate::stack::{Stack, now};

const PASSWORD: &str = "a test password";
/// The fee rate of each transaction in sat/vB.
pub const RATE: u64 = 2;

fn run(command: &str, arguments: &[&str]) -> Result<String, String> {
    let words = command.split(' ');
    let output = program().arg("wallet").args(words).args(arguments).output().expect("the program runs");
    let text = |bytes| String::from_utf8(bytes).expect("a text");
    let result = if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) };
    let (Ok(printed) | Err(printed)) = &result;
    println!("  {command} printed: {}", printed.trim().replace('\n', "\n    "));
    result
}

fn text(path: &Path) -> String {
    path.to_str().expect("a path in UTF-8").into()
}

impl Home {
    /// What the program prints for this wallet, or its error. The command has one or two words. Each call is also a
    /// start of the program.
    pub fn call(&self, command: &str, arguments: &[&str]) -> Result<String, String> {
        run(command, &[&["--wallet", &text(&self.folder())], arguments].concat())
    }

    /// A new wallet that the program creates.
    pub fn created<P: AsRef<Path>>(root: &IssuedRoot, servers: &Servers, publishers: &[P]) -> Home {
        let (home, _) = Home::prepare(root, servers, publishers);
        let options = home.options(root, servers);
        run("create", &options.iter().map(String::as_str).collect::<Vec<_>>()).expect("a wallet");
        home
    }

    /// The options that `create` and `restore` share.
    fn options(&self, root: &IssuedRoot, servers: &Servers) -> Vec<String> {
        let [folder, contract, login] = [self.folder(), self.files().join("root.rgb"), self.files().join("login")];
        let id = root.root.contract_id().to_lower_hex_string();
        let proxy = format!("rpc://{}/json-rpc", servers.rgb_proxy);
        let mut options =
            vec!["--wallet", &text(&folder), "--root", &text(&contract), "--root-id", &id, "--network", "regtest"]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
        options.extend(["--electrum", &servers.electrum, "--rgb-proxy", &proxy].map(str::to_owned));
        match &servers.core {
            Some(core) => {
                options.extend(["--core", &format!("http://{core}"), "--core-login", &text(&login)].map(str::to_owned))
            }
            None => options.push("--trust-electrum".into()),
        }
        self.publishers().iter().for_each(|publisher| options.extend(["--publisher".into(), publisher.clone()]));
        options
    }

    /// Registers a name until its token is in the wallet. Gives the asset ID and the expiry height.
    pub fn register(&self, stack: &Stack, label: &str) -> (String, u64) {
        self.commit(stack, label);
        stack.mine(1);
        self.claim(stack);
        self.import(stack)
    }

    /// Orders a name and sends its commit, which the next block confirms.
    pub fn commit(&self, stack: &Stack, label: &str) {
        stack.wait_electrs();
        self.open().register(label, Some(RATE), now()).expect("a free name");
        let news = self.advance(stack);
        assert!(news.iter().any(|news| matches!(news, News::Did(Deed::Commit { .. }))), "{news:?}");
    }

    /// Advances until the claim is in the mempool.
    pub fn claim(&self, stack: &Stack) {
        self.advance_until(stack, 4, |news| matches!(news, News::Did(Deed::Claim { .. })).then_some(()));
    }

    /// Advances until the token is in the wallet. Gives the asset ID and the expiry height.
    pub fn import(&self, stack: &Stack) -> (String, u64) {
        self.advance_until(stack, 10, |news| match news {
            News::Did(Deed::Import { asset_id, expiry }) => Some((asset_id.clone(), *expiry)),
            _ => None,
        })
    }

    /// Writes a new backup file.
    pub fn backup(&self, name: &str) -> PathBuf {
        let (file, password) = (self.files().join(name), self.password_file());
        self.call("backup", &["--out", &text(&file), "--password-file", &text(&password)]).expect("a backup file");
        file
    }

    fn password_file(&self) -> PathBuf {
        let path = self.files().join("password");
        if !path.exists() {
            let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path);
            file.expect("a file").write_all(PASSWORD.as_bytes()).expect("a password file");
        }
        path
    }

    /// Restores this wallet from its seed, or from a backup file, into a new folder. Gives the new wallet and what the
    /// program printed. After a refusal the folder of the new wallet has no use.
    pub fn restore(
        &self,
        root: &IssuedRoot,
        servers: &Servers,
        labels: &[&str],
        backup: Option<&Path>,
    ) -> (Home, Result<String, String>) {
        let (new, _) = Home::prepare(root, servers, self.publishers());
        let (options, seed, rate) = (new.options(root, servers), text(&self.folder().join("seed")), RATE.to_string());
        let mut arguments: Vec<&str> = options.iter().map(String::as_str).collect();
        arguments.extend(["--seed", &seed, "--fee-rate", &rate]);
        labels.iter().for_each(|label| arguments.extend(["--name", label]));
        let file = backup.map(|file| (text(file), text(&self.password_file())));
        if let Some((file, password)) = &file {
            arguments.extend(["--backup", file, "--password-file", password]);
        }
        let printed = run("restore", &arguments);
        (new, printed)
    }
}
