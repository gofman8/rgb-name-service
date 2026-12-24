//! The files of the wallet folder: the seed, the settings and the state of all open work.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use bitcoin::consensus::serde::{Hex, With};
use bitcoin::{Amount, BlockHash, FeeRate, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::decide::Reason;
use crate::error::WalletError;
use crate::transactions::{self, COMMIT_OUTPUT, Coin};

const PRIVATE: u32 = 0o600;
const PUBLIC: u32 = 0o644;
const OTHERS: u32 = 0o077;
/// How long the RGB proxy keeps a transfer after the end of its invoice, in seconds.
const RETENTION: u64 = 24 * 60 * 60;

fn at(path: &Path) -> impl Fn(io::Error) -> WalletError {
    move |error| WalletError::File { path: path.to_owned(), error: error.to_string() }
}

/// Replaces a file completely or not at all. The new content is on the disk when the call returns.
fn write_whole(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let new = path.with_extension("new");
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&new)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&new, path)?;
    let folder = path.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."));
    File::open(folder)?.sync_all()
}

pub(crate) fn write_json<T: Serialize>(path: &Path, content: &T) -> Result<(), WalletError> {
    let save = |error: io::Error| WalletError::Save { path: path.to_owned(), error: error.to_string() };
    let mut text = serde_json::to_vec_pretty(content).map_err(|e| save(e.into()))?;
    text.push(b'\n');
    write_whole(path, &text, PRIVATE).map_err(save)
}

pub(crate) fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, WalletError> {
    let text = fs::read(path).map_err(at(path))?;
    serde_json::from_slice(&text).map_err(|e| at(path)(e.into()))
}

pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, WalletError> {
    fs::read(path).map_err(at(path))
}

pub(crate) fn write_file(path: &Path, content: &[u8]) -> Result<(), WalletError> {
    write_whole(path, content, PRIVATE).map_err(at(path))
}

/// Writes a file that everybody can read.
pub(crate) fn write_public(path: &Path, content: &[u8]) -> Result<(), WalletError> {
    write_whole(path, content, PUBLIC).map_err(at(path))
}

/// Reads a file that only its owner can read.
fn read_secret(path: &Path) -> Result<String, WalletError> {
    if fs::metadata(path).map_err(at(path))?.mode() & OTHERS != 0 {
        return Err(WalletError::SecretMode(path.to_owned()));
    }
    fs::read_to_string(path).map_err(at(path))
}

/// The mnemonic in a seed file.
pub(crate) fn read_seed(path: &Path) -> Result<String, WalletError> {
    Ok(read_secret(path)?.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The first line of a password file.
pub(crate) fn read_password(path: &Path) -> Result<String, WalletError> {
    let text = read_secret(path)?;
    let line = text.lines().next().unwrap_or_default();
    if line.is_empty() { Err(WalletError::NoPassword(path.to_owned())) } else { Ok(line.to_owned()) }
}

/// Copies a file to a new private one. It never replaces a file.
pub(crate) fn copy_new(from: &Path, to: &Path) -> Result<(), WalletError> {
    let mut source = File::open(from).map_err(at(from))?;
    let mut file = OpenOptions::new().write(true).create_new(true).mode(PRIVATE).open(to).map_err(at(to))?;
    let copied = io::copy(&mut source, &mut file).and_then(|_| file.sync_all());
    copied.map_err(|error| {
        fs::remove_file(to).ok();
        at(to)(error)
    })
}

pub(crate) fn remove_file(path: &Path) -> Result<(), WalletError> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(at(path)(error)),
        _ => Ok(()),
    }
}

/// Writes a new seed file. It never replaces one.
pub(crate) fn write_seed(path: &Path, mnemonic: &str) -> Result<(), WalletError> {
    if path.exists() {
        return Err(at(path)(io::ErrorKind::AlreadyExists.into()));
    }
    write_file(path, format!("{mnemonic}\n").as_bytes())
}

/// The servers of a wallet and its root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// The contract ID of the paid root.
    #[serde(with = "hex_id")]
    pub root_id: [u8; 32],
    /// `host:port` of the Electrum server that rgb-lib uses.
    pub electrum: String,
    /// The user trusts the Electrum server to show that a name is free.
    pub trust_electrum: bool,
    /// The own node that shows the state of names. Without it the Electrum server shows them.
    pub core: Option<CoreLogin>,
    /// `rpc://host:port/json-rpc` of the proxy that passes transfers on.
    pub rgb_proxy: Option<String>,
    /// The publishers of the records of this wallet, as [`crate::publisher::open`] takes them.
    pub publishers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoreLogin {
    /// `http://host:port` of the RPC interface.
    pub url: String,
    /// A file with `user:password`, such as the cookie file of the node.
    pub login: PathBuf,
}

pub(crate) mod hex_id {
    use bitcoin::hex::{DisplayHex, FromHex};
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &[u8; 32], to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&id.to_lower_hex_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<[u8; 32], D::Error> {
        FromHex::from_hex(&String::deserialize(from)?).map_err(D::Error::custom)
    }
}

/// All open work of the wallet, and what it needs to know about its names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct State {
    /// The index of the next commit key.
    pub next_key: u32,
    pub names: BTreeMap<String, Name>,
    /// The token of an owner output that no receive of rgb-lib protects any more.
    pub importing: Option<Importing>,
    /// The receives of rgb-lib whose owner output never came.
    pub old_receives: Vec<i32>,
    /// A later transfer needs one more free coloured output.
    pub spare: Option<Spare>,
    /// The last fee rate of the user for an asset that arrives, in sat/vB.
    pub receive_rate: Option<u64>,
    /// The payments of bitcoin that do not have the confirmation depth yet.
    pub sends: Vec<Sent>,
    /// The refused transactions with an input that is spent or that the source does not know.
    pub gone: BTreeMap<Txid, Gone>,
    /// The signed transfers of assets, as PSBTs, whose consignment is perhaps not at the RGB proxy yet.
    pub unsent: Vec<String>,
    /// The wallet comes from a seed or a backup file and can miss names, commits and assets.
    pub restore: Option<Restore>,
    /// The published records by label or alias.
    pub records: BTreeMap<String, Record>,
    /// The slow publishers, and until when the wallet asks each of them nothing, in Unix seconds.
    pub resting: BTreeMap<String, u64>,
}

/// What becomes of a transaction. The worst one of its inputs counts, and it is the last one here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Fate {
    /// It can confirm.
    Open,
    /// An input that only the last versions have is gone. A version without it can confirm.
    Rebuild,
    /// The source does not know an input that every version has. This proves nothing.
    Unknown,
    /// A confirmed transaction spends an input that every version has.
    Spent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Gone {
    /// The first chain tip that showed this fate.
    pub since: u64,
    pub fate: Fate,
}

/// What a restored wallet still looks for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Restore {
    /// The clock at the restore in Unix seconds.
    pub started: u64,
    /// The wallet comes from a backup file, which can be older than a send.
    pub from_file: bool,
    pub labels: BTreeSet<String>,
    /// The fee rate that the user set for the return of old commits, in sat/vB.
    pub fee_rate: Option<u64>,
    /// The transactions that take the bitcoin of old commits back.
    pub sweeps: Vec<Sent>,
    /// The highest index of an owner script that the wallet made rgb-lib look for.
    pub revealed: Option<u32>,
    /// The wallet has looked behind many unused scripts once.
    pub scanned: bool,
    /// The chain tip of the last look, if it found no open work.
    pub seen: Option<BlockHash>,
    /// No earlier commit or claim can appear any more.
    pub looked: bool,
    /// An unknown coloured output can hold an asset. No asset moves until there is none or the user accepts the loss.
    pub locked: bool,
}

/// The work for one label, and its token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Name {
    /// The user wants the name, and the wallet does not hold it yet.
    pub wanted: bool,
    /// The height since which the name was free at the order. Another height means another premium.
    pub free_since: u64,
    /// The fee rate that the user set for the registration, in sat/vB.
    pub fee_rate: Option<u64>,
    pub attempt: Option<Attempt>,
    pub token: Option<Token>,
    pub renewal: Option<Renewal>,
    /// The wallet waits for the token of the name from its seller.
    pub purchase: Option<Purchase>,
    /// How the last work for the name ended, if it did not end with the name in this wallet.
    pub end: Option<String>,
}

/// An invoice for the token of a name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Purchase {
    /// The token that the root, the label and the holder of the replay give.
    pub token: Token,
    pub invoice: Invoice,
    /// The name resolved until this height when the wallet made the invoice.
    pub expiry: u64,
    /// The receive of rgb-lib for the invoice.
    pub receive: i32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Invoice {
    pub text: String,
    /// The invoice is valid before this time in Unix seconds.
    pub expires: u64,
}

impl Invoice {
    /// True while a payment can still arrive. The RGB proxy keeps one that came in time for a day more.
    pub fn takes_payments(&self, now: u64) -> bool {
        now < self.expires.saturating_add(RETENTION)
    }
}

/// The published record of one paid or free name, and what the next one needs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    pub order: Option<RecordOrder>,
    /// The record stays published: the wallet signs a new one before its invoice ends.
    pub live: bool,
    /// The asset of the invoice. None for any asset.
    pub asset_id: Option<String>,
    /// How long an invoice is valid, in seconds.
    pub valid: u64,
    /// The user accepts a sequence number far above the last one of this wallet.
    pub accept_jump: bool,
    /// The random indices of the record keys. Each one is here before a delegation names its key.
    pub record_keys: Vec<u32>,
    /// The present delegation and the records of this wallet under it, in the signed form.
    pub texts: Vec<String>,
    /// The published invoices that can still get a payment. The last one is in the present record.
    pub invoices: Vec<Invoice>,
    /// The publishers that keep the present texts.
    pub kept_by: BTreeSet<String>,
    /// The publishers that never keep the record, because they serve another root, by the last time that each one was
    /// asked in Unix seconds.
    pub other_root: BTreeMap<String, u64>,
    /// The last look at the publishers in Unix seconds.
    pub looked: u64,
    /// The chain tip at which this wallet was the holder.
    pub held_at: Option<BlockHash>,
    /// The publishers that gave no answer at the last look, by the first look without one in Unix seconds.
    pub silent: BTreeMap<String, u64>,
    /// Why the wallet does not keep the record published any more.
    pub end: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecordOrder {
    /// A record with a new invoice.
    Publish,
    /// A record that has expired already, so that no earlier one counts.
    Withdraw,
}

/// One commit with its claim or its cancel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Attempt {
    /// The index of the commit key.
    pub key: u32,
    /// The receive of rgb-lib that protects the owner output.
    pub receive: i32,
    pub owner: ScriptBuf,
    /// The script of the wallet that takes the change of the claim or the bitcoin of a cancel.
    pub change: ScriptBuf,
    pub commit: Sent,
    pub claim: Option<Sent>,
    pub cancel: Option<Sent>,
    pub reason: Option<Reason>,
}

impl Attempt {
    /// The output of the commit that the claim or the cancel spends. None after the wallet took the commit back.
    pub fn coin(&self) -> Option<Coin> {
        Coin::of(&self.commit.tx, COMMIT_OUTPUT)
    }
}

/// A transaction that is written to the disk before it is sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sent {
    #[serde(with = "With::<Hex>")]
    pub tx: Transaction,
    pub fee: u64,
    /// The number of outputs before the change.
    pub paid: usize,
    /// The height of the chain tip when the wallet signed it.
    pub tip: u64,
    /// The versions before this one. One of them can still confirm.
    pub replaced: Vec<Txid>,
    /// The number of first inputs that every version has.
    pub shared: usize,
    /// The fee of the last version that has only these inputs.
    pub shared_fee: u64,
    /// The first version comes from a backup file, so the lost wallet may have signed a later one.
    pub old: bool,
}

impl Sent {
    pub fn txid(&self) -> Txid {
        self.tx.compute_txid()
    }

    /// The IDs of all versions.
    pub fn versions(&self) -> impl Iterator<Item = Txid> {
        self.replaced.iter().copied().chain([self.txid()])
    }

    /// True if a node takes `next` for this transaction.
    pub(crate) fn yields_to(&self, next: &Sent) -> bool {
        transactions::replaces(next.fee, next.tx.weight(), self.fee)
    }

    /// True if the fee at this rate is high enough for the next version.
    pub(crate) fn is_raised_by(&self, rate: FeeRate) -> bool {
        let weight = self.tx.weight();
        transactions::fee_of(rate, weight).is_ok_and(|fee| transactions::replaces(fee, weight, self.fee))
    }

    /// A transaction that rgb-lib signed. It has only one version.
    pub(crate) fn of_rgb_lib(tx: Transaction) -> Self {
        let shared = tx.input.len();
        Sent { tx, fee: 0, paid: 0, tip: 0, replaced: vec![], shared, shared_fee: 0, old: false }
    }

    /// The inputs that every version has.
    pub(crate) fn shared_inputs(&self) -> &[TxIn] {
        self.tx.input.get(..self.shared).unwrap_or(&self.tx.input)
    }

    /// What the transaction pays, without the change.
    pub(crate) fn outputs(&self) -> &[TxOut] {
        self.tx.output.get(..self.paid).unwrap_or(&self.tx.output)
    }

    /// The script of the change.
    pub fn change(&self) -> Option<&ScriptBuf> {
        self.tx.output.get(self.paid).map(|output| &output.script_pubkey)
    }

    pub fn rate(&self) -> FeeRate {
        Amount::from_sat(self.fee) / self.tx.weight()
    }
}

/// The token of a name of this wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Token {
    /// The owner output, which is the holder of the name in the replay.
    pub holder: OutPoint,
    /// The contract ID in the form of rgb-lib.
    pub asset_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Importing {
    pub label: String,
    /// The receive of rgb-lib that protects the output. A restored wallet has none.
    pub receive: Option<i32>,
    pub token: Token,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Spare {
    /// The fee rate that the user set, in sat/vB.
    pub fee_rate: Option<u64>,
    /// A refused call needs one more output of at least this value in satoshis. None if one free output is enough.
    pub value: Option<u64>,
}

/// What the user wants to pay, and the payment once it is signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Renewal {
    pub units: u64,
    pub holder: OutPoint,
    pub accept_late: bool,
    /// The fee rate that the user set, in sat/vB.
    pub fee_rate: Option<u64>,
    pub payment: Option<Payment>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Payment {
    pub tx: Sent,
    pub units: u64,
    pub value: u64,
    /// The source took the transaction.
    pub sent: bool,
}

/// Where the state goes. A test puts its own in the place of the file.
pub trait Store: Send {
    /// Writes the whole state or changes nothing.
    fn save(&mut self, state: &State) -> Result<(), WalletError>;
}

/// The state in a JSON file.
pub struct StateFile(pub PathBuf);

impl Store for StateFile {
    fn save(&mut self, state: &State) -> Result<(), WalletError> {
        write_json(&self.0, state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_state_file_is_whole_and_private() {
        let folder = tempfile::tempdir().expect("a folder");
        let path = folder.path().join("state.json");
        let mut state = State { next_key: 7, ..State::default() };
        state.names.insert("alice".into(), Name { wanted: true, ..Name::default() });
        write_json(&path, &state).expect("a file");
        assert_eq!(read_json::<State>(&path), Ok(state.clone()));
        assert_eq!(fs::metadata(&path).expect("the file").mode() & 0o777, PRIVATE);

        // the rest of a stopped write does not disturb the next one
        fs::write(folder.path().join("state.new"), b"{\"nextKey\"").expect("a file");
        assert_eq!(read_json::<State>(&path), Ok(state.clone()));
        state.next_key = 8;
        write_json(&path, &state).expect("a file");
        assert_eq!(read_json::<State>(&path).map(|s| s.next_key), Ok(8));

        // a write that fails leaves the old content
        fs::set_permissions(folder.path(), fs::Permissions::from_mode(0o500)).expect("the mode");
        state.next_key = 9;
        assert!(matches!(write_json(&path, &state), Err(WalletError::Save { .. })));
        fs::set_permissions(folder.path(), fs::Permissions::from_mode(0o700)).expect("the mode");
        assert_eq!(read_json::<State>(&path).map(|s| s.next_key), Ok(8));
    }

    #[test]
    fn a_damaged_state_is_an_error() {
        let folder = tempfile::tempdir().expect("a folder");
        let path = folder.path().join("state.json");
        write_json(&path, &State::default()).expect("a file");
        let text = fs::read_to_string(&path).expect("the file");
        for wrong in ["", &text[..text.len() / 2], &text.replace("nextKey", "lastKey")] {
            fs::write(&path, wrong).expect("a file");
            assert!(matches!(read_json::<State>(&path), Err(WalletError::File { .. })), "{wrong}");
        }
    }

    #[test]
    fn seed_files() {
        let folder = tempfile::tempdir().expect("a folder");
        let path = folder.path().join("seed");
        write_seed(&path, "one two three").expect("a seed file");
        assert_eq!(fs::metadata(&path).expect("the file").mode() & 0o777, PRIVATE);
        assert_eq!(read_seed(&path), Ok("one two three".into()));
        assert!(matches!(write_seed(&path, "four"), Err(WalletError::File { .. })));
        fs::write(&path, " one\ttwo \r\n three\n\n").expect("a seed file");
        assert_eq!(read_seed(&path), Ok("one two three".into()));
        for mode in [0o640, 0o604, 0o644] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("the mode");
            assert_eq!(read_seed(&path), Err(WalletError::SecretMode(path.clone())));
            assert_eq!(read_password(&path), Err(WalletError::SecretMode(path.clone())));
        }
    }

    #[test]
    fn password_files_and_copies() {
        let folder = tempfile::tempdir().expect("a folder");
        let [path, copy] = ["password", "copy"].map(|name| folder.path().join(name));
        write_file(&path, b" two words \r\nrest\n").expect("a file");
        assert_eq!(read_password(&path), Ok(" two words ".into()));
        copy_new(&path, &copy).expect("a copy");
        assert_eq!(fs::metadata(&copy).expect("the file").mode() & 0o777, PRIVATE);
        assert_eq!(read_file(&copy), read_file(&path));
        write_file(&path, b"\nsecond line\n").expect("a file");
        assert_eq!(read_password(&path), Err(WalletError::NoPassword(path.clone())));
        assert!(matches!(copy_new(&path, &copy), Err(WalletError::File { .. })));
        assert_eq!(read_password(&copy), Ok(" two words ".into()));
        assert_eq!((remove_file(&copy), remove_file(&copy)), (Ok(()), Ok(())));
    }
}
