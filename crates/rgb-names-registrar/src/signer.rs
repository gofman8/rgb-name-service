//! The program that holds one daily key. It gets the complete log with a new append at its end, reads it as a payer
//! does, and signs the append only if its line does exactly what it says.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use bitcoin::absolute::LockTime;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Transaction, TxOut};
use rgb_names::audit_log::file::{self, FileError, MAX_FILE};
use rgb_names::audit_log::writer::{SEQUENCE, Step, WriteError, append_bundle, write};
use rgb_names::audit_log::{Line, Log, LogKeys, NO_LINE, Tx, read_entry, reader_depth};
use rgb_names::clock::now;
use rgb_names::spec::RULE_SET;
use rgb_names_chain::{Chain, ChainAt, Core, SourceError, at_newest_block};
use rgb_names_verify::log_files::{LogFiles, LogFilesError};
use rgb_names_verify::logs::{Known, ReadError, read};
use rgbstd::containers::WitnessBundle;
use rgbstd::{ChainNet, ContractId};

use crate::effect::{self, NoEffect};
use crate::journal::{Built, Entry, holds_payment};
use crate::keys::{KeyError, OwnKey, signed_size};
use crate::lines::{LineError, is_allowed, needs_a_person, use_up};
use crate::node;
use crate::record::{RecordError, Records};
use crate::settings::{SettingsError, SignerForm, network_of, read_secret, root_of};

/// The file of a signer with every append that it signed.
pub const SIGNED: &str = "signed";

/// The refusal of a signer that has signed nothing for this line. The writer knows it by its text.
pub const NOT_ALLOWED: &str = "only a person can allow this line on the computer of this signer";

/// The file of the log shows less than the transaction does.
const HIDES: &str = "it commits to more than the operation that the file shows";

/// Why the program does not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Settings(#[from] SettingsError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Record(#[from] RecordError),
    #[error("the record {0} of the file {SIGNED} has a wrong form")]
    Form(usize),
}

/// Why a signer gives no signature.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error(transparent)]
    File(#[from] FileError),
    #[error("RGB refuses the log: {0}")]
    Log(#[from] LogFilesError),
    #[error("the first log is not the root of this signer")]
    OtherRoot,
    #[error("no link of the log before it names the log {0}")]
    NoLink(usize),
    #[error("the last operation of the last log is not an append that counts")]
    NoAppend,
    #[error("input 0 is not the last log coin of the file")]
    OtherCoin,
    #[error("the log address is not the one of the keys of this signer")]
    OtherKeys,
    #[error("the transaction is not the one that this signer builds: {0}")]
    OtherTransaction(String),
    #[error("the lock time is not a height")]
    LockTime,
    #[error("this signer has signed another append on this log coin")]
    SignedAnother,
    #[error(transparent)]
    Read(#[from] ReadError),
    #[error("the complete log does not end at a log coin that exists and that nothing spends")]
    NotTheEnd,
    #[error("an append has one entry with one line of a known kind, or without a line")]
    OneLine,
    #[error("the line does not do what it says: {0}")]
    Line(#[from] NoEffect),
    #[error("{NOT_ALLOWED}")]
    NotAllowed,
    #[error(transparent)]
    Permission(#[from] LineError),
    #[error("the input {0} is no output at the log address with a block")]
    Input(usize),
    #[error("the coin of the payer at the input {0} has no block at the node of this signer")]
    PayerCoin(usize),
    #[error("the input {0} spends the same coin as another one")]
    SameCoin(usize),
    #[error("the outputs hold more than the inputs")]
    MoreThanInputs,
    #[error("only a renewal can have its payment in the append")]
    NoRenewal,
    #[error("the payment is not the only thing beside the append: {0}")]
    Payment(&'static str),
    #[error("the waiting appends would pay more than {0} sat/vB")]
    FeeRate(u64),
    #[error("the lock time {lock} is above the newest block {tip} of this signer")]
    Behind { lock: u32, tip: u32 },
    #[error("the newest block of the node does not count")]
    OldTip,
    #[error("the node does not answer: {0}")]
    Source(#[from] SourceError),
    #[error(transparent)]
    Record(#[from] RecordError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("the record has a wrong form")]
    Form,
}

impl Refusal {
    /// The same request can get a signature later.
    pub fn is_later(&self) -> bool {
        matches!(
            self,
            Refusal::Behind { .. }
                | Refusal::OldTip
                | Refusal::PayerCoin(_)
                | Refusal::Source(_)
                | Refusal::Read(ReadError::Source(_))
        )
    }
}

/// What a signer is asked: the complete logs in the order of the links, with the new append as the last operation.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub logs: Vec<Vec<u8>>,
    /// The transactions that spent a log coin and that no log shows.
    pub others: Vec<Tx>,
}

/// The new append and the logs without it.
struct Asked {
    files: LogFiles,
    log: ContractId,
    new: WitnessBundle,
    entries: Vec<Vec<u8>>,
    lock: u32,
}

pub struct Signer {
    folder: PathBuf,
    network: ChainNet,
    root: ContractId,
    keys: LogKeys,
    key: OwnKey,
    highest_rate: u64,
    depth: u8,
    node: Core,
    known: Known,
    record: Records,
    /// The versions of the append that it signed on each log coin, the newest last.
    signed: HashMap<OutPoint, Vec<Built>>,
}

/// The transaction with another value of output 1.
pub(crate) fn with_value(tx: &Transaction, value: Amount) -> Transaction {
    let mut tx = tx.clone();
    tx.output.iter_mut().skip(1).take(1).for_each(|output| output.value = value);
    tx
}

fn value(tx: &Transaction) -> Amount {
    tx.output.get(1).map_or(Amount::ZERO, |output| output.value)
}

fn sum(outputs: &[TxOut]) -> Option<Amount> {
    outputs.iter().try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.value))
}

impl Signer {
    /// Opens a folder with its settings, its key and its record.
    pub fn open(folder: &Path, form: &SignerForm) -> Result<Self, StartError> {
        let (network, bitcoin) = network_of(&form.network)?;
        let keys = form.keys.read().map_err(SettingsError::from)?;
        let key = OwnKey::read(&read_secret(&folder.join(&form.key_file))?)?;
        if !keys.daily.contains(&key.public()) {
            return Err(KeyError::OtherKey("daily").into());
        }
        let (record, found) = Records::open_alone(&folder.join(SIGNED))?;
        let mut signed: HashMap<OutPoint, Vec<Built>> = HashMap::new();
        for (n, bytes) in (1..).zip(&found) {
            let Ok(Entry::Operation(entry)) = serde_json::from_slice(bytes) else { return Err(StartError::Form(n)) };
            let built = entry.read().ok_or(StartError::Form(n))?;
            signed.entry(built.first_input()).or_default().push(built);
        }
        Ok(Signer {
            folder: folder.into(),
            network,
            root: root_of(&form.root)?,
            keys,
            key,
            highest_rate: form.highest_fee_rate,
            depth: reader_depth(network, form.confirmation_depth),
            node: form.node.connect(folder, bitcoin)?,
            known: Known::default(),
            record,
            signed,
        })
    }

    /// Checks the request, writes the append into the record and signs each input. The first failure ends it.
    pub fn sign(&mut self, request: &Request) -> Result<Vec<Signature>, Refusal> {
        let mut asked = self.read(request)?;
        let (log, tx) = (asked.files.log(asked.log).ok_or(Refusal::NoAppend)?, &asked.new.tx);
        // check 2
        let coin = tx.input.first().map(|input| input.previous_output);
        let coin = coin.filter(|coin| log.append_coin() == Some(*coin)).ok_or(Refusal::OtherCoin)?;
        // checks 3 and 4
        self.build_again(log, &asked)?;
        let LockTime::Blocks(lock) = tx.lock_time else { return Err(Refusal::LockTime) };
        asked.lock = lock.to_consensus_u32();
        // check 5
        let versions = self.signed.get(&coin).map(Vec::as_slice).unwrap_or_default();
        if let Some(same) = versions.iter().find(|version| version.id() == tx.compute_txid()) {
            return Ok(self.key.sign(&self.keys, tx, &same.spent, same.way())?);
        }
        // an append with its payment gives way, because its line and its payment end together
        let last = versions.iter().rfind(|version| !version.holds_payment());
        let is_lower = |last: &Built| value(tx) < last.value() && with_value(last.tx(), value(tx)) == *tx;
        if last.is_some_and(|last| !is_lower(last)) {
            return Err(Refusal::SignedAnother);
        }
        // checks 6 to 10
        let spent = at_newest_block(&self.node, now(), |chain| self.check(&asked, coin, last, chain))?;
        self.write(&asked, spent, last.is_none())
    }

    /// Check 1: RGB accepts every operation, and the newest one is an append that counts.
    fn read(&self, request: &Request) -> Result<Asked, Refusal> {
        let mut files = LogFiles::new(self.network, RULE_SET, self.root, self.depth);
        let mut last = None;
        for (n, bytes) in (1..).zip(&request.logs) {
            let file = file::load(bytes, MAX_FILE)?;
            let id = files.add_log(&file.genesis)?;
            if files.chain().last() != Some(&id) {
                return Err(if n == 1 { Refusal::OtherRoot } else { Refusal::NoLink(n) });
            }
            file.bundles.iter().try_for_each(|witness| files.add(id, witness))?;
            last = Some(id);
        }
        request.others.iter().try_for_each(|other| files.add_other(other.clone()))?;
        let id = last.ok_or(Refusal::NoAppend)?;
        let new = files.file(id).and_then(|file| file.bundles.last()).cloned().ok_or(Refusal::NoAppend)?;
        let log = files.log(id).filter(|log| !log.has_ended() && log.link().is_none()).ok_or(Refusal::NoAppend)?;
        let append = log.appends().last().filter(|append| append.tx == new.tx.compute_txid());
        let entries = append.ok_or(Refusal::NoAppend)?.entries.clone();
        let place = log.txs().len() - 1;
        files.cut(id, place);
        Ok(Asked { files, log: id, new, entries, lock: 0 })
    }

    /// Check 3: the entry, the coins, the value of output 1 and the lock time give the same transaction.
    fn build_again(&self, log: &Log, asked: &Asked) -> Result<(), Refusal> {
        let (tx, address) = (&asked.new.tx, self.keys.log_address());
        if *log.address() != address {
            return Err(Refusal::OtherKeys);
        }
        if holds_payment(tx) {
            return check_own_part(log, asked);
        }
        let coins: Vec<_> = tx.input.iter().map(|input| input.previous_output).collect();
        let output = TxOut { value: value(tx), script_pubkey: address };
        let own = write(log, &[Step::Append(&asked.entries)], &coins, output, tx.lock_time);
        let own = own.map_err(|e: WriteError| Refusal::OtherTransaction(e.to_string()))?;
        if own.tx == *tx { Ok(()) } else { Err(Refusal::OtherTransaction(difference(&own.tx, tx).into())) }
    }

    /// The checks 6 to 9 at one newest block. Gives the outputs that the append spends. `signed` is the newest version
    /// that this signer has signed on the log coin.
    fn check(
        &self,
        asked: &Asked,
        coin: OutPoint,
        signed: Option<&Built>,
        chain: &ChainAt,
    ) -> Result<Vec<TxOut>, Refusal> {
        let spent = match signed {
            Some(signed) => signed.spent.clone(),
            None => {
                // a node without the newest block of the append can miss its log coin too, so this comes first
                if asked.lock > chain.tip() {
                    return Err(Refusal::Behind { lock: asked.lock, tip: chain.tip() });
                }
                self.check_log(asked, coin, chain)?;
                self.spent(&asked.new.tx, coin)?
            }
        };
        if holds_payment(&asked.new.tx) {
            self.check_payment(&asked.new.tx, &spent)?;
        } else {
            self.check_fee(&asked.new.tx, coin, &spent)?;
        }
        Ok(spent)
    }

    /// The checks 6 and 7: the log ends at this coin, and the line does exactly what it says. An entry without a line
    /// does nothing.
    fn check_log(&self, asked: &Asked, coin: OutPoint, chain: &ChainAt) -> Result<(), Refusal> {
        let names = read(self.network, self.root, &RULE_SET, asked.files.copy(), None, &self.known, chain)?;
        if names.old {
            return Err(Refusal::OldTip);
        }
        if names.log != Some(asked.log) || names.coin != Some(coin) {
            return Err(Refusal::NotTheEnd);
        }
        let [entry] = &asked.entries[..] else { return Err(Refusal::OneLine) };
        if *entry == NO_LINE && !holds_payment(&asked.new.tx) {
            return Ok(());
        }
        let lines = read_entry(entry).ok_or(Refusal::OneLine)?;
        let [line] = &lines[..] else { return Err(Refusal::OneLine) };
        effect::check(&names, line, asked.lock)?;
        if holds_payment(&asked.new.tx) && !matches!(line, Line::Renewal { .. }) {
            return Err(Refusal::NoRenewal);
        }
        if needs_a_person(line) && !is_allowed(&self.folder, entry)? {
            return Err(Refusal::NotAllowed);
        }
        Ok(())
    }

    /// The outputs that the inputs spend. Check 8: each one behind the log coin is at the log address in the chain, and
    /// no two inputs spend the same one. The coins of a payer are at other addresses.
    fn spent(&self, tx: &Transaction, coin: OutPoint) -> Result<Vec<TxOut>, Refusal> {
        let address = self.keys.log_address();
        let inputs: Vec<_> = tx.input.iter().map(|input| input.previous_output).collect();
        let mut seen = HashSet::new();
        if let Some(n) = inputs.iter().position(|input| !seen.insert(input)) {
            return Err(Refusal::SameCoin(n));
        }
        let output = |(n, input): (usize, &OutPoint)| {
            let found = node::coin(&self.node, *input, *input == coin)?.map(|found| found.output);
            let is_of_log = |output: &TxOut| output.script_pubkey == address;
            if *input == coin || !holds_payment(tx) {
                return found.filter(is_of_log).ok_or(Refusal::Input(n));
            }
            // the node of this signer can have fewer blocks than the one of the registrar
            let found = found.ok_or(Refusal::PayerCoin(n))?;
            if is_of_log(&found) { Err(Refusal::Payment("a further input spends money of the log")) } else { Ok(found) }
        };
        inputs.iter().enumerate().map(output).collect()
    }

    /// Check 9: the inputs pay the outputs, and the waiting line pays at most the highest rate.
    fn check_fee(&self, tx: &Transaction, coin: OutPoint, spent: &[TxOut]) -> Result<(), Refusal> {
        let fee = sum(spent).zip(sum(&tx.output)).and_then(|(inputs, outputs)| inputs.checked_sub(outputs));
        let fee = fee.ok_or(Refusal::MoreThanInputs)?.to_sat();
        let line = node::entry(&self.node, coin.txid)?.map(|entry| entry.line).unwrap_or_default();
        let size = signed_size(tx, spent, &self.keys.link_address());
        let is_above = line.pays_above(size, fee, self.highest_rate);
        if is_above { Err(Refusal::FeeRate(self.highest_rate)) } else { Ok(()) }
    }

    /// Check 9 for an append with its payment: the payer pays the whole fee.
    fn check_payment(&self, tx: &Transaction, spent: &[TxOut]) -> Result<(), Refusal> {
        if sum(spent).zip(sum(&tx.output)).is_none_or(|(inputs, outputs)| inputs < outputs) {
            return Err(Refusal::MoreThanInputs);
        }
        let is_whole = spent.first().is_some_and(|last| value(tx) >= last.value);
        if is_whole { Ok(()) } else { Err(Refusal::Payment("the next log coin holds less than the last one")) }
    }

    /// Writes the append into the record and signs it. A permission is used up before, so that a stop never leaves one
    /// for a second signature.
    fn write(&mut self, asked: &Asked, spent: Vec<TxOut>, is_first: bool) -> Result<Vec<Signature>, Refusal> {
        let entry = asked.entries.first().ok_or(Refusal::OneLine)?;
        let needs = read_entry(entry).is_some_and(|lines| lines.iter().any(needs_a_person));
        if is_first && needs && !use_up(&self.folder, entry)? {
            return Err(Refusal::NotAllowed);
        }
        let genesis = asked.files.file(asked.log).ok_or(Refusal::NoAppend)?.genesis.clone();
        let built =
            Built { genesis, witness: asked.new.clone(), spent, origin: None, height: asked.lock, behind: None };
        let record = serde_json::to_vec(&Entry::Operation(built.form()?)).map_err(|_| Refusal::Form)?;
        self.record.add(&record)?;
        let signatures = self.key.sign(&self.keys, built.tx(), &built.spent, built.way())?;
        self.signed.entry(built.first_input()).or_default().push(built);
        Ok(signatures)
    }

    /// The root, for the text at the start.
    pub fn root(&self) -> String {
        rgb_names_resolver::logs::id_text(self.root)
    }

    /// The number of the log coins on which it has signed.
    pub fn count(&self) -> usize {
        self.signed.len()
    }
}

/// Check 3 for an append that a payer built: the operation, the version and input 0 are those that this signer makes
/// itself. An append that counts pays the log address with output 1.
fn check_own_part(log: &Log, asked: &Asked) -> Result<(), Refusal> {
    let tx = &asked.new.tx;
    let [entry] = &asked.entries[..] else { return Err(Refusal::OneLine) };
    let own = append_bundle(log, entry).map_err(|e| Refusal::OtherTransaction(e.to_string()))?;
    if own != asked.new.bundle {
        return Err(Refusal::OtherTransaction(HIDES.into()));
    }
    if tx.version != Version::TWO || tx.input.first().is_none_or(|input| input.sequence != SEQUENCE) {
        return Err(Refusal::Payment("the version or the sequence of input 0 is another one"));
    }
    // no signature holds such a script, so the payer could give the signed transaction another ID
    if tx.input.iter().any(|input| !input.script_sig.is_empty()) {
        return Err(Refusal::Payment("an input has a script outside of its witness"));
    }
    Ok(())
}

/// The first part in which the transactions differ.
fn difference(own: &Transaction, tx: &Transaction) -> &'static str {
    if own.output.len() != tx.output.len() {
        "it has another number of outputs"
    } else if own.output.get(1) != tx.output.get(1) {
        "output 1 pays another address than the log address"
    } else if own.output != tx.output {
        HIDES
    } else if own.input != tx.input {
        "an input has another sequence, a script or a witness"
    } else {
        "it has another version or lock time"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_that_does_not_answer_means_later() {
        assert!(Refusal::from(SourceError::TimeOut).is_later());
        assert!(Refusal::from(ReadError::from(SourceError::NewBlocks)).is_later());
        assert!(Refusal::Behind { lock: 2, tip: 1 }.is_later() && Refusal::OldTip.is_later());
        assert!(Refusal::PayerCoin(1).is_later() && !Refusal::Input(1).is_later());
        assert!(!Refusal::from(ReadError::NoRoot).is_later() && !Refusal::NotTheEnd.is_later());
    }
}
