//! The journal: every operation that the program made, with what the chain says about it. A signer keeps its operations
//! in the same form. A record is JSON.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode;
use bitcoin::{Amount, BlockHash, OutPoint, Transaction, TxOut, Txid};
use rgb_names::audit_log::file::{self, FileError, MAX_FILE};
use rgb_names::audit_log::log::name_of;
use rgb_names::audit_log::schema::{APPEND, ENTRY};
use rgb_names::audit_log::{Id, Line, LogKeys, Tx, log_name, read_entry};
use rgb_names_resolver::http::Address;
use rgb_names_verify::log_files::OtherForm;
use rgbstd::containers::{SpvProof, WitnessBundle};
use rgbstd::{ContractId, Genesis, Operation as _, TransitionType};
use serde::{Deserialize, Serialize};

use crate::keys::Way;
use crate::new_log::{Coins, NewLogError};
use crate::record::{RecordError, Records};
use crate::settings::KeysForm;

/// The journal in the folder of the registrar and in the folder with its copy.
pub const JOURNAL: &str = "journal";
/// The bytes in front of an entry that hold its length.
const LENGTH_OF_ENTRY: usize = 2;

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error(transparent)]
    Record(#[from] RecordError),
    #[error("the record {0} of the file {1} has a wrong form")]
    Form(usize, PathBuf),
    #[error(transparent)]
    File(#[from] FileError),
    #[error(transparent)]
    Keys(#[from] NewLogError),
}

/// Who asked for an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Origin {
    /// The digest of the offer that was paid.
    Offer(#[serde(with = "hex")] Id),
    /// The number of a key line or a settings line of a person.
    Person(#[serde(with = "hex")] Id),
    /// Nobody: the append has no line and makes the one before it final.
    Next,
    /// The offline keys signed it.
    Offline,
}

/// 32 bytes as 64 hexadecimal digits.
mod hex {
    use bitcoin::hex::{DisplayHex, FromHex};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &[u8; 32], to: S) -> Result<S::Ok, S::Error> {
        to.collect_str(&id.as_hex())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<[u8; 32], D::Error> {
        <[u8; 32]>::from_hex(&String::deserialize(from)?).map_err(serde::de::Error::custom)
    }
}

/// One operation of a log with its transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub genesis: Genesis,
    pub witness: WitnessBundle,
    /// The outputs that the inputs spend, in their order.
    pub spent: Vec<TxOut>,
    pub origin: Option<Origin>,
    /// The newest block when the program made it.
    pub height: u32,
    /// For a link: the last append in front of it in its log.
    pub behind: Option<Txid>,
}

/// An operation as it stands in a record.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BuiltForm {
    /// A file with the genesis and this operation, in Base64.
    file: String,
    spent: Vec<TxOut>,
    origin: Option<Origin>,
    height: u32,
    behind: Option<Txid>,
}

impl Built {
    pub fn log(&self) -> ContractId {
        // the operation names its log, and the hash of the genesis takes much longer
        let first = self.witness.bundle.known_transitions.first();
        first.map_or_else(|| self.genesis.contract_id(), |known| known.transition.contract_id)
    }

    pub fn tx(&self) -> &Transaction {
        &self.witness.tx
    }

    pub fn id(&self) -> Txid {
        self.witness.tx.compute_txid()
    }

    /// Output 1: the next log coin behind an append.
    pub fn coin(&self) -> OutPoint {
        OutPoint::new(self.id(), 1)
    }

    /// The coin of the right that the operation spends: the log coin for an append, else the link coin.
    pub fn first_input(&self) -> OutPoint {
        self.witness.tx.input.first().map_or(OutPoint::null(), |input| input.previous_output)
    }

    pub fn kind(&self) -> Option<TransitionType> {
        self.witness.bundle.known_transitions.first().map(|known| known.transition.transition_type)
    }

    /// The value of output 1.
    pub fn value(&self) -> Amount {
        self.witness.tx.output.get(1).map_or(Amount::ZERO, |output| output.value)
    }

    pub fn fee(&self) -> u64 {
        let sum = |outputs: &[TxOut]| outputs.iter().map(|output| output.value.to_sat()).sum::<u64>();
        sum(&self.spent).saturating_sub(sum(&self.tx().output))
    }

    /// The payer built this append, and the payment for its line stands behind output 1. It gives way to each other
    /// append on its log coin, because its line and its payment end together.
    pub fn holds_payment(&self) -> bool {
        holds_payment(self.tx())
    }

    /// Whose signatures the inputs need.
    pub fn way(&self) -> Way {
        if self.holds_payment() { Way::Paid } else { Way::Daily }
    }

    /// Every input has its signatures.
    pub fn is_signed(&self) -> bool {
        self.witness.tx.input.iter().all(|input| !input.witness.is_empty())
    }

    /// The only line of an append. None: it has none.
    pub fn line(&self) -> Option<Line> {
        line_of(&self.witness)
    }

    /// The file with the genesis and this operation.
    pub fn part(&self) -> Result<Vec<u8>, FileError> {
        file::save(&file::assemble(&self.genesis, vec![self.witness.clone()])?)
    }

    pub fn form(&self) -> Result<BuiltForm, FileError> {
        Ok(BuiltForm {
            file: BASE64_STANDARD.encode(self.part()?),
            spent: self.spent.clone(),
            origin: self.origin,
            height: self.height,
            behind: self.behind,
        })
    }
}

impl BuiltForm {
    /// None: the file has another form or more than one operation.
    pub fn read(self) -> Option<Built> {
        let (genesis, witness) = read_part(&BASE64_STANDARD.decode(self.file).ok()?)?;
        let BuiltForm { spent, origin, height, behind, .. } = self;
        (spent.len() == witness.tx.input.len()).then_some(Built { genesis, witness, spent, origin, height, behind })
    }
}

/// The genesis and the only operation of a part of a log. None: it has another form.
pub fn read_part(bytes: &[u8]) -> Option<(Genesis, WitnessBundle)> {
    let file = file::load(bytes, MAX_FILE).ok()?;
    let [witness] = &file.bundles[..] else { return None };
    Some((file.genesis, witness.clone()))
}

/// The only line of an append. None: it has none, or more than one.
pub fn line_of(witness: &WitnessBundle) -> Option<Line> {
    let mut lines = entries(witness).iter().filter_map(|entry| read_entry(entry)).flatten().collect::<Vec<_>>();
    lines.pop().filter(|_| lines.is_empty())
}

/// True if an append has outputs behind the commitment and the next log coin.
pub fn holds_payment(tx: &Transaction) -> bool {
    tx.output.len() > 2
}

/// The entries of the first operation of a transaction.
fn entries(witness: &WitnessBundle) -> Vec<Vec<u8>> {
    let first = witness.bundle.known_transitions.first();
    let values = first.and_then(|known| known.transition.globals.get(&ENTRY));
    let entries = values.into_iter().flat_map(|values| values.iter());
    entries.filter_map(|value| Some(value.as_unconfined().get(LENGTH_OF_ENTRY..)?.to_vec())).collect()
}

/// The place of a transaction in the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Place {
    pub block: BlockHash,
    pub proof: SpvProof,
}

impl Place {
    pub fn height(&self) -> u32 {
        self.proof.block_height.get()
    }
}

/// The height of the block of a transaction.
pub fn height(tx: &Tx) -> u32 {
    tx.proof.as_ref().map_or(0, |proof| proof.block_height.get())
}

/// A log whose two coins the registrar made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnLog {
    pub genesis: Genesis,
    pub keys: LogKeys,
    /// The first log coin and the link coin with their outputs.
    pub coins: [(OutPoint, TxOut); 2],
    /// The transaction that made the coins.
    pub payment: Transaction,
    /// The lowest height of the coins.
    pub height: u32,
}

impl OwnLog {
    pub fn new(genesis: Genesis, keys: LogKeys, coins: &Coins, payment: Transaction) -> Self {
        let height = coins.log.height.min(coins.link.height);
        let pair = [&coins.log, &coins.link].map(|coin| (coin.outpoint, coin.output.clone()));
        OwnLog { genesis, keys, coins: pair, payment, height: u32::try_from(height).unwrap_or(u32::MAX) }
    }

    pub fn id(&self) -> ContractId {
        self.genesis.contract_id()
    }

    /// The log was made to follow the log `before`, or as a first one.
    pub fn follows(&self, before: Option<ContractId>) -> bool {
        name_of(&self.genesis).is_some_and(|name| name == log_name(before))
    }
}

/// One record of the journal.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Entry {
    /// A new log. `file` is its file in Base64 without an operation.
    Log { file: String, keys: Box<KeysForm>, coins: [(OutPoint, TxOut); 2], payment: String, height: u32 },
    /// An operation without signatures, or a link or a move with them.
    Operation(BuiltForm),
    /// The transaction of an operation with its signatures.
    Signed { tx: String },
    /// The block of an operation. A later one of the same transaction counts more.
    Place { tx: Txid, place: Place },
    /// A transaction that the program did not make and that spends a coin of a log.
    Other { tx: OtherForm, block: BlockHash },
    /// A reorganization took the blocks from this height on away.
    Gone { from: u32 },
    /// The buyer has this version of the append.
    Answered {
        #[serde(with = "hex")]
        offer: Id,
        tx: Txid,
    },
    /// The signer at this address is asked for an append of this origin.
    Asked { origin: Origin, signer: String },
    /// The line of this origin is not written again.
    Closed(Origin),
    /// The same, and no signer has signed for it: the only one that was asked has no permission.
    Unsigned(Origin),
    /// This append with its payment gives way to another one. Its line needs a new payment.
    Void { tx: Txid },
}

/// What the records say.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    records: Records,
    count: usize,
    /// In the order in which the registrar made them. The first one is the root.
    pub logs: Vec<OwnLog>,
    pub operations: Vec<Built>,
    by_id: HashMap<Txid, usize>,
    /// The numbers of the operations of each origin.
    by_origin: HashMap<Origin, Vec<usize>>,
    pub places: HashMap<Txid, Place>,
    /// The transactions of others that spent a coin of a log, with their blocks.
    pub others: Vec<(Tx, BlockHash)>,
    /// The version of the append that the buyer of each offer has.
    pub answered: HashMap<Id, Txid>,
    /// The signers that can have signed for a line of a person.
    pub asked: HashMap<Origin, BTreeSet<String>>,
    pub closed: HashSet<Origin>,
    /// The appends with a payment that gave way.
    pub void: HashSet<Txid>,
}

impl Journal {
    /// Opens the journal of a folder. `copy` is a folder that gets each record too.
    pub fn open(folder: &Path, copy: Option<&Path>) -> Result<Self, JournalError> {
        let path = folder.join(JOURNAL);
        let (mut records, found) = Records::open(&path)?;
        if let Some(copy) = copy {
            records.keep_copy(&copy.join(JOURNAL), &found)?;
        }
        let mut journal = Journal {
            path,
            records,
            count: 0,
            logs: vec![],
            operations: vec![],
            by_id: HashMap::new(),
            by_origin: HashMap::new(),
            places: HashMap::new(),
            others: vec![],
            answered: HashMap::new(),
            asked: HashMap::new(),
            closed: HashSet::new(),
            void: HashSet::new(),
        };
        journal.take_all(&found)?;
        Ok(journal)
    }

    /// Takes the records of other programs since the last call.
    pub fn refresh(&mut self) -> Result<(), JournalError> {
        let news = self.records.news()?;
        self.take_all(&news)
    }

    fn take_all(&mut self, records: &[Vec<u8>]) -> Result<(), JournalError> {
        for record in records {
            self.count += 1;
            let entry = serde_json::from_slice(record).ok();
            let taken = entry.and_then(|entry| self.take(entry));
            taken.ok_or_else(|| JournalError::Form(self.count, self.path.clone()))?;
        }
        Ok(())
    }

    fn take(&mut self, entry: Entry) -> Option<()> {
        match entry {
            Entry::Log { file, keys, coins, payment, height } => {
                let file = file::load(&BASE64_STANDARD.decode(file).ok()?, MAX_FILE).ok()?;
                let (keys, payment) = (keys.read().ok()?, encode::deserialize_hex(&payment).ok()?);
                self.logs.push(OwnLog { genesis: file.genesis, keys, coins, payment, height });
            }
            Entry::Operation(form) => {
                let built = form.read()?;
                self.by_id.insert(built.id(), self.operations.len());
                if let Some(origin) = built.origin {
                    self.by_origin.entry(origin).or_default().push(self.operations.len());
                }
                self.operations.push(built);
            }
            Entry::Signed { tx } => {
                let tx: Transaction = encode::deserialize_hex(&tx).ok()?;
                let at = self.by_id.get(&tx.compute_txid())?;
                self.operations.get_mut(*at)?.witness.tx = tx;
            }
            Entry::Place { tx, place } => {
                // a stop can hide which one of several versions the buyer has, so the buyer gets this one again
                if let Some(origin @ Origin::Offer(offer)) = self.operation(&tx).and_then(|built| built.origin)
                    && self.by_origin.get(&origin).is_some_and(|versions| versions.len() > 1)
                {
                    self.answered.remove(&offer);
                }
                self.places.insert(tx, place);
            }
            Entry::Other { tx, block } => {
                let tx = tx.read()?;
                self.others.retain(|(other, _)| other.id() != tx.id());
                self.others.push((tx, block));
            }
            Entry::Gone { from } => {
                self.places.retain(|_, place| place.height() < from);
                self.others.retain(|(tx, _)| height(tx) < from);
            }
            Entry::Answered { offer, tx } => {
                self.answered.insert(offer, tx);
            }
            Entry::Asked { origin, signer } => {
                self.asked.entry(origin).or_default().insert(signer);
            }
            Entry::Closed(origin) => {
                self.closed.insert(origin);
            }
            Entry::Unsigned(origin) => {
                self.asked.remove(&origin);
                self.closed.insert(origin);
            }
            Entry::Void { tx } => {
                self.void.insert(tx);
            }
        }
        Some(())
    }

    /// Writes a record. It is on the disk before the call ends.
    pub fn add(&mut self, entry: Entry) -> Result<(), JournalError> {
        let form = || JournalError::Form(self.count + 1, self.path.clone());
        let record = serde_json::to_vec(&entry).map_err(|_| form())?;
        self.records.add(&record)?;
        self.count += 1;
        let (count, path) = (self.count, self.path.clone());
        self.take(entry).ok_or(JournalError::Form(count, path))
    }

    pub fn add_log(&mut self, log: &OwnLog) -> Result<(), JournalError> {
        self.add(Entry::Log {
            file: BASE64_STANDARD.encode(file::save(&file::assemble(&log.genesis, vec![])?)?),
            keys: Box::new(log.keys.into()),
            coins: log.coins.clone(),
            payment: encode::serialize_hex(&log.payment),
            height: log.height,
        })
    }

    pub fn add_built(&mut self, built: &Built) -> Result<(), JournalError> {
        self.add(Entry::Operation(built.form()?))
    }

    pub fn add_signed(&mut self, tx: &Transaction) -> Result<(), JournalError> {
        self.add(Entry::Signed { tx: encode::serialize_hex(tx) })
    }

    pub fn add_other(&mut self, tx: &Tx, block: BlockHash) -> Result<(), JournalError> {
        self.add(Entry::Other { tx: tx.into(), block })
    }

    /// Notes that this signer is asked for a line of a person. True: no other one was ever asked for it.
    pub fn ask(&mut self, origin: Origin, signer: &Address) -> Result<bool, JournalError> {
        let signer = signer.to_string();
        if !self.asked.get(&origin).is_some_and(|asked| asked.contains(&signer)) {
            self.add(Entry::Asked { origin, signer })?;
        }
        Ok(self.asked.get(&origin).is_some_and(|asked| asked.len() == 1))
    }

    pub fn operation(&self, tx: &Txid) -> Option<&Built> {
        self.by_id.get(tx).and_then(|at| self.operations.get(*at))
    }

    /// The place of an operation in the order of the journal.
    pub fn order(&self, tx: &Txid) -> Option<usize> {
        self.by_id.get(tx).copied()
    }

    pub fn log(&self, id: ContractId) -> Option<&OwnLog> {
        self.logs.iter().find(|log| log.id() == id)
    }

    /// The operations of a log with one of these kinds, the newest first.
    pub fn newest<'a>(&'a self, log: ContractId, kinds: &'a [TransitionType]) -> impl Iterator<Item = &'a Built> {
        let wanted = move |built: &&Built| built.log() == log && built.kind().is_some_and(|kind| kinds.contains(&kind));
        self.operations.iter().rev().filter(wanted)
    }

    /// The operation that spends the coin and has a place in the chain.
    pub fn placed_spender(&self, coin: OutPoint) -> Option<(&Built, &Place)> {
        let spends = |built: &&Built| built.tx().input.iter().any(|input| input.previous_output == coin);
        self.operations.iter().filter(spends).find_map(|built| Some((built, self.places.get(&built.id())?)))
    }

    /// The versions of the append on this coin. One without its signatures ends with its line, but a signer that was
    /// asked for a line of a person can have signed, and then it signs nothing else on this coin.
    pub fn versions(&self, coin: OutPoint) -> impl Iterator<Item = &Built> {
        let is_done = |own: Origin| self.closed.contains(&own) && !self.asked.contains_key(&own);
        let is_open = move |built: &Built| match built.holds_payment() {
            true => !self.void.contains(&built.id()) && !built.origin.is_some_and(is_done),
            false => built.is_signed() || !built.origin.is_some_and(is_done),
        };
        let on_coin = move |built: &&Built| built.kind() == Some(APPEND) && built.first_input() == coin;
        self.operations.iter().filter(on_coin).filter(move |built| is_open(built))
    }

    /// The operation and those in front of it, back to a coin of the genesis, the first one first.
    pub fn line(&self, last: Option<Txid>) -> Vec<Txid> {
        let mut found: Vec<Txid> = vec![];
        let mut next = last.and_then(|last| self.operation(&last));
        // no transaction spends an output of itself or of a later one, so the line ends
        while let Some(built) = next {
            found.push(built.id());
            next = self.operation(&built.first_input().txid).filter(|before| before.log() == built.log());
        }
        found.reverse();
        found
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use rgb_names::audit_log::Log;
    use rgb_names::audit_log::writer::{append, genesis};
    use rgb_names_testkit::{NETWORK, TestKeys, TestPayer, entry, hash, regtest_rules, sale};

    use super::*;

    /// A new start and each step read the whole line, so its time must not grow with the square of its length.
    #[test]
    fn a_long_line() {
        const LENGTH: usize = 60_000;
        let folder = tempfile::tempdir().unwrap();
        let mut journal = Journal::open(folder.path(), None).unwrap();
        let address = TestKeys::new([1, 2, 3], [4, 5, 6]).public().log_address();
        let coins = [0, 1].map(|vout| OutPoint::new(Txid::from_raw_hash(*OutPoint::null().txid.as_raw_hash()), vout));
        let genesis = genesis(NETWORK, &regtest_rules(2), None, &address, coins[0], coins[1], 0).unwrap();
        let log = Log::new(NETWORK, &regtest_rules(2).rule_set, &genesis).unwrap();
        let witness = append(&log, &[entry(&[sale("a", 1, 9)])], &[], Amount::from_sat(1_000), 5).unwrap();
        let mut built = Built { genesis, witness, spent: vec![], origin: None, height: 5, behind: None };
        let mut last = None;
        for n in 0..LENGTH {
            last = Some(built.id());
            journal.by_id.insert(built.id(), n);
            journal.operations.push(built.clone());
            built.witness.tx.input[0].previous_output = built.coin();
        }
        let start = Instant::now();
        let line = journal.line(last);
        assert!(start.elapsed() < Duration::from_secs(4), "{:?}", start.elapsed());
        assert!(line.iter().eq(journal.operations.iter().map(Built::id).collect::<Vec<_>>().iter()));
    }

    /// Such an append gives way for good, also with all signatures. One without a payment never does.
    #[test]
    fn an_append_with_its_payment_gives_way() {
        let folder = tempfile::tempdir().unwrap();
        let mut journal = Journal::open(folder.path(), None).unwrap();
        let output = |value, script_pubkey| TxOut { value: Amount::from_sat(value), script_pubkey };
        let (last, payer) = (output(1_000, TestKeys::default().public().log_address()), TestPayer::new(7));
        let [coin, link, money] = [0, 1, 2].map(|vout| OutPoint { vout, ..OutPoint::null() });
        let genesis = genesis(NETWORK, &regtest_rules(2), None, &last.script_pubkey, coin, link, 0).unwrap();
        let log = Log::new(NETWORK, &regtest_rules(2).rule_set, &genesis).unwrap();
        let (money, change) = ((money, output(900, payer.script())), [300, 500].map(|n| output(n, payer.script())));
        let paid = |end| {
            let line = entry(&[Line::Renewal { label: b"a".into(), token: hash(1), end }]);
            let witness = payer.append(&log, &line, &last, std::slice::from_ref(&money), &change, 5);
            let (origin, spent) = (Some(Origin::Offer(hash(end.into()))), vec![last.clone(), money.1.clone()]);
            Built { genesis: genesis.clone(), witness, spent, origin, height: 5, behind: None }
        };
        let [first, second] = [8, 9].map(paid);
        let witness = append(&log, &[entry(&[sale("a", 1, 9)])], &[], Amount::from_sat(600), 5).unwrap();
        let own = Built { witness, spent: vec![last.clone()], origin: Some(Origin::Offer(hash(1))), ..first.clone() };
        assert_eq!((first.holds_payment(), first.way(), first.fee()), (true, Way::Paid, 100));
        assert_eq!((own.holds_payment(), own.way(), own.fee()), (false, Way::Daily, 400));

        let versions = |journal: &Journal| journal.versions(coin).map(Built::id).collect::<Vec<_>>();
        let ids = [&first, &second, &own].map(Built::id);
        for built in [&first, &second, &own] {
            assert!(!built.is_signed());
            journal.add_built(built).unwrap();
            let mut signed = built.tx().clone();
            signed.input[0].witness.push([1]);
            journal.add_signed(&signed).unwrap();
            assert!(journal.operation(&built.id()).unwrap().is_signed());
        }
        assert_eq!(versions(&journal), ids);
        journal.add(Entry::Void { tx: ids[0] }).unwrap();
        assert_eq!(versions(&journal), ids[1..]);
        for built in [&second, &own] {
            journal.add(Entry::Closed(built.origin.unwrap())).unwrap();
        }
        for journal in [Journal::open(folder.path(), None).unwrap(), journal] {
            assert_eq!((versions(&journal), &journal.void), (vec![ids[2]], &HashSet::from([ids[0]])));
        }
    }
}
