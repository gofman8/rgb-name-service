//! The logs of a root as a program keeps them: the RGB files, and the same operations as the reader takes them.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use amplify::confinement::Confined;
use bitcoin::consensus::encode;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{OutPoint, TxMerkleNode, Txid, Weight};
use rgb_names::audit_log::file::{self, FileError, MAX_FILE};
use rgb_names::audit_log::{Id, Log, LogError, Refused, Tx, has_append, is_whole};
use rgb_names_chain::SourceError;
use rgb_names_chain::chain::Chain;
use rgb_names_chain::proof::MAX_LEVELS;
use rgbstd::containers::{SpvProof, Transfer, WitnessBundle};
use rgbstd::{ChainNet, ContractId, Genesis, Operation};
use serde::{Deserialize, Serialize};

use crate::logs::Copy;

/// The file of a folder with the transactions that no log shows.
const OTHERS: &str = "others.json";
/// The most bytes of this file.
const MAX_OTHERS: u64 = 64 << 20;
/// The most transactions that no log shows, and the most bytes of all of them. A log has few of them.
pub const MOST_OTHERS: usize = 1_000;
const BYTES_OF_OTHERS: usize = 16 << 20;

#[derive(Debug, thiserror::Error)]
pub enum LogFilesError {
    #[error("the folder of the logs: {0}")]
    Folder(#[from] io::Error),
    #[error(transparent)]
    File(#[from] FileError),
    #[error(transparent)]
    Log(#[from] LogError),
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error("the file {OTHERS} has a wrong form")]
    Others,
    #[error("the file hides an operation of the transaction or an output that has a right")]
    Hidden,
    #[error("no block has room for the transaction")]
    TooLarge,
    #[error("the log or the list of the other transactions has no room for one more transaction")]
    Full,
}

/// A transaction that no log shows, as it stands in JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtherForm {
    /// The transaction in hexadecimal digits.
    pub tx: String,
    pub proof: Option<ProofForm>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofForm {
    pub height: u32,
    pub pos: u32,
    /// The hashes in the order of the hash function, from the leaf to the root.
    pub merkle: Vec<String>,
}

impl From<&Tx> for OtherForm {
    fn from(tx: &Tx) -> Self {
        let proof = tx.proof.as_ref().map(|proof| ProofForm {
            height: proof.block_height.get(),
            pos: proof.pos,
            merkle: proof.merkle.iter().map(|node| node.to_byte_array().to_lower_hex_string()).collect(),
        });
        OtherForm { tx: encode::serialize_hex(tx.tx()), proof }
    }
}

impl OtherForm {
    /// None: the text is no transaction, or its proof has a wrong form.
    pub fn read(&self) -> Option<Tx> {
        let proof = self.proof.as_ref().map(ProofForm::read);
        Some(Tx::new(
            encode::deserialize_hex(&self.tx).ok()?,
            if let Some(proof) = proof { Some(proof?) } else { None },
        ))
    }
}

impl ProofForm {
    fn read(&self) -> Option<SpvProof> {
        let node = |text: &String| <[u8; 32]>::from_hex(text).ok().map(TxMerkleNode::from_byte_array);
        let merkle = self.merkle.iter().map(node).collect::<Option<Vec<_>>>();
        let merkle = merkle.filter(|merkle| merkle.len() <= MAX_LEVELS)?;
        let merkle = Confined::try_from(merkle).ok()?;
        Some(SpvProof { block_height: self.height.try_into().ok()?, pos: self.pos, merkle })
    }
}

/// The logs of one root. They hold only operations that RGB accepts.
#[derive(Clone, Debug)]
pub struct LogFiles {
    network: ChainNet,
    rule_set: Id,
    root: ContractId,
    files: BTreeMap<ContractId, Transfer>,
    /// The bytes of each file behind each of its transactions.
    sizes: BTreeMap<ContractId, Vec<usize>>,
    copy: Copy,
}

/// What one copy of the logs has in the chain and another one lacks.
#[derive(Clone, Debug, Default)]
pub struct Lacking {
    /// The operations of each log in their order, and the logs in the order of the links. A log that the other copy does
    /// not have at all comes also without an operation. The last operation of a part has a block proof. One whose block
    /// the other copy cannot prove is here too.
    pub parts: Vec<Transfer>,
    /// The transactions that spent a log coin and that no log of the other copy shows. They have a block proof.
    pub others: Vec<Tx>,
}

impl Lacking {
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty() && self.others.is_empty()
    }
}

/// The first of these transactions, as many as a copy takes beside its logs.
pub fn most_others<'a>(txs: impl Iterator<Item = &'a Tx>) -> impl Iterator<Item = &'a Tx> {
    let mut bytes = 0;
    txs.take(MOST_OTHERS).take_while(move |tx| {
        bytes += tx.tx().total_size();
        bytes <= BYTES_OF_OTHERS
    })
}

impl LogFiles {
    /// The logs of the root with this contract ID. There is no log yet, also not the first one. `depth` is the
    /// confirmation depth that the reader wants. The root can ask for a larger one.
    pub fn new(network: ChainNet, rule_set: Id, root: ContractId, depth: u8) -> Self {
        let (files, sizes) = Default::default();
        LogFiles { network, rule_set, root, files, sizes, copy: Copy { depth, ..Default::default() } }
    }

    pub fn network(&self) -> ChainNet {
        self.network
    }

    pub fn rule_set(&self) -> &Id {
        &self.rule_set
    }

    pub fn root(&self) -> ContractId {
        self.root
    }

    /// What the reader takes.
    pub fn copy(&self) -> &Copy {
        &self.copy
    }

    pub fn file(&self, log: ContractId) -> Option<&Transfer> {
        self.files.get(&log)
    }

    pub fn log(&self, log: ContractId) -> Option<&Log> {
        self.copy.logs.get(&log)
    }

    /// The bytes for more operations of a log.
    pub fn room(&self, log: ContractId) -> usize {
        MAX_FILE.saturating_sub(self.sizes.get(&log).and_then(|sizes| sizes.last()).copied().unwrap_or_default())
    }

    /// The logs from the root on that a reader follows: each one behind the link that names it, made to follow the log
    /// before it, and with the rules of the root.
    pub fn chain(&self) -> Vec<ContractId> {
        let root = self.log(self.root);
        let next = |log: &&Log| {
            self.log(log.link()?.next_log).filter(|next| root.is_some_and(|root| log.leads_to(next, root)))
        };
        std::iter::successors(root, next).map(Log::id).collect()
    }

    /// The transactions of a log that stand in a block up to this height: those with a block proof, and those whose
    /// outputs they spend.
    pub fn in_chain(&self, log: ContractId, height: u32) -> HashSet<Txid> {
        let others = self.copy.others.iter().filter(|other| has_block(other, height));
        let mut spent: HashSet<Txid> = others.flat_map(Tx::inputs).map(|coin| coin.txid).collect();
        let mut found = HashSet::new();
        for tx in self.log(log).map_or(&[][..], Log::txs).iter().rev() {
            if has_block(tx, height) || spent.contains(&tx.id()) {
                found.insert(tx.id());
                spent.extend(tx.inputs().map(|coin| coin.txid));
            }
        }
        found
    }

    /// The coins whose spending decides about the end of a log: of the last append with a block proof, of each append
    /// behind it, and of each transaction that looks like an append and that no log shows.
    pub fn log_coins(&self, log: &Log) -> Vec<OutPoint> {
        let mut txs = log.txs().iter().rev();
        let has_proof = |tx| txs.find(|other: &&Tx| other.id() == tx).is_some_and(|tx| tx.proof.is_some());
        let appends = log.appends();
        let first = appends.iter().map(|append| append.tx).rev().position(has_proof);
        let first = first.map_or(0, |behind| appends.len() - behind);
        let alike = self.copy.others.iter().filter(|other| other.pays(log.address()));
        let coins = (first..=appends.len()).filter_map(|count| log.last(count).1);
        coins.chain(alike.map(|tx| OutPoint::new(tx.id(), 1))).collect()
    }

    /// What this copy has with the confirmation depth at this tip and the other one lacks.
    pub fn beyond(&self, other: &LogFiles, tip: u32) -> Lacking {
        let (mut found, mut coins) = (Lacking::default(), HashSet::new());
        let Some(root) = self.log(self.root) else { return found };
        let Some(height) = (tip + 1).checked_sub(self.copy.depth(root.rules()).into()) else { return found };
        for id in self.chain() {
            let (Some(log), Some(file)) = (self.log(id), self.file(id)) else { break };
            coins.extend(self.log_coins(log));
            let mut known = other.in_chain(id, u32::MAX);
            let deep = self.in_chain(id, height);
            let new = log.txs().iter().zip(&file.bundles);
            let new = new.filter(|(tx, _)| deep.contains(&tx.id()) && !known.contains(&tx.id()));
            let mut new: Vec<_> = new.map(|(_, witness)| witness.clone()).collect();
            while new.pop_if(|witness| witness.spv_proof.is_none()).is_some() {}
            known.extend(new.iter().map(|witness| witness.tx.compute_txid()));
            if (!new.is_empty() || other.log(id).is_none())
                && let Ok(part) = file::assemble(&file.genesis, new)
            {
                found.parts.push(part);
            }
            // nobody takes a next log before its link
            let link = log.link().and_then(|link| log.txs().get(link.at));
            if !link.is_some_and(|link| known.contains(&link.id())) {
                break;
            }
        }
        let shows = |tx: &Tx| {
            let logs = other.copy.logs.values().flat_map(Log::txs);
            logs.chain(&other.copy.others).any(|other| other.id() == tx.id())
        };
        let others = self.copy.others.iter().filter(|other| has_block(other, height));
        // another nameserver can have given any transaction
        let others = others.filter(|other| other.inputs().any(|coin| coins.contains(&coin)));
        found.others.extend(others.filter(|other| !shows(other)).cloned());
        found
    }

    /// The first transactions of each log that have the confirmation depth and that no reorganization has moved, and no
    /// log that a reader does not follow. A program does not ask for them again.
    pub fn settled(&self, chain: &impl Chain) -> Result<Self, SourceError> {
        let mut found = LogFiles::new(self.network, self.rule_set, self.root, self.copy.depth);
        if let Some(root) = self.log(self.root) {
            let lengths = self.copy.settled(root, chain)?;
            found = self.clone();
            found.copy.others.clear();
            lengths.into_iter().for_each(|(log, length)| found.cut(log, length));
            found.keep(&found.chain());
        }
        Ok(found)
    }

    /// Takes every other log away.
    pub fn keep(&mut self, logs: &[ContractId]) {
        self.copy.logs.retain(|log, _| logs.contains(log));
        self.files.retain(|log, _| logs.contains(log));
        self.sizes.retain(|log, _| logs.contains(log));
    }

    /// Takes a log without its operations. One that it has stays as it is.
    pub fn add_log(&mut self, genesis: &Genesis) -> Result<ContractId, LogFilesError> {
        let id = genesis.contract_id();
        if !self.files.contains_key(&id) {
            let log = Log::new(self.network, &self.rule_set, genesis)?;
            if !log.shows_first_coins() {
                return Err(LogFilesError::Hidden);
            }
            let file = file::assemble(genesis, vec![])?;
            self.sizes.insert(id, vec![file::save(&file)?.len()]);
            self.files.insert(id, file);
            self.copy.logs.insert(id, log);
        }
        Ok(id)
    }

    /// Takes the operations of the next transaction of a log. A refused one changes nothing. The operations have to be
    /// whole, because another copy can show what this one hides.
    pub fn add(&mut self, log: ContractId, witness: &WitnessBundle) -> Result<(), LogFilesError> {
        let (Some(file), Some(sizes)) = (self.files.get_mut(&log), self.sizes.get_mut(&log)) else {
            return Err(LogError::Schema.into());
        };
        let Some(log) = self.copy.logs.get_mut(&log) else { return Err(LogError::Schema.into()) };
        if witness.tx.weight() > Weight::MAX_BLOCK {
            return Err(LogFilesError::TooLarge);
        }
        if !is_whole(witness) {
            return Err(LogFilesError::Hidden);
        }
        let size = sizes.last().copied().unwrap_or_default().saturating_add(file::size(witness));
        if size > MAX_FILE {
            return Err(LogFilesError::Full);
        }
        log.add(witness)?;
        if file.bundles.push(witness.clone()).is_err() {
            log.cut(log.txs().len() - 1);
            return Err(LogFilesError::Full);
        }
        sizes.push(size);
        Ok(())
    }

    /// Takes the transactions of a file or of a part, each one as the next one. Behind a refused append it takes only
    /// moves and links. Gives the number of those that it took.
    pub fn add_part(&mut self, part: &Transfer) -> Result<usize, LogFilesError> {
        let (log, mut taken, mut has_ended) = (self.add_log(&part.genesis)?, 0, false);
        for witness in &part.bundles {
            if has_ended && has_append(witness) {
                continue;
            }
            match self.add(log, witness) {
                Ok(()) => taken += 1,
                Err(_) => has_ended |= has_append(witness),
            }
        }
        Ok(taken)
    }

    /// Takes the transactions of a part that the log does not have, as [`LogFiles::add_part`] does. Gives their number, or
    /// None if it did not take each of them.
    pub fn add_new(&mut self, part: &Transfer) -> Result<Option<usize>, LogFilesError> {
        let txs = self.log(part.genesis.contract_id()).map_or(&[][..], Log::txs);
        let known: HashSet<Txid> = txs.iter().map(Tx::id).collect();
        let new = part.bundles.iter().filter(|witness| !known.contains(&witness.tx.compute_txid()));
        let new = file::assemble(&part.genesis, new.cloned().collect())?;
        Ok(Some(self.add_part(&new)?).filter(|taken| *taken == new.bundles.len()))
    }

    /// Takes away the last append of a log and everything behind the append in front of it.
    pub fn cut_last(&mut self, log: ContractId) {
        let place = |log: &Log| {
            let before = log.appends().iter().rev().nth(1)?.tx;
            log.txs().iter().rposition(|tx| tx.id() == before)
        };
        let at = self.log(log).and_then(place).map_or(0, |at| at + 1);
        self.cut(log, at);
    }

    /// Takes away the transactions of a log from this place on.
    pub fn cut(&mut self, log: ContractId, at: usize) {
        if let (Some(log), Some(file)) = (self.copy.logs.get_mut(&log), self.files.get_mut(&log)) {
            log.cut(at);
            while file.bundles.len() > at && file.bundles.pop().is_some() {}
        }
        if let Some(sizes) = self.sizes.get_mut(&log) {
            sizes.truncate(at.saturating_add(1));
        }
    }

    /// Sets the block proof of the transaction at this place of a log.
    pub fn prove(&mut self, log: ContractId, at: usize, proof: Option<SpvProof>) {
        if let (Some(log), Some(file)) = (self.copy.logs.get_mut(&log), self.files.get_mut(&log)) {
            if let Some(witness) = file.bundles.get_mut(at) {
                witness.spv_proof.clone_from(&proof);
            }
            log.prove(at, proof);
        }
    }

    /// Takes the block proofs of another copy for the operations that have none here.
    pub fn take_proofs(&mut self, other: &LogFiles) {
        for (id, log) in &other.copy.logs {
            let proofs: HashMap<Txid, _> =
                log.txs().iter().filter_map(|tx| Some((tx.id(), tx.proof.as_ref()?))).collect();
            let txs = self.log(*id).map_or(&[][..], Log::txs).iter().enumerate();
            let new =
                txs.filter(|(_, tx)| tx.proof.is_none()).filter_map(|(at, tx)| Some((at, *proofs.get(&tx.id())?)));
            for (at, proof) in new.collect::<Vec<_>>() {
                self.prove(*id, at, Some(proof.clone()));
            }
        }
    }

    /// Takes a transaction that spent a log coin and that no log shows. A newer block proof replaces the old one.
    pub fn add_other(&mut self, tx: Tx) -> Result<(), LogFilesError> {
        let kept = || self.copy.others.iter().filter(|other| other.id() != tx.id());
        let bytes: usize = kept().chain([&tx]).map(|tx| tx.tx().total_size()).sum();
        if kept().count() >= MOST_OTHERS || bytes > BYTES_OF_OTHERS {
            return Err(LogFilesError::Full);
        }
        self.remove_other(tx.id());
        self.copy.others.push(tx);
        Ok(())
    }

    pub fn remove_other(&mut self, tx: Txid) {
        self.copy.others.retain(|other| other.id() != tx);
    }

    /// Writes the files `<contract ID>.rgb` and the other transactions into a folder. Each file is whole, old or new.
    pub fn save(&self, folder: &Path) -> Result<(), LogFilesError> {
        for (id, content) in &self.files {
            let name = format!("{}.rgb", id.to_byte_array().as_hex());
            replace(&folder.join(name), &file::save(content)?)?;
        }
        let others: Vec<_> = self.copy.others.iter().map(OtherForm::from).collect();
        let others = serde_json::to_vec(&others).map_err(|_| LogFilesError::Others)?;
        Ok(replace(&folder.join(OTHERS), &others)?)
    }

    /// Reads a folder and checks every operation again. An empty folder gives no log.
    pub fn load(
        network: ChainNet,
        rule_set: Id,
        root: ContractId,
        depth: u8,
        folder: &Path,
    ) -> Result<Self, LogFilesError> {
        let mut found = LogFiles::new(network, rule_set, root, depth);
        for entry in fs::read_dir(folder)? {
            let path = entry?.path();
            if path.extension().is_some_and(|kind| kind == "rgb") {
                found.add_part(&file::load(&bytes(&path, MAX_FILE as u64)?, MAX_FILE)?)?;
            }
        }
        let others = folder.join(OTHERS);
        if others.exists() {
            let others: Vec<OtherForm> =
                serde_json::from_slice(&bytes(&others, MAX_OTHERS)?).map_err(|_| LogFilesError::Others)?;
            for other in &others {
                found.add_other(other.read().ok_or(LogFilesError::Others)?)?;
            }
        }
        Ok(found)
    }
}

/// The transaction has a block proof for a block up to this height.
fn has_block(tx: &Tx, height: u32) -> bool {
    tx.proof.as_ref().is_some_and(|proof| proof.block_height.get() <= height)
}

/// Reads no more than one byte above the limit.
fn bytes(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = vec![];
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Puts a new file in the place of an old one, on the disk before the call ends.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let folder = path.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(folder)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    File::open(folder)?.sync_all()
}
