//! The logs of a root as a program keeps them: the RGB files, and the same operations as the reader takes them.
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use amplify::confinement::Confined;
use bitcoin::consensus::encode;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{TxMerkleNode, Txid};
use rgb_names::audit_log::file::{self, FileError, MAX_FILE};
use rgb_names::audit_log::{Id, Log, LogError, Refused, Tx};
use rgbstd::containers::{SpvProof, Transfer, WitnessBundle};
use rgbstd::{ChainNet, ContractId, Genesis, Operation};
use serde::{Deserialize, Serialize};

use crate::logs::Copy;

/// The file of a folder with the transactions that no log shows.
const OTHERS: &str = "others.json";
/// The most bytes of this file.
const MAX_OTHERS: u64 = 64 << 20;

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
        let merkle = self.merkle.iter().map(node).collect::<Option<Vec<_>>>()?;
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
    copy: Copy,
}

impl LogFiles {
    /// The logs of the root with this contract ID. There is no log yet, also not the first one.
    pub fn new(network: ChainNet, rule_set: Id, root: ContractId) -> Self {
        LogFiles { network, rule_set, root, files: BTreeMap::new(), copy: Copy::default() }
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

    /// The logs from the root on, each one behind the link that names it. A log that no link names is left out.
    pub fn chain(&self) -> Vec<ContractId> {
        let mut found = vec![];
        let mut next = Some(self.root);
        while let Some(log) = next.filter(|id| !found.contains(id)).and_then(|id| self.log(id)) {
            found.push(log.id());
            next = log.link().map(|link| link.next_log);
        }
        found
    }

    /// Takes a log without its operations. One that it has stays as it is.
    pub fn add_log(&mut self, genesis: &Genesis) -> Result<ContractId, LogFilesError> {
        let id = genesis.contract_id();
        if !self.files.contains_key(&id) {
            let log = Log::new(self.network, &self.rule_set, genesis)?;
            self.files.insert(id, file::assemble(genesis, vec![])?);
            self.copy.logs.insert(id, log);
        }
        Ok(id)
    }

    /// Takes the operations of the next transaction of a log. A refused one changes nothing.
    pub fn add(&mut self, log: ContractId, witness: &WitnessBundle) -> Result<(), LogFilesError> {
        let (Some(log), Some(file)) = (self.copy.logs.get_mut(&log), self.files.get_mut(&log)) else {
            return Err(LogError::Schema.into());
        };
        log.add(witness)?;
        if file.bundles.push(witness.clone()).is_err() {
            log.cut(log.txs().len() - 1);
            return Err(FileError::Form("a log has no room for one more transaction".into()).into());
        }
        Ok(())
    }

    /// Takes every transaction of a file or of a part that RGB accepts as the next one. Gives their number.
    pub fn add_part(&mut self, part: &Transfer) -> Result<usize, LogFilesError> {
        let log = self.add_log(&part.genesis)?;
        Ok(part.bundles.iter().filter(|witness| self.add(log, witness).is_ok()).count())
    }

    /// Takes away the transactions of a log from this place on.
    pub fn cut(&mut self, log: ContractId, at: usize) {
        if let (Some(log), Some(file)) = (self.copy.logs.get_mut(&log), self.files.get_mut(&log)) {
            log.cut(at);
            while file.bundles.len() > at && file.bundles.pop().is_some() {}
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

    /// Takes a transaction that spent a log coin and that no log shows. A newer block proof replaces the old one.
    pub fn add_other(&mut self, tx: Tx) {
        self.remove_other(tx.id());
        self.copy.others.push(tx);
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
    pub fn load(network: ChainNet, rule_set: Id, root: ContractId, folder: &Path) -> Result<Self, LogFilesError> {
        let mut found = LogFiles::new(network, rule_set, root);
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
            let others = others.iter().map(OtherForm::read).collect::<Option<_>>();
            found.copy.others = others.ok_or(LogFilesError::Others)?;
        }
        Ok(found)
    }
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
