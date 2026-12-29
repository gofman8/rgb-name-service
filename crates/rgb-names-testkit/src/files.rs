//! What a reader can get: files of logs and other transactions, as anybody can change them.
use bitcoin::Txid;
use rgb_names::audit_log::{Id, Tx, file};
use rgb_names_chain::chain::Chain;
use rgb_names_verify::logs::{Copy, Known, Names, ReadError, read};
use rgbstd::containers::{SpvProof, Transfer, WitnessBundle};
use rgbstd::{ChainNet, ContractId};

#[derive(Clone, Debug)]
pub struct Files {
    pub network: ChainNet,
    pub rule_set: Id,
    pub root: ContractId,
    /// Of two files of one log the first one counts.
    pub logs: Vec<Transfer>,
    /// Transactions that no log shows.
    pub others: Vec<Tx>,
    /// The confirmation depth of the reader. The number 0 takes the smallest one of the root.
    pub depth: u8,
}

impl Files {
    /// The copy that the reader takes from the files. A log whose genesis is refused is left out.
    pub fn copy(&self) -> Copy {
        let mut copy = Copy { others: self.others.clone(), depth: self.depth, ..Default::default() };
        for file in &self.logs {
            let _ = copy.add(self.network, &self.rule_set, file);
        }
        copy
    }

    /// Reads the names of the root. `only`: the answer is wanted for this name alone.
    pub fn read(&self, only: Option<&str>, chain: &impl Chain) -> Result<Names, ReadError> {
        self.read_copy(&self.copy(), only, &Known::default(), chain)
    }

    /// The same with the copy that the reader took before, and the tokens that it knows.
    pub fn read_copy(
        &self,
        copy: &Copy,
        only: Option<&str>,
        known: &Known,
        chain: &impl Chain,
    ) -> Result<Names, ReadError> {
        read(self.network, self.root, &self.rule_set, copy, only.map(str::as_bytes), known, chain)
    }

    /// The answers for these names, each in one word.
    pub fn answers<const N: usize>(&self, names: [&str; N], chain: &impl Chain) -> [String; N] {
        let read = self.read(None, chain).expect("the first log is a root");
        names.map(|name| crate::word(read.says(name.as_bytes())))
    }

    /// Changes the transactions in the file of the log at this place.
    pub fn change(mut self, log: usize, change: impl FnOnce(&mut Vec<WitnessBundle>)) -> Self {
        let mut bundles = self.logs[log].bundles.to_vec();
        change(&mut bundles);
        self.logs[log] = file::assemble(&self.logs[log].genesis, bundles).expect("the file has room");
        self
    }

    /// Gives a transaction this block proof in all files.
    pub fn with_proof(mut self, tx: Txid, proof: Option<SpvProof>) -> Self {
        for log in 0..self.logs.len() {
            self = self.change(log, |bundles| {
                let same = bundles.iter_mut().filter(|witness| witness.tx.compute_txid() == tx);
                same.for_each(|witness| witness.spv_proof = proof.clone());
            });
        }
        self.others.iter_mut().filter(|other| other.id() == tx).for_each(|other| other.proof = proof.clone());
        self
    }

    /// Takes away the block proof of a transaction in all files.
    pub fn without_proof(self, tx: Txid) -> Self {
        self.with_proof(tx, None)
    }
}
