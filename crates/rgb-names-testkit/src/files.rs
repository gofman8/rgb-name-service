//! What a reader can get: files of logs and other transactions, as anybody can change them.
use bitcoin::Txid;
use rgb_names::audit_log::{Id, Tx, file};
use rgb_names_chain::chain::Chain;
use rgb_names_verify::logs::{Copy, Known, Names, ReadError, read};
use rgbstd::containers::Transfer;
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
}

impl Files {
    /// The copy that the reader takes from the files. A log whose genesis is refused is left out.
    pub fn copy(&self) -> Copy {
        let mut copy = Copy { others: self.others.clone(), ..Default::default() };
        for file in &self.logs {
            let _ = copy.add(self.network, &self.rule_set, file);
        }
        copy
    }

    /// Reads the names of the root. `only`: the answer is wanted for this name alone.
    pub fn read(&self, only: Option<&str>, chain: &impl Chain) -> Result<Names, ReadError> {
        let only = only.map(str::as_bytes);
        read(self.network, self.root, &self.rule_set, &self.copy(), only, &Known::default(), chain)
    }

    /// Takes away the block proof of a transaction in all files.
    pub fn without_proof(mut self, tx: Txid) -> Self {
        for log in &mut self.logs {
            let mut bundles = log.bundles.to_vec();
            for witness in bundles.iter_mut().filter(|witness| witness.tx.compute_txid() == tx) {
                witness.spv_proof = None;
            }
            *log = file::assemble(&log.genesis, bundles).expect("as many as before");
        }
        self.others.iter_mut().filter(|other| other.id() == tx).for_each(|other| other.proof = None);
        self
    }
}
