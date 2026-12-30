//! The logs of a root as a nameserver keeps them: what stands in them, each other version of an operation, the
//! transactions that no log shows, and the last blocks. It asks no node and no database.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bitcoin::{Block, BlockHash, OutPoint, Transaction, Txid};
use rgb_names::audit_log::{Id, Log, Refused, Tx, file};
use rgb_names::root::network_name;
use rgb_names_chain::block_proof;
use rgb_names_resolver::logs::{MAX_PART, RootForm, TipForm, id_text};
use rgb_names_verify::log_files::{LogFiles, LogFilesError, OtherForm, most_others};
use rgbstd::containers::{SpvProof, Transfer, WitnessBundle};
use rgbstd::{ChainNet, ContractId, Genesis, Operation, Opout};

use crate::log::note;

/// So many hashes of blocks stay. A deeper reorganization is not followed.
pub const BLOCKS: usize = 1_000;
/// The most operations of one log that wait for a block, every version counted.
pub const MAX_WAITING: usize = 100;

/// An operation is known by its log and its transaction: one transaction can hold operations of two logs.
pub type Key = (ContractId, Txid);

/// Why an operation does not go into its log.
#[derive(Debug, thiserror::Error)]
pub enum NotPlaced {
    #[error(transparent)]
    Files(#[from] LogFilesError),
    #[error("the rules do not count the append: its next right does not stand on output 1 at the log address")]
    Append,
    #[error("the rules do not count a link whose output 1 pays the log address of its log")]
    Link,
}

impl NotPlaced {
    /// The right that no operation in front gives, if this is the reason.
    pub fn missing(&self) -> Option<Opout> {
        match self {
            NotPlaced::Files(LogFilesError::Refused(Refused::NoRight(right))) => Some(*right),
            _ => None,
        }
    }
}

/// What the database does not have yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub logs: BTreeSet<ContractId>,
    pub operations: BTreeSet<Key>,
    pub others: bool,
    /// The blocks from this height on.
    pub blocks: Option<u32>,
    /// What the new blocks spend, with their heights.
    pub spent: Vec<(u32, OutPoint)>,
    /// The node had deleted one of these blocks.
    pub misses: bool,
}

#[derive(Clone, Debug)]
pub struct State {
    /// Only operations that RGB and the rules accept. Their block proofs are good.
    files: LogFiles,
    /// The operations whose place another version has.
    versions: BTreeMap<Key, WitnessBundle>,
    blocks: BTreeMap<u32, BlockHash>,
    changes: Changes,
}

fn inputs(witness: &WitnessBundle) -> impl Iterator<Item = Opout> {
    witness.bundle.known_transitions.iter().flat_map(|known| known.transition.inputs.into_iter())
}

fn coins(tx: &Transaction) -> impl Iterator<Item = OutPoint> {
    tx.input.iter().map(|input| input.previous_output)
}

impl State {
    pub fn new(network: ChainNet, rule_set: Id, root: ContractId, depth: u8) -> Self {
        let files = LogFiles::new(network, rule_set, root, depth);
        State { files, versions: BTreeMap::new(), blocks: BTreeMap::new(), changes: Changes::default() }
    }

    pub fn files(&self) -> &LogFiles {
        &self.files
    }

    pub fn versions(&self) -> &BTreeMap<Key, WitnessBundle> {
        &self.versions
    }

    pub fn blocks(&self) -> &BTreeMap<u32, BlockHash> {
        &self.blocks
    }

    /// The last block that the nameserver has read.
    pub fn last(&self) -> Option<(u32, BlockHash)> {
        self.blocks.last_key_value().map(|(height, hash)| (*height, *hash))
    }

    pub fn changes(&self) -> &Changes {
        &self.changes
    }

    /// The database has all changes.
    pub fn saved(&mut self) {
        self.changes = Changes::default();
    }

    fn bundles(&self, log: ContractId) -> &[WitnessBundle] {
        self.files.file(log).map_or(&[], |file| file.bundles.as_slice())
    }

    fn txs(&self, log: ContractId) -> &[Tx] {
        self.files.log(log).map_or(&[], Log::txs)
    }

    /// Every log, also one that no link names any more.
    fn logs(&self) -> Vec<ContractId> {
        self.files.copy().logs.keys().copied().collect()
    }

    /// The place of a transaction in a log.
    pub fn place_of(&self, (log, tx): Key) -> Option<usize> {
        self.txs(log).iter().rposition(|other| other.id() == tx)
    }

    /// The block proof of a transaction that no log shows.
    pub fn other(&self, tx: Txid) -> Option<SpvProof> {
        self.files.copy().others.iter().find(|other| other.id() == tx)?.proof.clone()
    }

    /// An upload can bring the first log and each log that a link of a stored log names.
    pub fn takes_log(&self, log: ContractId) -> bool {
        let names = |other: &Log| other.link().is_some_and(|link| link.next_log == log);
        let logs = &self.files.copy().logs;
        log == self.files.root() || logs.contains_key(&log) || logs.values().any(names)
    }

    pub fn add_log(&mut self, genesis: &Genesis) -> Result<(), LogFilesError> {
        if self.files.log(genesis.contract_id()).is_none() {
            let log = self.files.add_log(genesis)?;
            self.changes.logs.insert(log);
        }
        Ok(())
    }

    /// This form of an operation can tell the nameserver something new. A version that has lost its place can come back.
    pub fn lacks(&self, log: ContractId, witness: &WitnessBundle) -> bool {
        let place = self.place_of((log, witness.tx.compute_txid()));
        place.is_none_or(|at| witness.spv_proof.is_some() && self.txs(log)[at].proof.is_none())
    }

    pub fn knows(&self, key: Key) -> bool {
        self.is_version(key) || self.place_of(key).is_some()
    }

    /// True for an operation that has lost its place in the log to another one with the same coin.
    pub fn is_version(&self, key: Key) -> bool {
        self.versions.contains_key(&key)
    }

    /// The transactions of a log that stand in the chain: those with a block proof, and those whose outputs they spend.
    fn in_chain(&self, log: ContractId) -> HashSet<Txid> {
        let others = self.files.copy().others.iter().filter(|other| other.proof.is_some());
        let mut spent: HashSet<Txid> = others.flat_map(Tx::inputs).map(|coin| coin.txid).collect();
        let mut found = HashSet::new();
        for tx in self.txs(log).iter().rev() {
            if tx.proof.is_some() || spent.contains(&tx.id()) {
                found.insert(tx.id());
                spent.extend(tx.inputs().map(|coin| coin.txid));
            }
        }
        found
    }

    /// The operations of a log that wait for a block, every version counted.
    pub fn waiting(&self, log: ContractId) -> usize {
        let versions = self.versions.keys().filter(|(other, _)| *other == log).count();
        self.txs(log).len() - self.in_chain(log).len() + versions
    }

    /// True if the log takes no other operation that waits: it is full, and each one has its place in it.
    pub fn is_full(&self, log: ContractId) -> bool {
        self.waiting(log) >= MAX_WAITING && self.oldest_version(log).is_none()
    }

    /// Forgets the oldest versions of a log above the limit. One that gets a block all the same comes back with its block
    /// proof.
    pub fn make_room(&mut self, log: ContractId) {
        while self.waiting(log) > MAX_WAITING
            && let Some(oldest) = self.oldest_version(log)
        {
            self.versions.remove(&oldest);
            self.changes.operations.insert(oldest);
        }
    }

    fn oldest_version(&self, log: ContractId) -> Option<Key> {
        let versions = self.versions.iter().filter(|((of, _), _)| *of == log);
        let age = |((_, id), version): &(&Key, &WitnessBundle)| (version.tx.lock_time.to_consensus_u32(), *id);
        versions.min_by_key(age).map(|(key, _)| *key)
    }

    /// Takes the next operation of a log, if RGB and the rules accept it. A refused one changes nothing.
    fn add(&mut self, log: ContractId, witness: &WitnessBundle) -> Result<(), NotPlaced> {
        self.files.add(log, witness)?;
        let at = self.txs(log).len() - 1;
        let pays = |found: &Log| found.txs()[at].pays(found.address());
        let wrong = self.files.log(log).and_then(|found| match found.link() {
            _ if found.has_ended() => Some(NotPlaced::Append),
            Some(link) if link.at == at && pays(found) => Some(NotPlaced::Link),
            _ => None,
        });
        match wrong {
            Some(wrong) => {
                self.files.cut(log, at);
                Err(wrong)
            }
            None => {
                self.changes.operations.insert((log, witness.tx.compute_txid()));
                Ok(())
            }
        }
    }

    /// Puts an operation into its log, with its block proof if it has one. Its other versions leave the log.
    pub fn place(&mut self, log: ContractId, witness: &WitnessBundle) -> Result<(), NotPlaced> {
        let key = (log, witness.tx.compute_txid());
        let spv_proof = witness.spv_proof.clone().filter(|proof| self.has_read(proof));
        let witness = &WitnessBundle { spv_proof, ..witness.clone() };
        if let Some(at) = self.place_of(key) {
            if witness.spv_proof.is_some() {
                self.prove(key, at, witness.spv_proof.clone());
            }
            return Ok(());
        }
        let mut placed = self.replace(log, witness);
        // the operation in front of it can be a version that has lost its place, and the transaction then spends an
        // output of this version
        if let Some(right) = placed.as_ref().err().and_then(NotPlaced::missing) {
            let spends = |front: Txid| coins(&witness.tx).any(|coin| coin.txid == front);
            let gives =
                |front: &WitnessBundle| front.bundle.known_transitions.iter().any(|known| known.opid == right.op);
            let mut versions = self.versions.iter().filter(|((of, tx), _)| *of == log && spends(*tx));
            if let Some((_, front)) = versions.find(|(_, version)| gives(version)) {
                self.place(log, &front.clone())?;
                placed = self.replace(log, witness);
            }
        }
        placed?;
        self.versions.remove(&key);
        self.remove_other(key.1);
        Ok(())
    }

    /// Adds an operation. What waits and spends the same rights leaves the log and stays as a version. Each version
    /// spends the same coin, so nobody without the keys can move an operation.
    fn replace(&mut self, log: ContractId, witness: &WitnessBundle) -> Result<(), NotPlaced> {
        let Err(refused) = self.add(log, witness) else { return Ok(()) };
        let rights: BTreeSet<_> = inputs(witness).collect();
        let takes = |other: &WitnessBundle| inputs(other).any(|right| rights.contains(&right));
        let Some(at) = self.bundles(log).iter().position(takes) else { return Err(refused) };
        let (chained, spent) = (self.in_chain(log), coins(&witness.tx).collect::<HashSet<_>>());
        let has_same_coin = |other: &WitnessBundle| coins(&other.tx).any(|coin| spent.contains(&coin));
        let gives_way = |other: &WitnessBundle| !chained.contains(&other.tx.compute_txid()) && has_same_coin(other);
        let tail = self.bundles(log)[at..].to_vec();
        if !tail.iter().filter(|other| takes(other)).all(gives_way) {
            return Err(refused);
        }
        let left = self.leave_out(log, at, takes);
        let placed = match left.iter().any(|other| chained.contains(&other.tx.compute_txid())) {
            true => Err(refused),
            false => self.add(log, witness),
        };
        if placed.is_err() {
            self.files.cut(log, at);
            tail.iter().for_each(|other| drop(self.files.add(log, other)));
            return placed;
        }
        self.versions.extend(left.into_iter().map(|other| ((log, other.tx.compute_txid()), other)));
        Ok(())
    }

    /// Takes operations of a log from this place on out of it, with those that need them. The others keep their order.
    fn leave_out(&mut self, log: ContractId, at: usize, out: impl Fn(&WitnessBundle) -> bool) -> Vec<WitnessBundle> {
        let mut left = vec![];
        let tail = self.bundles(log)[at..].to_vec();
        self.files.cut(log, at);
        for witness in tail {
            self.changes.operations.insert((log, witness.tx.compute_txid()));
            if out(&witness) || self.files.add(log, &witness).is_err() {
                left.push(witness);
            }
        }
        left
    }

    fn prove(&mut self, key: Key, at: usize, proof: Option<SpvProof>) {
        self.files.prove(key.0, at, proof);
        self.changes.operations.insert(key);
    }

    /// Keeps a transaction that no log shows.
    fn add_other(&mut self, tx: Tx) {
        let id = tx.id();
        match self.files.add_other(tx) {
            Ok(()) => self.changes.others = true,
            Err(e) => note(format_args!("the transaction {id} that spent a log coin is left out: {e}")),
        }
    }

    fn remove_other(&mut self, tx: Txid) {
        if self.other(tx).is_some() {
            self.files.remove_other(tx);
            self.changes.others = true;
        }
    }

    /// The coins whose spending decides about the end of a log: of the last append in the chain, of each append behind
    /// it, and of each transaction that looks like an append and that no log shows.
    fn log_coins(&self) -> HashSet<OutPoint> {
        self.files.copy().logs.values().flat_map(|log| self.coins_of(log)).collect()
    }

    fn coins_of(&self, log: &Log) -> Vec<OutPoint> {
        let mut txs = log.txs().iter().rev();
        let has_proof = |tx| txs.find(|other: &&Tx| other.id() == tx).is_some_and(|tx| tx.proof.is_some());
        let appends = log.appends();
        let first = appends.iter().map(|append| append.tx).rev().position(has_proof);
        let first = first.map_or(0, |behind| appends.len() - behind);
        let alike = self.files.copy().others.iter().filter(|other| other.pays(log.address()));
        let coins = (first..=appends.len()).filter_map(|count| log.last(count).1);
        coins.chain(alike.map(|tx| OutPoint::new(tx.id(), 1))).collect()
    }

    /// The transactions that a client needs beside the logs in which a reader goes on: those that no log shows, and those
    /// in a block that spent a log coin of these logs and that only a further log shows.
    fn beside(&self, chain: &[ContractId]) -> impl Iterator<Item = &Tx> {
        let copy = self.files.copy();
        let (read, further): (Vec<_>, Vec<_>) = copy.logs.values().partition(|log| chain.contains(&log.id()));
        let coins: HashSet<_> =
            if further.is_empty() { HashSet::new() } else { read.iter().flat_map(|log| self.coins_of(log)).collect() };
        let shown = move |tx: &Tx| read.iter().any(|log| log.txs().iter().any(|other| other.id() == tx.id()));
        let ends_a_log = move |tx: &&Tx| tx.inputs().any(|coin| coins.contains(&coin));
        let hidden = further.into_iter().flat_map(Log::txs).filter(|tx| tx.proof.is_some());
        most_others(copy.others.iter().chain(hidden.filter(ends_a_log).filter(move |tx| !shown(tx))))
    }

    /// The transactions whose operations the nameserver has without a block proof.
    fn without_proof(&self) -> HashSet<Txid> {
        let logs = self.files.copy().logs.values().flat_map(Log::txs).filter(|tx| tx.proof.is_none());
        logs.map(Tx::id).chain(self.versions.keys().map(|(_, tx)| *tx)).collect()
    }

    /// Follows the chain from the last of these blocks on.
    pub fn start(&mut self, blocks: BTreeMap<u32, BlockHash>) {
        self.blocks = blocks;
        self.changes.blocks = Some(0);
    }

    /// The nameserver has read the block of the proof. An operation in a later block gets its proof from this block.
    fn has_read(&self, proof: &SpvProof) -> bool {
        self.last().is_some_and(|(height, _)| proof.block_height.get() <= height)
    }

    /// Takes the next block. The version of an operation that it holds gets its place in the log. Another transaction
    /// that spends a log coin is kept, because nobody showed an operation of it. None: the node has deleted the block.
    pub fn add_block(&mut self, height: u32, hash: BlockHash, block: Option<&Block>) {
        let txs = block.map_or(&[][..], |block| &block.txdata);
        let ids: Vec<_> = txs.iter().map(Transaction::compute_txid).collect();
        let (mut waiting, mut watched) = (self.without_proof(), self.log_coins());
        for (tx, id) in txs.iter().zip(&ids) {
            let is_known = waiting.contains(id);
            let spends = || coins(tx).any(|coin| watched.contains(&coin));
            if !is_known && !spends() {
                continue;
            }
            let proof = block_proof(height, &ids, id);
            if !(is_known && self.confirm(*id, &proof)) && spends() {
                self.add_other(Tx::new(tx.clone(), proof));
            }
            (waiting, watched) = (self.without_proof(), self.log_coins());
        }
        self.blocks.insert(height, hash);
        while self.blocks.len() > BLOCKS {
            self.blocks.pop_first();
        }
        let from = self.changes.blocks.map_or(height, |from| from.min(height));
        self.changes.blocks = Some(from);
        self.changes.spent.extend(txs.iter().flat_map(coins).map(|coin| (height, coin)));
        self.changes.misses |= block.is_none();
        self.forget(height);
    }

    /// Gives the operations of a transaction their block proof. False: no log shows it.
    fn confirm(&mut self, tx: Txid, proof: &Option<SpvProof>) -> bool {
        let mut shown = false;
        for log in self.logs() {
            let key = (log, tx);
            if let Some(version) = self.versions.get(&key).cloned()
                && let Err(e) = self.place(log, &version)
            {
                note(format_args!("the operation of the transaction {tx} in the chain has no place in its log: {e}"));
            }
            if let Some(at) = self.place_of(key) {
                self.prove(key, at, proof.clone());
                shown = true;
            }
        }
        shown
    }

    /// The last block has left the chain. Its operations wait again.
    pub fn remove_block(&mut self) {
        let Some((height, _)) = self.blocks.pop_last() else { return };
        let from = self.changes.blocks.map_or(height, |from| from.min(height));
        self.changes.blocks = Some(from);
        self.changes.spent.retain(|(spent_at, _)| *spent_at < height);
        let gone = |tx: &Tx| tx.proof.as_ref().is_some_and(|proof| proof.block_height.get() >= height);
        for log in self.logs() {
            let found = self.txs(log).iter().enumerate().filter(|(_, tx)| gone(tx));
            let found: Vec<_> = found.map(|(at, tx)| (at, tx.id())).collect();
            found.into_iter().for_each(|(at, tx)| self.prove((log, tx), at, None));
        }
        let lost: Vec<_> = self.files.copy().others.iter().filter(|other| gone(other)).map(Tx::id).collect();
        lost.into_iter().for_each(|tx| self.remove_other(tx));
    }

    /// Forgets what waits and cannot come into the chain any more: another transaction with the confirmation depth has
    /// spent a coin of it, or of an operation that it needs.
    fn forget(&mut self, tip: u32) {
        for log in self.logs() {
            let Some(found) = self.files.log(log) else { continue };
            let (chained, depth) = (self.in_chain(log), u32::from(self.files.copy().depth(found.rules())));
            let versions = self.versions.iter().filter(|((of, _), _)| *of == log);
            let own = found.txs().iter().filter(|tx| !chained.contains(&tx.id())).map(|tx| (tx.id(), tx.tx()));
            let waiting: Vec<_> = own.chain(versions.map(|((_, id), version)| (*id, &version.tx))).collect();
            if waiting.is_empty() {
                continue;
            }
            let is_deep = |tx: &&Tx| tx.proof.as_ref().is_some_and(|proof| proof.block_height.get() + depth <= tip + 1);
            let deep = found.txs().iter().chain(&self.files.copy().others).filter(is_deep);
            let spent: HashMap<_, _> = deep.flat_map(|tx| tx.inputs().map(|coin| (coin, tx.id()))).collect();
            let mut dead = HashSet::new();
            loop {
                let is_dead = |id: &Txid, coin: OutPoint| {
                    dead.contains(&coin.txid) || spent.get(&coin).is_some_and(|other| other != id)
                };
                let lost =
                    waiting.iter().filter(|(id, tx)| !dead.contains(id) && coins(tx).any(|coin| is_dead(id, coin)));
                let lost: Vec<_> = lost.map(|(id, _)| *id).collect();
                if lost.is_empty() {
                    break;
                }
                dead.extend(lost);
            }
            let is_dead = |witness: &WitnessBundle| dead.contains(&witness.tx.compute_txid());
            if let Some(at) = self.bundles(log).iter().position(is_dead) {
                self.leave_out(log, at, is_dead);
            }
            for id in dead {
                self.versions.remove(&(log, id));
                self.changes.operations.insert((log, id));
            }
        }
    }

    /// Takes a transaction of another nameserver that no log shows there. Its block proof is good. It counts only if it
    /// spends a log coin, and if no log shows it here.
    pub fn take_other(&mut self, tx: Tx) {
        let shown = self.logs().into_iter().any(|log| self.knows((log, tx.id())));
        let watched = self.log_coins();
        let is_new = self.other(tx.id()).is_none() && tx.proof.as_ref().is_some_and(|proof| self.has_read(proof));
        if !shown && is_new && tx.inputs().any(|coin| watched.contains(&coin)) {
            self.add_other(tx);
        }
    }

    /// The first operations of a log behind a transaction, or its first ones. None: the log does not hold the
    /// transaction.
    pub fn part(&self, log: ContractId, after: Option<Txid>) -> Option<Transfer> {
        file::part(self.files.file(log)?, after, MAX_PART)
    }

    /// The number of operations behind a transaction of a log, or of all.
    pub fn behind(&self, log: ContractId, after: Option<Txid>) -> usize {
        let start = after.and_then(|tx| self.place_of((log, tx))).map_or(0, |at| at + 1);
        self.txs(log).len() - start
    }

    /// The answer about the root. None: the nameserver has read no block yet.
    pub fn root_form(&self) -> Option<RootForm> {
        let ((height, hash), chain) = (self.last()?, self.files.chain());
        Some(RootForm {
            root: id_text(self.files.root()),
            network: network_name(self.files.network())?.into(),
            others: self.beside(&chain).map(OtherForm::from).collect(),
            logs: chain.into_iter().map(id_text).collect(),
            tip: TipForm { height, hash: hash.to_string() },
        })
    }

    /// Puts back what the database holds. An operation without a place is a version.
    pub fn load(&mut self, log: ContractId, witness: WitnessBundle, has_place: bool) -> Result<(), NotPlaced> {
        if has_place {
            return self.add(log, &witness);
        }
        self.versions.insert((log, witness.tx.compute_txid()), witness);
        Ok(())
    }

    pub fn load_rest(&mut self, others: Vec<Tx>, blocks: BTreeMap<u32, BlockHash>) {
        others.into_iter().for_each(|other| self.add_other(other));
        self.blocks = blocks;
        self.saved();
    }
}
