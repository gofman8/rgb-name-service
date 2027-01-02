//! Follows the public log of a registrar with the Bitcoin Core node of the nameserver: uploads, new blocks and
//! reorganizations, and the copy from another nameserver.
//!
//! Anybody can upload an operation. The node says if its transaction can come into the chain, which needs the signatures
//! of the keys, and RGB and the rules say if it continues the log. An answer says "taken" only after the operation is
//! on the disk. After each block and each new operation the follower looks at every published name again.
mod look;
mod node;
mod state;
mod store;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use bitcoin::block::Header;
use bitcoin::{BlockHash, OutPoint, Txid};
use rgb_names::audit_log::{Tx, has_append};
use rgb_names_chain::{BlockProof, Chain, Core, Source, SourceError, at_newest_block};
use rgb_names_resolver::logs::{FetchError, RootForm};
use rgb_names_verify::log_files::{LogFiles, LogFilesError, most_others};
use rgb_names_verify::logs::Known;
use rgbstd::containers::{SpvProof, Transfer, WitnessBundle};
use rgbstd::{ContractId, Operation};

use crate::clock::Clock;
use crate::copy::Other;
use crate::log::note;
use crate::nameserver::Shared;
use crate::store::StoreError;

pub use node::Node;
use node::Offered;
use state::NotPlaced;
pub use state::{MAX_WAITING, State};
pub use store::{Rows, SCHEMA};

/// The nameserver looks at the block proofs of a part at so many heights, the newest ones first, and at the one of
/// every link and move. They cover the older appends.
const MAX_HEIGHTS: usize = 1_000;

/// Why an upload does not count.
#[derive(Debug, thiserror::Error)]
pub enum NotTaken {
    #[error("the nameserver has no log with this ID, and no link of its logs names it")]
    NoLog,
    #[error("the file belongs to another log")]
    OtherLog,
    #[error("the operation does not continue the log: {0}")]
    NoPlace(NotPlaced),
    /// The reason of the node.
    #[error("{0}")]
    Node(String),
    #[error("{0}")]
    Refused(NotPlaced),
    #[error("{MAX_WAITING} operations of this log wait for a block, and the nameserver takes no more")]
    Full,
    #[error("the nameserver has not read the last blocks")]
    NotRead,
    #[error("the nameserver does not have the log of its root yet")]
    NoRoot,
    #[error("the state of the chain is unknown now: {0}")]
    Unknown(#[from] SourceError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the nameserver stops")]
    Stopped,
}

impl From<NotPlaced> for NotTaken {
    fn from(why: NotPlaced) -> Self {
        if why.missing().is_some() { NotTaken::NoPlace(why) } else { NotTaken::Refused(why) }
    }
}

impl From<LogFilesError> for NotTaken {
    fn from(why: LogFilesError) -> Self {
        NotPlaced::from(why).into()
    }
}

impl NotTaken {
    /// The operation itself is the reason, and not the state of the nameserver.
    fn is_refusal(&self) -> bool {
        matches!(self, NotTaken::NoPlace(_) | NotTaken::Node(_) | NotTaken::Refused(_))
    }
}

/// Why the log of the other nameserver does not come.
#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    NotTaken(#[from] NotTaken),
}

/// What a part shows about one of its operations.
struct Shown<'a> {
    witness: &'a WitnessBundle,
    /// Its own block proof, if it is good.
    proof: Option<SpvProof>,
    /// Its transaction stands in the chain, by its own proof or by the one of an operation behind it.
    in_chain: bool,
}

/// The log of one root.
pub struct Follower {
    node: Node,
    clock: Clock,
    /// One upload, one reading of blocks or one copy at a time. Who holds it can wait for the node.
    work: Mutex<()>,
    /// Nobody waits for the node or for the disk while the state is locked. Only the holder of `work` changes it.
    state: RwLock<State>,
    /// The nameserver has read every block since its start or since the last failure.
    is_ready: AtomicBool,
    known: Known,
}

impl Follower {
    pub fn new(node: Node, clock: Clock, state: State) -> Self {
        let (state, is_ready) = (RwLock::new(state), AtomicBool::new(false));
        Follower { node, clock, work: Mutex::default(), state, is_ready, known: Known::default() }
    }

    fn work(&self) -> MutexGuard<'_, ()> {
        self.work.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn state_mut(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    // the answers, which never wait for the node

    /// None: the nameserver has read no block yet.
    pub fn root(&self) -> Option<RootForm> {
        self.state().root_form()
    }

    pub fn files(&self) -> LogFiles {
        self.state().files().clone()
    }

    pub fn has_log(&self, log: ContractId) -> bool {
        self.state().files().file(log).is_some()
    }

    /// The number of operations behind a transaction of a log, or of all.
    pub fn behind(&self, log: ContractId, after: Option<Txid>) -> usize {
        self.state().behind(log, after)
    }

    /// A part of a log for an answer. None: the log does not hold the transaction `after`.
    pub fn part(&self, log: ContractId, after: Option<Txid>) -> Option<Transfer> {
        self.state().part(log, after)
    }

    // the changes

    /// Writes every change to the disk. What a failed write leaves goes with the next one. False if there is none.
    fn save(&self, shared: &Shared) -> Result<bool, StoreError> {
        let rows = {
            let state = self.state();
            if *state.changes() == Default::default() {
                return Ok(false);
            }
            Rows::new(&state)?
        };
        shared.lock().save_logs(&rows, self.clock.now())?;
        self.state_mut().saved();
        Ok(true)
    }

    pub fn has_read(&self) -> bool {
        self.is_ready.load(Ordering::Relaxed)
    }

    /// Reads the new blocks. Gives the height of the last one.
    fn read_blocks(&self, shared: &Shared, core: &Core) -> Result<u32, NotTaken> {
        let result = self.read_new_blocks(shared, core);
        self.is_ready.store(result.is_ok(), Ordering::Relaxed);
        result
    }

    fn read_new_blocks(&self, shared: &Shared, core: &Core) -> Result<u32, NotTaken> {
        while !shared.stops() {
            let tip = core.tip(self.clock.now())?;
            let height =
                u32::try_from(tip.height).map_err(|_| SourceError::Form("a height above every block".into()))?;
            let last = self.state().last();
            match last {
                None => {
                    let blocks = node::last_blocks(core, height, tip.hash)?;
                    self.state_mut().start(blocks);
                }
                Some(last) if last == (height, tip.hash) => {
                    self.save(shared)?;
                    return Ok(height);
                }
                Some((at, hash)) if at > height || core.block_hash(at.into())? != hash => {
                    note(format_args!("the block {at} has left the chain, and the log goes back"));
                    self.state_mut().remove_block();
                }
                Some((at, hash)) if at < height => self.read_block(core, at + 1, hash)?,
                // another block has come at this height since the question for the tip
                Some(_) => {}
            }
            self.save(shared)?;
        }
        Err(NotTaken::Stopped)
    }

    /// Reads the block at this height, if it follows the block with the hash `before`.
    fn read_block(&self, core: &Core, height: u32, before: BlockHash) -> Result<(), SourceError> {
        let hash = core.block_hash(height.into())?;
        let block = node::block(core, &hash)?;
        if block.as_ref().is_some_and(|block| block.header.prev_blockhash != before) {
            return Ok(());
        }
        if block.is_none() {
            note(format_args!("the node has deleted the block {height}, so the log can miss what it holds"));
        }
        self.state_mut().add_block(height, hash, block.as_ref());
        Ok(())
    }

    /// Takes the new operations of a part. Gives their number. What stands before a refused one stays.
    pub fn add(&self, shared: &Shared, log: ContractId, part: &Transfer) -> Result<usize, NotTaken> {
        if !self.state().takes_log(log) {
            return Err(NotTaken::NoLog);
        }
        if part.genesis.contract_id() != log {
            return Err(NotTaken::OtherLog);
        }
        self.upload(shared, |core| self.take(core, part, false))
    }

    /// Takes transactions that spent a log coin and that no log shows, if the chain has them. Gives the number of the new
    /// ones.
    pub fn add_others(&self, shared: &Shared, others: &[Tx]) -> Result<usize, NotTaken> {
        self.upload(shared, |core| Ok(self.take_others(core, others)?))
    }

    /// One upload behind the newest block. What it changes is on the disk before the answer.
    fn upload(&self, shared: &Shared, take: impl FnOnce(&Core) -> Result<usize, NotTaken>) -> Result<usize, NotTaken> {
        // it does not wait for a long reading
        if !self.has_read() {
            return Err(NotTaken::NotRead);
        }
        let _work = self.work();
        let core = self.node.open()?;
        self.read_blocks(shared, &core)?;
        let result = take(&core);
        self.save_and_look(shared, &core)?;
        result
    }

    /// The operations count when they are on the disk. If the look fails, the next reading of the blocks looks again.
    fn save_and_look(&self, shared: &Shared, core: &Core) -> Result<(), StoreError> {
        if self.save(shared)?
            && let Err(e) = self.look(shared, core)
        {
            note(format_args!("the names after a change of the log: {e}"));
        }
        Ok(())
    }

    /// Takes the operations of a part one after another. `skips`: they come from another nameserver, and a refused one does
    /// not end the part.
    fn take(&self, core: &Core, part: &Transfer, skips: bool) -> Result<usize, NotTaken> {
        let log = part.genesis.contract_id();
        if !self.state().takes_log(log) {
            return Err(NotTaken::NoLog);
        }
        self.state_mut().add_log(&part.genesis)?;
        let new: Vec<_> = {
            let state = self.state();
            part.bundles.iter().filter(|witness| state.lacks(log, witness)).collect()
        };
        let mut taken = 0;
        for shown in self.look_at_proofs(core, &new)? {
            match self.take_one(core, log, shown, skips) {
                Ok(is_new) => taken += usize::from(is_new),
                Err(e) if skips && e.is_refusal() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(taken)
    }

    /// Checks the block proofs of a part with the headers of the node. A proof that is not good counts as missing.
    fn look_at_proofs<'a>(&self, core: &Core, part: &[&'a WitnessBundle]) -> Result<Vec<Shown<'a>>, SourceError> {
        if part.iter().all(|witness| witness.spv_proof.is_none()) {
            return Ok(part.iter().map(|&witness| Shown { witness, proof: None, in_chain: false }).collect());
        }
        at_newest_block(core, self.clock.now(), |chain| {
            let (mut headers, mut spent) = (HashMap::new(), HashSet::new());
            let mut found = vec![];
            for &witness in part.iter().rev() {
                let proof = witness.spv_proof.as_ref();
                let is_good = proof.map(|proof| is_good(proof, witness, chain, &mut headers)).transpose()?;
                let proof = proof.filter(|_| is_good == Some(true)).cloned();
                let in_chain = proof.is_some() || spent.contains(&witness.tx.compute_txid());
                if in_chain {
                    spent.extend(witness.tx.input.iter().map(|input| input.previous_output.txid));
                }
                found.push(Shown { witness, proof, in_chain });
            }
            found.reverse();
            Ok(found)
        })
    }

    /// Asks the node, then RGB and the rules. True if the log shows a new operation.
    fn take_one(&self, core: &Core, log: ContractId, shown: Shown, is_copy: bool) -> Result<bool, NotTaken> {
        let Shown { witness, proof, in_chain } = shown;
        let (id, mut tx) = (witness.tx.compute_txid(), witness.tx.clone());
        let (has_place, is_version, other) = {
            let (state, key) = (self.state(), (log, id));
            (state.place_of(key).is_some(), state.is_version(key), state.other(id))
        };
        let mut proof = proof.or(other);
        if !in_chain && proof.is_none() {
            if has_place {
                return Ok(false);
            }
            if !is_version && self.state().is_full(log) {
                return Err(NotTaken::Full);
            }
            match node::offer(core, &witness.tx)? {
                // two nameservers would exchange their versions for ever, and an upload hides no version that waits
                Offered::Good if is_version && (is_copy || node::has_rival(core, &witness.tx)?) => return Ok(false),
                Offered::Good => {}
                Offered::Waits(None) => {}
                Offered::Waits(Some(other)) => tx = *other,
                // The node says that a transaction has a block only while it holds an output of it in memory. Output 1 of
                // each operation takes the money.
                offered @ (Offered::HasBlock | Offered::Refused(_)) => {
                    proof = node::find(core, OutPoint::new(id, 1))?;
                    if let (Offered::Refused(why), None) = (offered, &proof) {
                        return Err(NotTaken::Node(why));
                    }
                }
            }
        }
        let witness = WitnessBundle { tx, spv_proof: proof, ..witness.clone() };
        let mut state = self.state_mut();
        state.place(log, &witness)?;
        state.make_room(log);
        Ok(!has_place)
    }

    /// Takes what the other nameserver has and this one lacks, after the same checks as for an upload. Gives the number
    /// of the new operations.
    pub fn copy(&self, shared: &Shared, other: &Other) -> Result<usize, CopyError> {
        let core = self.node.open().map_err(NotTaken::from)?;
        let files = self.files();
        let own = at_newest_block(&core, self.clock.now(), |chain| files.settled(chain)).map_err(NotTaken::from)?;
        let found = other.client.fetch_logs(&other.address, &own)?;
        let _work = self.work();
        self.read_blocks(shared, &core)?;
        let mut taken = 0;
        let mut result = Ok(());
        for log in found.chain() {
            let Some(file) = found.file(log) else { continue };
            match self.take(&core, file, true) {
                Ok(new) => taken += new,
                Err(e) => result = Err(e),
            }
        }
        result = result.and(self.take_others(&core, &found.copy().others).map(|_| ()).map_err(Into::into));
        self.save_and_look(shared, &core).map_err(NotTaken::from)?;
        Ok(result.map(|()| taken)?)
    }

    /// Takes the transactions that no log of another copy shows, if the chain has them. Gives the number of the new ones.
    fn take_others(&self, core: &Core, others: &[Tx]) -> Result<usize, SourceError> {
        let new = {
            let state = self.state();
            // the node has to show a header for each one
            most_others(others.iter().filter(|tx| state.other(tx.id()).is_none())).collect::<Vec<_>>()
        };
        if new.is_empty() {
            return Ok(0);
        }
        let good = at_newest_block(core, self.clock.now(), |chain| {
            let mut good = vec![];
            for tx in &new {
                let Some(proof) = &tx.proof else { continue };
                match BlockProof::from(proof).confirmations(tx.tx(), chain) {
                    Err(SourceError::Proof(_)) => {}
                    confirmations => {
                        confirmations?;
                        good.push(Tx::clone(tx));
                    }
                }
            }
            Ok::<_, SourceError>(good)
        })?;
        Ok(good.into_iter().filter_map(|tx| self.state_mut().take_other(tx).then_some(())).count())
    }
}

/// The proof leads to the header of the chain at its height. The headers stay for the next proof.
fn is_good(
    proof: &SpvProof,
    witness: &WitnessBundle,
    chain: &impl Chain,
    headers: &mut HashMap<u32, Option<Header>>,
) -> Result<bool, SourceError> {
    let height = proof.block_height.get();
    let header = match headers.get(&height) {
        Some(header) => *header,
        None if headers.len() >= MAX_HEIGHTS && has_append(witness) => return Ok(false),
        None => *headers.entry(height).or_insert(chain.header(height)?),
    };
    Ok(header.is_some_and(|header| BlockProof::from(proof).check(&witness.tx, &header).is_ok()))
}
