//! A made-up chain: blocks with real headers and Merkle roots, waiting transactions and reorganizations. It checks that
//! each input exists and is spent once, and the lock time. It checks no signature.
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroU32;

use amplify::confinement::Confined;
use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version};
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::merkle_tree::calculate_root;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Transaction, TxIn, TxMerkleNode, TxOut, Txid,
    transaction,
};
use rgb_names_chain::SourceError;
use rgb_names_chain::chain::Chain;
use rgbstd::ChainNet;
use rgbstd::containers::SpvProof;
use rgbstd::validation::{ResolveWitness, WitnessResolverError, WitnessStatus};
use rgbstd::vm::{WitnessOrd, WitnessPos};

/// The time of block 0, and the seconds between two blocks.
const START: u32 = 1_600_000_000;
const SPACING: u32 = 600;
/// The target of regtest.
const BITS: u32 = 0x207f_ffff;

/// What a reader asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Question {
    Header(u32),
    Unspent { coin: OutPoint, waiting: bool },
}

/// Why the chain does not take a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotTaken {
    /// An input does not exist, or another transaction spends it.
    Input(OutPoint),
    LockTime,
}

#[derive(Clone, Debug, Default)]
pub struct TestChain {
    tip: u32,
    /// The blocks with transactions. Every other height has an empty block that only its header shows.
    blocks: BTreeMap<u32, Block>,
    places: HashMap<Txid, u32>,
    coins: HashMap<OutPoint, TxOut>,
    /// For each block with transactions the outputs that it spent.
    spent: BTreeMap<u32, Vec<(OutPoint, TxOut)>>,
    waiting: Vec<Transaction>,
    /// The heights at which a reorganization began.
    forks: Vec<u32>,
    count: u64,
    /// The newest block does not count.
    pub is_old: bool,
    /// The source fails with this error.
    pub fault: Option<SourceError>,
    asked: RefCell<Vec<Question>>,
}

fn outputs(tx: &Transaction) -> impl Iterator<Item = (OutPoint, TxOut)> {
    let id = tx.compute_txid();
    tx.output.iter().zip(0..).map(move |(output, n)| (OutPoint::new(id, n), output.clone()))
}

fn is_final(tx: &Transaction, height: u32) -> bool {
    let open = tx.input.iter().any(|input| input.sequence.enables_absolute_lock_time());
    !open
        || match tx.lock_time {
            LockTime::Blocks(lock) => lock.to_consensus_u32() < height,
            LockTime::Seconds(time) => time.to_consensus_u32() < START.saturating_add(height.saturating_mul(SPACING)),
        }
}

fn parent(left: sha256d::Hash, right: sha256d::Hash) -> sha256d::Hash {
    sha256d::Hash::hash(&[left.to_byte_array(), right.to_byte_array()].concat())
}

/// The proof that a block at this height with these transactions has the one at the position. None for block 0.
pub fn block_proof(height: u32, ids: &[Txid], position: usize) -> Option<SpvProof> {
    let mut level: Vec<_> = ids.iter().map(|id| id.to_raw_hash()).collect();
    let (mut at, mut branch) = (position, vec![]);
    while level.len() > 1 {
        level.extend((level.len() % 2 == 1).then(|| level[level.len() - 1]));
        branch.push(TxMerkleNode::from_raw_hash(level[at ^ 1]));
        level = level.chunks(2).map(|pair| parent(pair[0], pair[1])).collect();
        at /= 2;
    }
    let merkle = Confined::try_from(branch).expect("few levels");
    Some(SpvProof { block_height: NonZeroU32::new(height)?, pos: position as u32, merkle })
}

impl TestChain {
    /// A chain of empty blocks with this height.
    pub fn new(height: u32) -> Self {
        TestChain { tip: height, ..Default::default() }
    }

    /// The same chain behind a source that fails.
    pub fn failing(&self, fault: SourceError) -> Self {
        TestChain { fault: Some(fault), ..self.clone() }
    }

    pub fn height(&self) -> u32 {
        self.tip
    }

    /// The questions since the last call.
    pub fn asked(&self) -> Vec<Question> {
        self.asked.take()
    }

    /// The height of the block with this transaction.
    pub fn place(&self, tx: &Txid) -> Option<u32> {
        self.places.get(tx).copied()
    }

    /// The transaction stands in a block or waits for one.
    pub fn has(&self, tx: &Txid) -> bool {
        self.places.contains_key(tx) || self.waiting.iter().any(|waiting| waiting.compute_txid() == *tx)
    }

    fn header_at(&self, height: u32) -> Header {
        let empty = || {
            let forks = self.forks.iter().filter(|from| **from <= height).count();
            let merkle_root = sha256d::Hash::hash(&[height, forks as u32].map(u32::to_le_bytes).concat());
            header(BlockHash::all_zeros(), TxMerkleNode::from_raw_hash(merkle_root), height)
        };
        self.blocks.get(&height).map_or_else(empty, |block| block.header)
    }

    /// The outputs that a new transaction can spend: of the chain and of the waiting transactions.
    pub fn lives(&self, coin: &OutPoint) -> bool {
        let is_spent = self.waiting.iter().flat_map(|tx| &tx.input).any(|input| input.previous_output == *coin);
        let is_made = || self.waiting.iter().flat_map(outputs).any(|(output, _)| output == *coin);
        !is_spent && (self.coins.contains_key(coin) || is_made())
    }

    /// A new output that nobody has spent. No reorganization takes it away.
    pub fn coin(&mut self, output: TxOut) -> OutPoint {
        self.count += 1;
        let coin = OutPoint::new(Txid::from_byte_array(crate::hash(self.count)), 0);
        self.coins.insert(coin, output);
        coin
    }

    /// The first transaction of a block. Each one has another ID.
    fn first(&mut self) -> Transaction {
        self.count += 1;
        let script_sig = ScriptBuf::from_bytes(self.count.to_le_bytes().to_vec());
        let input = vec![TxIn { script_sig, ..Default::default() }];
        let output = vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new() }];
        Transaction { version: transaction::Version::TWO, lock_time: LockTime::ZERO, input, output }
    }

    /// The transaction waits for a block.
    pub fn send(&mut self, tx: &Transaction) -> Result<(), NotTaken> {
        if !is_final(tx, self.tip + 1) {
            return Err(NotTaken::LockTime);
        }
        let mut inputs = tx.input.iter().map(|input| input.previous_output);
        if let Some(missing) = inputs.find(|coin| !self.lives(coin)) {
            return Err(NotTaken::Input(missing));
        }
        self.waiting.push(tx.clone());
        Ok(())
    }

    /// The waiting transactions are gone, as if nobody had sent them.
    pub fn forget(&mut self) {
        self.waiting.clear();
    }

    /// The next block takes all waiting transactions.
    pub fn mine(&mut self) -> u32 {
        let waiting = std::mem::take(&mut self.waiting);
        self.mine_these(&waiting).expect("each waiting transaction fits into the next block")
    }

    /// The next block has exactly these transactions. A waiting one that spends the same coin is gone.
    pub fn mine_these(&mut self, txs: &[Transaction]) -> Result<u32, NotTaken> {
        let height = self.tip + 1;
        let (mut made, mut taken) = (HashMap::new(), HashSet::new());
        for tx in txs {
            if !is_final(tx, height) {
                return Err(NotTaken::LockTime);
            }
            for coin in tx.input.iter().map(|input| input.previous_output) {
                let exists = self.coins.contains_key(&coin) || made.contains_key(&coin);
                if !exists || !taken.insert(coin) {
                    return Err(NotTaken::Input(coin));
                }
            }
            made.extend(outputs(tx));
        }
        self.tip = height;
        if txs.is_empty() {
            return Ok(height);
        }
        made.retain(|coin, _| !taken.contains(coin));
        let spent: Vec<_> = taken.into_iter().filter_map(|coin| self.coins.remove_entry(&coin)).collect();
        let txdata: Vec<_> = [self.first()].into_iter().chain(txs.iter().cloned()).collect();
        self.coins.extend(made.into_iter().chain(outputs(&txdata[0])));
        self.places.extend(txdata.iter().map(|tx| (tx.compute_txid(), height)));
        let root = calculate_root(txdata.iter().map(|tx| tx.compute_txid().to_raw_hash())).expect("a transaction");
        let header = header(self.header_at(height - 1).block_hash(), TxMerkleNode::from_raw_hash(root), height);
        self.blocks.insert(height, Block { header, txdata });
        self.spent.insert(height, spent);
        // a waiting transaction that lost its coin or stands in the block now is gone
        for tx in std::mem::take(&mut self.waiting) {
            let _ = self.send(&tx);
        }
        Ok(height)
    }

    /// Mines until the newest block has this height. The waiting transactions still wait.
    pub fn mine_to(&mut self, height: u32) {
        assert!(height >= self.tip, "the chain has the height {} already", self.tip);
        self.tip = height;
    }

    /// The block at this height and every later one leave the chain. Their transactions wait again.
    pub fn remove(&mut self, height: u32) {
        let mut back = vec![];
        for (at, block) in self.blocks.split_off(&height).into_iter().rev() {
            for (output, _) in block.txdata.iter().flat_map(outputs) {
                self.coins.remove(&output);
            }
            self.coins.extend(self.spent.remove(&at).unwrap_or_default());
            back.splice(0..0, block.txdata.into_iter().skip(1));
        }
        self.places.retain(|_, at| *at < height);
        self.tip = height - 1;
        self.forks.push(height);
        back.append(&mut self.waiting);
        for tx in back {
            let _ = self.send(&tx);
        }
    }

    /// The block proof of a transaction. None: it has no block.
    pub fn proof(&self, tx: &Txid) -> Option<SpvProof> {
        let height = self.place(tx)?;
        let ids: Vec<_> = self.blocks[&height].txdata.iter().map(Transaction::compute_txid).collect();
        block_proof(height, &ids, ids.iter().position(|id| id == tx)?)
    }

    fn ask(&self, question: Question) -> Result<(), SourceError> {
        self.asked.borrow_mut().push(question);
        self.fault.clone().map_or(Ok(()), Err)
    }
}

/// A header with enough work for regtest.
pub(crate) fn header(prev_blockhash: BlockHash, merkle_root: TxMerkleNode, height: u32) -> Header {
    let time = START.wrapping_add(height.wrapping_mul(SPACING));
    let bits = CompactTarget::from_consensus(BITS);
    let mut header = Header { version: Version::TWO, prev_blockhash, merkle_root, time, bits, nonce: 0 };
    while header.validate_pow(header.target()).is_err() {
        header.nonce += 1;
    }
    header
}

impl Chain for TestChain {
    fn tip(&self) -> u32 {
        self.tip
    }

    fn old(&self) -> bool {
        self.is_old
    }

    fn header(&self, height: u32) -> Result<Option<Header>, SourceError> {
        self.ask(Question::Header(height))?;
        Ok((height <= self.tip).then(|| self.header_at(height)))
    }

    fn unspent(&self, coin: OutPoint, waiting: bool) -> Result<bool, SourceError> {
        self.ask(Question::Unspent { coin, waiting })?;
        Ok(if waiting { self.lives(&coin) } else { self.coins.contains_key(&coin) })
    }
}

/// So the RGB libraries can validate a file against this chain.
impl ResolveWitness for TestChain {
    fn resolve_witness(&self, tx: Txid) -> Result<WitnessStatus, WitnessResolverError> {
        let has_id = |found: &&Transaction| found.compute_txid() == tx;
        let Some(height) = self.place(&tx) else {
            let waiting = self.waiting.iter().find(has_id).cloned();
            return Ok(
                waiting.map_or(WitnessStatus::Unresolved, |tx| WitnessStatus::Resolved(tx, WitnessOrd::Tentative))
            );
        };
        let found = self.blocks[&height].txdata.iter().find(has_id).cloned().expect("the block has it");
        let time = self.header_at(height).time.into();
        let place = WitnessPos::bitcoin(NonZeroU32::new(height).expect("block 0 is empty"), time).expect("a time");
        Ok(WitnessStatus::Resolved(found, WitnessOrd::Mined(place)))
    }

    fn check_chain_net(&self, network: ChainNet) -> Result<(), WitnessResolverError> {
        if network == crate::NETWORK { Ok(()) } else { Err(WitnessResolverError::WrongChainNet) }
    }
}
