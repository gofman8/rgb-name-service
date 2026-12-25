//! Proves the place of a transaction in a block.
use std::collections::BTreeSet;
use std::num::NonZeroU32;

use amplify::confinement::Confined;
use bitcoin::block::Header;
use bitcoin::hashes::{Hash, HashEngine, sha256d};
use bitcoin::{Block, BlockHash, Transaction, TxMerkleNode, Txid};
use rgbcore::validation::SpvProof;

use crate::chain::Chain;
use crate::source::SourceError;

/// An inner node of a Merkle tree has this size, so a transaction of this size can stand for one.
const NODE_SIZE: usize = 64;
/// No block has more levels.
pub const MAX_LEVELS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    #[error("the Merkle branch does not lead from the transaction to the block header")]
    Branch,
    #[error("the position in the block does not fit the Merkle branch")]
    Position,
    #[error("the position is the second place that a repeated node of the Merkle tree gives")]
    Repeated,
    #[error("the Merkle branch and the branch of the coinbase transaction have different lengths")]
    Length,
    #[error("a transaction of 64 bytes proves nothing")]
    NodeSize,
    #[error("the transaction does not have the ID that the program asked for")]
    TransactionId,
    #[error("the first transaction of the block is not a coinbase transaction")]
    Coinbase,
    #[error("the block does not have the hash or the transactions that its header names")]
    Block,
    #[error("the block is not at the height that the source gives")]
    Height,
}

/// A block proof that can come from anybody, for example from the RGB file of a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockProof<'a> {
    pub height: u32,
    /// The place of the transaction in the block, from 0 on.
    pub position: u32,
    /// The hash beside the path at each level of the Merkle tree, from the transaction up.
    pub nodes: &'a [TxMerkleNode],
}

impl<'a> From<&'a SpvProof> for BlockProof<'a> {
    fn from(proof: &'a SpvProof) -> Self {
        BlockProof { height: proof.block_height.get(), position: proof.pos, nodes: &proof.merkle }
    }
}

impl BlockProof<'_> {
    /// Checks the proof with the header of the active chain at its height.
    pub fn check(&self, tx: &Transaction, header: &Header) -> Result<(), ProofError> {
        check_size(tx)?;
        check_branch(&tx.compute_txid(), self.position, self.nodes, &header.merkle_root)
    }

    /// The confirmations that the proof gives the transaction. A proof that is not good gives [`SourceError::Proof`].
    pub fn confirmations(&self, tx: &Transaction, chain: &(impl Chain + ?Sized)) -> Result<u32, SourceError> {
        let above = chain.tip().checked_sub(self.height).ok_or(ProofError::Height)?;
        let header = chain.header(self.height)?.ok_or(ProofError::Height)?;
        self.check(tx, &header)?;
        Ok(above.saturating_add(1))
    }
}

/// The proof that a block at this height with these transactions has this one. None: the block does not have it, or it is
/// the first block of the chain.
pub fn block_proof(height: u32, ids: &[Txid], txid: &Txid) -> Option<SpvProof> {
    let position = ids.iter().position(|id| id == txid)?;
    let mut row: Vec<_> = ids.iter().map(|id| id.to_raw_hash()).collect();
    let (mut at, mut merkle) = (position, vec![]);
    while row.len() > 1 {
        // a row with an odd length repeats its last hash
        row.extend((row.len() % 2 == 1).then(|| row[row.len() - 1]));
        merkle.push(TxMerkleNode::from_raw_hash(row[at ^ 1]));
        row = row.chunks(2).map(|pair| parent(pair[0], pair[1])).collect();
        at /= 2;
    }
    Some(SpvProof {
        block_height: NonZeroU32::new(height)?,
        pos: position.try_into().ok()?,
        merkle: Confined::try_from(merkle).ok()?,
    })
}

pub fn check_id(tx: &Transaction, txid: &Txid) -> Result<(), ProofError> {
    if tx.compute_txid() == *txid { Ok(()) } else { Err(ProofError::TransactionId) }
}

/// Checks the size of a transaction that a Merkle branch proves.
pub fn check_size(tx: &Transaction) -> Result<(), ProofError> {
    if tx.base_size() == NODE_SIZE { Err(ProofError::NodeSize) } else { Ok(()) }
}

/// Checks that the branch leads from the transaction at `index` to the Merkle root.
pub fn check_branch(txid: &Txid, index: u32, branch: &[TxMerkleNode], root: &TxMerkleNode) -> Result<(), ProofError> {
    if branch.len() > MAX_LEVELS || u64::from(index) >> branch.len() != 0 {
        return Err(ProofError::Position);
    }
    let mut node = txid.to_raw_hash();
    for (level, sibling) in branch.iter().enumerate() {
        let sibling = sibling.to_raw_hash();
        let is_right = u64::from(index) >> level & 1 == 1;
        // a tree level with an odd length repeats its last node as a right child
        if is_right && sibling == node {
            return Err(ProofError::Repeated);
        }
        node = if is_right { parent(sibling, node) } else { parent(node, sibling) };
    }
    if node != root.to_raw_hash() {
        return Err(ProofError::Branch);
    }
    Ok(())
}

fn parent(left: sha256d::Hash, right: sha256d::Hash) -> sha256d::Hash {
    let mut engine = sha256d::Hash::engine();
    engine.input(left.as_byte_array());
    engine.input(right.as_byte_array());
    sha256d::Hash::from_engine(engine)
}

/// Checks that a block of an own node is the block with this hash, and that each transaction has one place.
pub fn check_block(block: &Block, hash: &BlockHash) -> Result<(), ProofError> {
    if block.block_hash() != *hash || !block.check_merkle_root() {
        return Err(ProofError::Block);
    }
    let mut seen = BTreeSet::new();
    if !block.txdata.iter().all(|tx| seen.insert(tx.compute_txid())) {
        return Err(ProofError::Repeated);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::{Amount, Network, OutPoint, ScriptBuf, TxIn, TxOut, absolute, merkle_tree, transaction};
    use rgb_names_check::equal;

    use super::*;

    fn txid(n: usize) -> Txid {
        Txid::hash(&n.to_le_bytes())
    }

    /// A transaction whose size without the witness grows with the script.
    fn transaction(n: usize, script: usize) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::new(txid(n), 0), ..Default::default() }],
            output: vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from(vec![0x51; script]) }],
        }
    }

    fn branches(count: usize) -> (Vec<Vec<TxMerkleNode>>, TxMerkleNode) {
        tree(&(0..count).map(txid).collect::<Vec<_>>())
    }

    /// The branch of each position of a tree, by the plain rule of Bitcoin.
    fn tree(txids: &[Txid]) -> (Vec<Vec<TxMerkleNode>>, TxMerkleNode) {
        let mut level: Vec<_> = txids.iter().map(|txid| txid.to_raw_hash()).collect();
        let mut branches = vec![vec![]; txids.len()];
        let mut height = 0;
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(level[level.len() - 1]);
            }
            for (n, branch) in branches.iter_mut().enumerate() {
                branch.push(TxMerkleNode::from_raw_hash(level[(n >> height) ^ 1]));
            }
            level = level.chunks(2).map(|pair| parent(pair[0], pair[1])).collect();
            height += 1;
        }
        (branches, TxMerkleNode::from_raw_hash(level[0]))
    }

    #[test]
    fn one_index_for_each_transaction() {
        for count in 1..=33 {
            let (branches, root) = branches(count);
            let own = merkle_tree::calculate_root((0..count).map(|n| txid(n).to_raw_hash()));
            assert_eq!(own, Some(root.to_raw_hash()));
            let ids: Vec<_> = (0..count).map(txid).collect();
            for (n, branch) in branches.iter().enumerate() {
                let proof = block_proof(7, &ids, &ids[n]).expect("a transaction of the block");
                assert_eq!((proof.block_height.get(), proof.pos, &proof.merkle[..]), (7, n as u32, &branch[..]));
                let good: Vec<_> = (0..200).filter(|i| check_branch(&txid(n), *i, branch, &root).is_ok()).collect();
                assert_eq!(good, [u32::try_from(n).expect("an index")], "{count} transactions");
            }
            assert_eq!((block_proof(7, &ids, &txid(count)), block_proof(0, &ids, &ids[0])), (None, None));
        }
    }

    #[test]
    fn the_second_place_of_a_repeated_node() {
        let (branches, root) = branches(6);
        let check = |index| check_branch(&txid(4), index, &branches[4], &root);
        assert_eq!((check(4), check(6)), (Ok(()), Err(ProofError::Repeated)));
        assert_eq!((check(5), check(12)), (Err(ProofError::Branch), Err(ProofError::Position)));
        let endless = vec![root; 100];
        assert_eq!(check_branch(&txid(4), 4, &endless, &root), Err(ProofError::Position));
    }

    #[test]
    fn a_transaction_of_64_bytes() {
        let tx = |script| transaction(1, script);
        let check = |script| check_size(&tx(script));
        assert_eq!(tx(4).base_size(), NODE_SIZE);
        assert_eq!((check(3), check(4), check(5)), (Ok(()), Err(ProofError::NodeSize), Ok(())));
        // the size does not matter for the ID
        assert_eq!(check_id(&tx(4), &tx(4).compute_txid()), Ok(()));
        assert_eq!(check_id(&tx(4), &txid(1)), Err(ProofError::TransactionId));
    }

    /// A chain whose blocks have 1 to 9 transactions, and the proof of each one in the form of the RGB libraries.
    struct TestChain {
        headers: Vec<Header>,
        proofs: Vec<(Transaction, SpvProof)>,
    }

    impl TestChain {
        fn new() -> Self {
            let mut chain = TestChain { headers: vec![genesis_block(Network::Regtest).header], proofs: vec![] };
            for (height, count) in (1..).zip(1..=9) {
                let block: Vec<_> = (0..count).map(|n| transaction(100 * count + n, 22)).collect();
                let (branches, merkle_root) = tree(&block.iter().map(Transaction::compute_txid).collect::<Vec<_>>());
                chain.headers.push(Header { merkle_root, ..chain.headers[0] });
                let height = NonZeroU32::new(height).expect("a height");
                for (pos, (tx, branch)) in (0..).zip(block.into_iter().zip(branches)) {
                    let merkle = Confined::try_from(branch).expect("a short branch");
                    chain.proofs.push((tx, SpvProof { block_height: height, pos, merkle }));
                }
            }
            chain
        }

        /// The verdict about a proof that differs from a good one in one field.
        fn refusals<'a>(
            &self,
            good: &(Transaction, SpvProof),
            forged: impl IntoIterator<Item = BlockProof<'a>>,
        ) -> Vec<ProofError> {
            let (tx, proof) = good;
            let depth = self.tip() + 1 - proof.block_height.get();
            assert_eq!(BlockProof::from(proof).confirmations(tx, self), Ok(depth), "the proof without the fault");
            let refusal = |proof: BlockProof| match proof.confirmations(tx, self) {
                Err(SourceError::Proof(refusal)) => refusal,
                other => panic!("{proof:?}: {other:?}"),
            };
            forged.into_iter().map(refusal).collect()
        }
    }

    impl Chain for TestChain {
        fn tip(&self) -> u32 {
            self.headers.len() as u32 - 1
        }

        fn old(&self) -> bool {
            false
        }

        fn header(&self, height: u32) -> Result<Option<Header>, SourceError> {
            Ok(self.headers.get(height as usize).copied())
        }

        fn unspent(&self, _: OutPoint, _: bool) -> Result<bool, SourceError> {
            unreachable!("a block proof does not ask for an output")
        }
    }

    #[test]
    fn proofs_from_outside() {
        let chain = TestChain::new();
        let depths = chain.proofs.iter().map(|(tx, proof)| BlockProof::from(proof).confirmations(tx, &chain));
        let expected = chain.proofs.iter().map(|(_, proof)| Ok(chain.tip() + 1 - proof.block_height.get()));
        let (depths, expected): (Vec<_>, Vec<_>) = (depths.collect(), expected.collect());
        let fact = format!("{} proofs of 9 blocks give 1 to 9 confirmations", depths.len());
        assert_eq!((depths.first(), depths.last()), (Some(&Ok(9)), Some(&Ok(1))));
        equal("REQ-49", "good-proofs-ok", depths, expected, fact);
    }

    #[test]
    fn a_forged_branch() {
        let chain = TestChain::new();
        let mut refused = vec![];
        for (at, good) in chain.proofs.iter().enumerate() {
            let proof = BlockProof::from(&good.1);
            let mut wrong = vec![[proof.nodes, &[TxMerkleNode::all_zeros()]].concat()];
            for level in 0..proof.nodes.len() {
                let mut nodes = proof.nodes.to_vec();
                nodes[level] = TxMerkleNode::hash(b"another node");
                wrong.push(nodes);
                // without this node, if the position still fits
                if u64::from(proof.position) >> (proof.nodes.len() - 1) == 0 {
                    wrong.push([&proof.nodes[..level], &proof.nodes[level + 1..]].concat());
                }
            }
            refused.extend(chain.refusals(good, wrong.iter().map(|nodes| BlockProof { nodes, ..proof })));
            // the good proof of another transaction of the chain
            let (_, other) = &chain.proofs[(at + 2) % chain.proofs.len()];
            refused.extend(chain.refusals(good, [other.into()]));
        }
        let fact = format!("{} forged branches: {}", refused.len(), refused[0]);
        equal("REQ-49", "forged-branch-refused", refused.clone(), vec![ProofError::Branch; refused.len()], fact);
        // more nodes than a block has levels
        let (tx, proof) = &chain.proofs[0];
        let nodes = vec![TxMerkleNode::all_zeros(); MAX_LEVELS + 1];
        let endless = BlockProof { nodes: &nodes, ..proof.into() };
        assert_eq!(endless.confirmations(tx, &chain), Err(ProofError::Position.into()));
    }

    #[test]
    fn a_forged_height() {
        let (chain, mut found, mut expected) = (TestChain::new(), vec![], vec![]);
        for good in &chain.proofs {
            let proof = BlockProof::from(&good.1);
            let heights: Vec<_> = [0, chain.tip() + 1, u32::MAX].into_iter().chain(1..=chain.tip()).collect();
            let heights = heights.into_iter().filter(|height| *height != proof.height);
            found.extend(chain.refusals(good, heights.clone().map(|height| BlockProof { height, ..proof })));
            expected.extend(heights.map(|h| if h > chain.tip() { ProofError::Height } else { ProofError::Branch }));
        }
        let above = found.iter().filter(|refusal| **refusal == ProofError::Height).count();
        let fact = format!("{} forged heights, {above} of them above the newest block", found.len());
        equal("REQ-49", "forged-height-refused", found, expected, fact);
    }

    #[test]
    fn a_forged_position() {
        let (chain, mut found, mut expected) = (TestChain::new(), vec![], vec![]);
        for good in &chain.proofs {
            let proof = BlockProof::from(&good.1);
            let places = 1 << proof.nodes.len();
            let positions = (0..places + 2).chain([u32::MAX]).filter(|position| *position != proof.position);
            found.extend(chain.refusals(good, positions.clone().map(|position| BlockProof { position, ..proof })));
            // the last node of an odd level stands beside itself, so its transactions have a second place
            let repeated = |level: u32| proof.nodes[level as usize] == node_at(&good.0.compute_txid(), &proof, level);
            expected.extend(positions.map(|position| match (position ^ proof.position).trailing_zeros() {
                _ if position >= places => ProofError::Position,
                // the first level where the path takes the other side
                level if repeated(level) => ProofError::Repeated,
                _ => ProofError::Branch,
            }));
        }
        let second = found.iter().filter(|refusal| **refusal == ProofError::Repeated).count();
        assert!(second > 0);
        let fact = format!("{} forged positions, {second} of them the second place of a repeated node", found.len());
        equal("REQ-49", "forged-position-refused", found, expected, fact);
    }

    /// The node of the path at the level, by the plain rule of Bitcoin.
    fn node_at(txid: &Txid, proof: &BlockProof, level: u32) -> TxMerkleNode {
        let mut node = txid.to_raw_hash();
        for (below, sibling) in proof.nodes.iter().take(level as usize).enumerate() {
            let sibling = sibling.to_raw_hash();
            node = if proof.position >> below & 1 == 1 { parent(sibling, node) } else { parent(node, sibling) };
        }
        TxMerkleNode::from_raw_hash(node)
    }

    #[test]
    fn a_proof_for_a_transaction_of_64_bytes() {
        for (script, verdict) in [(3, Ok(1)), (4, Err(ProofError::NodeSize.into())), (5, Ok(1))] {
            let (tx, mut chain) = (transaction(7, script), TestChain::new());
            let last = chain.headers.len() - 1;
            chain.headers[last].merkle_root = TxMerkleNode::from_raw_hash(tx.compute_txid().to_raw_hash());
            let proof = BlockProof { height: chain.tip(), position: 0, nodes: &[] };
            assert_eq!(proof.confirmations(&tx, &chain), verdict, "{} bytes", tx.base_size());
        }
    }
}
