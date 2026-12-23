//! Proves the place of a transaction in a block.
use std::collections::BTreeSet;

use bitcoin::hashes::{Hash, HashEngine, sha256d};
use bitcoin::{Block, BlockHash, Transaction, TxMerkleNode, Txid};

/// An inner node of a Merkle tree has this size, so a transaction of this size can stand for one.
const NODE_SIZE: usize = 64;
/// No block has more levels.
const MAX_LEVELS: usize = 32;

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
    use super::*;
    use bitcoin::merkle_tree;
    use bitcoin::{Amount, OutPoint, ScriptBuf, TxIn, TxOut, absolute, transaction};

    fn txid(n: usize) -> Txid {
        Txid::hash(&n.to_le_bytes())
    }

    /// The branch of each position of a tree, by the plain rule of Bitcoin.
    fn branches(count: usize) -> (Vec<Vec<TxMerkleNode>>, TxMerkleNode) {
        let mut level: Vec<_> = (0..count).map(|n| txid(n).to_raw_hash()).collect();
        let mut branches = vec![vec![]; count];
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
            for (n, branch) in branches.iter().enumerate() {
                let good: Vec<_> = (0..200).filter(|i| check_branch(&txid(n), *i, branch, &root).is_ok()).collect();
                assert_eq!(good, [u32::try_from(n).expect("an index")], "{count} transactions");
            }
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
        let tx = |script: usize| Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::new(txid(1), 0), ..Default::default() }],
            output: vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from(vec![0x51; script]) }],
        };
        let check = |script| check_size(&tx(script));
        assert_eq!(tx(4).base_size(), NODE_SIZE);
        assert_eq!((check(3), check(4), check(5)), (Ok(()), Err(ProofError::NodeSize), Ok(())));
        // the size does not matter for the ID
        assert_eq!(check_id(&tx(4), &tx(4).compute_txid()), Ok(()));
        assert_eq!(check_id(&tx(4), &txid(1)), Err(ProofError::TransactionId));
    }
}
