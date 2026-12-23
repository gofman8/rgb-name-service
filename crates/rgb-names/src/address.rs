//! The claim address and the renewal address of a label, and the keys that spend them.
use bitcoin::key::{Keypair, TapTweak};
use bitcoin::secp256k1::{Scalar, Secp256k1};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapNodeHash, TaprootBuilder, TaprootBuilderError, TaprootSpendInfo};
use bitcoin::{ScriptBuf, XOnlyPublicKey};

use crate::hash::{TAG_CLAIM, TAG_RENEWAL, label_hash, tagged};

/// One leaf of the script tree, in depth-first order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeLeaf {
    pub depth: u8,
    pub version: u8,
    pub script: ScriptBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TreeError {
    #[error("the script tree has a leaf with a wrong version")]
    LeafVersion,
    #[error("the script tree has a leaf below the depth 128")]
    Depth,
    #[error("the script tree is not complete, or its leaves are not in depth-first order")]
    Incomplete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    #[error("the root key has no valid tweak for this label")]
    Tweak,
    #[error("the key pair does not hold the root key")]
    OtherKey,
    #[error("the script tree of the root does not have this leaf")]
    NoLeaf,
}

/// The two addresses of a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    Claim,
    Renewal,
}

impl Use {
    fn tag(self) -> &'static str {
        match self {
            Use::Claim => TAG_CLAIM,
            Use::Renewal => TAG_RENEWAL,
        }
    }
}

/// The root key and its script tree. An empty tree allows the key path only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootKey {
    key: XOnlyPublicKey,
    tree: Vec<TreeLeaf>,
    merkle_root: Option<TapNodeHash>,
}

impl RootKey {
    /// Refuses a tree that is not complete.
    pub fn new(key: XOnlyPublicKey, tree: Vec<TreeLeaf>) -> Result<Self, TreeError> {
        let merkle_root = spend_info(&tree, key)?.merkle_root();
        Ok(RootKey { key, tree, merkle_root })
    }

    pub fn key(&self) -> XOnlyPublicKey {
        self.key
    }

    pub fn tree(&self) -> &[TreeLeaf] {
        &self.tree
    }

    fn tweak(&self, contract_id: &[u8; 32], label: &str, address: Use) -> Result<Scalar, AddressError> {
        let hash = tagged(address.tag(), &[&self.key.serialize(), contract_id, &label_hash(label)]);
        Scalar::from_be_bytes(hash).map_err(|_| AddressError::Tweak)
    }

    fn internal_key(&self, contract_id: &[u8; 32], label: &str, address: Use) -> Result<XOnlyPublicKey, AddressError> {
        let tweak = self.tweak(contract_id, label, address)?;
        let tweaked = self.key.add_tweak(&Secp256k1::verification_only(), &tweak);
        tweaked.map(|(key, _)| key).map_err(|_| AddressError::Tweak)
    }

    fn script(&self, contract_id: &[u8; 32], label: &str, address: Use) -> Result<ScriptBuf, AddressError> {
        let internal = self.internal_key(contract_id, label, address)?;
        Ok(ScriptBuf::new_p2tr(&Secp256k1::verification_only(), internal, self.merkle_root))
    }

    /// The key pair of the root authority that spends an address of the label by the key path.
    pub fn keypair(
        &self,
        root: &Keypair,
        contract_id: &[u8; 32],
        label: &str,
        address: Use,
    ) -> Result<Keypair, AddressError> {
        if root.x_only_public_key().0 != self.key {
            return Err(AddressError::OtherKey);
        }
        let secp = Secp256k1::verification_only();
        let tweak = self.tweak(contract_id, label, address)?;
        let internal = root.add_xonly_tweak(&secp, &tweak).map_err(|_| AddressError::Tweak)?;
        Ok(internal.tap_tweak(&secp, self.merkle_root).to_keypair())
    }

    /// The control block that spends an address of the label by a leaf. The leaf is the same for every label.
    pub fn control_block(
        &self,
        leaf: &TreeLeaf,
        contract_id: &[u8; 32],
        label: &str,
        address: Use,
    ) -> Result<ControlBlock, AddressError> {
        let version = LeafVersion::from_consensus(leaf.version).map_err(|_| AddressError::NoLeaf)?;
        let internal = self.internal_key(contract_id, label, address)?;
        let info = spend_info(&self.tree, internal).map_err(|_| AddressError::NoLeaf)?;
        info.control_block(&(leaf.script.clone(), version)).ok_or(AddressError::NoLeaf)
    }
}

fn spend_info(tree: &[TreeLeaf], internal: XOnlyPublicKey) -> Result<TaprootSpendInfo, TreeError> {
    let mut builder = TaprootBuilder::new();
    for leaf in tree {
        let version = LeafVersion::from_consensus(leaf.version).map_err(|_| TreeError::LeafVersion)?;
        builder = builder.add_leaf_with_ver(leaf.depth, leaf.script.clone(), version).map_err(|e| match e {
            TaprootBuilderError::InvalidMerkleTreeDepth(_) => TreeError::Depth,
            _ => TreeError::Incomplete,
        })?;
    }
    builder.finalize(&Secp256k1::verification_only(), internal).map_err(|_| TreeError::Incomplete)
}

/// The scripts of the two addresses of a label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameAddresses {
    pub claim: ScriptBuf,
    pub renewal: ScriptBuf,
}

impl NameAddresses {
    pub fn new(root: &RootKey, contract_id: &[u8; 32], label: &str) -> Result<Self, AddressError> {
        Ok(NameAddresses {
            claim: root.script(contract_id, label, Use::Claim)?,
            renewal: root.script(contract_id, label, Use::Renewal)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(leaves: &[(u8, u8)]) -> Result<RootKey, TreeError> {
        // the x coordinate of the generator point
        let key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".parse().expect("a key");
        let script = |i: usize| ScriptBuf::from(vec![0x51; i + 1]);
        let leaf = |(i, &(depth, version))| TreeLeaf { depth, version, script: script(i) };
        RootKey::new(key, leaves.iter().enumerate().map(leaf).collect())
    }

    #[test]
    fn complete_trees() {
        for leaves in [&[][..], &[(0, 0xc0)], &[(1, 0xc0), (1, 0xc0)], &[(1, 0xc0), (3, 0xfa), (3, 0xc0), (2, 0xc0)]] {
            let root = tree(leaves).expect("a complete tree");
            assert_eq!((root.tree().len(), root.merkle_root.is_some()), (leaves.len(), !leaves.is_empty()));
        }
        let mut deepest: Vec<_> = (1..=128).map(|depth| (depth, 0xc0)).collect();
        deepest.push((128, 0xc0));
        assert!(tree(&deepest).is_ok());
    }

    #[test]
    fn trees_that_a_root_cannot_have() {
        let incomplete: [&[_]; 5] = [
            &[(1, 0xc0)],
            &[(0, 0xc0), (0, 0xc0)],
            &[(1, 0xc0), (2, 0xc0)],
            &[(1, 0xc0), (1, 0xc0), (1, 0xc0)],
            &[(2, 0xc0), (1, 0xc0), (2, 0xc0)],
        ];
        for leaves in incomplete {
            assert_eq!(tree(leaves), Err(TreeError::Incomplete), "{leaves:?}");
        }
        assert_eq!(tree(&[(129, 0xc0)]), Err(TreeError::Depth));
        // the prefix of an annex and an odd version
        assert_eq!(tree(&[(0, 0x50)]), Err(TreeError::LeafVersion));
        assert_eq!(tree(&[(0, 0xc1)]), Err(TreeError::LeafVersion));
    }
}
