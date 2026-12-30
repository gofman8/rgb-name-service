//! The two addresses of a log. Both are Taproot outputs without a usable key path.
//!
//!   log address:  tr(H,{multi_a(2,D1,D2,D3),multi_a(2,O1,O2,O3)})
//!   link address: tr(H,multi_a(2,O1,O2,O3))
//!
//! D are the daily keys, O the offline keys. H is the point of BIP 341 whose private key nobody knows.
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL, OP_PUSHNUM_2};
use bitcoin::script::Builder;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo};
use bitcoin::{ScriptBuf, Transaction, TxOut, Witness, XOnlyPublicKey};

/// The point H of BIP 341.
const NO_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e, 0x07, 0x8a, 0x5a,
    0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];
/// The number of signatures that each script asks for.
const SIGNATURES: usize = 2;
/// The bytes of each part of the witness with which two daily keys spend a log coin: two signatures, the place of the
/// third one, the script, and the control block with the hash of the other leaf.
pub const DAILY_WITNESS: [usize; 5] = [64, 64, 0, 104, 33 + NODE];
/// The hash in a control block of a tree with two leaves.
pub const NODE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SpendError {
    #[error("the input has {0} of the {SIGNATURES} signatures by keys of its script")]
    Signatures(usize),
    #[error("the transaction and the outputs that it spends do not fit")]
    Outputs,
    #[error("the script is not in the tree of the address")]
    Script,
}

/// The script that spends a coin of the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaf {
    /// The log address by two daily keys.
    Daily,
    /// The log address by two offline keys.
    Offline,
    /// The link address by two offline keys.
    Link,
}

/// The six public keys behind the addresses of a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogKeys {
    pub daily: [XOnlyPublicKey; 3],
    pub offline: [XOnlyPublicKey; 3],
}

fn two_of(keys: &[XOnlyPublicKey; 3]) -> ScriptBuf {
    let [first, second, third] = keys;
    let script = Builder::new().push_x_only_key(first).push_opcode(OP_CHECKSIG);
    let script = script.push_x_only_key(second).push_opcode(OP_CHECKSIGADD);
    let script = script.push_x_only_key(third).push_opcode(OP_CHECKSIGADD);
    script.push_opcode(OP_PUSHNUM_2).push_opcode(OP_NUMEQUAL).into_script()
}

impl LogKeys {
    fn spend_info(&self, leaf: Leaf) -> TaprootSpendInfo {
        let no_key = XOnlyPublicKey::from_slice(&NO_KEY).expect("the point of BIP 341 is a key");
        let tree = match leaf {
            Leaf::Link => TaprootBuilder::new().add_leaf(0, two_of(&self.offline)),
            Leaf::Daily | Leaf::Offline => {
                let tree = TaprootBuilder::new().add_leaf(1, two_of(&self.daily));
                tree.and_then(|tree| tree.add_leaf(1, two_of(&self.offline)))
            }
        };
        let tree = tree.expect("the depths of the leaves are fixed");
        tree.finalize(&Secp256k1::verification_only(), no_key).expect("the tree is complete")
    }

    /// The script of every log coin.
    pub fn log_address(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(self.spend_info(Leaf::Daily).output_key())
    }

    /// The script of the link coin.
    pub fn link_address(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(self.spend_info(Leaf::Link).output_key())
    }

    /// The keys that sign for a leaf.
    pub fn signers(&self, leaf: Leaf) -> &[XOnlyPublicKey; 3] {
        if leaf == Leaf::Daily { &self.daily } else { &self.offline }
    }

    /// What a signature for this input signs. `spent` are the outputs that the inputs spend, in their order.
    pub fn signature_hash(
        &self,
        tx: &Transaction,
        spent: &[TxOut],
        input: usize,
        leaf: Leaf,
    ) -> Result<Message, SpendError> {
        let script = TapLeafHash::from_script(&two_of(self.signers(leaf)), LeafVersion::TapScript);
        let (mut cache, spent) = (SighashCache::new(tx), Prevouts::All(spent));
        let hash = cache.taproot_script_spend_signature_hash(input, &spent, script, TapSighashType::Default);
        hash.map(|hash| Message::from_digest(hash.to_byte_array())).map_err(|_| SpendError::Outputs)
    }

    /// The witness with two of the signatures. Each one has to sign `hash` with another key of the leaf.
    pub fn witness(&self, leaf: Leaf, hash: &Message, signatures: &[Signature]) -> Result<Witness, SpendError> {
        let secp = Secp256k1::verification_only();
        let keys = self.signers(leaf);
        let mut signed = keys.map(|key| signatures.iter().find(|s| secp.verify_schnorr(s, hash, &key).is_ok()));
        match signed.iter().flatten().count() {
            // the script refuses a third signature
            3 => signed[SIGNATURES] = None,
            SIGNATURES => {}
            other => return Err(SpendError::Signatures(other)),
        }
        // the first key takes its signature from the top of the stack
        let mut witness = Witness::new();
        for signature in signed.into_iter().rev() {
            witness.push(signature.map_or(vec![], |signature| signature.serialize().to_vec()));
        }
        let script = (two_of(keys), LeafVersion::TapScript);
        let control = self.spend_info(leaf).control_block(&script).ok_or(SpendError::Script)?;
        witness.push(script.0);
        witness.push(control.serialize());
        Ok(witness)
    }
}
