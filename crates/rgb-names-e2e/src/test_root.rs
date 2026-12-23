//! A root whose keys the scenario knows.
use bitcoin::key::{Keypair, Secp256k1};
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGADD, OP_CSV, OP_DROP, OP_NUMEQUAL};
use bitcoin::script::Builder;
use bitcoin::secp256k1::{All, Message, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{Script, ScriptBuf, Sequence, Transaction, Witness, XOnlyPublicKey};
use rgb_names::address::{NameAddresses, RootKey, TreeLeaf, Use};
use rgb_names::commit;
use rgb_names::numbers::Numbers;
use rgb_names_chain::{Reading, Source, Unknown, read_name};

use crate::stack::now;
use crate::test_wallet::{Coin, FEE, key_witness, output, unsigned};

const ROOT_SECRET: [u8; 32] = [0x11; 32];
const LEAF_SECRETS: [[u8; 32]; 3] = [[0x21; 32], [0x22; 32], [0x23; 32]];

/// The script tree has a leaf that two of three keys spend, and a leaf for one key after 144 blocks.
pub struct TestRoot {
    secp: Secp256k1<All>,
    authority: Keypair,
    leaf_keys: Vec<Keypair>,
    pub key: RootKey,
    pub contract_id: [u8; 32],
    pub numbers: Numbers,
}

impl TestRoot {
    /// The contract ID starts with the byte and has a different byte at each place.
    pub fn new(byte: u8, numbers: Numbers) -> Self {
        let secp = Secp256k1::new();
        let pair = |secret: &[u8; 32]| Keypair::from_secret_key(&secp, &SecretKey::from_slice(secret).expect("a key"));
        let authority = pair(&ROOT_SECRET);
        let leaf_keys: Vec<_> = LEAF_SECRETS.iter().map(pair).collect();
        let public: Vec<XOnlyPublicKey> = leaf_keys.iter().map(|k| k.x_only_public_key().0).collect();
        let two_of_three = Builder::new()
            .push_x_only_key(&public[0])
            .push_opcode(OP_CHECKSIG)
            .push_x_only_key(&public[1])
            .push_opcode(OP_CHECKSIGADD)
            .push_x_only_key(&public[2])
            .push_opcode(OP_CHECKSIGADD)
            .push_int(2)
            .push_opcode(OP_NUMEQUAL);
        let late = Builder::new()
            .push_int(144)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&public[0])
            .push_opcode(OP_CHECKSIG);
        let leaf = |script: Builder| TreeLeaf {
            depth: 1,
            version: LeafVersion::TapScript.to_consensus(),
            script: script.into_script(),
        };
        let key = RootKey::new(authority.x_only_public_key().0, vec![leaf(two_of_three), leaf(late)]);
        let contract_id = std::array::from_fn(|i| byte.wrapping_add(i as u8));
        TestRoot { secp, authority, leaf_keys, key: key.expect("a complete tree"), contract_id, numbers }
    }

    pub fn addresses(&self, label: &str) -> NameAddresses {
        NameAddresses::new(&self.key, &self.contract_id, label).expect("addresses")
    }

    pub fn commit_value(&self, label: &str, owner: &Script) -> [u8; 32] {
        commit::value(&self.contract_id, label, owner)
    }

    pub fn read_at(&self, source: &dyn Source, label: &str, now: u64) -> Result<Reading, Unknown> {
        read_name(source, &self.key, &self.contract_id, &self.numbers, label, now)
    }

    pub fn read(&self, source: &dyn Source, label: &str) -> Result<Reading, Unknown> {
        self.read_at(source, label, now())
    }

    /// The root authority spends a payment by the key path.
    pub fn spend_by_key(&self, label: &str, address: Use, payment: &Coin, to: &Script) -> Transaction {
        let mut tx = spend(payment, to);
        let key = self.key.keypair(&self.authority, &self.contract_id, label, address).expect("the key pair");
        tx.input[0].witness = key_witness(&self.secp, &tx, 0, std::slice::from_ref(&payment.output), &key);
        tx
    }

    /// Two holders of the leaf keys spend a payment through the script tree.
    pub fn spend_by_script(&self, label: &str, address: Use, payment: &Coin, to: &Script) -> Transaction {
        let mut tx = spend(payment, to);
        let leaf = &self.key.tree()[0];
        let control = self.key.control_block(leaf, &self.contract_id, label, address).expect("the leaf");
        let hash = TapLeafHash::from_script(&leaf.script, LeafVersion::TapScript);
        let spent = [payment.output.clone()];
        let sighash = SighashCache::new(&tx).taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&spent),
            hash,
            TapSighashType::Default,
        );
        let message = Message::from(sighash.expect("a hash"));
        let sign = |key: &Keypair| self.secp.sign_schnorr(&message, key).serialize().to_vec();
        // the first key reads the top of the stack; the empty item is the missing third signature
        tx.input[0].witness = Witness::from_slice(&[
            vec![],
            sign(&self.leaf_keys[1]),
            sign(&self.leaf_keys[0]),
            leaf.script.to_bytes(),
            control.serialize(),
        ]);
        tx
    }
}

fn spend(payment: &Coin, to: &Script) -> Transaction {
    let rest = payment.output.value.to_sat() - FEE / 2;
    unsigned(2, &[(payment, Sequence::ENABLE_RBF_NO_LOCKTIME)], vec![output(rest, ScriptBuf::from(to))])
}
