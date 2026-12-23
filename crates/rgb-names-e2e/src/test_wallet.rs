//! A Bitcoin wallet with one Taproot key that builds each transaction itself.
use bitcoin::key::{Keypair, Secp256k1, TapTweak};
use bitcoin::secp256k1::{All, Message, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{
    Amount, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute, taproot, transaction,
};
use rgb_names::address::NameAddresses;
use rgb_names::commit;

use crate::stack::Stack;

/// The fee of each transaction of this wallet, in satoshis.
pub const FEE: u64 = 1_000;
/// The value of an owner output, in satoshis.
pub const OWNER_VALUE: u64 = 1_000;

/// An output that a key of the scenario spends.
#[derive(Clone, Debug)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub output: TxOut,
}

pub struct TestWallet {
    secp: Secp256k1<All>,
    key: Keypair,
}

impl TestWallet {
    /// The secret key repeats one byte.
    pub fn new(byte: u8) -> Self {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[byte; 32]).expect("a secret key");
        TestWallet { key: Keypair::from_secret_key(&secp, &secret), secp }
    }

    pub fn script(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr(&self.secp, self.key.x_only_public_key().0, None)
    }

    /// Mines two blocks that give this wallet confirmed coins of one value.
    pub fn fund(&self, stack: &Stack, count: usize, value: u64) -> Vec<Coin> {
        let sum = value * count as u64 + FEE + 200 * count as u64;
        let payment = stack.pay(&self.script(), Amount::from_sat(sum));
        stack.mine(1);
        let coin = coins(&payment, &self.script()).remove(0);
        let split = self.sign(2, &[(&coin, Sequence::MAX)], vec![output(value, self.script()); count]);
        stack.block(&[&split]);
        coins(&split, &self.script())
    }

    /// Spends coins of this wallet by the key path.
    pub fn sign(&self, version: i32, inputs: &[(&Coin, Sequence)], outputs: Vec<TxOut>) -> Transaction {
        let mut tx = unsigned(version, inputs, outputs);
        let spent: Vec<_> = inputs.iter().map(|(coin, _)| coin.output.clone()).collect();
        let key = self.key.tap_tweak(&self.secp, None).to_keypair();
        for index in 0..inputs.len() {
            tx.input[index].witness = key_witness(&self.secp, &tx, index, &spent, &key);
        }
        tx
    }

    /// The commit at output 0 and the coin of output 1, which the claim spends.
    pub fn commit(&self, coin: &Coin, value: &[u8; 32]) -> (Transaction, Coin) {
        let rest = coin.output.value.to_sat() - FEE;
        let outputs = vec![output(0, commit::script(value)), output(rest, self.script())];
        let tx = self.sign(2, &[(coin, Sequence::ENABLE_RBF_NO_LOCKTIME)], outputs);
        let coin = coins(&tx, &self.script()).remove(0);
        (tx, coin)
    }

    /// A version 3 transaction: the payment, the owner output, then the change.
    pub fn claim(&self, coin: &Coin, addresses: &NameAddresses, paid: u64, owner: &Script) -> Transaction {
        let rest = coin.output.value.to_sat() - paid - OWNER_VALUE - FEE;
        let payment = output(paid, addresses.claim.clone());
        let outputs = vec![payment, output(OWNER_VALUE, owner.into()), output(rest, self.script())];
        self.sign(3, &[(coin, Sequence::ENABLE_RBF_NO_LOCKTIME)], outputs)
    }

    pub fn renewal(&self, coin: &Coin, addresses: &NameAddresses, paid: u64) -> Transaction {
        let rest = coin.output.value.to_sat() - paid - FEE;
        let outputs = vec![output(paid, addresses.renewal.clone()), output(rest, self.script())];
        self.sign(2, &[(coin, Sequence::ENABLE_RBF_NO_LOCKTIME)], outputs)
    }
}

pub fn output(sat: u64, script_pubkey: ScriptBuf) -> TxOut {
    TxOut { value: Amount::from_sat(sat), script_pubkey }
}

/// A script of four bytes that anybody can spend.
pub fn pay_to_anchor() -> ScriptBuf {
    ScriptBuf::from(vec![0x51, 0x02, 0x4e, 0x73])
}

/// The outputs of a transaction with the script.
pub fn coins(tx: &Transaction, script: &Script) -> Vec<Coin> {
    let txid = tx.compute_txid();
    let coin = |(vout, output): (u32, &TxOut)| Coin { outpoint: OutPoint { txid, vout }, output: output.clone() };
    (0..).zip(&tx.output).filter(|(_, output)| *output.script_pubkey == *script).map(coin).collect()
}

pub(crate) fn unsigned(version: i32, inputs: &[(&Coin, Sequence)], output: Vec<TxOut>) -> Transaction {
    let input = |(coin, sequence): &(&Coin, Sequence)| TxIn {
        previous_output: coin.outpoint,
        sequence: *sequence,
        ..Default::default()
    };
    Transaction {
        version: transaction::Version(version),
        lock_time: absolute::LockTime::ZERO,
        input: inputs.iter().map(input).collect(),
        output,
    }
}

/// The witness of a key path spend with the tweaked key.
pub(crate) fn key_witness(
    secp: &Secp256k1<All>,
    tx: &Transaction,
    index: usize,
    spent: &[TxOut],
    key: &Keypair,
) -> Witness {
    let mut cache = SighashCache::new(tx);
    let hash = cache.taproot_key_spend_signature_hash(index, &Prevouts::All(spent), TapSighashType::Default);
    let signature = secp.sign_schnorr(&Message::from(hash.expect("a hash")), key);
    Witness::p2tr_key_spend(&taproot::Signature { signature, sighash_type: TapSighashType::Default })
}
