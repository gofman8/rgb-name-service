//! A payer with a test key. It builds the append of a renewal that holds the payment, and signs its own inputs.
use bitcoin::absolute::LockTime;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::Signature;
use bitcoin::transaction::Version;
use bitcoin::{OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Witness, XOnlyPublicKey};
use rgb_names::audit_log::Log;
use rgb_names::audit_log::writer::paid_append;
use rgbstd::containers::WitnessBundle;

use crate::registrar::key_pair;

#[derive(Clone, Copy, Debug)]
pub struct TestPayer(Keypair);

impl TestPayer {
    /// The secret key repeats this byte.
    pub fn new(byte: u8) -> Self {
        TestPayer(key_pair(byte))
    }

    /// The internal key of its script.
    pub fn key(&self) -> XOnlyPublicKey {
        self.0.x_only_public_key().0
    }

    /// The Taproot script that this key alone spends.
    pub fn script(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr(&Secp256k1::new(), self.key(), None)
    }

    /// Signs each input behind the log coin. `spent` are the outputs that all inputs spend.
    pub fn sign(&self, tx: &mut Transaction, spent: &[TxOut]) {
        (1..tx.input.len()).for_each(|n| self.sign_input(tx, spent, n));
    }

    fn sign_input(&self, tx: &mut Transaction, spent: &[TxOut], n: usize) {
        let (secp, key) = (Secp256k1::new(), self.0.tap_tweak(&Secp256k1::new(), None));
        let (prevouts, sighash_type) = (Prevouts::All(spent), TapSighashType::Default);
        let hash = SighashCache::new(&*tx).taproot_key_spend_signature_hash(n, &prevouts, sighash_type);
        let message = Message::from(hash.expect("an output for each input"));
        let signature = secp.sign_schnorr_no_aux_rand(&message, &key.to_keypair());
        tx.input[n].witness = Witness::p2tr_key_spend(&Signature { signature, sighash_type });
    }

    /// An ordinary payment with these outputs. It spends this coin alone, which stands at `spent`.
    pub fn spend(&self, coin: OutPoint, spent: &TxOut, output: Vec<TxOut>) -> Transaction {
        self.spend_all(&[(coin, spent.clone())], output)
    }

    /// The same with several coins.
    pub fn spend_all(&self, coins: &[(OutPoint, TxOut)], output: Vec<TxOut>) -> Transaction {
        let input = coins.iter().map(|(coin, _)| TxIn { previous_output: *coin, ..Default::default() }).collect();
        let mut tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output };
        let spent: Vec<_> = coins.iter().map(|(_, output)| output.clone()).collect();
        (0..coins.len()).for_each(|n| self.sign_input(&mut tx, &spent, n));
        tx
    }

    /// The next append of the log with this entry, these coins of the payer and these outputs behind the next log coin,
    /// which is like `last`, the last one. The rest is the fee. The log has not signed it.
    pub fn append(
        &self,
        log: &Log,
        entry: &[u8],
        last: &TxOut,
        coins: &[(OutPoint, TxOut)],
        outputs: &[TxOut],
        newest_block: u32,
    ) -> WitnessBundle {
        let places: Vec<_> = coins.iter().map(|(coin, _)| *coin).collect();
        let witness = paid_append(log, entry, last.value, &places, outputs, newest_block);
        let mut witness = witness.expect("a log with an append right");
        let spent: Vec<_> = [last].into_iter().chain(coins.iter().map(|(_, output)| output)).cloned().collect();
        self.sign(&mut witness.tx, &spent);
        witness
    }
}
