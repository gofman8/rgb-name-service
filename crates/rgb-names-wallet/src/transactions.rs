//! The commit, the claim and the cancel as Bitcoin transactions.
use bitcoin::key::{Keypair, Secp256k1, TapTweak};
use bitcoin::secp256k1::Message;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{
    Amount, FeeRate, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Weight, Witness, absolute, taproot,
    transaction,
};
use rgb_names::commit;

/// The value of an owner output in satoshis.
pub const OWNER_VALUE: u64 = 1_000;
/// Bitcoin Core does not relay a smaller Taproot output.
const DUST: u64 = 330;
/// The weight of a signed claim with a change output.
const CLAIM_WEIGHT: Weight = Weight::from_wu(788);
/// A commit holds the fee of its claim this many times, because the fee rate can rise before the claim.
const RESERVE: u64 = 5;
/// The lowest fee rate by which a replacement has to exceed the transaction before it.
const REPLACEMENT_STEP: FeeRate = FeeRate::from_sat_per_vb_u32(1);
const SIGNATURE_SIZE: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    #[error("{available} sat do not pay the {needed} sat of the transaction")]
    Funds { needed: u64, available: u64 },
    #[error("an amount of the transaction is too large")]
    Amount,
    #[error("the minimum commit age does not fit a relative lock")]
    Lock,
    #[error("the transaction cannot be signed: {0}")]
    Sign(#[from] bitcoin::sighash::TaprootError),
}

/// An output that a transaction of the wallet spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub output: TxOut,
}

impl Coin {
    /// The output of a transaction at an index.
    pub fn of(tx: &Transaction, vout: u32) -> Option<Self> {
        let output = tx.output.get(usize::try_from(vout).ok()?)?.clone();
        Some(Coin { outpoint: OutPoint { txid: tx.compute_txid(), vout }, output })
    }

    fn value(&self) -> u64 {
        self.output.value.to_sat()
    }
}

/// The script of the output of a commit that the key spends.
pub fn key_script(key: &Keypair) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::new(), key.x_only_public_key().0, None)
}

/// The fee of a transaction whose inputs are all in `inputs`.
pub fn fee(tx: &Transaction, inputs: &[Coin]) -> Option<u64> {
    sum(inputs.iter().map(Coin::value))?.checked_sub(sum(tx.output.iter().map(|o| o.value.to_sat()))?)
}

fn sum(mut values: impl Iterator<Item = u64>) -> Option<u64> {
    values.try_fold(0, u64::checked_add)
}

/// The fee for the virtual size, as a node counts it.
pub fn fee_of(rate: FeeRate, weight: Weight) -> Result<u64, BuildError> {
    rate.fee_vb(weight.to_vbytes_ceil()).map(Amount::to_sat).ok_or(BuildError::Amount)
}

/// The value of the output that a claim spends: the highest payment, the owner output and a reserve for the fee.
pub fn commit_output_value(payment: u64, rate: FeeRate) -> Result<u64, BuildError> {
    let reserve = fee_of(rate, CLAIM_WEIGHT)?.checked_mul(RESERVE);
    reserve.and_then(|r| r.checked_add(payment)?.checked_add(OWNER_VALUE)).ok_or(BuildError::Amount)
}

/// An unsigned transaction with key path inputs. The rest goes to `change`, or to the fee if it is dust.
fn unsigned(
    version: transaction::Version,
    sequence: Sequence,
    inputs: &[Coin],
    mut output: Vec<TxOut>,
    change: &ScriptBuf,
    fee: impl Fn(Weight) -> Result<u64, BuildError>,
) -> Result<Transaction, BuildError> {
    let placeholder = Witness::from_slice(&[[0; SIGNATURE_SIZE]]);
    let input = |coin: &Coin| TxIn {
        previous_output: coin.outpoint,
        sequence,
        witness: placeholder.clone(),
        ..Default::default()
    };
    let available = sum(inputs.iter().map(Coin::value)).ok_or(BuildError::Amount)?;
    let spent = sum(output.iter().map(|o| o.value.to_sat())).ok_or(BuildError::Amount)?;
    output.push(TxOut { value: Amount::ZERO, script_pubkey: change.clone() });
    let lock_time = absolute::LockTime::ZERO;
    let mut tx = Transaction { version, lock_time, input: inputs.iter().map(input).collect(), output };
    let rest = |fee: u64| available.checked_sub(spent)?.checked_sub(fee);
    match rest(fee(tx.weight())?).filter(|rest| *rest >= DUST) {
        Some(rest) => {
            let change = tx.output.last_mut().ok_or(BuildError::Amount)?;
            change.value = Amount::from_sat(rest);
        }
        None => {
            tx.output.pop();
            let needed = fee(tx.weight())?;
            if tx.output.is_empty() || rest(needed).is_none() {
                let needed = spent.checked_add(needed).ok_or(BuildError::Amount)?;
                return Err(BuildError::Funds { needed, available });
            }
        }
    }
    for input in &mut tx.input {
        input.witness = Witness::new();
    }
    Ok(tx)
}

/// The unsigned commit: the value at output 0, the output that the claim spends at output 1, then the change.
pub fn commit(
    inputs: &[Coin],
    value: &[u8; 32],
    to_claim: TxOut,
    change: &ScriptBuf,
    rate: FeeRate,
) -> Result<Transaction, BuildError> {
    let output = vec![TxOut { value: Amount::ZERO, script_pubkey: commit::script(value) }, to_claim];
    let fee = |weight| fee_of(rate, weight);
    unsigned(transaction::Version::TWO, Sequence::ENABLE_RBF_NO_LOCKTIME, inputs, output, change, fee)
}

/// The index of the output of a commit that the claim spends.
pub const COMMIT_OUTPUT: u32 = 1;

/// What a claim pays.
pub struct Claim<'a> {
    pub payment: TxOut,
    pub owner: &'a ScriptBuf,
    pub change: &'a ScriptBuf,
    /// The minimum commit age, which the input carries as its relative lock.
    pub lock: u64,
}

/// The signed claim: the payment, the owner output, then the change. Its version limits what others can attach. It
/// takes the place of a claim with the fee `replaced`, and its fee is never more than the coin holds.
pub fn claim(
    coin: &Coin,
    key: &Keypair,
    claim: Claim,
    rate: FeeRate,
    replaced: Option<u64>,
) -> Result<Transaction, BuildError> {
    let lock = u16::try_from(claim.lock).map_err(|_| BuildError::Lock)?;
    let owner = TxOut { value: Amount::from_sat(OWNER_VALUE), script_pubkey: claim.owner.clone() };
    let paid = claim.payment.value.to_sat().checked_add(OWNER_VALUE).ok_or(BuildError::Amount)?;
    let highest = coin.value().checked_sub(paid).ok_or(BuildError::Funds { needed: paid, available: coin.value() })?;
    let fee = |weight| Ok(next_fee(Some(rate), replaced, weight)?.min(highest));
    let version = transaction::Version(3);
    let inputs = std::slice::from_ref(coin);
    let tx = unsigned(version, Sequence::from_height(lock), inputs, vec![claim.payment, owner], claim.change, fee)?;
    signed(tx, coin, key)
}

/// The highest fee of a cancel: the rest of the coin is no dust.
pub fn highest_cancel_fee(coin: &Coin) -> u64 {
    coin.value().saturating_sub(DUST)
}

/// The signed transaction that takes the bitcoin of a commit back. It takes the place of a transaction with the fee
/// `replaced`.
pub fn cancel(
    coin: &Coin,
    key: &Keypair,
    to: &ScriptBuf,
    rate: Option<FeeRate>,
    replaced: Option<u64>,
) -> Result<Transaction, BuildError> {
    let fee = |weight| Ok(next_fee(rate, replaced, weight)?.min(highest_cancel_fee(coin)));
    let inputs = std::slice::from_ref(coin);
    let tx = unsigned(transaction::Version::TWO, Sequence::ENABLE_RBF_NO_LOCKTIME, inputs, vec![], to, fee)?;
    signed(tx, coin, key)
}

/// The fee by the rate, but at least what a node asks for a replacement.
fn next_fee(rate: Option<FeeRate>, replaced: Option<u64>, weight: Weight) -> Result<u64, BuildError> {
    let by_rate = rate.map(|rate| fee_of(rate, weight)).transpose()?.unwrap_or(0);
    let lowest = match replaced {
        Some(fee) => fee.checked_add(fee_of(REPLACEMENT_STEP, weight)?).ok_or(BuildError::Amount)?,
        None => 0,
    };
    Ok(by_rate.max(lowest))
}

fn signed(mut tx: Transaction, coin: &Coin, key: &Keypair) -> Result<Transaction, BuildError> {
    let secp = Secp256k1::new();
    let spent = [&coin.output];
    let hash =
        SighashCache::new(&tx).taproot_key_spend_signature_hash(0, &Prevouts::All(&spent), TapSighashType::Default)?;
    let signature = secp.sign_schnorr(&Message::from(hash), &key.tap_tweak(&secp, None).to_keypair());
    let signature = taproot::Signature { signature, sighash_type: TapSighashType::Default };
    if let Some(input) = tx.input.first_mut() {
        input.witness = Witness::p2tr_key_spend(&signature);
    }
    Ok(tx)
}

/// The coins that together hold the value and the fee of a commit, the largest first. The rest stays untouched.
pub fn select(mut coins: Vec<Coin>, value: u64, rate: FeeRate) -> Result<Vec<Coin>, BuildError> {
    let (placeholder, change) = ([0; 32], ScriptBuf::from(vec![0; 34]));
    let to_claim = TxOut { value: Amount::from_sat(value), script_pubkey: change.clone() };
    coins.sort_by_key(|coin| std::cmp::Reverse((coin.value(), coin.outpoint)));
    let mut last = BuildError::Funds { needed: value, available: 0 };
    for count in 1..=coins.len() {
        let inputs = coins.get(..count).unwrap_or_default();
        match commit(inputs, &placeholder, to_claim.clone(), &change, rate) {
            Ok(_) => {
                coins.truncate(count);
                return Ok(coins);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Txid;
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::SecretKey;

    fn key(byte: u8) -> Keypair {
        let secret = SecretKey::from_slice(&[byte; 32]).expect("a secret key");
        Keypair::from_secret_key(&Secp256k1::new(), &secret)
    }

    fn coin(byte: u8, value: u64) -> Coin {
        let output = TxOut { value: Amount::from_sat(value), script_pubkey: key_script(&key(byte)) };
        Coin { outpoint: OutPoint::new(Txid::from_byte_array([byte; 32]), 1), output }
    }

    fn rate(sat: u64) -> FeeRate {
        FeeRate::from_sat_per_vb(sat).expect("a fee rate")
    }

    fn values(tx: &Transaction) -> Vec<u64> {
        tx.output.iter().map(|output| output.value.to_sat()).collect()
    }

    fn claimed(coin: &Coin, value: u64, sat: u64, replaced: Option<u64>) -> Result<Transaction, BuildError> {
        let script = |byte| key_script(&key(byte));
        let payment = TxOut { value: Amount::from_sat(value), script_pubkey: script(7) };
        let claim = Claim { payment, owner: &script(8), change: &script(9), lock: 3 };
        super::claim(coin, &key(1), claim, rate(sat), replaced)
    }

    #[test]
    fn a_commit_and_its_fee() {
        let coins = [coin(1, 9_000), coin(2, 5_000)];
        let to_claim = TxOut { value: Amount::from_sat(12_000), script_pubkey: key_script(&key(3)) };
        let change = key_script(&key(4));
        let tx = commit(&coins, &[5; 32], to_claim.clone(), &change, rate(2)).expect("a commit");
        assert!(commit::carries(&tx, &[5; 32]) && tx.output[0].script_pubkey == commit::script(&[5; 32]));
        assert_eq!((tx.version.0, tx.output.len(), tx.output[1].clone()), (2, 3, to_claim.clone()));
        let paid = fee(&tx, &coins).expect("a fee");
        // the signatures add 66 weight units for each input and the marker of the witness adds 2
        assert_eq!(paid, (tx.weight().to_wu() + 2 * 66 + 2).div_ceil(4) * 2);

        let refused = commit(&coins, &[5; 32], to_claim, &change, rate(200));
        assert!(matches!(refused, Err(BuildError::Funds { needed: 12_001.., available: 14_000 })));
    }

    #[test]
    fn a_claim_pays_then_owns_then_changes() {
        let coin = coin(1, commit_output_value(3_000, rate(2)).expect("a value"));
        let tx = claimed(&coin, 2_000, 2, None).expect("a claim");
        assert_eq!((tx.version.0, tx.input[0].sequence), (3, Sequence::from_height(3)));
        let paid = fee(&tx, std::slice::from_ref(&coin)).expect("a fee");
        assert_eq!(values(&tx)[..2], [2_000, OWNER_VALUE]);
        assert_eq!(paid, tx.weight().to_wu().div_ceil(4) * 2);
        assert!(tx.weight() <= CLAIM_WEIGHT, "{}", tx.weight());

        // a second version exceeds the first one by the step of a node, also at the same rate
        let second = claimed(&coin, 2_000, 2, Some(paid)).expect("a claim");
        assert_eq!(fee(&second, std::slice::from_ref(&coin)), Some(paid + second.vsize() as u64));
        // a high rate takes at most the rest of the coin
        let dear = claimed(&coin, 2_000, 500, None).expect("a claim");
        assert_eq!(values(&dear), [2_000, OWNER_VALUE]);
        let poor = claimed(&coin, coin.value(), 2, None);
        assert_eq!(poor, Err(BuildError::Funds { needed: coin.value() + OWNER_VALUE, available: coin.value() }));
    }

    #[test]
    fn a_cancel_replaces_and_never_burns_all() {
        let coin = coin(1, 10_000);
        let to = key_script(&key(4));
        let paid = |rate, replaced| {
            let tx = cancel(&coin, &key(1), &to, rate, replaced).expect("a cancel");
            assert_eq!((tx.input.len(), tx.output.len(), tx.version.0), (1, 1, 2));
            (fee(&tx, std::slice::from_ref(&coin)).expect("a fee"), tx.vsize() as u64)
        };
        let (plain, size) = paid(Some(rate(2)), None);
        assert_eq!(plain, 2 * size);
        assert_eq!(paid(None, Some(800)).0, 800 + size);
        assert_eq!(paid(Some(rate(2)), Some(800)).0, 800 + size);
        assert_eq!(paid(Some(rate(20)), Some(800)).0, 20 * size);
        assert_eq!(paid(Some(rate(5_000)), None).0, highest_cancel_fee(&coin));
        assert_eq!(paid(None, Some(9_900)).0, 10_000 - DUST);
    }

    #[test]
    fn the_largest_coins_come_first() {
        let coins = vec![coin(1, 2_000), coin(2, 9_000), coin(3, 5_000)];
        let chosen =
            |value| select(coins.clone(), value, rate(1)).map(|c| c.iter().map(Coin::value).collect::<Vec<_>>());
        assert_eq!(chosen(5_000), Ok(vec![9_000]));
        assert_eq!(chosen(9_000), Ok(vec![9_000, 5_000]));
        assert_eq!(chosen(15_000), Ok(vec![9_000, 5_000, 2_000]));
        assert!(matches!(chosen(16_000), Err(BuildError::Funds { available: 16_000, .. })));
        assert_eq!(select(vec![], 1, rate(1)), Err(BuildError::Funds { needed: 1, available: 0 }));
        assert!(matches!(chosen(u64::MAX), Err(BuildError::Amount)));
    }
}
