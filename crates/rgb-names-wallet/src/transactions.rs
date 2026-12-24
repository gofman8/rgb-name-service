//! The transactions of the wallet: payments, among them the commit, then the claim and the cancel.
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
/// The weight of a signed input that spends an output by its key.
const INPUT_WEIGHT: Weight = Weight::from_wu(230);
/// The most coins that the wallet adds to a transaction. A claim stays below the size limit of its version.
const MAX_COINS: usize = 150;
/// The weight of a signed claim with a change output.
const CLAIM_WEIGHT: Weight = Weight::from_wu(788);
/// The weight of a signed transaction with one input and one output.
const CANCEL_WEIGHT: Weight = Weight::from_wu(444);
/// Without a rate of the user, the fee of a transaction that takes a commit back is at most this part of its value.
const CANCEL_PART: u64 = 4;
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

/// The highest rate whose fee is at most `fee`.
pub fn rate_of(fee: u64, weight: Weight) -> FeeRate {
    let weight = weight.to_vbytes_ceil().saturating_mul(4);
    FeeRate::from_sat_per_kwu(fee.saturating_mul(1_000).checked_div(weight).unwrap_or_default())
}

/// The value of the output that a claim spends: the highest payment, the owner output and a reserve for the fee.
pub fn commit_output_value(payment: u64, rate: FeeRate) -> Result<u64, BuildError> {
    let reserve = fee_of(rate, CLAIM_WEIGHT)?.checked_mul(RESERVE);
    reserve.and_then(|r| r.checked_add(payment)?.checked_add(OWNER_VALUE)).ok_or(BuildError::Amount)
}

/// True if a transaction with this fee can take the place of one with the fee `replaced`.
pub fn replaces(fee: u64, weight: Weight, replaced: u64) -> bool {
    next_fee(None, Some(replaced), weight).is_ok_and(|least| fee >= least)
}

/// An unsigned transaction with key path inputs, of which only the first has the sequence. The rest goes to `change`,
/// or to the fee if it is dust.
fn unsigned(
    version: transaction::Version,
    sequence: Sequence,
    inputs: &[Coin],
    mut output: Vec<TxOut>,
    change: &ScriptBuf,
    fee: impl Fn(Weight) -> Result<u64, BuildError>,
) -> Result<Transaction, BuildError> {
    let placeholder = Witness::from_slice(&[[0; SIGNATURE_SIZE]]);
    let input = |(index, coin): (usize, &Coin)| TxIn {
        previous_output: coin.outpoint,
        sequence: if index == 0 { sequence } else { Sequence::ENABLE_RBF_NO_LOCKTIME },
        witness: placeholder.clone(),
        ..Default::default()
    };
    let available = value(inputs)?;
    let spent = sum(output.iter().map(|o| o.value.to_sat())).ok_or(BuildError::Amount)?;
    output.push(TxOut { value: Amount::ZERO, script_pubkey: change.clone() });
    let lock_time = absolute::LockTime::ZERO;
    let mut tx = Transaction { version, lock_time, input: inputs.iter().enumerate().map(input).collect(), output };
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

/// An unsigned payment to the outputs, then the change. It takes the place of a payment with the fee `replaced`.
pub fn payment(
    inputs: &[Coin],
    outputs: &[TxOut],
    change: &ScriptBuf,
    rate: Option<FeeRate>,
    replaced: Option<u64>,
) -> Result<Transaction, BuildError> {
    let fee = |weight| next_fee(rate, replaced, weight);
    let sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
    unsigned(transaction::Version::TWO, sequence, inputs, outputs.to_vec(), change, fee)
}

/// The outputs of a commit without its change: the value at output 0, and what the claim spends at output 1.
pub fn commit_outputs(value: &[u8; 32], to_claim: TxOut) -> [TxOut; PAID_OUTPUTS] {
    [TxOut { value: Amount::ZERO, script_pubkey: commit::script(value) }, to_claim]
}

/// The index of the output of a commit that the claim spends.
pub const COMMIT_OUTPUT: u32 = 1;
/// The number of outputs of a commit or a claim before the change.
pub const PAID_OUTPUTS: usize = 2;

/// What a claim pays.
pub struct Claim<'a> {
    pub payment: TxOut,
    pub owner: &'a ScriptBuf,
    pub change: &'a ScriptBuf,
    /// The minimum commit age, which the input carries as its relative lock.
    pub lock: u64,
}

/// The unsigned claim: the payment, the owner output, then the change. Its version limits what others can attach. The
/// output of the commit is the first input. It takes the place of a claim with the fee `replaced`. A capped fee is
/// never more than the inputs hold.
pub fn claim(
    inputs: &[Coin],
    claim: &Claim,
    rate: FeeRate,
    replaced: Option<u64>,
    capped: bool,
) -> Result<Transaction, BuildError> {
    let lock = u16::try_from(claim.lock).map_err(|_| BuildError::Lock)?;
    let owner = TxOut { value: Amount::from_sat(OWNER_VALUE), script_pubkey: claim.owner.clone() };
    let paid = claim.payment.value.to_sat().checked_add(OWNER_VALUE).ok_or(BuildError::Amount)?;
    let available = value(inputs)?;
    let highest = available.checked_sub(paid).ok_or(BuildError::Funds { needed: paid, available })?;
    let fee = |weight| Ok(next_fee(Some(rate), replaced, weight)?.min(if capped { highest } else { u64::MAX }));
    let version = transaction::Version(3);
    unsigned(version, Sequence::from_height(lock), inputs, vec![claim.payment.clone(), owner], claim.change, fee)
}

/// The highest fee without a rate of the user for the transaction that takes a commit of this value back, when no claim
/// is on its way. Nobody else can spend the output, so the transaction can wait for its confirmation.
pub fn most_for_cancel(value: u64) -> u64 {
    value / CANCEL_PART
}

/// The estimate, limited by that fee.
pub fn cancel_rate(estimate: FeeRate, value: u64) -> FeeRate {
    estimate.min(rate_of(most_for_cancel(value), CANCEL_WEIGHT))
}

/// The highest fee of a cancel: the rest of its inputs is no dust.
pub fn highest_cancel_fee(inputs: &[Coin]) -> u64 {
    value(inputs).unwrap_or_default().saturating_sub(DUST)
}

/// The unsigned transaction that takes the bitcoin of a commit back. It takes the place of a transaction with the fee
/// `replaced`.
pub fn cancel(
    inputs: &[Coin],
    to: &ScriptBuf,
    rate: Option<FeeRate>,
    replaced: Option<u64>,
) -> Result<Transaction, BuildError> {
    let fee = |weight| Ok(next_fee(rate, replaced, weight)?.min(highest_cancel_fee(inputs)));
    unsigned(transaction::Version::TWO, Sequence::ENABLE_RBF_NO_LOCKTIME, inputs, vec![], to, fee)
}

fn value(coins: &[Coin]) -> Result<u64, BuildError> {
    sum(coins.iter().map(Coin::value)).ok_or(BuildError::Amount)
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

/// Signs the first input, which spends the output of a commit. `inputs` are all inputs of the transaction.
pub fn sign_first(mut tx: Transaction, inputs: &[Coin], key: &Keypair) -> Result<Transaction, BuildError> {
    let secp = Secp256k1::new();
    let spent: Vec<_> = inputs.iter().map(|coin| &coin.output).collect();
    let hash =
        SighashCache::new(&tx).taproot_key_spend_signature_hash(0, &Prevouts::All(&spent), TapSighashType::Default)?;
    let signature = secp.sign_schnorr(&Message::from(hash), &key.tap_tweak(&secp, None).to_keypair());
    let signature = taproot::Signature { signature, sighash_type: TapSighashType::Default };
    if let Some(input) = tx.input.first_mut() {
        input.witness = Witness::p2tr_key_spend(&signature);
    }
    Ok(tx)
}

/// The inputs of a transaction: `inputs`, then the largest coins, only as many as `build` needs. A coin that does not
/// hold the fee of its own input stays out.
pub fn select(
    mut inputs: Vec<Coin>,
    mut coins: Vec<Coin>,
    rate: Option<FeeRate>,
    build: impl Fn(&[Coin]) -> Result<Transaction, BuildError>,
) -> Result<Vec<Coin>, BuildError> {
    let cost = rate.map(|rate| fee_of(rate, INPUT_WEIGHT)).transpose()?.unwrap_or_default();
    coins.retain(|coin| coin.value() > cost);
    coins.sort_by_key(|coin| std::cmp::Reverse((coin.value(), coin.outpoint)));
    let mut more = coins.into_iter().take(MAX_COINS);
    loop {
        match (build(&inputs), more.len()) {
            (Err(BuildError::Funds { .. }), 1..) => inputs.extend(more.next()),
            (result, _) => return result.map(|_| inputs),
        }
    }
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

    /// The weight that the signatures of the inputs add.
    fn signed_weight(tx: &Transaction) -> u64 {
        let signature = u64::try_from(SIGNATURE_SIZE).expect("a size") + 2;
        // an input without a witness still counts one byte beside the marker of the witness
        tx.weight().to_wu() + 2 + tx.input.len() as u64 * signature
    }

    fn claimed(inputs: &[Coin], value: u64, sat: u64, replaced: Option<u64>) -> Result<Transaction, BuildError> {
        let script = |byte| key_script(&key(byte));
        let payment = TxOut { value: Amount::from_sat(value), script_pubkey: script(7) };
        let claim = Claim { payment, owner: &script(8), change: &script(9), lock: 3 };
        super::claim(inputs, &claim, rate(sat), replaced, false)
    }

    #[test]
    fn a_commit_and_its_fee() {
        let coins = [coin(1, 9_000), coin(2, 5_000)];
        let to_claim = TxOut { value: Amount::from_sat(12_000), script_pubkey: key_script(&key(3)) };
        let change = key_script(&key(4));
        let outputs = commit_outputs(&[5; 32], to_claim.clone());
        let built = |sat, replaced| payment(&coins, &outputs, &change, Some(rate(sat)), replaced);
        let tx = built(2, None).expect("a commit");
        assert!(commit::carries(&tx, &[5; 32]) && tx.output[0].script_pubkey == commit::script(&[5; 32]));
        assert_eq!((tx.version.0, tx.output.len(), tx.output[1].clone()), (2, 3, to_claim));
        let paid = fee(&tx, &coins).expect("a fee");
        assert_eq!(paid, signed_weight(&tx).div_ceil(4) * 2);
        assert!(matches!(built(200, None), Err(BuildError::Funds { needed: 12_001.., available: 14_000 })));

        // a second version exceeds the first one by the step of a node, also at the same rate
        let second = fee(&built(2, Some(paid)).expect("a commit"), &coins).expect("a fee");
        assert_eq!(second, paid + signed_weight(&tx).div_ceil(4));
        let weight = Weight::from_wu(signed_weight(&tx));
        assert_eq!([second - 1, second].map(|fee| replaces(fee, weight, paid)), [false, true]);
    }

    #[test]
    fn a_claim_pays_then_owns_then_changes() {
        let coins = [coin(1, commit_output_value(3_000, rate(2)).expect("a value")), coin(2, 90_000)];
        let (own, all) = (&coins[..1], &coins[..]);
        let tx = claimed(own, 2_000, 2, None).expect("a claim");
        assert_eq!((tx.version.0, tx.input[0].sequence), (3, Sequence::from_height(3)));
        assert_eq!(values(&tx)[..2], [2_000, OWNER_VALUE]);
        assert_eq!(fee(&tx, own), Some(signed_weight(&tx).div_ceil(4) * 2));
        assert_eq!(Weight::from_wu(signed_weight(&tx)), CLAIM_WEIGHT);

        // the output of the commit does not hold a high rate, so another coin adds the rest without a lock
        assert!(matches!(claimed(own, 2_000, 500, None), Err(BuildError::Funds { .. })));
        let tx = claimed(all, 2_000, 200, None).expect("a claim");
        assert_eq!(tx.input[1].sequence, Sequence::ENABLE_RBF_NO_LOCKTIME);
        assert_eq!(fee(&tx, all), Some(signed_weight(&tx).div_ceil(4) * 200));

        // without another coin the claim takes at most the rest of its own one
        let script = |byte| key_script(&key(byte));
        let payment = TxOut { value: Amount::from_sat(2_000), script_pubkey: script(7) };
        let claim = Claim { payment, owner: &script(8), change: &script(9), lock: 3 };
        let capped = super::claim(own, &claim, rate(500), None, true).expect("a claim");
        assert_eq!(values(&capped), [2_000, OWNER_VALUE]);
        let value = coins[0].value();
        let poor = claimed(own, value, 2, None);
        assert_eq!(poor, Err(BuildError::Funds { needed: value + OWNER_VALUE, available: value }));
    }

    #[test]
    fn an_estimate_costs_at_most_a_part_of_a_commit() {
        let (coin, to) = ([coin(1, 4_000)], key_script(&key(2)));
        for (estimate, part) in [(2, false), (300, true)] {
            let tx = cancel(&coin, &to, Some(cancel_rate(rate(estimate), 4_000)), None).expect("a cancel");
            assert_eq!(signed_weight(&tx), CANCEL_WEIGHT.to_wu());
            let paid = fee(&tx, &coin).expect("a fee");
            let expected = if part { 990..=most_for_cancel(4_000) } else { 222..=222 };
            assert!(expected.contains(&paid), "{paid} sat at {estimate} sat/vB");
        }
        for most in [0, 1, 999, 1_000] {
            assert!(fee_of(rate_of(most, CLAIM_WEIGHT), CLAIM_WEIGHT).is_ok_and(|fee| fee <= most));
        }
        assert!(rate_of(u64::MAX, CLAIM_WEIGHT) > rate(1_000_000));
    }

    #[test]
    fn a_cancel_replaces_and_never_burns_all() {
        let coin = [coin(1, 10_000)];
        let to = key_script(&key(4));
        let paid = |sat: Option<u64>, replaced| {
            let tx = cancel(&coin, &to, sat.map(rate), replaced).expect("a cancel");
            assert_eq!((tx.input.len(), tx.output.len(), tx.version.0), (1, 1, 2));
            (fee(&tx, &coin).expect("a fee"), signed_weight(&tx).div_ceil(4))
        };
        let (plain, size) = paid(Some(2), None);
        assert_eq!(plain, 2 * size);
        assert_eq!(paid(None, Some(800)).0, 800 + size);
        assert_eq!(paid(Some(2), Some(800)).0, 800 + size);
        assert_eq!(paid(Some(20), Some(800)).0, 20 * size);
        assert_eq!(paid(Some(5_000), None).0, highest_cancel_fee(&coin));
        assert_eq!(paid(None, Some(9_900)).0, 10_000 - DUST);
    }

    #[test]
    fn a_signature_covers_every_input() {
        let coins = [coin(1, 10_000), coin(2, 10_000)];
        let tx = payment(&coins, &[], &key_script(&key(4)), Some(rate(2)), None).expect("a payment");
        let signed = sign_first(tx.clone(), &coins, &key(1)).expect("a signature");
        assert!(!signed.input[0].witness.is_empty() && signed.input[1].witness.is_empty());
        let others = [coins[0].clone(), coin(2, 9_000)];
        assert_ne!(sign_first(tx, &others, &key(1)).expect("a signature").input[0].witness, signed.input[0].witness);
    }

    #[test]
    fn the_largest_coins_come_first_and_only_as_many_as_needed() {
        let coins = vec![coin(1, 2_000), coin(2, 9_000), coin(3, 5_000)];
        let chosen = |own: Vec<Coin>, coins: &[Coin], value, sat| {
            let to = [TxOut { value: Amount::from_sat(value), script_pubkey: key_script(&key(5)) }];
            let change = key_script(&key(6));
            let build = |inputs: &[Coin]| payment(inputs, &to, &change, Some(rate(sat)), None);
            let chosen = select(own, coins.to_vec(), Some(rate(sat)), build);
            chosen.map(|chosen| chosen.iter().map(Coin::value).collect::<Vec<_>>())
        };
        assert_eq!(chosen(vec![], &coins, 5_000, 1), Ok(vec![9_000]));
        assert_eq!(chosen(vec![], &coins, 9_000, 1), Ok(vec![9_000, 5_000]));
        assert_eq!(chosen(vec![], &coins, 15_000, 1), Ok(vec![9_000, 5_000, 2_000]));
        assert!(matches!(chosen(vec![], &coins, 16_000, 1), Err(BuildError::Funds { available: 16_000, .. })));
        assert!(matches!(chosen(vec![], &[], 1_000, 1), Err(BuildError::Funds { available: 0, .. })));
        assert_eq!(chosen(vec![], &coins, u64::MAX, 1), Err(BuildError::Amount));
        // the inputs of the version before stay, and more coins come only if they do not suffice
        assert_eq!(chosen(vec![coin(4, 3_000)], &coins, 1_000, 1), Ok(vec![3_000]));
        assert_eq!(chosen(vec![coin(4, 3_000)], &coins, 5_000, 1), Ok(vec![3_000, 9_000]));

        // 58 vB for each input: at 6 sat/vB an output of 330 sat costs more than it is worth, at 5 sat/vB it does not
        let mut dust: Vec<Coin> = (10..60).map(|byte| coin(byte, 330)).collect();
        dust.push(coin(1, 2_000));
        assert!(matches!(chosen(vec![], &dust, 1_500, 6), Err(BuildError::Funds { available: 2_000, .. })));
        assert!(chosen(vec![], &dust, 1_500, 5).is_ok_and(|chosen| chosen.len() > 1));
        // never more inputs than the limit
        let many = vec![coin(1, 1_000); 200];
        let limit = u64::try_from(MAX_COINS).expect("a number") * 1_000;
        assert!(
            matches!(chosen(vec![], &many, 200_000, 1), Err(BuildError::Funds { available, .. }) if available == limit)
        );
    }
}
