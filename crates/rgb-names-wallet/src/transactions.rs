//! The transactions that only move bitcoin: a payment, its next version, and one that takes a payment back.
use bitcoin::secp256k1::Secp256k1;
use bitcoin::sighash::Prevouts;
use bitcoin::{
    Amount, FeeRate, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Weight, Witness, absolute,
    transaction,
};
use rgb_lib::bdk_wallet::miniscript::Interpreter;

/// The value of an output that takes an asset, in satoshis.
pub const ASSET_VALUE: u64 = 1_000;
/// Bitcoin Core does not relay a smaller Taproot output.
pub(crate) const DUST: u64 = 330;
/// The weight of a signed input that spends an output by its key.
const INPUT_WEIGHT: Weight = Weight::from_wu(230);
/// The most coins that the wallet adds to a transaction.
const MAX_COINS: usize = 150;
/// The lowest fee rate by which a replacement has to exceed the transaction before it.
const REPLACEMENT_STEP: FeeRate = FeeRate::from_sat_per_vb_u32(1);
pub(crate) const SIGNATURE_SIZE: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    #[error("{available} sat do not pay the {needed} sat of the transaction")]
    Funds { needed: u64, available: u64 },
    #[error("an amount of the transaction is too large")]
    Amount,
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

    pub(crate) fn value(&self) -> u64 {
        self.output.value.to_sat()
    }
}

/// The fee of a transaction whose inputs are all in `inputs`.
pub fn fee(tx: &Transaction, inputs: &[Coin]) -> Option<u64> {
    fee_of_spent(tx, inputs.iter().map(|coin| &coin.output))
}

/// The fee of a transaction that spends exactly these outputs.
pub fn fee_of_spent<'a>(tx: &Transaction, spent: impl Iterator<Item = &'a TxOut>) -> Option<u64> {
    let value = |output: &TxOut| output.value.to_sat();
    sum(spent.map(value))?.checked_sub(sum(tx.output.iter().map(value))?)
}

/// True if each input from this index on has every signature that its output wants. `spent` are the outputs that all
/// inputs spend.
pub fn is_signed(tx: &Transaction, spent: &[TxOut], from: usize) -> bool {
    let (secp, all) = (Secp256k1::verification_only(), Prevouts::All(spent));
    spent.len() == tx.input.len()
        && (from..spent.len()).all(|n| {
            let (input, script) = (&tx.input[n], &spent[n].script_pubkey);
            let read =
                Interpreter::from_txdata(script, &input.script_sig, &input.witness, input.sequence, tx.lock_time);
            read.is_ok_and(|read| read.iter(&secp, tx, n, &all).all(|part| part.is_ok()))
        })
}

fn sum(mut values: impl Iterator<Item = u64>) -> Option<u64> {
    values.try_fold(0, u64::checked_add)
}

/// The fee for the virtual size, as a node counts it.
pub fn fee_of(rate: FeeRate, weight: Weight) -> Result<u64, BuildError> {
    rate.fee_vb(weight.to_vbytes_ceil()).map(Amount::to_sat).ok_or(BuildError::Amount)
}

/// True if an output gives the script these satoshis and those of the output with a token, which the transaction spends.
pub fn gives(tx: &Transaction, to: &Script, token: &TxOut, satoshis: u64) -> bool {
    let wanted = token.value.to_sat().saturating_add(satoshis);
    tx.output.iter().any(|output| *output.script_pubkey == *to && output.value.to_sat() == wanted)
}

/// True if a transaction with this fee can take the place of one with the fee `replaced`.
pub fn replaces(fee: u64, weight: Weight, replaced: u64) -> bool {
    next_fee(None, Some(replaced), weight).is_ok_and(|least| fee >= least)
}

/// An unsigned payment to the outputs. The rest goes to `change`, or to the fee if it is dust. It takes the place of a
/// payment with the fee `replaced`.
pub fn payment(
    inputs: &[Coin],
    outputs: &[TxOut],
    change: &ScriptBuf,
    rate: Option<FeeRate>,
    replaced: Option<u64>,
) -> Result<Transaction, BuildError> {
    let fee = |weight| next_fee(rate, replaced, weight);
    let placeholder = Witness::from_slice(&[[0; SIGNATURE_SIZE]]);
    let input = |coin: &Coin| TxIn {
        previous_output: coin.outpoint,
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: placeholder.clone(),
        ..Default::default()
    };
    let (available, mut output) = (value(inputs)?, outputs.to_vec());
    let spent = sum(output.iter().map(|o| o.value.to_sat())).ok_or(BuildError::Amount)?;
    output.push(TxOut { value: Amount::ZERO, script_pubkey: change.clone() });
    let (version, lock_time) = (transaction::Version::TWO, absolute::LockTime::ZERO);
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
    use bitcoin::key::{Keypair, Secp256k1};

    fn script(byte: u8) -> ScriptBuf {
        let key = Keypair::from_seckey_slice(&Secp256k1::new(), &[byte; 32]).expect("a secret key");
        ScriptBuf::new_p2tr(&Secp256k1::new(), key.x_only_public_key().0, None)
    }

    fn coin(byte: u8, value: u64) -> Coin {
        let output = TxOut { value: Amount::from_sat(value), script_pubkey: script(byte) };
        Coin { outpoint: OutPoint::new(Txid::from_byte_array([byte; 32]), 1), output }
    }

    fn rate(sat: u64) -> FeeRate {
        FeeRate::from_sat_per_vb(sat).expect("a fee rate")
    }

    /// The weight that the signatures of the inputs add.
    fn signed_weight(tx: &Transaction) -> u64 {
        let signature = u64::try_from(SIGNATURE_SIZE).expect("a size") + 2;
        // an input without a witness still counts one byte beside the marker of the witness
        tx.weight().to_wu() + 2 + tx.input.len() as u64 * signature
    }

    #[test]
    fn a_payment_and_its_next_version() {
        let coins = [coin(1, 9_000), coin(2, 5_000)];
        let output = TxOut { value: Amount::from_sat(12_000), script_pubkey: script(3) };
        let built =
            |sat, replaced| payment(&coins, std::slice::from_ref(&output), &script(4), Some(rate(sat)), replaced);
        let tx = built(2, None).expect("a payment");
        assert_eq!((tx.version.0, tx.output.len(), &tx.output[0]), (2, 2, &output));
        assert!(tx.input.iter().all(|input| input.sequence == Sequence::ENABLE_RBF_NO_LOCKTIME));
        let paid = fee(&tx, &coins).expect("a fee");
        assert_eq!(paid, signed_weight(&tx).div_ceil(4) * 2);
        assert!(matches!(built(200, None), Err(BuildError::Funds { needed: 12_001.., available: 14_000 })));

        // a second version exceeds the first one by the step of a node, also at the same rate
        let second = fee(&built(2, Some(paid)).expect("a payment"), &coins).expect("a fee");
        assert_eq!(second, paid + signed_weight(&tx).div_ceil(4));
        let weight = Weight::from_wu(signed_weight(&tx));
        assert_eq!([second - 1, second].map(|fee| replaces(fee, weight, paid)), [false, true]);
    }

    #[test]
    fn a_rest_below_the_dust_limit_goes_to_the_fee() {
        let coins = [coin(1, 10_000)];
        let to = |value| [TxOut { value: Amount::from_sat(value), script_pubkey: script(3) }];
        let outputs = |value| payment(&coins, &to(value), &script(4), Some(rate(1)), None).map(|tx| tx.output.len());
        assert_eq!([outputs(9_000), outputs(9_600)], [Ok(2), Ok(1)]);
        // nothing pays for a transaction that takes everything back
        assert!(matches!(payment(&coins, &[], &script(4), Some(rate(500)), None), Err(BuildError::Funds { .. })));
    }

    #[test]
    fn the_largest_coins_come_first_and_only_as_many_as_needed() {
        let coins = vec![coin(1, 2_000), coin(2, 9_000), coin(3, 5_000)];
        let chosen = |own: Vec<Coin>, coins: &[Coin], value, sat| {
            let to = [TxOut { value: Amount::from_sat(value), script_pubkey: script(5) }];
            let change = script(6);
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
