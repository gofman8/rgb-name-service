//! The next append of a log with the payment for its line in the same transaction. The payer builds it and signs its own
//! inputs. The registrar signs the log coin last, and without these signatures nobody can send it.
use std::collections::HashMap;

use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{Amount, FeeRate, OutPoint, Psbt, ScriptBuf, Transaction, TxIn, TxOut, Witness, XOnlyPublicKey};
use rgb_lib::Assignment;
use rgb_lib::bdk_wallet::SignOptions;
use rgb_lib::wallet::rust_only::{Exchange, Given};
use rgb_names::audit_log::writer::{append_bundle, append_in, paid_append};
use rgb_names::audit_log::{DAILY_WITNESS, Log, file};
use rgbstd::containers::WitnessBundle;

use super::exchange::{LEAST_CHANGE, Price, options, recipient};
use super::sale::transaction_of;
use super::{RECEIVE_TIME, Rgb};
use crate::error::WalletError;
use crate::transactions::{ASSET_VALUE, BuildError, Coin, DUST, SIGNATURE_SIZE, fee_of, select};

/// The virtual size of an append with one coin of units and one of bitcoin.
const APPEND_SIZE: u64 = 500;
/// The length of the script of a commitment, of a log address and of an address of a wallet.
const SCRIPT_SIZE: usize = 34;

/// The most bytes that a registrar gives the append of one line in the file of its log.
pub const MOST_IN_FILE: usize = 2_048;
/// The bytes that the signatures of the log take in this file.
const LOG_WITNESS: usize = 304;

/// An append that the payer builds.
#[derive(Clone, Copy, Debug)]
pub struct AppendOrder<'a> {
    /// The log up to its last operation.
    pub log: &'a Log,
    /// The value of the last log coin.
    pub value: Amount,
    pub entry: &'a [u8],
    pub newest_block: u32,
    /// Bitcoin of this wallet that the append spends in every case.
    pub always: &'a [Coin],
    pub price: Price<'a>,
    /// The confirmations after which rgb-lib counts the payment as settled.
    pub confirmations: u8,
    pub fee_rate: u64,
}

/// An append with every signature of its payer. Nobody else has it yet.
#[derive(Clone, Debug)]
pub struct BuiltAppend {
    pub witness: WitnessBundle,
    /// The bitcoin of this wallet that it spends.
    pub coins: Vec<OutPoint>,
    /// The internal key of each input behind the log coin. They show the registrar that no input hides a script.
    pub keys: Vec<XOnlyPublicKey>,
    /// The signed PSBT of a payment in units. [`Rgb::end_payment`] writes its transfer file.
    pub psbt: Option<String>,
}

/// The bytes that an append takes in the file of its log, with the signatures of the registrar and with its block proof.
pub fn size_in_file(witness: &WitnessBundle) -> usize {
    file::size(witness).saturating_add(LOG_WITNESS)
}

/// What a payer in units pays in bitcoin: the fee, the output of the units, and one for their change.
pub(crate) fn unit_costs(fee_rate: u64) -> u64 {
    APPEND_SIZE.saturating_mul(fee_rate).saturating_add(2 * ASSET_VALUE)
}

/// The weight of the witness that spends a log coin: the number of its items, and each item behind its length.
fn log_witness() -> u64 {
    (1 + DAILY_WITNESS.iter().map(|length| 1 + length).sum::<usize>()) as u64
}

fn pay(value: u64, script_pubkey: ScriptBuf) -> TxOut {
    TxOut { value: Amount::from_sat(value), script_pubkey }
}

/// The transaction with these coins and outputs of the payer, as large as with every signature.
fn whole(coins: &[Coin], outputs: &[TxOut]) -> Transaction {
    let input = |witness| TxIn { witness, ..TxIn::default() };
    let log = input(Witness::from_slice(&DAILY_WITNESS.map(|length| vec![0; length])));
    let own = coins.iter().map(|_| input(Witness::from_slice(&[[0; SIGNATURE_SIZE]])));
    let first = || pay(0, ScriptBuf::from(vec![0; SCRIPT_SIZE]));
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: [log].into_iter().chain(own).collect(),
        output: [first(), first()].into_iter().chain(outputs.iter().cloned()).collect(),
    }
}

/// The outputs of a payer in bitcoin: the price, and the change if it is no dust.
fn outputs_for(coins: &[Coin], price: &TxOut, change: &ScriptBuf, rate: FeeRate) -> Result<Vec<TxOut>, BuildError> {
    let sum = coins.iter().try_fold(0u64, |sum, coin| sum.checked_add(coin.output.value.to_sat()));
    let available = sum.ok_or(BuildError::Amount)?;
    let needed = |outputs: &[TxOut]| {
        let fee = fee_of(rate, whole(coins, outputs).weight())?;
        price.value.to_sat().checked_add(fee).ok_or(BuildError::Amount)
    };
    let mut outputs = vec![price.clone(), pay(0, change.clone())];
    if let Some(rest) = available.checked_sub(needed(&outputs)?).filter(|rest| *rest >= DUST) {
        outputs[1].value = Amount::from_sat(rest);
        return Ok(outputs);
    }
    outputs.pop();
    let needed = needed(&outputs)?;
    if available < needed { Err(BuildError::Funds { needed, available }) } else { Ok(outputs) }
}

/// The coins of an append in bitcoin, `always` and only as many more as it needs, and the outputs of the payer.
pub(crate) fn parts(
    always: &[Coin],
    from: &[Coin],
    price: &TxOut,
    change: &ScriptBuf,
    fee_rate: u64,
) -> Result<(Vec<Coin>, Vec<TxOut>), BuildError> {
    let rate = FeeRate::from_sat_per_vb(fee_rate).ok_or(BuildError::Amount)?;
    let more = from.iter().filter(|coin| !always.contains(coin)).cloned().collect();
    let build = |coins: &[Coin]| Ok(whole(coins, &outputs_for(coins, price, change, rate)?));
    let coins = select(always.to_vec(), more, Some(rate), build)?;
    let outputs = outputs_for(&coins, price, change, rate)?;
    Ok((coins, outputs))
}

impl Rgb {
    /// Signs the inputs of this wallet, all behind the log coin, and gives their internal keys.
    fn sign_append(&self, psbt: String) -> Result<(String, Vec<XOnlyPublicKey>), WalletError> {
        // a complete input has no internal key any more
        let open = SignOptions { try_finalize: false, ..options().unwrap_or_default() };
        let begun: Psbt = self.wallet.sign_psbt(psbt.clone(), Some(open))?.parse().map_err(|_| WalletError::Psbt)?;
        let keys = begun.inputs.iter().skip(1).map(|input| input.tap_internal_key).collect::<Option<_>>();
        Ok((self.wallet.sign_psbt(psbt, options())?, keys.ok_or(WalletError::Psbt)?))
    }

    /// Builds the append and signs the inputs of this wallet. Its bitcoin is held until [`Rgb::free_bitcoin`], or for a
    /// payment in units until [`Rgb::end_unsent`].
    pub fn begin_append(&mut self, order: &AppendOrder<'_>, now: u64) -> Result<BuiltAppend, WalletError> {
        let AppendOrder { log, value, entry, newest_block, always, price, confirmations, fee_rate } = *order;
        let coin = log.append_coin().ok_or(WalletError::LogEnded)?;
        let last = TxOut { value, script_pubkey: log.address().clone() };
        let own = self.address()?.parse::<bitcoin::Address<_>>().map_err(|_| WalletError::Address)?;
        let own = own.assume_checked().script_pubkey();
        match price {
            Price::Units { asset_id, units, invoice, back } => {
                let to = recipient(invoice, ASSET_VALUE, Assignment::Fungible(units))?;
                let more = [back].into_iter().filter(|back| !always.contains(back));
                let coins: Vec<_> = always.iter().chain(more).collect();
                let sum = coins.iter().map(|coin| coin.output.value.to_sat()).fold(0, u64::saturating_add);
                // rgb-lib keeps a smaller rest in its own output
                let change = Some(sum.saturating_sub(unit_costs(fee_rate))).filter(|rest| *rest >= LEAST_CHANGE);
                let coins: Vec<_> = coins.iter().map(|coin| coin.outpoint).collect();
                let part = Exchange {
                    given: Given::Operations {
                        contract_id: log.id(),
                        bundle_id: append_bundle(log, entry)?.bundle_id(),
                        output: last.clone(),
                        height: newest_block,
                    },
                    outpoint: coin,
                    output: last,
                    witness_weight: log_witness(),
                    inputs: coins.clone(),
                    outputs: change.map(|rest| pay(rest, own)).into_iter().collect(),
                };
                let (online, end) = (self.online()?, now.saturating_add(RECEIVE_TIME));
                let to = HashMap::from([(asset_id.to_owned(), vec![to])]);
                let begun = self.wallet.exchange_begin(online, to, part, fee_rate, confirmations, end)?;
                let (psbt, keys) = self.sign_append(begun.psbt)?;
                let tx = transaction_of(&psbt)?;
                let proof = self.wallet.exchange_proof(&tx.compute_txid().to_string(), log.id())?;
                Ok(BuiltAppend { witness: append_in(log, entry, tx, proof)?, coins, keys, psbt: Some(psbt) })
            }
            Price::Satoshis { to, amount, from } => {
                let (from, outputs) = parts(always, from, &pay(amount, to.clone()), &own, fee_rate)?;
                let coins: Vec<_> = from.iter().map(|coin| coin.outpoint).collect();
                let mut witness = paid_append(log, entry, value, &coins, &outputs, newest_block)?;
                let mut psbt = Psbt::from_unsigned_tx(witness.tx.clone()).map_err(|_| WalletError::Psbt)?;
                let spent = [&last].into_iter().chain(from.iter().map(|coin| &coin.output));
                for (input, output) in psbt.inputs.iter_mut().zip(spent) {
                    input.witness_utxo = Some(output.clone());
                }
                let (psbt, keys) = self.sign_append(psbt.to_string())?;
                witness.tx = transaction_of(&psbt)?;
                self.wallet.reserve_vanilla_inputs(&psbt)?;
                Ok(BuiltAppend { witness, coins, keys, psbt: None })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::Txid;
    use bitcoin::hashes::Hash;
    use rgb_names_check::holds;

    use super::*;

    const RATE: u64 = 7;

    fn coin(byte: u8, value: u64) -> Coin {
        let outpoint = OutPoint::new(Txid::from_byte_array([byte; 32]), 0);
        Coin { outpoint, output: pay(value, ScriptBuf::from(vec![byte; SCRIPT_SIZE])) }
    }

    /// The fee of these parts for each virtual byte of the whole transaction.
    fn rate_of(coins: &[Coin], outputs: &[TxOut]) -> f64 {
        let sum = |values: &mut dyn Iterator<Item = &TxOut>| values.map(|output| output.value.to_sat()).sum::<u64>();
        let fee = sum(&mut coins.iter().map(|coin| &coin.output)) - sum(&mut outputs.iter());
        fee as f64 / whole(coins, outputs).vsize() as f64
    }

    #[test]
    fn the_fee_is_exact_and_no_coin_too_many_moves() {
        let (price, change) =
            (pay(20_000, ScriptBuf::from(vec![1; SCRIPT_SIZE])), ScriptBuf::from(vec![2; SCRIPT_SIZE]));
        let from = [coin(1, 15_000), coin(2, 40_000), coin(3, 30_000)];
        let (coins, outputs) = parts(&[], &from, &price, &change, RATE).unwrap();
        let is_exact = rate_of(&coins, &outputs) == RATE as f64 && outputs.len() == 2;
        // the coin of an earlier append comes along, and it stands first
        let (both, rest) = parts(&from[..1], &from, &price, &change, RATE).unwrap();
        let is_kept = both == [from[0].clone(), from[1].clone()] && rate_of(&both, &rest) == RATE as f64;
        // a rest below the dust limit stays in the fee
        let size = whole(&from[..1], std::slice::from_ref(&price)).vsize() as u64;
        let small = [coin(4, 20_000 + size * RATE + 50)];
        let (_, single) = parts(&[], &small, &price, &change, RATE).unwrap();
        let few = parts(&[], &[coin(5, 20_000 + size * RATE - 1)], &price, &change, RATE).unwrap_err();
        let is_short = matches!(few, BuildError::Funds { needed, available } if needed == available + 1);
        let is_good = coins == [from[1].clone()] && is_exact && is_kept && single == [price] && is_short;
        holds("REQ-143", "append-fee-is-exact", is_good, format!("{} sat/vB", rate_of(&coins, &outputs)));
    }
}
