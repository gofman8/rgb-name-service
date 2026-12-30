//! The exchange of a token and its price in one transaction. The buyer builds it and signs its own inputs. The seller
//! signs last, and without this signature nobody can send it.
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;

use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, Transaction, TxOut, Txid, Witness};
use rgb_lib::bdk_wallet::SignOptions;
use rgb_lib::bdk_wallet::miniscript::psbt::PsbtExt;
use rgb_lib::wallet::rust_only::{Exchange, Given};
use rgb_lib::wallet::{AssetFilter, Invoice, Recipient, RgbWalletOpsOffline, TransferKind, TransferScope, WitnessData};
use rgb_lib::{Assignment, Error, ReceiveAmountPolicy, TransferStatus};
use rgb_names::audit_log::Id;
use rgb_names::root::ChainNet;
use rgb_names::token::{self, Sale, sold_token_id};

use super::check::asset_id;
use super::sale::{Sent, transaction_of};
use super::{RECEIVE_TIME, Rgb};
use crate::error::WalletError;
use crate::transactions::{ASSET_VALUE, Coin};

/// The least satoshis of the change in bitcoin.
pub(super) const LEAST_CHANGE: u64 = 1_000;
/// The virtual size of an exchange with one input of units, and of each more coin of bitcoin.
const EXCHANGE_SIZE: u64 = 400;
const COIN_SIZE: u64 = 58;
/// The weight of the witness with one signature for a taproot key: the number of its items, a length, and the signature.
const KEY_WITNESS: u64 = 66;

/// What the buyer pays. The output to the seller also has the satoshis of the token coin.
#[derive(Clone, Copy, Debug)]
pub enum Price<'a> {
    /// The coin `back` pays the fee, and the buyer gets the rest of it again. Another transaction with this coin ends the
    /// exchange, and it moves no units.
    Units { asset_id: &'a str, units: u64, invoice: &'a str, back: &'a Coin },
    /// `from` are the coins that no open transaction spends.
    Satoshis { to: &'a ScriptBuf, amount: u64, from: &'a [Coin] },
}

/// An exchange that the buyer builds.
#[derive(Clone, Copy, Debug)]
pub struct ExchangeOrder<'a> {
    pub token: &'a str,
    /// The output of the seller with the token.
    pub coin: &'a Coin,
    /// The invoice of the buyer for the token.
    pub invoice: &'a str,
    pub price: Price<'a>,
    /// The confirmations after which rgb-lib counts it as settled.
    pub confirmations: u8,
    pub fee_rate: u64,
}

pub(super) fn recipient(invoice: &str, satoshis: u64, assignment: Assignment) -> Result<Recipient, Error> {
    let to = Invoice::new(invoice.to_owned())?.invoice_data();
    Ok(Recipient {
        recipient_id: to.recipient_id,
        witness_data: Some(WitnessData { amount_sat: satoshis, blinding: None }),
        assignment,
        transport_endpoints: vec![],
        public_key: to.public_key,
        encryption: to.encryption,
        expiration_timestamp: to.expiration_timestamp,
    })
}

/// The signatures of a PSBT cover every amount, so an output that somebody else names is good enough.
pub(super) fn options() -> Option<SignOptions> {
    Some(SignOptions { trust_witness_utxo: true, ..SignOptions::default() })
}

/// What the buyer pays beside the price: the fee, the output of the token, and one for the change of an asset. So the
/// exchange needs no other output of the wallet.
pub(crate) fn costs(fee_rate: u64) -> u64 {
    EXCHANGE_SIZE.saturating_mul(fee_rate).saturating_add(2 * ASSET_VALUE)
}

/// The largest coins that pay this amount, and what is left of them.
pub(super) fn coins_for(amount: u64, from: &[Coin], fee_rate: u64) -> Result<(Vec<&Coin>, u64), Error> {
    let mut all: Vec<_> = from.iter().collect();
    all.sort_by_key(|coin| std::cmp::Reverse(coin.output.value));
    let (mut needed, mut sum, mut taken) = (amount, 0u64, vec![]);
    for coin in all {
        sum = sum.saturating_add(coin.output.value.to_sat());
        taken.push(coin);
        if let Some(rest) = sum.checked_sub(needed) {
            return Ok((taken, rest));
        }
        needed = needed.saturating_add(COIN_SIZE.saturating_mul(fee_rate));
    }
    Err(Error::InsufficientBitcoins { needed, available: sum })
}

impl Rgb {
    /// A token for this name that this wallet made and that is still on its first coin. A stranger can send one with
    /// the same text, and its contract ID then does not follow from its first coin, or this coin is not here.
    pub fn unused_token(
        &mut self,
        root: &Id,
        network: ChainNet,
        name: &str,
    ) -> Result<Option<(Id, Sale)>, WalletError> {
        for asset in self.tokens_with(&token::details(root, name))? {
            let Ok(sale) = self.token_values(&asset) else { continue };
            let Ok(id) = sold_token_id(root, network, name, &sale) else { continue };
            if asset_id(&id) == asset && self.token_output(&asset)? == Some(sale.first_coin) {
                return Ok(Some((id, sale)));
            }
        }
        Ok(None)
    }

    /// An invoice for any asset, without a transport endpoint, and the number of its receive. It sends no request.
    pub fn any_invoice(&mut self, confirmations: u8, now: u64) -> Result<(String, i32), Error> {
        let (what, policy) = (Assignment::Any, ReceiveAmountPolicy::Whatever);
        let end = now.saturating_add(RECEIVE_TIME);
        let receive =
            self.wallet.witness_receive(None, None, what, policy, end, vec![], confirmations, None, None, None)?;
        Ok((receive.invoice, receive.batch_transfer_idx))
    }

    /// The sends without a transport endpoint that no other wallet has taken yet: their numbers and recipients.
    pub fn open_exchanges(&self) -> Result<BTreeMap<i32, Vec<String>>, Error> {
        let mut found: BTreeMap<i32, Vec<String>> = BTreeMap::new();
        for transfer in self.wallet.list_transfers(AssetFilter::AnyOrNone, TransferScope::All)? {
            let is_open = matches!(transfer.status, TransferStatus::Initiated | TransferStatus::WaitingCounterparty);
            if transfer.kind == TransferKind::Send && transfer.transport_endpoints.is_empty() && is_open {
                found.entry(transfer.batch_transfer_idx).or_default().extend(transfer.recipient_id);
            }
        }
        Ok(found)
    }

    /// Takes in the history of a token up to its output, which belongs to another wallet. An exchange can spend this
    /// output then.
    pub fn learn_history(&mut self, history: &[u8], output: OutPoint) -> Result<(), WalletError> {
        let online = self.online()?;
        let file = tempfile::NamedTempFile::new_in(self.folder()).map_err(|_| WalletError::TransferFile)?;
        std::fs::write(file.path(), history).map_err(|_| WalletError::TransferFile)?;
        let (path, txid) = (file.path().to_owned(), output.txid.to_string());
        self.wallet.accept_transfer_consignment(online, path, txid, output.vout, 0)?;
        Ok(())
    }

    /// Builds an exchange and signs the inputs of this wallet. Gives the PSBT, which nobody else has yet.
    pub fn begin_exchange(&mut self, order: &ExchangeOrder<'_>, now: u64) -> Result<String, WalletError> {
        let online = self.online()?;
        let ExchangeOrder { token, coin, invoice, price, confirmations, fee_rate } = *order;
        let (value, end) = (coin.output.value.to_sat(), now.saturating_add(RECEIVE_TIME));
        let own = recipient(invoice, ASSET_VALUE, Assignment::NonFungible)?;
        let mut to = HashMap::from([(token.to_owned(), vec![own])]);
        let pay = |value, script_pubkey| TxOut { value: Amount::from_sat(value), script_pubkey };
        let mut outputs = vec![];
        let (coins, rest) = match price {
            Price::Units { asset_id, units, invoice, back } => {
                to.insert(asset_id.to_owned(), vec![recipient(invoice, value, Assignment::Fungible(units))?]);
                (vec![back], back.output.value.to_sat().saturating_sub(costs(fee_rate)))
            }
            Price::Satoshis { to: script, amount, from } => {
                outputs.push(pay(value.saturating_add(amount), script.clone()));
                coins_for(amount.saturating_add(costs(fee_rate)), from, fee_rate)?
            }
        };
        // rgb-lib keeps a smaller rest in its own output
        if rest >= LEAST_CHANGE {
            let own = self.address()?.parse::<bitcoin::Address<_>>().map_err(|_| WalletError::Address)?;
            outputs.push(pay(rest, own.assume_checked().script_pubkey()));
        }
        let part = Exchange {
            given: Given::Asset(token.to_owned()),
            outpoint: coin.outpoint,
            output: coin.output.clone(),
            witness_weight: KEY_WITNESS,
            inputs: coins.iter().map(|coin| coin.outpoint).collect(),
            outputs,
        };
        let begun = self.wallet.exchange_begin(online, to, part, fee_rate, confirmations, end)?;
        Ok(self.wallet.sign_psbt(begun.psbt, options())?)
    }

    /// Adds the signatures of this wallet to a transaction that another wallet built and signed, and checks all of them.
    /// `spent` are the outputs that its inputs spend. It sends no request.
    pub fn sign_exchange(&self, tx: &Transaction, spent: &[TxOut]) -> Result<Transaction, WalletError> {
        let mut unsigned = tx.clone();
        let witnesses: Vec<Witness> =
            unsigned.input.iter_mut().map(|input| std::mem::take(&mut input.witness)).collect();
        let mut psbt = Psbt::from_unsigned_tx(unsigned).map_err(|_| WalletError::Psbt)?;
        if spent.len() != witnesses.len() {
            return Err(WalletError::Psbt);
        }
        for ((input, witness), output) in psbt.inputs.iter_mut().zip(witnesses).zip(spent) {
            input.witness_utxo = Some(output.clone());
            input.final_script_witness = Some(witness).filter(|witness| !witness.is_empty());
        }
        let signed = Psbt::from_str(&self.wallet.sign_psbt(psbt.to_string(), options())?);
        let signed = signed.map_err(|_| WalletError::Psbt)?;
        signed.extract(&Secp256k1::verification_only()).map_err(|_| WalletError::Psbt)
    }

    /// The seller keeps the whole transaction: its token goes away. The same call again changes nothing.
    pub fn save_exchange(&mut self, tx: &Transaction, token: &str, confirmations: u8) -> Result<i32, Error> {
        let online = self.online()?;
        self.wallet.save_exchange(online, tx, token.to_owned(), confirmations)
    }

    /// The wallet has everything again that it gave in this exchange, because its transaction can never count any more.
    /// The same call again changes nothing.
    pub fn end_exchange(&mut self, tx: &Txid) -> Result<(), Error> {
        let online = self.online()?;
        self.wallet.fail_exchange(online, tx.to_string())
    }

    /// The transaction of an exchange that this wallet has built, with the signatures of this wallet.
    pub fn exchange_transaction(&self, sent: &Sent) -> Result<Transaction, WalletError> {
        let (Some(txid), Some(psbt)) = (sent.txid, &sent.psbt) else { return Err(WalletError::Psbt) };
        // rgb-lib keeps the unsigned PSBT, and a signature does not change the transaction ID
        let unsigned = std::fs::read_to_string(psbt).map_err(|_| WalletError::Psbt)?;
        let signed = transaction_of(&self.wallet.sign_psbt(unsigned, options())?)?;
        if signed.compute_txid() == txid { Ok(signed) } else { Err(WalletError::Psbt) }
    }

    /// The transfer file with the units for the seller, of an exchange that this wallet has built.
    pub fn exchange_file(&self, asset_id: &str, txid: &Txid) -> Result<Vec<u8>, WalletError> {
        let file = self.wallet.get_send_consignment_path(asset_id, &txid.to_string());
        std::fs::read(file).map_err(|_| WalletError::TransferFile)
    }

    /// The network has the transaction of a send with every signature, so the units leave, also if the wallet has ended
    /// the send before. The same call again changes nothing.
    pub fn complete_send(&mut self, tx: &Transaction, invoice: &str) -> Result<(), WalletError> {
        let to = Invoice::new(invoice.to_owned())?.invoice_data().recipient_id;
        match self.status_of(&to, &tx.compute_txid())? {
            Some(TransferStatus::WaitingCounterparty) => {
                self.wallet.complete_signed_tx(tx)?;
                self.accepted(&to)?;
            }
            Some(TransferStatus::Failed) => {
                self.wallet.complete_signed_tx(tx)?;
                // rgb-lib takes a send up again if the last sync has found its transaction
                self.sync_assets()?;
                self.follow()?;
            }
            _ => {}
        }
        Ok(())
    }

    /// The buyer has the transaction with the signature of the seller, and takes the token. `invoices` are the ones that
    /// the exchange pays, the own one for the token too. The same call again takes up one that was stopped. Gives the
    /// state of the receive with this number.
    pub fn complete_exchange(
        &mut self,
        tx: &Transaction,
        token: &str,
        invoices: &[&str],
        receive: i32,
    ) -> Result<Option<TransferStatus>, WalletError> {
        for invoice in invoices {
            self.complete_send(tx, invoice)?;
        }
        if self.status(receive)? != Some(TransferStatus::WaitingCounterparty) {
            return Ok(self.status(receive)?);
        }
        let file = self.exchange_file(token, &tx.compute_txid())?;
        self.take_transfer(&file, receive)
    }
}
