//! The calls of rgb-lib for a sale: the token, a payment in an asset or in bitcoin, and a refund. A payment goes from
//! wallet to wallet as a file and a signed transaction, and never through an RGB proxy.
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, FeeRate, OutPoint, Psbt, Script, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use rgb_lib::wallet::{
    AssetFilter, Invoice, Recipient, RgbWalletOpsOffline, RgbWalletOpsOnline, SyncKeychain, SyncOptions, SyncStrategy,
    Transfer, TransferKind, TransferScope, WitnessData,
};
use rgb_lib::{AssetSchema, Assignment, Error, ReceiveAmountPolicy, TransferStatus};
use rgb_names::token::{self, Sale};

use super::{LOOKBACK, RECEIVE_TIME, Rgb};
use crate::error::WalletError;
use crate::transactions::{self, BuildError, Coin};

/// The satoshis on the output that takes the units.
const OUTPUT_VALUE: u64 = 600;

/// A payment in an asset that the wallet has to make.
#[derive(Clone, Copy, Debug)]
pub struct PaymentOrder<'a> {
    pub asset_id: &'a str,
    pub units: u64,
    /// The witness invoice of the receiver.
    pub invoice: &'a str,
    /// The confirmations after which rgb-lib counts it as settled.
    pub confirmations: u8,
    pub fee_rate: u64,
    /// [`Rgb::end_payment`] sends the transaction. Else the wallet waits for [`Rgb::accepted`].
    pub at_once: bool,
}

/// The send of an asset to one invoice.
#[derive(Clone, Debug)]
pub struct Sent {
    /// The number of the transfer in rgb-lib.
    pub batch: i32,
    pub status: TransferStatus,
    pub txid: Option<Txid>,
    pub(super) psbt: Option<PathBuf>,
}

/// A payment before anybody else has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    pub transaction: Transaction,
    /// The transfer file for the receiver.
    pub consignment: Vec<u8>,
}

/// What a receive has taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub status: TransferStatus,
    pub txid: Option<Txid>,
    pub units: u64,
}

impl Received {
    /// The wallet has taken a transfer file, and waits for its transaction or has the units.
    pub fn is_taken(&self) -> bool {
        use TransferStatus::{Settled, WaitingBroadcast, WaitingConfirmations};
        matches!(self.status, WaitingBroadcast | WaitingConfirmations | Settled)
    }
}

fn units_of(assignments: &[Assignment]) -> u64 {
    let units = |assignment: &Assignment| if let Assignment::Fungible(units) = assignment { *units } else { 0 };
    assignments.iter().map(units).fold(0, u64::saturating_add)
}

/// The transaction of a signed PSBT.
pub fn transaction_of(signed: &str) -> Result<Transaction, WalletError> {
    // the user or the limit for estimates decides about the fee rate
    Ok(Psbt::from_str(signed).map_err(|_| WalletError::Psbt)?.extract_tx_unchecked_fee_rate())
}

impl Rgb {
    /// Issues a token with these details on a free coloured output. A second call makes a second token. Without a free
    /// output the error is `InsufficientAllocationSlots`. It sends no request.
    pub fn make_token(&self, details: &str) -> Result<String, Error> {
        let (ticker, name) = (token::TICKER.to_owned(), token::NAME.to_owned());
        let token = self.wallet.issue_asset_uda(ticker, name, Some(details.to_owned()), 0, None, vec![])?;
        Ok(token.asset_id)
    }

    /// The tokens with these details, also those that have left the wallet or that a stranger made.
    pub fn tokens_with(&self, details: &str) -> Result<Vec<String>, Error> {
        let known = self.wallet.list_assets(vec![AssetSchema::Uda])?.uda.unwrap_or_default();
        let same = known.into_iter().filter(|token| token.details.as_deref() == Some(details));
        Ok(same.map(|token| token.asset_id).collect())
    }

    /// The first coin, the time and the random number of a token.
    pub fn token_values(&self, asset_id: &str) -> Result<Sale, WalletError> {
        // rgb-lib writes over no file
        let damaged = || WalletError::TokenFile(asset_id.to_owned());
        let folder = tempfile::tempdir_in(self.folder()).map_err(|_| damaged())?;
        let file = self.wallet.export_contract(asset_id.to_owned(), folder.path().to_string_lossy().into_owned())?;
        fs::read(file).ok().and_then(|contract| token::sale_of(&contract)).ok_or_else(damaged)
    }

    /// Creates free coloured outputs from the bitcoin of the wallet, with `up_to` only until there are `count`.
    pub fn add_outputs(&mut self, count: u8, value: u32, up_to: bool, fee_rate: u64) -> Result<u8, Error> {
        let online = self.online()?;
        match self.wallet.create_utxos(online, up_to, Some(count), Some(value), fee_rate, false) {
            Err(Error::AllocationsAlreadyAvailable) => Ok(0),
            result => result,
        }
    }

    /// A witness invoice without a transport endpoint, and the number of its receive. It holds no coin, takes a wrong
    /// amount too and runs so long that a late payment still arrives. It sends no request.
    pub fn sale_invoice(
        &mut self,
        asset_id: &str,
        units: u64,
        confirmations: u8,
        now: u64,
    ) -> Result<(String, i32), Error> {
        let (asset, end) = (Some(asset_id.to_owned()), now.saturating_add(RECEIVE_TIME));
        let (units, policy) = (Assignment::Fungible(units), ReceiveAmountPolicy::Whatever);
        let receive =
            self.wallet.witness_receive(None, asset, units, policy, end, vec![], confirmations, None, None, None)?;
        Ok((receive.invoice, receive.batch_transfer_idx))
    }

    /// Begins a payment and gives the signed PSBT. Nobody else has it yet.
    pub fn begin_payment(&mut self, order: &PaymentOrder<'_>, now: u64) -> Result<String, Error> {
        let online = self.online()?;
        let PaymentOrder { asset_id, units, invoice, confirmations, fee_rate, at_once } = *order;
        let to = Invoice::new(invoice.to_owned())?.invoice_data();
        let to = Recipient {
            recipient_id: to.recipient_id,
            witness_data: Some(WitnessData { amount_sat: OUTPUT_VALUE, blinding: None }),
            assignment: Assignment::Fungible(units),
            transport_endpoints: vec![],
            public_key: to.public_key,
            encryption: to.encryption,
            expiration_timestamp: to.expiration_timestamp,
        };
        let (to, end) = (HashMap::from([(asset_id.to_owned(), vec![to])]), now.saturating_add(RECEIVE_TIME));
        let begun = self.wallet.send_begin(online, to, at_once, fee_rate, confirmations, end, None, false)?;
        self.wallet.sign_psbt(begun.psbt, None)
    }

    /// Writes the transfer file of a begun payment. The same PSBT again takes up a call that was stopped.
    pub fn end_payment(&mut self, signed: &str) -> Result<(), Error> {
        self.end_transfer(signed)
    }

    /// The payment to the invoice with this recipient ID that has not failed.
    pub fn payment_to(&self, recipient_id: &str) -> Result<Option<Sent>, Error> {
        let all = self.wallet.list_transfers(AssetFilter::AnyOrNone, TransferScope::All)?;
        let mut sent = all.into_iter().filter(|transfer| {
            transfer.kind == TransferKind::Send
                && transfer.recipient_id.as_deref() == Some(recipient_id)
                && transfer.status != TransferStatus::Failed
        });
        Ok(sent.next_back().map(|transfer| Sent {
            batch: transfer.batch_transfer_idx,
            status: transfer.status,
            txid: transfer.txid.and_then(|txid| txid.parse().ok()),
            psbt: transfer.psbt_path.map(PathBuf::from),
        }))
    }

    /// The state of the send with this transaction to the invoice with this recipient ID.
    pub(super) fn status_of(&self, recipient_id: &str, txid: &Txid) -> Result<Option<TransferStatus>, Error> {
        let (all, txid) = (self.wallet.list_transfers(AssetFilter::AnyOrNone, TransferScope::All)?, txid.to_string());
        let mut sent = all.into_iter().filter(|transfer| {
            transfer.kind == TransferKind::Send
                && transfer.recipient_id.as_deref() == Some(recipient_id)
                && transfer.txid.as_ref() == Some(&txid)
        });
        Ok(sent.next().map(|transfer| transfer.status))
    }

    /// The transaction and the transfer file of a payment behind [`Rgb::end_payment`].
    pub fn payment_files(&self, asset_id: &str, sent: &Sent) -> Result<Payment, WalletError> {
        let (Some(txid), Some(psbt)) = (sent.txid, &sent.psbt) else { return Err(WalletError::Psbt) };
        // rgb-lib keeps the unsigned PSBT, and a signature does not change the transaction ID
        let unsigned = fs::read_to_string(psbt).map_err(|_| WalletError::Psbt)?;
        let transaction = transaction_of(&self.wallet.sign_psbt(unsigned, None)?)?;
        let file = self.wallet.get_send_consignment_path(asset_id, &txid.to_string());
        let consignment = fs::read(file).map_err(|_| WalletError::TransferFile)?;
        if transaction.compute_txid() == txid {
            Ok(Payment { transaction, consignment })
        } else {
            Err(WalletError::Psbt)
        }
    }

    /// The receiver has the payment: the wallet sends its transaction too. [`Rgb::refresh`] alone waits for ever. Only for
    /// a payment in the state `WaitingCounterparty`.
    pub fn accepted(&mut self, recipient_id: &str) -> Result<(), Error> {
        let online = self.online()?;
        self.wallet.provide_out_of_band_ack(online, recipient_id.to_owned()).map(|_| ())
    }

    /// Takes a transfer file for an open receive and gives the state of the receive. Behind a good file it is
    /// `WaitingBroadcast`, or `WaitingConfirmations` if rgb-lib has sent the transaction. No error says that the file
    /// was taken.
    pub fn take_transfer(&mut self, consignment: &[u8], receive: i32) -> Result<Option<TransferStatus>, WalletError> {
        let online = self.online()?;
        let file = tempfile::NamedTempFile::new_in(self.folder()).map_err(|_| WalletError::TransferFile)?;
        fs::write(file.path(), consignment).map_err(|_| WalletError::TransferFile)?;
        let path = file.path().to_string_lossy().into_owned();
        self.wallet.provide_out_of_band_consignment(online, path, vec![])?;
        Ok(self.status(receive)?)
    }

    /// The transfer with this number. None: the wallet does not have it.
    fn transfer(&self, batch: i32) -> Result<Option<Transfer>, Error> {
        match self.wallet.list_transfers(AssetFilter::AnyOrNone, TransferScope::BatchTransfer(batch)) {
            Err(Error::BatchTransferNotFound { .. }) => Ok(None),
            found => Ok(found?.into_iter().next()),
        }
    }

    /// The state of the transfer with this number. None: the wallet does not have it.
    pub fn status(&self, batch: i32) -> Result<Option<TransferStatus>, Error> {
        Ok(self.transfer(batch)?.map(|transfer| transfer.status))
    }

    /// What a receive has taken. None: the wallet does not have it.
    pub fn receive_of(&self, batch: i32) -> Result<Option<Received>, Error> {
        Ok(self.transfer(batch)?.map(|transfer| Received {
            status: transfer.status,
            txid: transfer.txid.and_then(|txid| txid.parse().ok()),
            units: units_of(&transfer.assignments),
        }))
    }

    /// The units that a receive brought, or None before rgb-lib counts it as settled.
    pub fn received(&self, batch: i32) -> Result<Option<u64>, Error> {
        let found = self.wallet.list_transfers(AssetFilter::AnyOrNone, TransferScope::BatchTransfer(batch))?;
        let mut settled = found.iter().filter(|transfer| transfer.status == TransferStatus::Settled).peekable();
        let is_settled = settled.peek().is_some();
        let units = settled.map(|transfer| units_of(&transfer.assignments)).fold(0, u64::saturating_add);
        Ok(is_settled.then_some(units))
    }

    /// Makes a payment in bitcoin and gives the signed PSBT. Its coins are held until [`Rgb::end_bitcoin`] or
    /// [`Rgb::free_bitcoin`].
    pub fn begin_bitcoin(&mut self, address: &str, satoshis: u64, fee_rate: u64) -> Result<String, Error> {
        let online = self.online()?;
        let psbt = self.wallet.send_btc_begin(online, address.to_owned(), satoshis, fee_rate, false, false)?;
        self.wallet.sign_psbt(psbt, None)
    }

    /// Sends a payment in bitcoin. The same call again, or behind another sender, is good too.
    pub fn end_bitcoin(&mut self, signed: &str) -> Result<(), Error> {
        let online = self.online()?;
        self.wallet.send_btc_end(online, signed.to_owned()).map(|_| ())
    }

    /// The payments in bitcoin that were begun and not sent.
    pub fn open_bitcoin(&self) -> Result<Vec<Txid>, Error> {
        let open = self.wallet.list_pending_vanilla_txs()?;
        Ok(open.iter().filter_map(|payment| payment.txid.parse().ok()).collect())
    }

    /// Frees the coins of a payment that was begun. It changes nothing if there is none.
    pub fn free_bitcoin(&mut self, txid: Txid) -> Result<(), Error> {
        match self.open_bitcoin()?.contains(&txid) {
            true => self.wallet.abort_pending_vanilla_tx(txid.to_string()),
            false => Ok(()),
        }
    }

    /// Signs a transaction that sends these outputs of the wallet to a script, less the fee, and gives the PSBT. Any other
    /// one that spends one of them conflicts with it. None: too little is left for an output. It sends no request.
    pub fn send_on(&self, coins: &[Coin], to: &ScriptBuf, fee_rate: u64) -> Result<Option<String>, WalletError> {
        let rate = FeeRate::from_sat_per_vb(fee_rate).ok_or(BuildError::Amount)?;
        let tx = match transactions::payment(coins, &[], to, Some(rate), None) {
            Err(BuildError::Funds { .. }) => return Ok(None),
            tx => tx?,
        };
        if tx.output.iter().any(|output| output.value < to.minimal_non_dust()) {
            return Ok(None);
        }
        let signed = self.signed(tx, coins)?;
        let is_signed = signed.inputs.iter().all(|input| input.final_script_witness.is_some());
        if is_signed { Ok(Some(signed.to_string())) } else { Err(WalletError::Psbt) }
    }

    /// True if one of these scripts belongs to the wallet. It sends no request.
    pub fn owns_any(&self, scripts: &[ScriptBuf]) -> Result<bool, WalletError> {
        if scripts.is_empty() {
            return Ok(false);
        }
        let input = |vout| TxIn { previous_output: OutPoint::new(Txid::all_zeros(), vout), ..TxIn::default() };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: scripts.iter().zip(0..).map(|(_, vout)| input(vout)).collect(),
            output: vec![],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|_| WalletError::Psbt)?;
        for (input, script) in psbt.inputs.iter_mut().zip(scripts) {
            input.witness_utxo = Some(TxOut { value: Amount::ZERO, script_pubkey: script.clone() });
        }
        // rgb-lib only says it about the outputs that a PSBT spends
        Ok(self.wallet.inspect_psbt(psbt.to_string())?.inputs.iter().any(|input| input.is_mine))
    }

    /// True if the wallet knows this transaction as one that spends an output of its own. It sends no request.
    pub fn made(&mut self, txid: Txid) -> Result<bool, Error> {
        let known = self.wallet.list_transactions(None, true)?;
        Ok(known.iter().any(|tx| tx.sent > 0 && tx.txid.parse() == Ok(txid)))
    }

    /// The unspent and confirmed vanilla outputs of every address.
    pub fn all_coins(&mut self) -> Result<Vec<Coin>, Error> {
        self.sync_bitcoin()?;
        self.coins_of(&[], true)
    }

    /// The height of the block with this transaction, by the Electrum server. None: no block has it.
    pub fn height_of(&mut self, txid: Txid) -> Result<Option<u32>, Error> {
        let online = self.online()?;
        self.wallet.get_tx_height(online, txid.to_string())
    }

    /// The satoshis that a transaction brings to a script of this wallet, and the height of its block. A transaction
    /// that spends an output of this wallet brings nothing. None: the Electrum server shows no such transaction.
    pub fn brought(&mut self, to: &Script, txid: Txid) -> Result<Option<(u64, Option<u32>)>, Error> {
        self.sync_bitcoin()?;
        let (known, id) = (self.wallet.list_transactions(None, true)?, txid.to_string());
        let Some(found) = known.into_iter().find(|tx| tx.txid == id) else { return Ok(None) };
        let outputs = self.transaction(&txid).filter(|_| found.sent == 0).map(|tx| tx.output).unwrap_or_default();
        let paid = outputs.iter().filter(|output| output.script_pubkey == *to).map(|output| output.value.to_sat());
        Ok(Some((paid.fold(0, u64::saturating_add), found.confirmation_time.map(|block| block.height))))
    }

    /// Asks for every address for bitcoin, also behind the ones that no payment has used. A payment to an old address
    /// is in the balance only after this call.
    pub fn sync_bitcoin(&mut self) -> Result<(), Error> {
        self.sync_all(SyncKeychain::Vanilla { lookback: LOOKBACK })
    }

    /// Asks for every coloured script. The units of a payment that somebody else has sent then leave the balance.
    pub fn sync_assets(&mut self) -> Result<(), Error> {
        self.sync_all(SyncKeychain::Colored)
    }

    fn sync_all(&mut self, keychain: SyncKeychain) -> Result<(), Error> {
        let online = self.online()?;
        self.wallet.sync(online, SyncOptions { keychain, strategy: SyncStrategy::FullSync })
    }
}
