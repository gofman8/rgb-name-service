//! The calls of rgb-lib. Each function that names `online` sends requests to the Electrum server.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, Xpub};
use bitcoin::key::Secp256k1;
use bitcoin::{OutPoint, Psbt, Script, ScriptBuf, Transaction, Txid};
use rgb_lib::bdk_wallet::SignOptions;
use rgb_lib::keys::{WitnessVersion, generate_keys, restore_keys};
use rgb_lib::wallet::{
    AssetFilter, Assets, BtcBalance, DatabaseType, EvmChain, IndexerConfig, Online, OnlineOptions, Recipient,
    RefreshResult, RgbWalletOpsOffline, RgbWalletOpsOnline, SinglesigKeys, Transfer, TransferKind, TransferScope,
    Unspent, Wallet, WalletData,
};
use rgb_lib::{
    AssetSchema, Assignment, BitcoinNetwork, ConsignmentExt, ContractId, Encryption, Error, FileContent,
    ReceiveAmountPolicy, RgbTransfer, TransferStatus,
};

use crate::error::WalletError;
use crate::report::Move;
use crate::transactions::{Coin, OWNER_VALUE};

pub mod check;
pub mod sale;

/// One output holds at most one token, so a transfer of one asset never moves another one.
const ALLOCATIONS: u32 = 1;
/// The vanilla addresses before the last used one that a sync looks at again.
const LOOKBACK: u32 = 20;
/// How long the script of a failed receive stays in the sync, in seconds.
const RECEIVE_GRACE: u32 = 3_600;
/// How long a receive protects the owner output, in seconds.
const RECEIVE_TIME: u64 = 365 * 24 * 60 * 60;
/// How long a receive of a revealed script stays open after a stop, in seconds.
const REVEAL_TIME: u64 = 600;
/// A deep scan ends after this number of scripts in a row without a history, behind the last script that rgb-lib gave
/// out.
const DEEP_GAP: usize = 1_000;
/// The scripts of the coloured account that can have the owner output of an own claim.
const SCRIPTS: u32 = 10_000;
/// The branch of the account whose scripts take tokens.
const RECEIVES: ChildNumber = ChildNumber::Normal { index: 0 };
/// The value of a free coloured output in satoshis.
pub(crate) const SPARE_VALUE: u64 = 3 * OWNER_VALUE;

/// The confirmations after which rgb-lib counts a transfer as settled.
const CONFIRMATIONS: u8 = 1;
/// The payments that one published invoice takes, which is the limit of the RGB proxy.
pub(crate) const PAYMENTS: u32 = 100;

/// What an invoice asks for.
pub struct ReceiveOrder {
    pub asset_id: Option<String>,
    pub assignment: Assignment,
    pub policy: ReceiveAmountPolicy,
    pub expiry: u64,
    pub proxy: String,
}

/// Where the asset of an invoice goes, and how often.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A new output of the payment.
    New,
    /// A free output that the wallet has, which the invoice hides.
    Hidden,
    /// A new output for each of many payments.
    Published,
}

/// The state of a transfer.
#[derive(Clone, Debug)]
pub struct Moving {
    pub idx: i32,
    pub batch: i32,
    pub incoming: bool,
    pub txid: Option<String>,
    pub status: TransferStatus,
    /// The invoice of this wallet that the transfer pays.
    pub invoice: Option<String>,
    /// The file with the received consignment.
    pub consignment: Option<String>,
}

impl Moving {
    pub fn is_open(&self) -> bool {
        !matches!(self.status, TransferStatus::Settled | TransferStatus::Failed)
    }

    /// True if its transaction can still confirm for the first time. The other wallet can have the one of a failed send.
    pub fn can_confirm(&self) -> bool {
        self.is_open() || (self.status == TransferStatus::Failed && self.txid.is_some())
    }

    /// The contract of the received consignment, which can be another one than the invoice names.
    pub fn received_contract(&self) -> Option<String> {
        let transfer = RgbTransfer::load_file(self.consignment.as_ref()?).ok()?;
        Some(transfer.contract_id().to_string())
    }

    /// The transaction of the received consignment.
    pub fn received_transaction(&self) -> Option<Transaction> {
        let transfer = RgbTransfer::load_file(self.consignment.as_ref()?).ok()?;
        let txid = Txid::from_str(self.txid.as_ref()?).ok()?;
        let mut transactions = transfer.bundles.iter().map(|bundle| bundle.tx.clone());
        transactions.find(|tx| tx.compute_txid() == txid)
    }
}

impl From<Transfer> for Moving {
    fn from(transfer: Transfer) -> Self {
        let incoming = matches!(transfer.kind, TransferKind::ReceiveBlind | TransferKind::ReceiveWitness);
        let Transfer { idx, batch_transfer_idx: batch, txid, status, invoice_string: invoice, .. } = transfer;
        Moving { idx, batch, incoming, txid, status, invoice, consignment: transfer.consignment_path }
    }
}

impl From<Moving> for Move {
    fn from(transfer: Moving) -> Self {
        Move { incoming: transfer.incoming, txid: transfer.txid, status: transfer.status }
    }
}

/// The RGB wallet with its keys.
pub struct Rgb {
    wallet: Wallet,
    electrum: String,
    /// The other chains on which an asset is locked, by their chain IDs.
    chains: HashMap<u64, EvmChain>,
    online: Option<Online>,
    /// The first scripts of the coloured account with their indices, as far as a search needed them.
    scripts: HashMap<ScriptBuf, u32>,
}

/// A new mnemonic in English.
pub fn new_mnemonic(network: BitcoinNetwork) -> String {
    generate_keys(network, WitnessVersion::Taproot).mnemonic
}

/// Unpacks a backup file of the wallet of this seed. Gives the folder of the wallet below `folder`.
pub(crate) fn restore_backup(
    file: &Path,
    password: &str,
    folder: &Path,
    network: BitcoinNetwork,
    mnemonic: &str,
) -> Result<PathBuf, WalletError> {
    let fingerprint = restore_keys(network, mnemonic.to_owned(), WitnessVersion::Taproot)?.master_fingerprint;
    rgb_lib::wallet::restore_backup(&file.to_string_lossy(), password, &folder.to_string_lossy())?;
    let folder = folder.join(fingerprint);
    if folder.is_dir() { Ok(folder) } else { Err(WalletError::OtherSeed) }
}

impl Rgb {
    /// Opens the wallet of the seed in the folder and creates it there if there is none. The folder stays locked.
    pub fn open(folder: &Path, network: BitcoinNetwork, mnemonic: &str, electrum: &str) -> Result<Self, WalletError> {
        let data = WalletData {
            data_dir: folder.to_string_lossy().into_owned(),
            bitcoin_network: network,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: ALLOCATIONS,
            supported_schemas: vec![AssetSchema::Uda, AssetSchema::Nia, AssetSchema::Bfa],
            allow_reckless_schemas: false,
            address_reuse_vanilla: false,
            address_reuse_colored_auto: false,
        };
        let keys = restore_keys(network, mnemonic.to_owned(), WitnessVersion::Taproot)?;
        let wallet = match Wallet::new(data, SinglesigKeys::from_keys(&keys, None)) {
            Err(Error::WalletAlreadyOpen { .. }) => return Err(WalletError::InUse),
            wallet => wallet?,
        };
        let electrum = format!("tcp://{electrum}");
        Ok(Rgb { wallet, electrum, chains: HashMap::new(), online: None, scripts: HashMap::new() })
    }

    /// Names the server of each other chain on which an asset is locked. It counts from the next connection on.
    pub fn set_chains(&mut self, servers: &HashMap<u64, String>) {
        // with these numbers rgb-lib takes no units that are made on their way to this wallet
        let chain = |url: &String| EvmChain { rpc_url: url.clone(), min_mint_lock_blocks: 0, max_mint_lock_blocks: 0 };
        self.chains = servers.iter().map(|(id, url)| (*id, chain(url))).collect();
        self.online = None;
    }

    /// The folder of rgb-lib for this wallet, which a backup file holds completely.
    pub fn folder(&self) -> PathBuf {
        self.wallet.get_wallet_dir()
    }

    pub fn backup(&self, file: &Path, password: &str) -> Result<(), Error> {
        self.wallet.backup(&file.to_string_lossy(), password)
    }

    /// True if an asset moved after the last backup.
    pub fn needs_backup(&self) -> Result<bool, Error> {
        self.wallet.backup_info()
    }

    /// Connects to the Electrum server and runs the consistency check once.
    pub fn online(&mut self) -> Result<Online, Error> {
        if let Some(online) = self.online {
            return Ok(online);
        }
        let online = self.connect(false)?;
        self.online = Some(online);
        Ok(online)
    }

    pub fn is_online(&self) -> bool {
        self.online.is_some()
    }

    /// Looks for outputs behind many unused scripts. The consistency check follows with [`Rgb::online`].
    pub fn deep_scan(&mut self) -> Result<(), Error> {
        let online = self.connect(true)?;
        self.wallet.deep_scan(online, DEEP_GAP)
    }

    fn connect(&mut self, skip_consistency_check: bool) -> Result<Online, Error> {
        self.wallet.go_online(OnlineOptions {
            indexer_config: IndexerConfig::Electrum { url: self.electrum.clone() },
            skip_consistency_check,
            vanilla_sync_lookback: LOOKBACK,
            failed_witness_receive_grace_secs: RECEIVE_GRACE,
            proxy_auth_keys: HashMap::new(),
            evm_chains: self.chains.clone(),
        })
    }

    /// A new address for bitcoin. It sends no request.
    pub fn address(&mut self) -> Result<String, Error> {
        self.wallet.get_address()
    }

    /// A new coloured script and the receive that keeps rgb-lib from spending its output. It sends no request.
    pub fn owner_script(&mut self, now: u64) -> Result<(ScriptBuf, i32), WalletError> {
        self.new_script(now.saturating_add(RECEIVE_TIME))
    }

    fn new_script(&mut self, expiry: u64) -> Result<(ScriptBuf, i32), WalletError> {
        let any = (Assignment::Any, ReceiveAmountPolicy::Whatever);
        let receive = self.wallet.witness_receive(None, None, any.0, any.1, expiry, vec![], 1, None, None, None)?;
        let address = receive.address.ok_or(WalletError::Network)?;
        let address = bitcoin::Address::from_str(&address).map_err(|_| WalletError::Network)?;
        Ok((address.assume_checked().script_pubkey(), receive.batch_transfer_idx))
    }

    pub fn balance(&mut self) -> Result<BtcBalance, Error> {
        let online = self.online()?;
        self.wallet.get_btc_balance(Some(online), false)
    }

    /// The unspent and confirmed vanilla outputs, also those that a signed payment spends.
    pub fn coins(&mut self) -> Result<Vec<Coin>, Error> {
        let online = self.online()?;
        let mut found = self.wallet.list_unspents_vanilla(online, 0, false)?;
        found.retain(|found| found.chain_position.is_confirmed());
        Ok(found.into_iter().map(|found| Coin { outpoint: found.outpoint, output: found.txout }).collect())
    }

    /// The transactions that only spend bitcoin of this wallet and have no confirmation. It sends no request.
    pub fn unconfirmed(&self) -> Vec<Transaction> {
        self.wallet.list_unconfirmed_vanilla_spends()
    }

    /// A transaction that touches this wallet, also if it is not in the chain any more. It sends no request.
    pub fn transaction(&self, txid: &Txid) -> Option<Transaction> {
        self.wallet.find_transaction(txid)
    }

    /// Frees the inputs of a transaction that can never confirm. It sends no request.
    pub fn evict(&mut self, txid: Txid) -> Result<(), Error> {
        self.wallet.evict_transaction(txid)
    }

    /// Signs the inputs that belong to this wallet. It sends no request.
    pub fn sign_psbt(&self, psbt: &Psbt) -> Result<Psbt, WalletError> {
        Psbt::from_str(&self.wallet.sign_psbt(psbt.to_string(), None)?).map_err(|_| WalletError::Psbt)
    }

    /// Signs the inputs that spend outputs of rgb-lib. `coins` are all inputs. It sends no request.
    pub fn sign(&self, tx: Transaction, coins: &[Coin]) -> Result<Transaction, WalletError> {
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|_| WalletError::Psbt)?;
        for (input, coin) in psbt.inputs.iter_mut().zip(coins) {
            input.witness_utxo = Some(coin.output.clone());
        }
        // the source checks the transaction of each coin by its ID, and a signature covers every amount
        let options = SignOptions { trust_witness_utxo: true, ..SignOptions::default() };
        let signed = self.wallet.sign_psbt(psbt.to_string(), Some(options))?;
        // the user or the limit for estimates decides about the fee rate
        Ok(Psbt::from_str(&signed).map_err(|_| WalletError::Psbt)?.extract_tx_unchecked_fee_rate())
    }

    /// The coloured outputs that the Electrum server shows.
    fn coloured(&mut self) -> Result<impl Iterator<Item = (OutPoint, Unspent)>, Error> {
        let online = self.online()?;
        let found = self.wallet.list_unspents(Some(online), false, false)?;
        Ok(found.into_iter().filter(|unspent| unspent.utxo.colorable && unspent.utxo.exists).filter_map(|unspent| {
            let (txid, vout) = (unspent.utxo.outpoint.txid.parse().ok()?, unspent.utxo.outpoint.vout);
            Some((OutPoint { txid, vout }, unspent))
        }))
    }

    /// True if the Electrum server shows the coloured output.
    pub fn has_output(&mut self, outpoint: &OutPoint) -> Result<bool, Error> {
        Ok(self.coloured()?.any(|(found, _)| found == *outpoint))
    }

    /// The coloured outputs that hold no asset that rgb-lib knows.
    pub fn free_outputs(&mut self) -> Result<Vec<OutPoint>, Error> {
        let free = self.coloured()?.filter(|(_, unspent)| unspent.rgb_allocations.is_empty());
        Ok(free.map(|(outpoint, _)| outpoint).collect())
    }

    /// The output that holds the token for good.
    pub fn token_output(&mut self, asset_id: &str) -> Result<Option<OutPoint>, Error> {
        let mut coloured = self.coloured()?;
        let holds = |unspent: &Unspent| {
            unspent.rgb_allocations.iter().any(|held| held.settled && held.asset_id.as_deref() == Some(asset_id))
        };
        Ok(coloured.find(|(_, unspent)| holds(unspent)).map(|(outpoint, _)| outpoint))
    }

    /// The index of a script in the coloured account of the seed. It sends no request.
    pub fn script_index(&mut self, script: &Script) -> Result<Option<u32>, WalletError> {
        if let Some(index) = self.scripts.get(script) {
            return Ok(Some(*index));
        }
        let derived = |_| WalletError::Network;
        let secp = Secp256k1::verification_only();
        let account = Xpub::from_str(&self.wallet.get_keys().account_xpub_colored).map_err(derived)?;
        let branch = account.derive_pub(&secp, &[RECEIVES]).map_err(derived)?;
        let known = u32::try_from(self.scripts.len()).unwrap_or(SCRIPTS);
        for index in known..SCRIPTS {
            let key = branch.derive_pub(&secp, &[ChildNumber::Normal { index }]).map_err(derived)?;
            let found = ScriptBuf::new_p2tr(&secp, key.to_x_only_pub(), None);
            let same = *found == *script;
            self.scripts.insert(found, index);
            if same {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    /// Makes rgb-lib use every script up to this index, so that it finds an output behind a gap of unused scripts. It
    /// shows an output whose transaction it knows already only after the wallet is opened again.
    pub fn reveal(&mut self, index: u32, now: u64) -> Result<(), WalletError> {
        let online = self.online()?;
        let mut receives = vec![];
        loop {
            let (script, receive) = self.new_script(now.saturating_add(REVEAL_TIME))?;
            receives.push(receive);
            if self.script_index(&script)?.is_none_or(|revealed| revealed >= index) {
                break;
            }
        }
        // an open receive would keep its output from an import
        for receive in receives {
            self.wallet.fail_transfers(online, Some(receive), true, true)?;
        }
        Ok(())
    }

    /// Ends a receive, so that rgb-lib can use its output.
    pub fn end_receive(&mut self, receive: i32) -> Result<(), Error> {
        let online = self.online()?;
        match self.wallet.fail_transfers(online, Some(receive), false, false) {
            // the receive ended before a stop of the program
            Ok(_) | Err(Error::CannotFailBatchTransfer) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Ends the receives without an asset whose time is over.
    pub fn end_expired(&mut self) -> Result<(), Error> {
        let online = self.online()?;
        self.wallet.fail_transfers(online, None, true, false).map(|_| ())
    }

    pub fn knows(&self, contract: ContractId) -> Result<bool, Error> {
        self.wallet.is_asset_known(contract)
    }

    /// Fails if the wallet does not know the asset.
    pub fn check_asset(&self, asset_id: &str) -> Result<(), Error> {
        let unknown = || Error::AssetNotFound { asset_id: asset_id.to_owned() };
        let contract = ContractId::from_str(asset_id).map_err(|_| unknown())?;
        if self.knows(contract)? { Ok(()) } else { Err(unknown()) }
    }

    /// Imports a contract file whose token is on an unspent output of this wallet. It sends no request.
    pub fn import(&self, contract: &Path) -> Result<(), Error> {
        self.wallet.import_issued_uda(contract.to_string_lossy().into_owned()).map(|_| ())
    }

    /// Makes a contract file known, so that an invoice can name its asset. The wallet then holds no unit of it.
    pub fn import_contract(&self, contract: &Path) -> Result<(), Error> {
        self.wallet.import_contract(contract.to_string_lossy().into_owned(), vec![])
    }

    /// Writes the consignment that shows the output with the token. Only a token that has moved has one.
    pub fn export_proof(&mut self, asset_id: &str, output: &OutPoint, file: &Path) -> Result<(), Error> {
        self.online()?;
        let (txid, file) = (output.txid.to_string(), file.to_string_lossy().into_owned());
        self.wallet.export_allocation_proof(asset_id.to_owned(), txid, output.vout, file)
    }

    /// True if the Electrum server shows the transaction of this wallet in a block.
    pub fn is_confirmed(&mut self, txid: &str) -> Result<bool, Error> {
        let online = self.online()?;
        let known = self.wallet.list_transactions(Some(online), false)?;
        Ok(known.iter().any(|tx| tx.txid == txid && tx.confirmation_time.is_some()))
    }

    /// The spendable units of an asset, which is 1 for the token of an own name.
    pub fn asset_balance(&self, asset_id: &str) -> Result<u64, Error> {
        Ok(self.units(asset_id)?.0)
    }

    /// The units of an asset that the wallet can send now, and all that it has after its open transfers.
    pub fn units(&self, asset_id: &str) -> Result<(u64, u64), Error> {
        match self.wallet.get_asset_balance(asset_id.to_owned()) {
            Ok(balance) => Ok((balance.spendable, balance.future)),
            Err(Error::AssetNotFound { .. }) => Ok((0, 0)),
            Err(e) => Err(e),
        }
    }

    pub fn assets(&self) -> Result<Assets, Error> {
        self.wallet.list_assets(vec![])
    }

    /// All transfers with another wallet, so without the receives of owner outputs.
    pub fn transfers(&self) -> Result<Vec<Moving>, Error> {
        self.list(AssetFilter::AnyOrNone)
    }

    /// The transfers of one asset, the oldest first.
    pub fn transfers_of(&self, asset_id: &str) -> Result<Vec<Moving>, Error> {
        match self.list(AssetFilter::Id(asset_id.to_owned())) {
            Err(Error::AssetNotFound { .. }) => Ok(vec![]),
            found => found,
        }
    }

    fn list(&self, filter: AssetFilter) -> Result<Vec<Moving>, Error> {
        let mut found = self.wallet.list_transfers(filter, TransferScope::All)?;
        found.retain(|transfer| !transfer.transport_endpoints.is_empty());
        found.sort_by_key(|transfer| transfer.idx);
        Ok(found.into_iter().map(Moving::from).collect())
    }

    /// The transfers that began and whose consignment is not known to be sent.
    pub fn unsent(&self) -> Result<Vec<Moving>, Error> {
        let mut found = self.transfers()?;
        found.retain(|transfer| !transfer.incoming && transfer.status == TransferStatus::Initiated);
        Ok(found)
    }

    /// Takes each open transfer one step further and ends none.
    pub fn follow(&mut self) -> Result<RefreshResult, Error> {
        let online = self.online()?;
        self.wallet.refresh(online, None, vec![], false)
    }

    /// Takes each open transfer one step further, and ends those whose time is over.
    pub fn refresh(&mut self) -> Result<RefreshResult, Error> {
        let online = self.online()?;
        let result = self.follow()?;
        self.wallet.fail_transfers(online, None, false, true)?;
        Ok(result)
    }

    /// The invoice for an asset, or for any asset, and the receive that belongs to it.
    pub fn receive(&mut self, order: ReceiveOrder, target: Target) -> Result<(String, i32), Error> {
        let online = Some(self.online()?);
        let ReceiveOrder { asset_id, assignment, policy, expiry, proxy } = order;
        let (wallet, proxy, conf) = (&mut self.wallet, vec![proxy], CONFIRMATIONS);
        let secret = Some(Encryption::Required);
        let quota = Some(if target == Target::Published { PAYMENTS } else { 1 });
        let receive = match target {
            Target::Hidden => {
                wallet.blind_receive(online, asset_id, assignment, policy, expiry, proxy, conf, secret, quota)
            }
            Target::New | Target::Published => {
                wallet.witness_receive(online, asset_id, assignment, policy, expiry, proxy, conf, secret, quota, None)
            }
        }?;
        Ok((receive.invoice, receive.batch_transfer_idx))
    }

    /// Signs a transfer and gives its PSBT. Nobody else has it before [`Rgb::end_transfer`].
    pub fn begin_transfer(
        &mut self,
        asset_id: String,
        to: Recipient,
        expiry: u64,
        proxy: String,
        fee_rate: u64,
    ) -> Result<String, Error> {
        let online = self.online()?;
        let to = HashMap::from([(asset_id, vec![to])]);
        let begun = self.wallet.send_begin(online, to, false, fee_rate, CONFIRMATIONS, expiry, Some(proxy), false)?;
        self.wallet.sign_psbt(begun.psbt, None)
    }

    /// Sends the consignment to the proxy. The transaction follows when the receiver has accepted it. The same PSBT
    /// again takes up a call that was stopped, and never makes a second transfer.
    pub fn end_transfer(&mut self, psbt: &str) -> Result<(), Error> {
        let online = self.online()?;
        match self.wallet.send_end(online, psbt.to_owned()) {
            Ok(_) | Err(Error::CannotEndTransfer { .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Ends a transfer whose consignment is not sent. False if the receiver can have its transaction.
    pub fn end_unsent(&mut self, batch: i32) -> Result<bool, Error> {
        let online = self.online()?;
        match self.wallet.fail_transfers(online, Some(batch), false, false) {
            Err(Error::CannotFailBatchTransfer) => Ok(false),
            result => result.map(|_| true),
        }
    }

    /// Creates free coloured outputs of this value from these inputs, with `up_to` only until there are `count`. Gives
    /// the number of new ones.
    pub fn create_outputs(
        &mut self,
        from: &[OutPoint],
        count: u8,
        value: u32,
        up_to: bool,
        fee_rate: u64,
    ) -> Result<u8, Error> {
        let online = self.online()?;
        match self.wallet.create_utxos_from(online, Some(from), up_to, Some(count), Some(value), fee_rate, false) {
            Err(Error::AllocationsAlreadyAvailable) => Ok(0),
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scripts_of_receives_are_found_by_their_index() {
        let folder = tempfile::tempdir().expect("a folder");
        let network = BitcoinNetwork::Regtest;
        let open = |name: &str| {
            let folder = folder.path().join(name);
            std::fs::create_dir(&folder).expect("a folder");
            Rgb::open(&folder, network, &new_mnemonic(network), "127.0.0.1:1").expect("a wallet")
        };
        let (mut wallet, mut other) = (open("one"), open("two"));
        for index in 0..3 {
            let (script, _) = wallet.owner_script(1_900_000_000).expect("a script");
            assert_eq!(wallet.script_index(&script), Ok(Some(index)));
            assert_eq!(wallet.script_index(&script), Ok(Some(index)));
        }
        let (foreign, _) = other.owner_script(1_900_000_000).expect("a script");
        assert_eq!(wallet.script_index(&foreign), Ok(None));
        assert_eq!(wallet.scripts.len(), SCRIPTS as usize);
    }
}
