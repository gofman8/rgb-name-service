//! A wallet of rgb-lib that knows no names. It issues another asset, and buys and sells tokens.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bitcoin::{Amount, Psbt, Script, ScriptBuf, Txid};
use rgb_lib::keys::{WitnessVersion, generate_keys, restore_keys};
use rgb_lib::no_wallet::script_buf_from_recipient_id;
use rgb_lib::wallet::{
    DatabaseType, EvmChain, IndexerConfig, Invoice, Online, OnlineOptions, Recipient, RgbWalletOpsOffline,
    RgbWalletOpsOnline, SinglesigKeys, Wallet, WalletData, WitnessData,
};
use rgb_lib::{AssetSchema, Assignment, BitcoinNetwork, ReceiveAmountPolicy};
use rgb_names::bip322;
use rgb_names::text::{Signed, Statement};
use tempfile::TempDir;

use crate::other_chain::{BRIDGE, CHAIN, OtherChain, REJECT_LIST};
use crate::servers::{Servers, script};
use crate::stack::{Stack, now};

/// The outputs that can take an asset, and their value in satoshis.
const OUTPUTS: u8 = 20;
const OUTPUT_VALUE: u32 = 3_000;
const FEE_RATE: u64 = 2;
const HOUR: u64 = 60 * 60;
/// The file with the seed of a wallet.
const SEED: &str = "seed";
const DAY: u64 = 24 * HOUR;
/// The block of the other chain before which the units of a mint are locked.
const LOCK_BEFORE: u64 = 1_100;
/// The mints of such an asset. rgb-lib does not spend the last one.
const MINTS: u8 = 2;

pub struct AssetWallet {
    wallet: Wallet,
    online: Online,
    proxy: String,
    _folder: Option<TempDir>,
}

impl AssetWallet {
    /// A new wallet with bitcoin and with free outputs.
    pub fn new(stack: &Stack, servers: &Servers) -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let wallet = Self::create(stack, servers, folder.path());
        AssetWallet { _folder: Some(folder), ..wallet }
    }

    /// The same in a folder that stays, for [`AssetWallet::open`].
    pub fn create(stack: &Stack, servers: &Servers, folder: &Path) -> Self {
        let mnemonic = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot).mnemonic;
        std::fs::write(folder.join(SEED), &mnemonic).expect("the seed");
        let mut wallet = open(folder, &mnemonic);
        stack.pay(&script(&wallet.get_address().expect("an address")), Amount::from_sat(1_000_000));
        stack.mine(1);
        stack.wait_electrs();
        let online = go_online(&mut wallet, servers);
        let made = wallet.create_utxos(online, false, Some(OUTPUTS), Some(OUTPUT_VALUE), FEE_RATE, false);
        assert_eq!(made.expect("free outputs"), OUTPUTS);
        stack.mine(1);
        stack.wait_electrs();
        AssetWallet { wallet, online, proxy: endpoint(servers), _folder: None }
    }

    /// The wallet that [`AssetWallet::create`] has made in this folder.
    pub fn open(servers: &Servers, folder: &Path) -> Self {
        let mut wallet = open(folder, &std::fs::read_to_string(folder.join(SEED)).expect("the seed"));
        let online = go_online(&mut wallet, servers);
        AssetWallet { wallet, online, proxy: endpoint(servers), _folder: None }
    }

    /// Issues an asset with one output for each amount, so that transfers do not wait for each other. Gives its ID.
    pub fn issue(&self, amounts: &[u64]) -> String {
        self.wallet.issue_asset_nia("TEST".into(), "Test".into(), 0, amounts.into()).expect("an asset").asset_id
    }

    /// Issues an asset of the schema BFA, whose units are locked on the other chain. Gives its ID.
    pub fn issue_locked(&self) -> String {
        let (ticker, bridge, list) = (Some("LOCK".into()), BRIDGE.into(), Some(REJECT_LIST.into()));
        let issued =
            self.wallet.issue_asset_bfa(ticker, "Locked".into(), 0, MINTS, CHAIN, bridge, list, false, None, false);
        issued.expect("an asset").asset_id
    }

    /// Makes units of such an asset for another wallet, which locks them on the other chain. The transaction waits for a
    /// block.
    pub fn mint(&mut self, asset_id: &str, units: u64, to: &mut AssetWallet, chain: &OtherChain) {
        let invoice = to.invoice();
        let to_invoice = Recipient { expiration_timestamp: None, ..recipient(&invoice, Assignment::Fungible(units)) };
        let id = to_invoice.recipient_id.clone();
        let (proxy, asset_id) = (self.proxy.clone(), asset_id.to_owned());
        let mint = self.wallet.mint_begin(self.online, asset_id, to_invoice, LOCK_BEFORE, FEE_RATE, 1, proxy);
        let signed = self.wallet.sign_psbt(mint.expect("a mint").psbt, None).expect("a signature");
        to.refresh();
        let seen = to.wallet.get_received_mint(id).expect("the mint");
        assert_eq!(seen.len(), 1, "{seen:?}");
        chain.lock(&seen[0]);
        // the receiver takes the units only with their lock
        to.refresh();
        self.wallet.mint_end(self.online, signed).expect("a mint with its lock");
    }

    /// Writes the contract file of an asset into the folder.
    pub fn contract(&self, asset_id: &str, folder: &Path) -> PathBuf {
        let folder = folder.to_str().expect("a path in UTF-8");
        self.wallet.export_contract(asset_id.into(), folder.into()).expect("a contract file").into()
    }

    /// Pays units to a witness invoice without an RGB proxy, and sends the transaction at once. Gives the transfer file.
    pub fn give(&mut self, asset_id: &str, units: u64, invoice: &str) -> Vec<u8> {
        self.give_all(asset_id, Assignment::Fungible(units), invoice).1
    }

    /// Gives a token as [`AssetWallet::give`] gives units. Also gives the transaction ID.
    pub fn give_token(&mut self, asset_id: &str, invoice: &str) -> (Txid, Vec<u8>) {
        self.give_all(asset_id, Assignment::NonFungible, invoice)
    }

    fn give_all(&mut self, asset_id: &str, what: Assignment, invoice: &str) -> (Txid, Vec<u8>) {
        let to = HashMap::from([(asset_id.to_owned(), vec![recipient(invoice, what)])]);
        let sent = self.wallet.send(self.online, to, true, FEE_RATE, 1, now() + HOUR, None).expect("a transfer");
        let file = std::fs::read(self.wallet.get_send_consignment_path(asset_id, &sent.txid));
        (sent.txid.parse().expect("an ID"), file.expect("a transfer file"))
    }

    /// An invoice for any asset on a new output.
    pub fn invoice(&mut self) -> String {
        let (online, proxy) = (Some(self.online), vec![self.proxy.clone()]);
        let (any, policy) = (Assignment::Any, ReceiveAmountPolicy::Whatever);
        let receive = self.wallet.witness_receive(online, None, any, policy, now() + DAY, proxy, 1, None, None, None);
        receive.expect("an invoice").invoice
    }

    /// An invoice for units of one asset, which is valid for this time in seconds.
    pub fn invoice_for(&mut self, asset_id: &str, units: u64, valid: u64) -> String {
        let (online, proxy) = (Some(self.online), vec![self.proxy.clone()]);
        let (what, policy) = (Assignment::Fungible(units), ReceiveAmountPolicy::Exact);
        let (asset, end) = (Some(asset_id.to_owned()), now() + valid);
        let receive = self.wallet.witness_receive(online, asset, what, policy, end, proxy, 1, None, None, None);
        receive.expect("an invoice").invoice
    }

    /// An invoice for any asset that names no RGB proxy.
    pub fn invoice_without_proxy(&mut self) -> String {
        let (any, policy) = (Assignment::Any, ReceiveAmountPolicy::Whatever);
        let receive = self.wallet.witness_receive(None, None, any, policy, now() + DAY, vec![], 1, None, None, None);
        receive.expect("an invoice").invoice
    }

    /// Issues an asset that exists once. Gives its ID.
    pub fn issue_single(&self, details: &str) -> String {
        let issued =
            self.wallet.issue_asset_uda("NAME".into(), "RGB name".into(), Some(details.into()), 0, None, vec![]);
        issued.expect("an asset").asset_id
    }

    /// Ends a receive, as rgb-lib does after the end of its invoice.
    pub fn end_receive(&mut self, receive: i32) {
        let ended = self.wallet.fail_transfers(self.online, Some(receive), false, false);
        assert!(ended.expect("the receive ends"));
    }

    /// Offers an asset to an invoice. `refresh` sends the transaction after the receiver has accepted it.
    pub fn send(&mut self, asset_id: &str, assignment: Assignment, invoice: &str) -> Txid {
        self.transfer(asset_id, assignment, invoice, false)
    }

    /// Sends units to an invoice over the RGB proxy, and the transaction at once.
    pub fn send_at_once(&mut self, asset_id: &str, units: u64, invoice: &str) -> Txid {
        self.transfer(asset_id, Assignment::Fungible(units), invoice, true)
    }

    fn transfer(&mut self, asset_id: &str, assignment: Assignment, invoice: &str, at_once: bool) -> Txid {
        let to = HashMap::from([(asset_id.to_owned(), vec![recipient(invoice, assignment)])]);
        let proxy = Some(self.proxy.clone());
        let sent = self.wallet.send(self.online, to, at_once, FEE_RATE, 1, now() + HOUR, proxy);
        sent.expect("a transfer").txid.parse().expect("an ID")
    }

    /// Signs a record or a delegation with the output that has the script.
    pub fn sign(&self, script: &Script, statement: Statement) -> Signed {
        let message = statement.text();
        let psbt = bip322::psbt(script, message.as_bytes());
        let psbt = self.wallet.sign_psbt(psbt.to_string(), None).expect("a signature");
        let psbt = Psbt::from_str(&psbt).expect("a PSBT");
        let signature = bip322::from_psbt(script, message.as_bytes(), &psbt).expect("a BIP 322 signature");
        Signed::new(statement, signature).expect("a text")
    }

    /// Takes the open transfers one step further.
    pub fn refresh(&mut self) {
        let result = self.wallet.refresh(self.online, None, vec![], false).expect("a refresh");
        assert!(result.values().all(|transfer| transfer.failure.is_none()), "{result:?}");
    }

    /// The settled units of an asset.
    pub fn balance(&self, asset_id: &str) -> u64 {
        self.wallet.get_asset_balance(asset_id.into()).expect("a balance").settled
    }
}

pub fn recipient(invoice: &str, assignment: Assignment) -> Recipient {
    let data = Invoice::new(invoice.trim().into()).expect("an invoice").invoice_data();
    let witness = script_buf_from_recipient_id(data.recipient_id.clone()).expect("a receiver");
    Recipient {
        recipient_id: data.recipient_id,
        witness_data: witness.map(|_| WitnessData { amount_sat: 1_000, blinding: None }),
        assignment,
        transport_endpoints: data.transport_endpoints,
        public_key: data.public_key,
        encryption: data.encryption,
        expiration_timestamp: data.expiration_timestamp,
    }
}

/// The script that a witness invoice pays.
pub fn script_of(invoice: &str) -> ScriptBuf {
    let data = Invoice::new(invoice.trim().into()).expect("an invoice").invoice_data();
    script_buf_from_recipient_id(data.recipient_id).expect("a receiver").expect("a witness invoice")
}

pub fn endpoint(servers: &Servers) -> String {
    format!("rpc://{}/json-rpc", servers.rgb_proxy)
}

pub(crate) fn open(folder: &Path, mnemonic: &str) -> Wallet {
    let data = WalletData {
        data_dir: folder.to_str().expect("a path in UTF-8").into(),
        bitcoin_network: BitcoinNetwork::Regtest,
        database_type: DatabaseType::Sqlite,
        max_allocations_per_utxo: 1,
        supported_schemas: vec![AssetSchema::Uda, AssetSchema::Nia, AssetSchema::Bfa],
        allow_reckless_schemas: false,
        address_reuse_vanilla: false,
        address_reuse_colored_auto: false,
    };
    let keys = restore_keys(BitcoinNetwork::Regtest, mnemonic.into(), WitnessVersion::Taproot).expect("keys");
    Wallet::new(data, SinglesigKeys::from_keys(&keys, None)).expect("a wallet")
}

pub(crate) fn go_online(wallet: &mut Wallet, servers: &Servers) -> Online {
    let chain =
        |url: &String| EvmChain { rpc_url: url.clone(), min_mint_lock_blocks: 0, max_mint_lock_blocks: LOCK_BEFORE };
    let options = OnlineOptions {
        indexer_config: IndexerConfig::Electrum { url: format!("tcp://{}", servers.electrum) },
        skip_consistency_check: false,
        vanilla_sync_lookback: 20,
        failed_witness_receive_grace_secs: 3_600,
        proxy_auth_keys: HashMap::new(),
        evm_chains: servers.chains.iter().map(|(id, url)| (*id, chain(url))).collect(),
    };
    wallet.go_online(options).expect("the consistency check passes")
}
