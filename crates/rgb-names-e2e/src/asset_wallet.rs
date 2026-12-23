//! A wallet of rgb-lib that knows no names. It issues another asset, buys and sells tokens, and can act for the folder
//! of a closed wallet of the program.
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use bitcoin::{Amount, Psbt, Script, Transaction, Txid};
use rgb_lib::keys::{WitnessVersion, generate_keys, restore_keys};
use rgb_lib::no_wallet::script_buf_from_recipient_id;
use rgb_lib::wallet::{
    DatabaseType, IndexerConfig, Invoice, Online, OnlineOptions, Recipient, RgbWalletOpsOffline, RgbWalletOpsOnline,
    SinglesigKeys, Wallet, WalletData, WitnessData,
};
use rgb_lib::{AssetSchema, Assignment, BitcoinNetwork, ReceiveAmountPolicy};
use rgb_names::bip322;
use rgb_names::text::{Signed, Statement};
use tempfile::TempDir;

use crate::home::{Home, Servers, script};
use crate::stack::{Stack, now};

/// The outputs that can take an asset, and their value in satoshis.
const OUTPUTS: u8 = 20;
const OUTPUT_VALUE: u32 = 3_000;
const FEE_RATE: u64 = 2;
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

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
        let mnemonic = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot).mnemonic;
        let mut wallet = open(folder.path(), &mnemonic);
        stack.pay(&script(&wallet.get_address().expect("an address")), Amount::from_sat(1_000_000));
        stack.mine(1);
        stack.wait_electrs();
        let online = go_online(&mut wallet, servers);
        let made = wallet.create_utxos(online, false, Some(OUTPUTS), Some(OUTPUT_VALUE), FEE_RATE, false);
        assert_eq!(made.expect("free outputs"), OUTPUTS);
        stack.mine(1);
        stack.wait_electrs();
        AssetWallet { wallet, online, proxy: endpoint(servers), _folder: Some(folder) }
    }

    /// The rgb-lib wallet in the folder of a wallet that no program has open.
    pub fn of(home: &Home, servers: &Servers) -> Self {
        let seed = fs::read_to_string(home.folder().join("seed")).expect("a seed");
        let mut wallet = open(&home.folder().join("rgb-lib"), seed.trim());
        let online = go_online(&mut wallet, servers);
        AssetWallet { wallet, online, proxy: endpoint(servers), _folder: None }
    }

    /// Issues an asset with one output for each amount, so that transfers do not wait for each other. Gives its ID.
    pub fn issue(&self, amounts: &[u64]) -> String {
        self.wallet.issue_asset_nia("TEST".into(), "Test".into(), 0, amounts.into()).expect("an asset").asset_id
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

    /// The buyer of a name gets the contract of its token and asks for exactly this token.
    pub fn buy(&mut self, contract: &Path, asset_id: &str) -> String {
        let contract = contract.to_str().expect("a path in UTF-8").to_owned();
        self.wallet.import_contract(contract, vec![]).expect("the contract");
        let (online, proxy) = (Some(self.online), vec![self.proxy.clone()]);
        let (what, policy) = (Assignment::NonFungible, ReceiveAmountPolicy::Whatever);
        let (asset, end) = (Some(asset_id.to_owned()), now() + DAY);
        let receive = self.wallet.witness_receive(online, asset, what, policy, end, proxy, 1, None, Some(1), None);
        receive.expect("an invoice").invoice
    }

    /// Ends a receive, as rgb-lib does after the end of its invoice.
    pub fn end_receive(&mut self, receive: i32) {
        let ended = self.wallet.fail_transfers(self.online, Some(receive), false, false);
        assert!(ended.expect("the receive ends"));
    }

    /// Offers an asset to an invoice. `refresh` sends the transaction after the receiver has accepted it.
    pub fn send(&mut self, asset_id: &str, assignment: Assignment, invoice: &str) -> Txid {
        let data = Invoice::new(invoice.trim().into()).expect("an invoice").invoice_data();
        let witness = script_buf_from_recipient_id(data.recipient_id.clone()).expect("a receiver");
        let to = Recipient {
            recipient_id: data.recipient_id,
            witness_data: witness.map(|_| WitnessData { amount_sat: 1_000, blinding: None }),
            assignment,
            transport_endpoints: data.transport_endpoints,
            public_key: data.public_key,
            encryption: data.encryption,
            expiration_timestamp: data.expiration_timestamp,
        };
        let (to, proxy) = (HashMap::from([(asset_id.to_owned(), vec![to])]), Some(self.proxy.clone()));
        let sent = self.wallet.send(self.online, to, false, FEE_RATE, 1, now() + HOUR, proxy);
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

impl Home {
    /// Another wallet pays this one, and gives the transaction, which waits in the mempool. The program answers.
    pub fn take_from(&self, stack: &Stack, payer: &mut AssetWallet, asset_id: &str, what: Assignment) -> Transaction {
        let invoice = self.call("receive", &[]).expect("an invoice");
        let txid = payer.send(asset_id, what, &invoice);
        self.call("advance", &[]).expect("the wallet accepts the transfer");
        payer.refresh();
        assert!(stack.mempool().contains(&txid), "{txid} is not in the mempool");
        stack.transaction(&txid)
    }

    /// Receives an asset in one block.
    pub fn receive(&self, stack: &Stack, payer: &mut AssetWallet, asset_id: &str, what: Assignment) {
        self.take_from(stack, payer, asset_id, what);
        stack.mine(1);
        self.settle(stack, payer);
    }

    /// Orders a payment of units to another wallet. Gives the transaction or the refusal of the program.
    pub fn order(&self, to: &mut AssetWallet, asset_id: &str, units: u64) -> Result<Txid, String> {
        let (invoice, units) = (to.invoice(), units.to_string());
        let printed =
            self.call("send-asset", &[&invoice, "--asset", asset_id, "--amount", &units, "--fee-rate", "2"])?;
        Ok(printed.lines().next().expect("a line").parse().expect("an ID"))
    }

    /// Finishes a payment in one block after the receiver has accepted it.
    pub fn finish(&self, stack: &Stack, to: &mut AssetWallet, txid: &Txid) {
        to.refresh();
        self.call("advance", &[]).expect("the wallet sends the transaction");
        assert!(stack.mempool().contains(txid), "{txid} is not in the mempool");
        stack.mine(1);
        self.settle(stack, to);
    }

    /// Both wallets see the block with the transfer.
    pub fn settle(&self, stack: &Stack, other: &mut AssetWallet) {
        stack.wait_electrs();
        let printed = self.call("advance", &[]).expect("the wallet sees the block");
        assert!(printed.contains(" is complete"), "{printed}");
        other.refresh();
    }

    /// Sells the token of a name to the other wallet in one block.
    pub fn sell(&self, stack: &Stack, servers: &Servers, asset_id: &str, to: &mut AssetWallet) {
        let invoice = to.invoice();
        AssetWallet::of(self, servers).send(asset_id, Assignment::NonFungible, &invoice);
        to.refresh();
        AssetWallet::of(self, servers).refresh();
        stack.mine(1);
        stack.wait_electrs();
        to.refresh();
        AssetWallet::of(self, servers).refresh();
    }
}

pub(crate) fn endpoint(servers: &Servers) -> String {
    format!("rpc://{}/json-rpc", servers.rgb_proxy)
}

pub(crate) fn open(folder: &Path, mnemonic: &str) -> Wallet {
    let data = WalletData {
        data_dir: folder.to_str().expect("a path in UTF-8").into(),
        bitcoin_network: BitcoinNetwork::Regtest,
        database_type: DatabaseType::Sqlite,
        max_allocations_per_utxo: 1,
        supported_schemas: vec![AssetSchema::Uda, AssetSchema::Nia],
        allow_reckless_schemas: false,
        address_reuse_vanilla: false,
        address_reuse_colored_auto: false,
    };
    let keys = restore_keys(BitcoinNetwork::Regtest, mnemonic.into(), WitnessVersion::Taproot).expect("keys");
    Wallet::new(data, SinglesigKeys::from_keys(&keys, None)).expect("a wallet")
}

pub(crate) fn go_online(wallet: &mut Wallet, servers: &Servers) -> Online {
    let options = OnlineOptions {
        indexer_config: IndexerConfig::Electrum { url: format!("tcp://{}", servers.electrum) },
        skip_consistency_check: false,
        vanilla_sync_lookback: 20,
        failed_witness_receive_grace_secs: 3_600,
        proxy_auth_keys: HashMap::new(),
        evm_chains: HashMap::new(),
    };
    wallet.go_online(options).expect("the consistency check passes")
}
