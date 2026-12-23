//! Holders of name tokens with wallets of rgb-lib. A buyer pays and receives with calls of the released rgb-lib only.
//! After a receive on a hidden output, the export of the proof needs `export_allocation_proof` of the patch.
use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bitcoin::{Address, Amount, Network, OutPoint, Psbt, Script, ScriptBuf, Sequence, Transaction, Txid};
use rgb_lib::keys::{WitnessVersion, generate_keys};
use rgb_lib::wallet::{
    DatabaseType, IndexerConfig, Invoice, Online, OnlineOptions, Recipient, RgbWalletOpsOffline, RgbWalletOpsOnline,
    SinglesigKeys, Wallet, WalletData, WitnessData,
};
use rgb_lib::{AssetSchema, Assignment, BitcoinNetwork, ReceiveAmountPolicy};
use rgb_names::root::{ChainNet, PaidRoot, Parameters};
use rgb_names::text::{Signed, Statement};
use rgb_names::{bip322, uri};
use rgbstd::containers::{Contract, FileContent, ValidContract};
use tempfile::TempDir;

use crate::stack::{Stack, now};
use crate::test_root::TestRoot;
use crate::test_wallet::{Coin, FEE, output, unsigned};

/// Spare outputs that can take a token, and their value in satoshis.
const SPARE: u8 = 3;
const SPARE_VALUE: u32 = 3_000;
const FEE_RATE: u64 = 2;
/// A transfer must end before the invoice does.
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

/// Issues the paid root with the keys of the test root, which takes its contract ID. Gives it with its file.
pub fn issue_root(test: &mut TestRoot) -> (PaidRoot, Vec<u8>) {
    let key = test.key.key().serialize();
    let mut parameters = Parameters::new(ChainNet::BitcoinRegtest, 1_799_999_999, key, test.numbers.clone());
    parameters.tree = test.key.tree().to_vec();
    let (root, file) = PaidRoot::issue(&parameters, ChainNet::BitcoinRegtest).expect("a root");
    test.contract_id = root.contract_id();
    (root, file)
}

/// The output of a future claim.
pub struct Owner {
    pub script: ScriptBuf,
    transfer: i32,
}

pub struct RgbWallet {
    wallet: Wallet,
    online: Online,
    dir: TempDir,
    proxy: String,
}

impl RgbWallet {
    /// A new wallet with bitcoin and with spare outputs for tokens.
    pub fn new(stack: &Stack) -> Self {
        let mut wallet = Self::without_spare(stack);
        let made = wallet.wallet.create_utxos(wallet.online, false, Some(SPARE), Some(SPARE_VALUE), FEE_RATE, false);
        assert_eq!(made.expect("spare outputs"), SPARE);
        mine(stack, 1);
        wallet.refresh();
        wallet
    }

    /// A new wallet with bitcoin. Its first output for a token is the owner output of a claim.
    pub fn without_spare(stack: &Stack) -> Self {
        let dir = tempfile::tempdir().expect("a folder");
        let data = WalletData {
            data_dir: text(dir.path()),
            bitcoin_network: BitcoinNetwork::Regtest,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: 1,
            supported_schemas: vec![AssetSchema::Uda],
            allow_reckless_schemas: false,
            address_reuse_vanilla: false,
            address_reuse_colored_auto: false,
        };
        let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
        let mut wallet = Wallet::new(data, SinglesigKeys::from_keys(&keys, None)).expect("a wallet");
        stack.pay(&script(&wallet.get_address().expect("an address")), Amount::from_sat(1_000_000));
        mine(stack, 1);
        let options = OnlineOptions {
            indexer_config: IndexerConfig::Electrum { url: format!("tcp://{}", stack.electrs()) },
            skip_consistency_check: false,
            vanilla_sync_lookback: 20,
            failed_witness_receive_grace_secs: 3_600,
            proxy_auth_keys: HashMap::new(),
            evm_chains: HashMap::new(),
        };
        let online = wallet.go_online(options).expect("the Electrum server answers");
        let port = env::var("RNS_PROXY_PORT").expect("RNS_PROXY_PORT is not set: use scripts/e2e.sh");
        RgbWallet { wallet, online, dir, proxy: format!("rpc://127.0.0.1:{port}/json-rpc") }
    }

    /// The wallet goes on with its transfers: it reads the proxy and the chain.
    pub fn refresh(&mut self) {
        self.wallet.refresh(self.online, None, vec![], false).expect("a refresh");
    }

    /// A new address of the wallet for the owner output of a claim.
    pub fn owner(&mut self) -> Owner {
        let policy = ReceiveAmountPolicy::Whatever;
        let receive =
            self.wallet.witness_receive(None, None, Assignment::Any, policy, now() + DAY, vec![], 1, None, None, None);
        let receive = receive.expect("an address");
        Owner { script: script(&receive.address.expect("an address")), transfer: receive.batch_transfer_idx }
    }

    /// Finds the owner output of the claim, which is then free for a token.
    pub fn take(&mut self, owner: &Owner) {
        self.wallet.list_unspents(Some(self.online), false, false).expect("the outputs");
        let ended = self.wallet.fail_transfers(self.online, Some(owner.transfer), false, false);
        assert!(ended.expect("the receive ends"));
    }

    /// The holder imports the computed contract of its name. Gives the asset ID.
    pub fn import(&mut self, contract: &[u8]) -> String {
        let path = self.file("contract", contract);
        self.wallet.import_issued_uda(path).expect("the name token").asset_id
    }

    /// Issues a UDA with the normal call of rgb-lib and gives its contract file.
    pub fn issue(&mut self, details: &str) -> Vec<u8> {
        let (ticker, name) = ("NAME".into(), "RGB name".into());
        let issued = self.wallet.issue_asset_uda(ticker, name, Some(details.into()), 0, None, vec![]);
        let id = issued.expect("a UDA").asset_id;
        let files = walk(self.dir.path()).into_iter().filter(|path| text(path).contains(id.trim_start_matches("rgb:")));
        let files: Vec<_> = files.collect();
        let [file] = &files[..] else { panic!("{} contract files", files.len()) };
        contract_file(&ValidContract::load_file(file).expect("the contract"))
    }

    /// The buyer gets the contract of the name and asks for the token, on a new output of the payment or, if
    /// `hidden`, on an own output that the seller does not see.
    pub fn buy(&mut self, contract: &[u8], asset: &str, hidden: bool) -> String {
        self.wallet.import_contract(self.file("contract", contract), vec![]).expect("the contract");
        let (online, proxy) = (Some(self.online), vec![self.proxy.clone()]);
        let (kind, policy) = (Assignment::NonFungible, ReceiveAmountPolicy::Whatever);
        let (asset, end, quota) = (Some(asset.to_owned()), now() + DAY, Some(1));
        let receive = if hidden {
            self.wallet.blind_receive(online, asset, kind, policy, end, proxy, 1, None, quota)
        } else {
            self.wallet.witness_receive(online, asset, kind, policy, end, proxy, 1, None, quota, None)
        };
        receive.expect("an invoice").invoice
    }

    /// Sends the token to the invoice of the buyer. Gives the transaction, which waits in the mempool, and the
    /// consignment that the buyer accepted.
    pub fn sell(&mut self, stack: &Stack, asset: &str, invoice: &str, buyer: &mut RgbWallet) -> (Transaction, Vec<u8>) {
        let data = Invoice::new(invoice.into()).expect("an invoice").invoice_data();
        let witness = !data.recipient_id.contains("utxob:");
        let recipient = Recipient {
            recipient_id: data.recipient_id,
            witness_data: witness.then_some(WitnessData { amount_sat: 1_000, blinding: None }),
            assignment: Assignment::NonFungible,
            transport_endpoints: data.transport_endpoints,
            public_key: data.public_key,
            encryption: data.encryption,
            expiration_timestamp: data.expiration_timestamp,
        };
        let recipients = HashMap::from([(asset.to_owned(), vec![recipient])]);
        let proxy = Some(self.proxy.clone());
        let sent = self.wallet.send(self.online, recipients, false, FEE_RATE, 1, now() + HOUR, proxy);
        let txid = sent.expect("a transfer").txid;
        // the buyer checks the consignment and confirms it, then the seller broadcasts
        buyer.refresh();
        self.refresh();
        let consignment = std::fs::read(self.wallet.get_send_consignment_path(asset, &txid)).expect("the consignment");
        (transaction(stack, &txid), consignment)
    }

    /// The output of this wallet that holds the token.
    pub fn holding(&mut self, asset: &str) -> Option<OutPoint> {
        let unspents = self.wallet.list_unspents(Some(self.online), false, false).expect("the outputs");
        let has = |id: &Option<String>| id.as_deref() == Some(asset);
        let holds = unspents.into_iter().find(|u| u.rgb_allocations.iter().any(|a| has(&a.asset_id) && a.settled));
        holds.map(|unspent| {
            let outpoint = unspent.utxo.outpoint;
            OutPoint::new(outpoint.txid.parse().expect("an ID"), outpoint.vout)
        })
    }

    /// The consignment that shows the output of this wallet.
    pub fn allocation_proof(&mut self, asset: &str) -> Vec<u8> {
        let holding = self.holding(asset).expect("the token");
        let path = text(&self.dir.path().join("proof"));
        let exported =
            self.wallet.export_allocation_proof(asset.into(), holding.txid.to_string(), holding.vout, path.clone());
        exported.expect("the proof");
        std::fs::read(path).expect("the proof")
    }

    /// Signs a record or a delegation with the output that has the script.
    pub fn sign(&self, script: &Script, statement: Statement) -> Signed {
        let message = statement.text();
        let signed = self.sign_psbt(bip322::psbt(script, message.as_bytes()));
        let signature = bip322::from_psbt(script, message.as_bytes(), &signed).expect("a BIP 322 signature");
        Signed::new(statement, signature).expect("a text")
    }

    fn sign_psbt(&self, psbt: Psbt) -> Psbt {
        let signed = self.wallet.sign_psbt(psbt.to_string(), None).expect("a signature");
        Psbt::from_str(&signed).expect("a PSBT")
    }

    /// Pays the value of an output of this wallet to a script. This destroys a token on it.
    pub fn spend(&self, coin: &Coin, to: &Script) -> Transaction {
        let rest = coin.output.value.to_sat() - FEE / 2;
        let tx = unsigned(2, &[(coin, Sequence::MAX)], vec![output(rest, to.into())]);
        let mut psbt = Psbt::from_unsigned_tx(tx).expect("no signature");
        psbt.inputs[0].witness_utxo = Some(coin.output.clone());
        self.sign_psbt(psbt).extract_tx().expect("a signed transaction")
    }

    /// The URI of a record: an invoice of this wallet that is not bound to an asset.
    pub fn uri(&mut self) -> String {
        let (online, proxy) = (Some(self.online), vec![self.proxy.clone()]);
        let (policy, end) = (ReceiveAmountPolicy::Whatever, now() + DAY);
        let receive =
            self.wallet.witness_receive(online, None, Assignment::Any, policy, end, proxy, 1, None, Some(100), None);
        uri::from_invoice(&receive.expect("an invoice").invoice).expect("a URI")
    }

    fn file(&self, name: &str, content: &[u8]) -> String {
        let path = self.dir.path().join(name);
        std::fs::write(&path, content).expect("a file");
        text(&path)
    }
}

/// Mines blocks and waits until the Electrum server has them.
pub fn mine(stack: &Stack, blocks: u64) {
    stack.mine(blocks);
    stack.wait_electrs();
}

/// The file of a contract that rgb-lib imports.
pub fn contract_file(contract: &Contract) -> Vec<u8> {
    let mut file = Vec::new();
    contract.save(&mut file).expect("a file");
    file
}

/// The text of a contract ID in rgb-lib.
pub fn asset_id(contract_id: [u8; 32]) -> String {
    rgb_lib::ContractId::from(contract_id).to_string()
}

fn transaction(stack: &Stack, txid: &str) -> Transaction {
    let txid: Txid = txid.parse().expect("an ID");
    let raw = stack.rpc("getrawtransaction", serde_json::json!([txid]));
    bitcoin::consensus::encode::deserialize_hex(raw.as_str().expect("a transaction")).expect("a transaction")
}

fn script(address: &str) -> ScriptBuf {
    let address: Address<_> = address.parse().expect("an address");
    address.require_network(Network::Regtest).expect("an address of regtest").script_pubkey()
}

fn text(path: &Path) -> String {
    path.to_str().expect("a path in UTF-8").to_owned()
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).expect("a folder").map(|entry| entry.expect("an entry").path());
    entries.flat_map(|path| if path.is_dir() { walk(&path) } else { vec![path] }).collect()
}
