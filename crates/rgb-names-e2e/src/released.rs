//! A buyer with the crate rgb-lib as crates.io has it, without the patch of this repository.
use std::collections::HashMap;
use std::path::Path;

use rgb_lib_released::keys::{WitnessVersion, generate_keys};
use rgb_lib_released::wallet::{
    DatabaseType, IndexerConfig, Online, OnlineOptions, RgbWalletOpsOffline, RgbWalletOpsOnline, SinglesigKeys, Wallet,
    WalletData,
};
use rgb_lib_released::{AssetSchema, Assignment, BitcoinNetwork, ReceiveAmountPolicy};
use tempfile::TempDir;

use crate::asset_wallet::endpoint;
use crate::home::Servers;
use crate::stack::now;

const DAY: u64 = 24 * 60 * 60;

pub struct ReleasedBuyer {
    wallet: Wallet,
    online: Online,
    proxy: String,
    _folder: TempDir,
}

impl ReleasedBuyer {
    /// A new wallet without bitcoin: the seller pays for the output that takes the token.
    pub fn new(servers: &Servers) -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let data = WalletData {
            data_dir: folder.path().to_str().expect("a path in UTF-8").into(),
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
        let options = OnlineOptions {
            indexer_config: IndexerConfig::Electrum { url: format!("tcp://{}", servers.electrum) },
            skip_consistency_check: false,
            vanilla_sync_lookback: 20,
            failed_witness_receive_grace_secs: 3_600,
            proxy_auth_keys: HashMap::new(),
            evm_chains: HashMap::new(),
        };
        let online = wallet.go_online(options).expect("the consistency check passes");
        ReleasedBuyer { wallet, online, proxy: endpoint(servers), _folder: folder }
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
