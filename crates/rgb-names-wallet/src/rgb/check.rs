//! What an invoice and a transfer file say. No wallet is needed, and both can come from anybody.
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;

use bitcoin::{Network, Script, ScriptBuf, Transaction, Txid};
use rgb_lib::no_wallet::{
    BundleFilter, ConsignmentValidation, ValidationOptions, ValidationWarning, script_buf_from_recipient_id,
    validate_consignment,
};
use rgb_lib::wallet::{IndexerConfig, Invoice};
use rgb_lib::{Assignment, BitcoinNetwork, ContractId, Error};

/// The contract ID of an asset in the form of rgb-lib.
pub fn asset_id(contract: &[u8; 32]) -> String {
    ContractId::from(*contract).to_string()
}

/// The fields of an invoice that a payer compares with the offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaleInvoice {
    pub recipient_id: String,
    /// None: the invoice hides its output.
    pub script: Option<ScriptBuf>,
    pub asset_id: Option<String>,
    pub units: Option<u64>,
    pub network: BitcoinNetwork,
    /// The invoice names an RGB proxy.
    pub has_endpoint: bool,
}

impl SaleInvoice {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let data = Invoice::new(text.to_owned())?.invoice_data();
        let units = if let Assignment::Fungible(units) = data.assignment { Some(units) } else { None };
        Ok(SaleInvoice {
            script: script_buf_from_recipient_id(data.recipient_id.clone())?,
            recipient_id: data.recipient_id,
            asset_id: data.asset_id,
            units,
            network: data.network,
            has_endpoint: !data.transport_endpoints.is_empty(),
        })
    }

    /// True if anybody can pay this asset to it as a sale does: to a visible script, without an RGB proxy.
    pub fn is_for(&self, contract: &[u8; 32], network: Network) -> bool {
        self.script.is_some()
            && !self.has_endpoint
            && self.asset_id.as_deref() == Some(&asset_id(contract))
            && Network::from(self.network) == network
    }
}

/// Where the history of units is checked.
#[derive(Clone, Debug)]
pub struct TransferCheck {
    pub network: BitcoinNetwork,
    /// `host:port` of the Electrum server.
    pub electrum: String,
    /// The chain ID and the server of each other chain on which an asset is locked.
    pub chains: HashMap<u64, String>,
    /// The confirmations that a transaction of the history needs.
    pub confirmations: u8,
}

/// A valid transfer file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedTransfer {
    /// The units that the transaction gives to the script.
    pub units: u64,
    /// The transactions of the history with too few confirmations, without the payment itself.
    pub young: Vec<String>,
    /// True if the payment itself has too few confirmations.
    pub is_young: bool,
}

impl TransferCheck {
    /// Checks the transfer file of a payment in this asset. `is_sent`: the Electrum server knows its transaction, else
    /// it comes from the file.
    pub fn read(
        &self,
        file: &Path,
        contract: &[u8; 32],
        payment: &Transaction,
        script: &Script,
        is_sent: bool,
    ) -> Result<CheckedTransfer, Error> {
        let txid = payment.compute_txid().to_string();
        let options = ValidationOptions {
            bitcoin_network: self.network,
            offchain_txid: (!is_sent).then(|| txid.clone()),
            expected_asset_id: Some(asset_id(contract)),
            inspect: Some(BundleFilter::Witness(txid.clone())),
        };
        let server = IndexerConfig::Electrum { url: format!("tcp://{}", self.electrum) };
        let file = file.to_string_lossy();
        let checked = validate_consignment(&file, &server, &self.chains, Some(self.confirmations), &options)?;
        let mut young: Vec<String> = checked.warnings.iter().flat_map(young_history).collect();
        let count = young.len();
        young.retain(|young| *young != txid);
        Ok(CheckedTransfer { units: units(&checked, payment, script), is_young: young.len() < count, young })
    }
}

fn young_history(warning: &ValidationWarning) -> Vec<String> {
    match warning {
        ValidationWarning::UnsafeHistory { txids } => txids.clone(),
        _ => vec![],
    }
}

/// The units that the transaction gives to a script, by the transfer file.
fn units(checked: &ConsignmentValidation, payment: &Transaction, script: &Script) -> u64 {
    let txid = payment.compute_txid();
    let pays = |vout: u32| payment.output.get(vout as usize).is_some_and(|output| *output.script_pubkey == *script);
    let operations = checked.inspection.iter().flat_map(|all| &all.witnesses).flat_map(|witness| &witness.operations);
    let outputs = operations
        .filter(|operation| operation.asset_id == checked.asset_id)
        .flat_map(|operation| operation.transitions.iter().flat_map(|transition| &transition.outputs));
    let here = outputs.filter(|output| {
        let is_own = output.txid.as_deref().is_some_and(|id| Txid::from_str(id) == Ok(txid));
        is_own && output.vout.is_some_and(pays)
    });
    here.map(|output| if let Assignment::Fungible(units) = output.assignment { units } else { 0 })
        .fold(0, u64::saturating_add)
}
