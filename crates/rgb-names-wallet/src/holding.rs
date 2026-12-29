//! A name that this wallet holds: its token on an unspent output, and the proof of it for others.
use std::fs;
use std::path::PathBuf;

use bitcoin::{OutPoint, ScriptBuf};
use rgb_lib::{ConsignmentExt, FileContent};
use rgb_names::select::Context;
use rgb_names::spec::free_root_id;
use rgb_names::text::Signed;
use rgb_names::token::{Sale, sold_token};
use rgb_names::{alias, label};
use rgb_names_chain::at_one_tip;
use rgb_names_verify::logs::{self, Says};
use rgb_names_verify::{Proof, Refusal, readable};

use crate::error::WalletError;
use crate::names::check_label;
use crate::store::{read_file, remove_file, write_file};
use crate::wallet::Wallet;

/// The folder with the contract files of the tokens.
const TOKENS: &str = "tokens";
/// The free names of a wallet come from this number of first name keys, so a wallet from the seed finds them again.
const ALIASES: u32 = 100;

/// The token of a name and the output of this wallet that holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub label: String,
    pub asset_id: String,
    /// The output that held the token first.
    pub first_coin: OutPoint,
    /// The unspent output that holds the token now.
    pub output: OutPoint,
    pub script: ScriptBuf,
    /// The last height of the term.
    pub end: u32,
    /// The height at which the output has the confirmation depth.
    pub deep_at: u64,
    pub tip: u64,
}

impl Held {
    /// A verifier refuses an output below the confirmation depth.
    pub fn check_depth(&self) -> Result<(), WalletError> {
        if self.tip < self.deep_at { Err(WalletError::Shallow { at: self.deep_at }) } else { Ok(()) }
    }
}

/// The holder of a name whose token or name key is in this wallet.
pub(crate) struct Signing {
    pub context: Context,
    /// None for a free name.
    pub held: Option<Held>,
}

impl Wallet {
    /// The token that has a name at the newest block.
    pub(crate) fn holder(&mut self, label: &str, now: u64) -> Result<(logs::Held, String), WalletError> {
        let names = self.names(now)?;
        check_label(label, &names)?;
        match names.says(label.as_bytes()) {
            Says::Held(held) => Ok((held, names.token(label.as_bytes(), &held)?.to_string())),
            says => Err(WalletError::NotHeld(says)),
        }
    }

    /// The name with its token, if the log and rgb-lib both show that this wallet holds it now.
    pub(crate) fn held(&mut self, label: &str, now: u64) -> Result<Held, WalletError> {
        self.check()?;
        let (logs::Held { first, end, .. }, asset_id) = self.holder(label, now)?;
        let other = || WalletError::OtherHolder(asset_id.clone());
        let output = self.token_output(&asset_id)?.ok_or_else(other)?;
        let source = self.source()?;
        let (tip, found) = at_one_tip(&*source, now, |tip| source.unspent_output(&output, tip))?;
        let found = found.ok_or_else(other)?;
        let deep_at = self.depth(found.height);
        let (label, first_coin, script) = (label.to_owned(), first.first_coin, found.output.script_pubkey);
        Ok(Held { label, asset_id, first_coin, output, script, end, deep_at, tip: tip.height })
    }

    /// A name of this wallet. A token that came without a purchase gets the checks of one first, and only then the
    /// wallet works for its name.
    pub(crate) fn own(&mut self, label: &str, now: u64) -> Result<Held, WalletError> {
        let held = self.held(label, now)?;
        let name = self.state.names.get(label);
        if name.is_none_or(|name| name.token.is_none() && name.purchase.is_none()) {
            held.check_depth()?;
            self.check_token(&held, now)??;
            let token = Some(held.asset_id.clone());
            self.change_name(label, |name| (name.token, name.end) = (token, None))?;
        }
        Ok(held)
    }

    /// Checks that this wallet holds the name, also if its token came without a purchase. It imports the token of a
    /// sale whose first coin belongs to the seed.
    pub fn accept(&mut self, label: &str, now: u64) -> Result<(), WalletError> {
        let (held, _) = self.holder(label, now)?;
        if self.rgb.free_outputs(false)?.contains(&held.first.first_coin) {
            self.import(label, &held.first)?;
        }
        self.own(label, now)?;
        let bought = self.state.names.get(label).is_some_and(|name| name.purchase.is_some());
        if bought { Err(WalletError::PurchaseRuns) } else { Ok(()) }
    }

    /// Imports the token of a sale, whose first coin is an unspent output of this wallet. Gives its asset ID.
    pub(crate) fn import(&mut self, label: &str, sale: &Sale) -> Result<String, WalletError> {
        let (path, asset_id) = self.write_contract(label, sale)?;
        self.rgb.import(&path)?;
        let token = Some(asset_id.clone());
        self.change_name(label, |name| (name.token, name.end) = (token, None))?;
        Ok(asset_id)
    }

    /// Writes the contract file of the token of a sale and gives its path and the asset ID.
    pub(crate) fn write_contract(&self, label: &str, sale: &Sale) -> Result<(PathBuf, String), WalletError> {
        let folder = self.folder.join(TOKENS);
        let file = |error: std::io::Error| WalletError::File { path: folder.clone(), error: error.to_string() };
        fs::create_dir_all(&folder).map_err(file)?;
        let contract = sold_token(&self.settings.root_id, self.settings.network, label, sale)?;
        let mut content = vec![];
        contract.save(&mut content).map_err(file)?;
        let path = folder.join(format!("{label}.rgb"));
        write_file(&path, &content)?;
        Ok((path, contract.contract_id().to_string()))
    }

    /// The consignment that shows the output with the token, with the block proof of each transaction. A token that never
    /// moved needs none.
    pub(crate) fn consignment(&mut self, held: &Held, now: u64) -> Result<Option<Vec<u8>>, WalletError> {
        if held.output == held.first_coin {
            return Ok(None);
        }
        let file = self.folder.join("proof.work");
        self.rgb.export_proof(&held.asset_id, &held.output, &file)?;
        let consignment = read_file(&file);
        remove_file(&file)?;
        Ok(Some(readable::prove(&*self.source()?, &consignment?, now)?))
    }

    /// Runs the checks of a verifier on the token of this wallet.
    pub(crate) fn check_token(&mut self, held: &Held, now: u64) -> Result<Result<(), Refusal>, WalletError> {
        let consignment = self.consignment(held, now)?;
        let proof = Proof { root: self.settings.root_id, name: held.label.clone(), consignment, texts: vec![] };
        let source = self.source()?;
        Ok(readable::holder(&*source, &self.logs(), &proof, now).map(drop))
    }

    /// The proof of a name that this wallet holds, with the texts that it signed for the present holder.
    pub fn proof(&mut self, name: &str, now: u64) -> Result<Proof, WalletError> {
        let signing = self.signing(name, now)?;
        self.proof_of(&signing, now)
    }

    pub(crate) fn proof_of(&mut self, signing: &Signing, now: u64) -> Result<Proof, WalletError> {
        let Signing { context, held } = signing;
        let consignment = held.as_ref().map(|held| self.consignment(held, now)).transpose()?.flatten();
        let texts = self.present_texts(context).iter().map(Signed::encode).collect();
        Ok(Proof { root: *context.root(), name: context.name().to_owned(), consignment, texts })
    }

    /// The delegation and the record that this wallet signed last, if the present holder signed them.
    pub(crate) fn present_texts(&self, context: &Context) -> Vec<Signed> {
        let texts = self.state.records.get(context.name()).map(|record| signed(&record.texts)).unwrap_or_default();
        let Some(delegation) = texts.iter().rfind(|text| context.check_delegation(text).is_ok()) else {
            return vec![];
        };
        let record = texts.iter().rfind(|text| context.check_record(Some(delegation), text).is_ok());
        [Some(delegation), record].into_iter().flatten().cloned().collect()
    }

    /// The holder that signs for the name. The output with the token has the confirmation depth.
    pub(crate) fn signing(&mut self, name: &str, now: u64) -> Result<Signing, WalletError> {
        if label::has_alias_form(name) {
            let key = self.keys.name(self.alias_index(name)?)?.x_only_public_key().0;
            let network = self.settings.network;
            let root = free_root_id(network).ok_or(WalletError::Network)?;
            return Ok(Signing { context: Context::free(root, network, key), held: None });
        }
        let held = self.held(name, now)?;
        held.check_depth()?;
        let (root, network) = (self.settings.root_id, self.settings.network);
        let context = Context::readable(root, network, name, held.output, held.script.clone());
        Ok(Signing { context, held: Some(held) })
    }

    /// The free name of the name key at the index. It costs nothing and never ends.
    pub fn alias(&self, index: u32) -> Result<String, WalletError> {
        if index >= ALIASES {
            return Err(WalletError::AliasIndex(ALIASES));
        }
        Ok(alias::encode(&self.keys.name(index)?.x_only_public_key().0))
    }

    /// The index of the name key of an own free name.
    pub(crate) fn alias_index(&self, name: &str) -> Result<u32, WalletError> {
        for index in 0..ALIASES {
            if self.alias(index)? == name {
                return Ok(index);
            }
        }
        Err(WalletError::OtherAlias(ALIASES))
    }
}

/// The texts that parse.
pub(crate) fn signed(texts: &[String]) -> Vec<Signed> {
    texts.iter().filter_map(|text| Signed::parse(text).ok()).collect()
}
