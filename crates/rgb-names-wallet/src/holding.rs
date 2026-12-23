//! A name that this wallet holds: its token on an unspent output, and the proof of it for others.
use std::fs;
use std::path::PathBuf;

use bitcoin::{OutPoint, ScriptBuf};
use rgb_lib::{ConsignmentExt, FileContent};
use rgb_names::replay::{Holder, NameState};
use rgb_names::select::Context;
use rgb_names::spec::free_root_id;
use rgb_names::text::Signed;
use rgb_names::token::name_token;
use rgb_names::{alias, label};
use rgb_names_chain::{Reading, at_one_tip};
use rgb_names_verify::{Proof, Refusal, held_token, read_name};

use crate::error::WalletError;
use crate::store::{Token, read_file, remove_file, write_file};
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
    /// The owner output of the last claim, which the contract of the token names.
    pub claim: OutPoint,
    /// The unspent output that holds the token now.
    pub output: OutPoint,
    pub script: ScriptBuf,
    /// The name resolves until this height.
    pub expiry: u64,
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

/// The holder of a name that resolves at the present tip.
pub(crate) fn holder(reading: &Reading) -> Result<&Holder, WalletError> {
    match (reading.standing.state, &reading.standing.settled.state.holder) {
        (NameState::Held, Some(holder)) => Ok(holder),
        (state, _) => Err(WalletError::NotHeld(state)),
    }
}

impl Wallet {
    /// The name with its token, if the chain and rgb-lib both show that this wallet holds it now.
    pub(crate) fn held(&mut self, label: &str, now: u64) -> Result<Held, WalletError> {
        self.root.check_label(label)?;
        self.check()?;
        let source = self.source()?;
        let reading = read_name(&*source, &self.root, label, now)?;
        let Holder { owner, expiry, .. } = holder(&reading)?;
        let claim = owner.outpoint;
        let asset_id = name_token(&self.root, label, claim)?.contract_id().to_string();
        let output = self.token_output(&asset_id)?.ok_or(WalletError::OtherHolder(claim))?;
        let (tip, found) = at_one_tip(&*source, now, |tip| source.unspent_output(&output, tip))?;
        let found = found.ok_or(WalletError::OtherHolder(claim))?;
        let deep_at = found.height.saturating_add(self.root.numbers().confirmations.saturating_sub(1));
        let (label, script) = (label.to_owned(), found.output.script_pubkey);
        Ok(Held { label, asset_id, claim, output, script, expiry: *expiry, deep_at, tip: tip.height })
    }

    /// A name of this wallet. A token that came without a purchase gets the checks of one first, and only then the
    /// wallet works for its name.
    pub(crate) fn own(&mut self, label: &str, now: u64) -> Result<Held, WalletError> {
        let held = self.held(label, now)?;
        let name = self.state.names.get(label);
        if name.is_none_or(|name| name.token.is_none() && name.purchase.is_none()) {
            held.check_depth()?;
            self.check_token(&held, now)??;
            let token = Token { holder: held.claim, asset_id: held.asset_id.clone() };
            self.change_name(label, |name| (name.token, name.end) = (Some(token), None))?;
        }
        Ok(held)
    }

    /// Checks that this wallet holds the name, also if its token came without a purchase.
    pub fn accept(&mut self, label: &str, now: u64) -> Result<(), WalletError> {
        self.own(label, now)?;
        let bought = self.state.names.get(label).is_some_and(|name| name.purchase.is_some());
        if bought { Err(WalletError::PurchaseRuns) } else { Ok(()) }
    }

    /// Writes the contract file of the token of a name and gives its path.
    pub(crate) fn write_contract(&self, label: &str, claim: OutPoint) -> Result<PathBuf, WalletError> {
        let folder = self.folder.join(TOKENS);
        let file = |error: std::io::Error| WalletError::File { path: folder.clone(), error: error.to_string() };
        fs::create_dir_all(&folder).map_err(file)?;
        let mut content = vec![];
        name_token(&self.root, label, claim)?.save(&mut content).map_err(file)?;
        let path = folder.join(format!("{label}.rgb"));
        write_file(&path, &content)?;
        Ok(path)
    }

    /// The consignment that shows the output with the token. A token that never moved has only its contract.
    fn consignment(&mut self, held: &Held) -> Result<Vec<u8>, WalletError> {
        if held.output == held.claim {
            return read_file(&self.write_contract(&held.label, held.claim)?);
        }
        let file = self.folder.join("proof.work");
        self.rgb.export_proof(&held.asset_id, &held.output, &file)?;
        let consignment = read_file(&file);
        remove_file(&file)?;
        consignment
    }

    /// Runs the checks of a verifier on the token of this wallet.
    pub(crate) fn check_token(&mut self, held: &Held, now: u64) -> Result<Result<(), Refusal>, WalletError> {
        let (root, consignment) = (self.root.contract_id(), Some(self.consignment(held)?));
        let proof = Proof { root, name: held.label.clone(), consignment, texts: vec![] };
        let source = self.source()?;
        Ok(held_token(&*source, &self.root, &proof, now).map(drop))
    }

    /// The proof of a name that this wallet holds, with the texts that it signed for the present holder.
    pub fn proof(&mut self, name: &str, now: u64) -> Result<Proof, WalletError> {
        let signing = self.signing(name, now)?;
        self.proof_of(&signing)
    }

    pub(crate) fn proof_of(&mut self, signing: &Signing) -> Result<Proof, WalletError> {
        let Signing { context, held } = signing;
        let consignment = held.as_ref().map(|held| self.consignment(held)).transpose()?;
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
            let network = self.root.network();
            let root = free_root_id(network).ok_or(WalletError::Network)?;
            return Ok(Signing { context: Context::free(root, network, key), held: None });
        }
        let held = self.held(name, now)?;
        held.check_depth()?;
        let (root, network) = (self.root.contract_id(), self.root.network());
        let context = Context::paid(root, network, name, held.output, held.script.clone());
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
