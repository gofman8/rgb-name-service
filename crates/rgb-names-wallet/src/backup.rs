//! The backup file: the complete folder of rgb-lib with the state of the names, encrypted with a password.
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::WalletError;
use crate::rgb;
use crate::store::{self, State, hex_id};
use crate::wallet::{RGB, Wallet};
use rgb_lib::BitcoinNetwork;

/// The state of the names inside the folder of rgb-lib.
const SAVED: &str = "names.json";
/// rgb-lib works on the file inside the wallet folder, because it puts unencrypted data beside it for a moment.
const WORK: &str = "backup.work";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Saved {
    #[serde(with = "hex_id")]
    root_id: [u8; 32],
    state: State,
}

impl Wallet {
    /// Writes a new backup file. The password is the first line of a file that only its owner can read. The seed is
    /// not in the backup file.
    pub fn backup(&mut self, file: &Path, password: &Path) -> Result<(), WalletError> {
        let password = store::read_password(password)?;
        if file.exists() {
            return Err(WalletError::Exists(file.to_owned()));
        }
        let saved = Saved { root_id: self.root.contract_id(), state: self.state.clone() };
        store::write_json(&self.rgb.folder().join(SAVED), &saved)?;
        let work = self.folder.join(WORK);
        store::remove_file(&work)?;
        let written = self.rgb.backup(&work, &password).map_err(WalletError::from);
        if let Err(e) = written.and_then(|()| store::copy_new(&work, file)) {
            // rgb-lib can count this backup as made, and the empty file tells that it is not
            store::write_file(&work, &[]).ok();
            return Err(e);
        }
        store::remove_file(&work)
    }

    /// True if an asset moved after the last backup, or if the last backup did not reach its file. A registration that
    /// has no token yet does not count.
    pub fn needs_backup(&self) -> Result<bool, WalletError> {
        Ok(self.folder.join(WORK).exists() || self.rgb.needs_backup()?)
    }
}

/// Unpacks a backup file into the new wallet folder and gives the state of the names in it.
pub(crate) fn unpack(
    folder: &Path,
    file: &Path,
    password: &str,
    root_id: &[u8; 32],
    network: BitcoinNetwork,
    mnemonic: &str,
) -> Result<State, WalletError> {
    let work = folder.join(WORK);
    store::copy_new(file, &work)?;
    let folder = rgb::restore_backup(&work, password, &folder.join(RGB), network, mnemonic)?;
    store::remove_file(&work)?;
    let saved: Saved = store::read_json(&folder.join(SAVED))?;
    if saved.root_id == *root_id { Ok(saved.state) } else { Err(WalletError::OtherRoot) }
}
