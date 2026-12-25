//! Gets the logs of a root from a publisher and sends new operations to it. Everything that comes is checked, and a
//! publisher can still leave out the newest operations.
use bitcoin::Txid;
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::audit_log::Log;
use rgb_names::audit_log::file::{self, MAX_FILE};
use rgb_names_verify::log_files::{LogFiles, LogFilesError, OtherForm};
use rgbstd::containers::Transfer;
use rgbstd::{ContractId, Operation};
use serde::{Deserialize, Serialize};

use crate::http::{Address, Client, HttpError};

/// The most operations of one part of a log. An answer with as many means that there can be more.
pub const MAX_PART: usize = 1_000;
/// The most bytes of the answer about a root.
const MAX_ROOT: u64 = 64 << 20;
/// The most logs of a root that a client asks for.
const MAX_LOGS: usize = 1_000;
const NOT_FOUND: u16 = 404;

/// The answer to `GET /v1/root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootForm {
    pub root: String,
    pub network: String,
    /// The contract IDs in the order of the links.
    pub logs: Vec<String>,
    /// The transactions that spent a log coin and that no log shows.
    pub others: Vec<OtherForm>,
    pub tip: TipForm,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipForm {
    pub height: u32,
    pub hash: String,
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error(transparent)]
    Http(#[from] HttpError),
    #[error("the publisher has another root")]
    OtherRoot,
    #[error("the answer of the publisher about its root has a wrong form")]
    Form,
    #[error("the publisher gives a file that is no part of this log")]
    Part,
    #[error(transparent)]
    Files(#[from] LogFilesError),
}

/// The text of a contract ID in the messages.
pub fn id_text(id: ContractId) -> String {
    id.to_byte_array().to_lower_hex_string()
}

impl Client {
    /// What the publisher says about its root.
    pub fn root(&self, address: &Address) -> Result<RootForm, FetchError> {
        let json = self.get(address, "/v1/root", MAX_ROOT)?;
        serde_json::from_slice(&json).map_err(|_| FetchError::Form)
    }

    /// The operations of a log behind a transaction, or from the first one on. None: the publisher does not have this
    /// transaction in the log.
    pub fn log_part(
        &self,
        address: &Address,
        log: ContractId,
        after: Option<Txid>,
    ) -> Result<Option<Transfer>, FetchError> {
        let after = after.map(|txid| format!("?after={txid}")).unwrap_or_default();
        let bytes = match self.get(address, &format!("/v1/logs/{}{after}", id_text(log)), MAX_FILE as u64) {
            Err(HttpError::Status { status: NOT_FOUND, word: Some(word), .. }) if word == "no-place" => {
                return Ok(None);
            }
            result => result?,
        };
        let part = file::load(&bytes, MAX_FILE).map_err(|_| FetchError::Part)?;
        if part.genesis.contract_id() == log { Ok(Some(part)) } else { Err(FetchError::Part) }
    }

    /// Sends a part of a log with new operations. Gives the number that the publisher took.
    pub fn add_log_part(&self, address: &Address, log: ContractId, part: &[u8]) -> Result<u32, HttpError> {
        #[derive(Deserialize)]
        struct Taken {
            taken: u32,
        }
        let url = format!("{address}/v1/logs/{}", id_text(log));
        let answer = self.send_bytes("POST", &url, "application/octet-stream", part)?;
        serde_json::from_slice(&answer).map(|Taken { taken }| taken).map_err(|_| HttpError::Document)
    }

    /// The logs that a publisher has. What `own` has below `height` is not asked for again if the publisher has it too.
    /// The caller decides which of both it takes: the publisher can have an old log.
    pub fn fetch_logs(&self, address: &Address, own: &LogFiles, height: u32) -> Result<LogFiles, FetchError> {
        let answer = self.root(address)?;
        if answer.root != id_text(own.root()) {
            return Err(FetchError::OtherRoot);
        }
        let mut found = LogFiles::new(own.network(), *own.rule_set(), own.root());
        for text in answer.logs.iter().take(MAX_LOGS) {
            let id = ContractId::from(<[u8; 32]>::from_hex(text).map_err(|_| FetchError::Form)?);
            self.fetch_log(address, own, id, height, &mut found)?;
        }
        for other in &answer.others {
            found.add_other(other.read().ok_or(FetchError::Form)?);
        }
        Ok(found)
    }

    fn fetch_log(
        &self,
        address: &Address,
        own: &LogFiles,
        id: ContractId,
        height: u32,
        found: &mut LogFiles,
    ) -> Result<(), FetchError> {
        let mut after = None;
        if let (Some(file), Some(log)) = (own.file(id), own.log(id))
            && let Some(at) = settled(log, height)
        {
            after = Some(log.txs()[at].id());
            found.add_part(file)?;
            found.cut(id, at + 1);
        }
        loop {
            let Some(part) = self.log_part(address, id, after)? else {
                // the publisher has another version of the own part, or has less
                if after.is_none() {
                    return Err(FetchError::Part);
                }
                found.cut(id, 0);
                after = None;
                continue;
            };
            let taken = found.add_part(&part)?;
            after = found.log(id).and_then(|log| log.txs().last()).map(|tx| tx.id());
            if part.bundles.len() < MAX_PART || taken < part.bundles.len() {
                return Ok(());
            }
        }
    }
}

/// The last transaction of a log whose block proof names a height up to this one.
fn settled(log: &Log, height: u32) -> Option<usize> {
    log.txs().iter().rposition(|tx| tx.proof.as_ref().is_some_and(|proof| proof.block_height.get() <= height))
}
