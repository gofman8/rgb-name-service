//! Gets the logs of a root from a publisher and sends new operations to it. Everything that comes is checked, and a
//! publisher can still leave out the newest operations.
use std::collections::HashSet;
use std::mem;
use std::time::{Duration, Instant};

use bitcoin::Txid;
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::audit_log::file::{self, MAX_FILE};
use rgb_names_verify::log_files::{LogFiles, LogFilesError, OtherForm};
use rgbstd::containers::Transfer;
use rgbstd::{ContractId, Operation};
use serde::{Deserialize, Serialize};

use crate::http::{Address, Client, HttpError};

/// The most transactions of one part of a log. An answer with as many means that there can be more.
pub const MAX_PART: usize = 1_000;
/// The most bytes of the answer about a root.
const MAX_ROOT: u64 = 64 << 20;
/// The most logs of a root that a client asks for.
const MAX_LOGS: usize = 1_000;
/// The most bytes of all logs that one fetch gets, and its longest time.
const MAX_FETCH: u64 = 4 * MAX_FILE as u64;
const MAX_TIME: Duration = Duration::from_secs(10 * 60);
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
        self.part(address, log, after, &mut { MAX_FILE as u64 })
    }

    /// Takes the bytes of the answer from `room`.
    fn part(
        &self,
        address: &Address,
        log: ContractId,
        after: Option<Txid>,
        room: &mut u64,
    ) -> Result<Option<Transfer>, FetchError> {
        let after = after.map(|txid| format!("?after={txid}")).unwrap_or_default();
        let limit = (MAX_FILE as u64).min(*room);
        let bytes = match self.get(address, &format!("/v1/logs/{}{after}", id_text(log)), limit) {
            Err(HttpError::Status { status: NOT_FOUND, word: Some(word), .. }) if word == "no-place" => {
                return Ok(None);
            }
            result => result?,
        };
        *room -= bytes.len() as u64;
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

    /// The logs that a publisher has. `own` are the own logs up to the confirmation depth ([`LogFiles::settled`]), and
    /// only what stands behind them is asked for if the publisher has them too. The caller decides which of both copies
    /// it takes: the publisher can have an old log.
    pub fn fetch_logs(&self, address: &Address, own: &LogFiles) -> Result<LogFiles, FetchError> {
        let answer = self.root(address)?;
        if answer.root != id_text(own.root()) {
            return Err(FetchError::OtherRoot);
        }
        let (mut found, mut room) = (own.clone(), Room { bytes: MAX_FETCH, end: Instant::now() + MAX_TIME });
        let mut seen = HashSet::new();
        for text in answer.logs.iter().take(MAX_LOGS) {
            let id = ContractId::from(<[u8; 32]>::from_hex(text).map_err(|_| FetchError::Form)?);
            if seen.insert(id) {
                self.fetch_log(address, id, &mut found, &mut room)?;
            }
        }
        for other in &answer.others {
            found.add_other(other.read().ok_or(FetchError::Form)?)?;
        }
        Ok(found)
    }

    fn fetch_log(
        &self,
        address: &Address,
        id: ContractId,
        found: &mut LogFiles,
        room: &mut Room,
    ) -> Result<(), FetchError> {
        let last = |found: &LogFiles| found.log(id).and_then(|log| log.txs().last()).map(|tx| tx.id());
        let mut after = last(found);
        // the log still begins with the own part
        let mut is_own = after.is_some();
        loop {
            if Instant::now() > room.end {
                return Err(HttpError::TimeLimit.into());
            }
            let part = self.part(address, id, after, &mut room.bytes)?;
            let is_taken = match &part {
                Some(part) => found.add_part(part)? == part.bundles.len(),
                None => false,
            };
            // the publisher has another version of the own part, or the own part lacks something
            if !is_taken && mem::take(&mut is_own) {
                found.cut(id, 0);
                after = None;
                continue;
            }
            if !is_taken || part.as_ref().is_some_and(|part| part.bundles.len() < MAX_PART) {
                return part.map(|_| ()).ok_or(FetchError::Part);
            }
            after = last(found);
        }
    }
}

/// What the publisher can still send for one fetch.
struct Room {
    bytes: u64,
    end: Instant,
}

#[cfg(test)]
mod tests {
    use rgb_names_testkit::{NETWORK, Operator, RULE_SET, TestPublisher, entry, regtest_rules, sale};

    use super::*;

    #[test]
    fn a_fetch_has_a_limit_of_bytes_and_time() {
        let mut operator = Operator::new(regtest_rules(2), 1_000);
        for n in 0..3 {
            operator.append(&[entry(&[sale("name", n, 1_050)])]);
        }
        let nothing = LogFiles::new(NETWORK, RULE_SET, operator.root());
        let mut whole = nothing.clone();
        whole.add_part(&operator.files().logs[0]).unwrap();
        let bytes = file::save(whole.file(operator.root()).unwrap()).unwrap().len() as u64;
        let publisher = TestPublisher::new(whole, MAX_PART);
        let address = publisher.address.parse().unwrap();
        let fetch = |bytes, end| {
            let mut found = nothing.clone();
            let result = Client::default().fetch_log(&address, operator.root(), &mut found, &mut Room { bytes, end });
            result.map(|()| found.log(operator.root()).unwrap().txs().len())
        };
        let (now, soon) = (Instant::now(), Instant::now() + MAX_TIME);
        assert_eq!(fetch(bytes, soon).unwrap(), 3);
        assert!(matches!(fetch(bytes - 1, soon), Err(FetchError::Http(HttpError::TooLong(_)))));
        assert!(matches!(fetch(bytes, now), Err(FetchError::Http(HttpError::TimeLimit))));
    }
}
