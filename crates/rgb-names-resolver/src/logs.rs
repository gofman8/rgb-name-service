//! Gets the logs of a root from a nameserver and sends new operations to it. Everything that comes is checked, and a
//! nameserver can still leave out the newest operations.
use std::mem;
use std::time::{Duration, Instant};

use bitcoin::Txid;
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::audit_log::file::{self, FileError, MAX_FILE};
use rgb_names_chain::{Chain, Source, at_newest_block};
use rgb_names_verify::log_files::{Lacking, LogFiles, LogFilesError, OtherForm};
use rgb_names_verify::logs::{self, Known, Names, ReadError};
use rgbstd::containers::{Transfer, WitnessBundle};
use rgbstd::{ContractId, Operation};
use serde::{Deserialize, Serialize};

use crate::http::{Address, Client, HttpError};

/// The most transactions of one part of a log. An answer with as many means that there can be more.
pub const MAX_PART: usize = 1_000;
/// The most bytes of one upload of a part of a log, or of transactions that no log shows.
pub const MAX_UPLOAD: usize = 1 << 20;
/// The most bytes of the answer about a root.
const MAX_ROOT: u64 = 64 << 20;
/// The most logs of a root that a client asks for.
const MAX_LOGS: usize = 1_000;
/// The most bytes of all logs that one fetch gets, and its longest time.
const MAX_FETCH: u64 = 4 * MAX_FILE as u64;
const MAX_TIME: Duration = Duration::from_secs(10 * 60);
const NOT_FOUND: u16 = 404;
/// The words of a nameserver for an operation or a transaction without a place in its log.
const NO_PLACE: &str = "no-place";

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
    #[error("the nameserver has another root")]
    OtherRoot,
    /// It is new, or its database is new.
    #[error("the nameserver does not have the log of its root yet")]
    NoLog,
    #[error("the answer of the nameserver about its root has a wrong form")]
    Form,
    #[error("the nameserver gives a file that is no part of this log")]
    Part,
    #[error(transparent)]
    Files(#[from] LogFilesError),
}

/// The body of `POST /v1/root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OthersForm {
    /// Transactions that spent a log coin and that no log shows.
    pub others: Vec<OtherForm>,
}

/// The best copy of the logs that the nameservers and the program have, and what it says at one newest block.
#[derive(Debug)]
pub struct Asked {
    pub files: LogFiles,
    pub names: Names,
    /// It is the copy of the program.
    pub is_own: bool,
    /// The nameservers that lack a part of this copy, and what they lack. One with a new database lacks everything.
    pub behind: Vec<(Address, Lacking)>,
    /// So many nameservers gave logs of the root.
    pub answers: usize,
    /// The nameservers without a usable answer.
    pub silent: Vec<(Address, FetchError)>,
}

/// How much a nameserver took of what it lacked.
#[derive(Debug)]
pub struct Filled {
    /// So many transactions were new for it.
    pub taken: usize,
    /// Why it can still lack something.
    pub left: Option<NotFilled>,
}

#[derive(Debug, thiserror::Error)]
pub enum NotFilled {
    #[error("the time for the uploads is over")]
    Time,
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    File(#[from] FileError),
}

impl FetchError {
    /// The nameserver does not serve this root, so it never takes a part of its log.
    pub fn is_for_good(&self) -> bool {
        matches!(self, FetchError::OtherRoot | FetchError::Http(HttpError::Status { status: NOT_FOUND, .. }))
    }
}

impl NotFilled {
    /// An operation does not continue the log that the nameserver has.
    fn has_no_place(&self) -> bool {
        let NotFilled::Fetch(FetchError::Http(HttpError::Status { word: Some(word), .. })) = self else { return false };
        word == NO_PLACE
    }
}

impl From<HttpError> for NotFilled {
    fn from(why: HttpError) -> Self {
        NotFilled::Fetch(why.into())
    }
}

/// Why nobody gave a log that a program can read.
#[derive(Debug, thiserror::Error)]
#[error("{why}{}", silent.iter().map(|(address, why)| format!("; {address}: {why}")).collect::<String>())]
pub struct AskError {
    pub why: ReadError,
    pub silent: Vec<(Address, FetchError)>,
}

/// Reads every copy at one newest block and takes the one with the most appends in the chain, so a longer file with
/// false waiting appends wins nothing. Of equal ones it takes the first one whose last log coin nothing spends. A copy
/// that cannot be read does not count.
///
/// `only`: the answer is wanted for this name alone, and no field but the answer of `says` for it counts. Copies that
/// agree about the name need no such order, so this read asks for a last log coin only if an answer needs it.
pub fn newest_copy(
    source: &dyn Source,
    copies: &[LogFiles],
    only: Option<&[u8]>,
    known: &Known,
    now: u64,
) -> Result<(usize, Names), ReadError> {
    at_newest_block(source, now, |chain| best(copies, only, known, chain))
}

/// The place of the best copy at the newest block of this chain.
fn best(
    copies: &[LogFiles],
    only: Option<&[u8]>,
    known: &Known,
    chain: &impl Chain,
) -> Result<(usize, Names), ReadError> {
    if let Some(name) = only {
        let found = read_each(copies, only, known, chain)?;
        if found.windows(2).all(|pair| pair[0].1.says(name) == pair[1].1.says(name)) {
            return longest(found);
        }
    }
    longest(read_each(copies, None, known, chain)?)
}

/// The copies that can be read, with their places.
fn read_each(
    copies: &[LogFiles],
    only: Option<&[u8]>,
    known: &Known,
    chain: &impl Chain,
) -> Result<Vec<(usize, Names)>, ReadError> {
    let (mut found, mut fault) = (vec![], ReadError::NoRoot);
    for (at, files) in copies.iter().enumerate() {
        match logs::read(files.network(), files.root(), files.rule_set(), files.copy(), only, known, chain) {
            Ok(names) => found.push((at, names)),
            Err(ReadError::NoRoot) => {}
            Err(e) => fault = e,
        }
    }
    if found.is_empty() { Err(fault) } else { Ok(found) }
}

/// The first one of the best copies.
fn longest(found: Vec<(usize, Names)>) -> Result<(usize, Names), ReadError> {
    let rank = |(_, names): &(usize, Names)| (names.all, names.coin.is_some());
    found.into_iter().rev().max_by_key(rank).ok_or(ReadError::NoRoot)
}

/// A part of a log in pieces that a nameserver takes in one upload each. It checks each piece alone, so each one ends
/// with an operation that has a block proof.
fn pieces(part: &Transfer) -> Result<Vec<Vec<u8>>, FileError> {
    let save = |bundles: &[WitnessBundle]| file::save(&file::assemble(&part.genesis, bundles.to_vec())?);
    let empty = save(&[])?;
    let (mut found, mut left, start) = (vec![], part.bundles.as_slice(), empty.len());
    while !left.is_empty() {
        let (mut bytes, mut end) = (start, left.len());
        let mut proven = None;
        for (at, witness) in left.iter().enumerate() {
            bytes += file::size(witness);
            if let Some(proven) = proven.filter(|_| bytes > MAX_UPLOAD) {
                end = proven;
                break;
            }
            proven = witness.spv_proof.as_ref().map(|_| at + 1).or(proven);
        }
        let (piece, rest) = left.split_at(end);
        found.push(save(piece)?);
        left = rest;
    }
    Ok(if found.is_empty() { vec![empty] } else { found })
}

/// So many of these transactions go into one upload, and at least one.
fn in_one_upload(others: &[OtherForm]) -> usize {
    // the name of the list and the brackets around it
    let mut bytes = 32;
    let fits = |other: &&OtherForm| {
        bytes += serde_json::to_vec(other).map_or(MAX_UPLOAD, |json| json.len() + 1);
        bytes <= MAX_UPLOAD
    };
    others.iter().take_while(fits).count().max(1)
}

/// A copy of the same root without a log.
fn nothing_of(files: &LogFiles) -> LogFiles {
    LogFiles::new(files.network(), *files.rule_set(), files.root(), files.copy().depth)
}

/// The text of a contract ID in the messages.
pub fn id_text(id: ContractId) -> String {
    id.to_byte_array().to_lower_hex_string()
}

impl Client {
    /// What the nameserver says about its root.
    pub fn root(&self, address: &Address) -> Result<RootForm, FetchError> {
        let json = self.get(address, "/v1/root", MAX_ROOT)?;
        serde_json::from_slice(&json).map_err(|_| FetchError::Form)
    }

    /// The operations of a log behind a transaction, or from the first one on. None: the nameserver does not have this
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
            Err(HttpError::Status { status: NOT_FOUND, word: Some(word), .. }) if word == NO_PLACE => {
                return Ok(None);
            }
            result => result?,
        };
        *room -= bytes.len() as u64;
        let part = file::load(&bytes, MAX_FILE).map_err(|_| FetchError::Part)?;
        if part.genesis.contract_id() == log { Ok(Some(part)) } else { Err(FetchError::Part) }
    }

    /// Sends a part of a log with new operations. Gives the number that the nameserver took.
    pub fn add_log_part(&self, address: &Address, log: ContractId, part: &[u8]) -> Result<u32, HttpError> {
        self.add(&format!("{address}/v1/logs/{}", id_text(log)), "application/octet-stream", part)
    }

    /// Sends transactions that spent a log coin and that no log shows. Gives the number that the nameserver took.
    pub fn add_others(&self, address: &Address, others: Vec<OtherForm>) -> Result<u32, HttpError> {
        let body = serde_json::to_vec(&OthersForm { others }).map_err(|_| HttpError::Document)?;
        self.add(&format!("{address}/v1/root"), "application/json", &body)
    }

    fn add(&self, url: &str, kind: &str, body: &[u8]) -> Result<u32, HttpError> {
        #[derive(Deserialize)]
        struct Taken {
            taken: u32,
        }
        let answer = self.send_bytes("POST", url, kind, body)?;
        serde_json::from_slice(&answer).map(|Taken { taken }| taken).map_err(|_| HttpError::Document)
    }

    /// Asks each nameserver for its logs and gives the best copy, which can be the own one. See [`newest_copy`].
    pub fn newest_logs(
        &self,
        nameservers: &[Address],
        own: LogFiles,
        source: &dyn Source,
        only: Option<&[u8]>,
        known: &Known,
        now: u64,
    ) -> Result<Asked, AskError> {
        let failed = |why| AskError { why, silent: vec![] };
        let settled = at_newest_block(source, now, |chain| own.settled(chain)).map_err(|e| failed(e.into()))?;
        let nothing = nothing_of(&own);
        // of equal copies the own one stays
        let (mut copies, mut from, mut silent) = (vec![own], vec![None], vec![]);
        for address in nameservers {
            match self.fetch_logs(address, &settled) {
                Ok(files) => {
                    copies.push(files);
                    from.push(Some(address.clone()));
                }
                Err(e) => silent.push((address.clone(), e)),
            }
        }
        let answers = copies.len() - 1;
        let (at, names) = match newest_copy(source, &copies, only, known, now) {
            Ok(best) => best,
            Err(why) => return Err(AskError { why, silent }),
        };
        from.remove(at);
        let files = copies.remove(at);
        let others = from.iter().zip(&copies).filter_map(|(address, theirs)| Some((address.as_ref()?, theirs)));
        let empty = silent.iter().filter(|(_, why)| matches!(why, FetchError::NoLog));
        let others = others.chain(empty.map(|(address, _)| (address, &nothing)));
        let lacking = others.map(|(address, theirs)| (address.clone(), files.beyond(theirs, names.tip)));
        let behind = lacking.filter(|(_, lacking)| !lacking.is_empty()).collect();
        Ok(Asked { is_own: at == 0, files, names, behind, answers, silent })
    }

    /// Gives a nameserver what it lacks of this copy, see [`Asked::behind`]. No upload begins after `end`.
    pub fn fill(&self, address: &Address, files: &LogFiles, lacking: &Lacking, tip: u32, end: Instant) -> Filled {
        let mut taken = 0;
        let mut result = self.give(address, lacking, end, &mut taken);
        if result.as_ref().is_err_and(NotFilled::has_no_place) {
            // it lacks an operation in front of one that the own copy and the nameserver both have
            result = self
                .fetch_until(address, &nothing_of(files), end)
                .map_err(Into::into)
                .and_then(|theirs| self.give(address, &files.beyond(&theirs, tip), end, &mut taken));
        }
        Filled { taken, left: result.err() }
    }

    fn give(&self, address: &Address, lacking: &Lacking, end: Instant, taken: &mut usize) -> Result<(), NotFilled> {
        let in_time = || if Instant::now() < end { Ok(()) } else { Err(NotFilled::Time) };
        for part in &lacking.parts {
            for piece in pieces(part)? {
                in_time()?;
                *taken += self.add_log_part(address, part.genesis.contract_id(), &piece)? as usize;
            }
        }
        let others: Vec<_> = lacking.others.iter().map(OtherForm::from).collect();
        let mut left = others.as_slice();
        while !left.is_empty() {
            in_time()?;
            let (part, rest) = left.split_at(in_one_upload(left));
            *taken += self.add_others(address, part.to_vec())? as usize;
            left = rest;
        }
        Ok(())
    }

    /// The logs that a nameserver has. `own` are the own logs up to the confirmation depth ([`LogFiles::settled`]), and
    /// of these only the end of each log is asked for again if the nameserver has them too. The caller decides which of
    /// both copies it takes: the nameserver can have an old log.
    pub fn fetch_logs(&self, address: &Address, own: &LogFiles) -> Result<LogFiles, FetchError> {
        self.fetch_until(address, own, Instant::now() + MAX_TIME)
    }

    fn fetch_until(&self, address: &Address, own: &LogFiles, end: Instant) -> Result<LogFiles, FetchError> {
        let answer = self.root(address)?;
        if answer.root != id_text(own.root()) {
            return Err(FetchError::OtherRoot);
        }
        // else the own copy would come back as an answer
        if !answer.logs.contains(&answer.root) {
            return Err(if answer.logs.is_empty() { FetchError::NoLog } else { FetchError::OtherRoot });
        }
        let (mut found, mut room) = (own.clone(), Room { bytes: MAX_FETCH, end });
        let mut seen = vec![];
        for text in answer.logs.iter().take(MAX_LOGS) {
            let id = ContractId::from(<[u8; 32]>::from_hex(text).map_err(|_| FetchError::Form)?);
            if !seen.contains(&id) {
                seen.push(id);
                self.fetch_log(address, id, &mut found, &mut room)?;
            }
        }
        // the own copy can have a further log
        found.keep(&seen);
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
        // the nameserver shows its last append itself, because it can lack the block proof
        found.cut_last(id);
        let mut after = found.log(id).and_then(|log| log.txs().last()).map(|tx| tx.id());
        // the log still begins with the own part
        let mut is_own = after.is_some();
        loop {
            if Instant::now() > room.end {
                return Err(HttpError::TimeLimit.into());
            }
            let part = self.part(address, id, after, &mut room.bytes)?;
            // it can have a move at another place than the own copy
            let new = part.as_ref().map_or(Ok(None), |part| found.add_new(part))?;
            // the nameserver has another version of the own part, or the own part lacks something
            if new.is_none() && mem::take(&mut is_own) {
                found.cut(id, 0);
                after = None;
                continue;
            }
            let is_last = part.as_ref().is_none_or(|part| part.bundles.len() < MAX_PART);
            if is_last || new.unwrap_or_default() == 0 {
                return part.map(|_| ()).ok_or(FetchError::Part);
            }
            after = part.and_then(|part| part.bundles.last().map(|witness| witness.tx.compute_txid()));
        }
    }
}

/// What the nameserver can still send for one fetch.
struct Room {
    bytes: u64,
    end: Instant,
}

#[cfg(test)]
mod tests {
    use rgb_names_check::holds;
    use rgb_names_testkit::{
        Form, NETWORK, Question, RULE_SET, Registrar, Takes, TestNameserver, entry, regtest_rules, renewal, sale,
    };
    use rgb_names_verify::logs::Says;

    use super::*;

    const START: u32 = 1_000;

    #[test]
    fn a_fetch_has_a_limit_of_bytes_and_time() {
        let mut registrar = Registrar::new(regtest_rules(2), 1_000);
        for n in 0..3 {
            registrar.append(&[entry(&[sale("name", n, 1_050)])]);
        }
        let nothing = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
        let mut whole = nothing.clone();
        whole.add_part(&registrar.files().logs[0]).unwrap();
        let bytes = file::save(whole.file(registrar.root()).unwrap()).unwrap().len() as u64;
        let nameserver = TestNameserver::new(whole, MAX_PART);
        let address = nameserver.address.parse().unwrap();
        let fetch = |bytes, end| {
            let mut found = nothing.clone();
            let result = Client::default().fetch_log(&address, registrar.root(), &mut found, &mut Room { bytes, end });
            result.map(|()| found.log(registrar.root()).unwrap().txs().len())
        };
        let (now, soon) = (Instant::now(), Instant::now() + MAX_TIME);
        assert_eq!(fetch(bytes, soon).unwrap(), 3);
        assert!(matches!(fetch(bytes - 1, soon), Err(FetchError::Http(HttpError::TooLong(_)))));
        assert!(matches!(fetch(bytes, now), Err(FetchError::Http(HttpError::TimeLimit))));
    }

    #[test]
    fn a_long_log_goes_out_in_pieces_that_end_with_a_block_proof() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        for n in 0..12 {
            sell(&mut registrar, "name", n);
        }
        let mut whole = registrar.files().logs[0].clone();
        let size = 200_000;
        for (at, witness) in whole.bundles.iter_mut().enumerate() {
            witness.tx.input[0].witness = bitcoin::Witness::from_slice(&[vec![7; size]]);
            // the second piece has room for the operation 9 and cannot end with it
            if [3, 9].contains(&at) {
                witness.spv_proof = None;
            }
        }
        let found = pieces(&whole).unwrap();
        let parts: Vec<_> = found.iter().map(|piece| file::load(&piece[..], MAX_UPLOAD).unwrap()).collect();
        let counts: Vec<_> = parts.iter().map(|part| part.bundles.len()).collect();
        let all: Vec<_> = parts.iter().flat_map(|part| part.bundles.iter().cloned()).collect();
        assert_eq!(all, whole.bundles.to_vec());
        let proven = parts.iter().all(|part| part.bundles.last().unwrap().spv_proof.is_some());
        let largest = found.iter().map(Vec::len).max().unwrap();
        let fact =
            format!("{} operations of {size} bytes go in pieces of {counts:?}, at most {largest} bytes", all.len());
        holds("REQ-146", "long-log-goes-in-pieces", proven && counts == [5, 4, 3] && largest <= MAX_UPLOAD, fact);

        // a log without an operation has one piece with its genesis, and a part without a proof stays whole
        whole.bundles.iter_mut().for_each(|witness| witness.spv_proof = None);
        assert_eq!(pieces(&whole).unwrap().len(), 1);
        let empty = file::assemble(&whole.genesis, vec![]).unwrap();
        let [piece] = pieces(&empty).unwrap().try_into().unwrap();
        assert!(file::load(&piece[..], MAX_UPLOAD).unwrap().bundles.is_empty());
    }

    #[test]
    fn the_other_transactions_go_out_in_uploads_with_the_limit() {
        let other = |size| OtherForm { tx: "0".repeat(size), proof: None };
        let size = |others: &[OtherForm]| serde_json::to_vec(&OthersForm { others: others.to_vec() }).unwrap().len();
        let others = vec![other(300_000); 7];
        let count = in_one_upload(&others);
        assert_eq!(count, 3);
        assert!(size(&others[..count]) <= MAX_UPLOAD && size(&others[..=count]) > MAX_UPLOAD);
        assert_eq!(in_one_upload(&others[..2]), 2);
        // one that is too large goes alone, and the nameserver says so
        assert_eq!(in_one_upload(&[other(MAX_UPLOAD), other(1)]), 1);
    }

    fn files_of(registrar: &Registrar) -> LogFiles {
        let files = registrar.files();
        let mut found = LogFiles::new(NETWORK, RULE_SET, files.root, 1);
        for log in &files.logs {
            found.add_part(log).unwrap();
        }
        files.others.into_iter().for_each(|tx| found.add_other(tx).unwrap());
        found
    }

    fn sell(registrar: &mut Registrar, name: &str, token: u64) {
        registrar.append(&[entry(&[sale(name, token, START + 50)])]);
    }

    /// The place of the best copy, which is the same one in the other order, and what it says about carol.
    fn choice(registrar: &Registrar, copies: [&LogFiles; 2]) -> (usize, Says) {
        let read = |copies: &[LogFiles]| best(copies, None, &Known::default(), &registrar.chain).unwrap();
        let (at, names) = read(&copies.map(LogFiles::clone));
        assert_eq!(read(&[copies[1].clone(), copies[0].clone()]).0, 1 - at);
        (at, names.says(b"carol"))
    }

    #[test]
    fn the_copy_with_the_most_appends_in_the_chain_counts() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        sell(&mut registrar, "alice", 1);
        let (old, mut liar) = (files_of(&registrar), registrar.clone());
        sell(&mut registrar, "bob", 2);
        let new = files_of(&registrar);
        assert_eq!(choice(&registrar, [&old, &new]), (1, Says::Free));

        // no node has these appends, and with them the old copy is the longer one
        for n in 0..3 {
            liar.write(&[entry(&[sale("carol", 7 + n, START + 50)])], &Form::default());
        }
        let longer = files_of(&liar);
        let count = |files: &LogFiles| files.log(registrar.root()).unwrap().txs().len();
        assert_eq!((count(&new), count(&longer)), (2, 4));
        assert_eq!(choice(&registrar, [&longer, &new]), (1, Says::Free));
    }

    #[test]
    fn of_equal_copies_the_one_with_an_unspent_log_coin_counts() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        sell(&mut registrar, "alice", 1);
        sell(&mut registrar, "bob", 2);
        let before = files_of(&registrar);
        // the link drops the last append, so each copy has one append in the chain
        registrar.link(Takes::Coin);
        let after = files_of(&registrar);
        let read =
            |files: &LogFiles| best(std::slice::from_ref(files), None, &Known::default(), &registrar.chain).unwrap().1;
        assert_eq!(
            [&before, &after].map(|files| (read(files).all, read(files).coin.is_some())),
            [(1, false), (1, true)]
        );
        assert_eq!(choice(&registrar, [&before, &after]), (1, Says::Free));
    }

    #[test]
    fn a_copy_of_another_root_does_not_count() {
        let registrar = Registrar::new(regtest_rules(2), START);
        let nothing = LogFiles::new(NETWORK, RULE_SET, registrar.root(), 1);
        let read = |copies: &[LogFiles]| best(copies, None, &Known::default(), &registrar.chain).map(|(at, _)| at);
        assert_eq!(read(&[nothing.clone(), files_of(&registrar)]), Ok(1));
        assert_eq!(read(&[nothing]), Err(ReadError::NoRoot));
        assert_eq!(read(&[]), Err(ReadError::NoRoot));
    }

    /// The place of the best copy for a program that wants one name, what it says, and how many outputs the read of
    /// this name and a read of all names ask for. Both reads give the same answer.
    fn alone(registrar: &Registrar, copies: &[LogFiles], name: &str) -> (usize, Says, [usize; 2]) {
        let read = |only| {
            registrar.chain.asked();
            let (at, names) = best(copies, only, &Known::default(), &registrar.chain).unwrap();
            let asked = registrar.chain.asked().into_iter();
            let coins = asked.filter(|question| matches!(question, Question::Unspent { .. })).count();
            (at, names.says(name.as_bytes()), coins)
        };
        let (one, all) = (read(Some(name.as_bytes())), read(None));
        assert_eq!(one.1, all.1, "{name}");
        (one.0, one.1, [one.2, all.2])
    }

    #[test]
    fn a_program_that_wants_one_name_asks_for_no_log_coin_without_need() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        for (name, token) in [("alice", 1), ("bob", 2), ("carol", 3)] {
            sell(&mut registrar, name, token);
        }
        let old = files_of(&registrar);
        sell(&mut registrar, "dave", 4);
        sell(&mut registrar, "erin", 5);
        registrar.chain.mine();
        let new = files_of(&registrar);
        let copies = [old, new.clone(), new.clone()];
        for name in ["alice", "bob"] {
            let (at, says, coins) = alone(&registrar, &copies, name);
            assert!(matches!(says, Says::Held(_)));
            assert_eq!((at, coins[0]), (1, 0), "{name}");
            assert!(coins[1] >= copies.len());
        }
        // the old copy cannot prove the sale of carol and has none of dave
        for name in ["carol", "dave"] {
            assert!(matches!(alone(&registrar, &copies, name), (1, Says::Held(_), [(1..), _])), "{name}");
        }
        // copies that agree are read once
        let (at, says, [one, all]) = alone(&registrar, &[new.clone(), new], "zoe");
        assert_eq!((at, says, one), (0, Says::Free, all));
        assert!(all > 0);
    }

    #[test]
    fn the_newest_end_of_a_name_counts_in_each_order_of_the_copies() {
        let mut registrar = Registrar::new(regtest_rules(2), START);
        sell(&mut registrar, "alice", 1);
        sell(&mut registrar, "bob", 2);
        let (old, end) = (files_of(&registrar), START + 54);
        registrar.append(&[entry(&[renewal(registrar.root(), "alice", 1, end)])]);
        sell(&mut registrar, "carol", 3);
        registrar.chain.mine();
        let new = files_of(&registrar);
        for copies in [[old.clone(), new.clone()], [new, old]] {
            let (_, says, _) = alone(&registrar, &copies, "alice");
            assert!(matches!(says, Says::Held(held) if held.end == end), "{says:?}");
        }
    }
}
