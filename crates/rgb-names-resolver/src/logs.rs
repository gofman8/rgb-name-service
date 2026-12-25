//! Gets the logs of a root from a publisher and sends new operations to it. Everything that comes is checked, and a
//! publisher can still leave out the newest operations.
use std::collections::HashSet;
use std::mem;
use std::time::{Duration, Instant};

use bitcoin::Txid;
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::audit_log::file::{self, MAX_FILE};
use rgb_names_chain::{Chain, Source, at_newest_block};
use rgb_names_verify::log_files::{LogFiles, LogFilesError, OtherForm};
use rgb_names_verify::logs::{self, Known, Names, ReadError};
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

/// The best copy of the logs that the publishers and the program have, and what it says at one newest block.
#[derive(Debug)]
pub struct Asked {
    pub files: LogFiles,
    pub names: Names,
    /// It is the copy of the program.
    pub is_own: bool,
    /// So many publishers gave logs of the root.
    pub answers: usize,
    /// The publishers without a usable answer.
    pub silent: Vec<(Address, FetchError)>,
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

    /// Asks each publisher for its logs and gives the best copy, which can be the own one. See [`newest_copy`].
    pub fn newest_logs(
        &self,
        publishers: &[Address],
        own: LogFiles,
        source: &dyn Source,
        only: Option<&[u8]>,
        known: &Known,
        now: u64,
    ) -> Result<Asked, AskError> {
        let failed = |why| AskError { why, silent: vec![] };
        let settled = at_newest_block(source, now, |chain| own.settled(chain)).map_err(|e| failed(e.into()))?;
        // of equal copies the own one stays
        let (mut copies, mut silent) = (vec![own], vec![]);
        for address in publishers {
            match self.fetch_logs(address, &settled) {
                Ok(files) if files.log(files.root()).is_some() => copies.push(files),
                Ok(_) => silent.push((address.clone(), FetchError::OtherRoot)),
                Err(e) => silent.push((address.clone(), e)),
            }
        }
        let answers = copies.len() - 1;
        let (at, names) = match newest_copy(source, &copies, only, known, now) {
            Ok(best) => best,
            Err(why) => return Err(AskError { why, silent }),
        };
        Ok(Asked { is_own: at == 0, files: copies.swap_remove(at), names, answers, silent })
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
    use rgb_names_testkit::{
        Form, NETWORK, Operator, Question, RULE_SET, Takes, TestPublisher, entry, regtest_rules, renewal, sale,
    };
    use rgb_names_verify::logs::Says;

    use super::*;

    const START: u32 = 1_000;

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

    fn files_of(operator: &Operator) -> LogFiles {
        let files = operator.files();
        let mut found = LogFiles::new(NETWORK, RULE_SET, files.root);
        for log in &files.logs {
            found.add_part(log).unwrap();
        }
        files.others.into_iter().for_each(|tx| found.add_other(tx).unwrap());
        found
    }

    fn sell(operator: &mut Operator, name: &str, token: u64) {
        operator.append(&[entry(&[sale(name, token, START + 50)])]);
    }

    /// The place of the best copy, which is the same one in the other order, and what it says about carol.
    fn choice(operator: &Operator, copies: [&LogFiles; 2]) -> (usize, Says) {
        let read = |copies: &[LogFiles]| best(copies, None, &Known::default(), &operator.chain).unwrap();
        let (at, names) = read(&copies.map(LogFiles::clone));
        assert_eq!(read(&[copies[1].clone(), copies[0].clone()]).0, 1 - at);
        (at, names.says(b"carol"))
    }

    #[test]
    fn the_copy_with_the_most_appends_in_the_chain_counts() {
        let mut operator = Operator::new(regtest_rules(2), START);
        sell(&mut operator, "alice", 1);
        let (old, mut liar) = (files_of(&operator), operator.clone());
        sell(&mut operator, "bob", 2);
        let new = files_of(&operator);
        assert_eq!(choice(&operator, [&old, &new]), (1, Says::Free));

        // no node has these appends, and with them the old copy is the longer one
        for n in 0..3 {
            liar.write(&[entry(&[sale("carol", 7 + n, START + 50)])], &Form::default());
        }
        let longer = files_of(&liar);
        let count = |files: &LogFiles| files.log(operator.root()).unwrap().txs().len();
        assert_eq!((count(&new), count(&longer)), (2, 4));
        assert_eq!(choice(&operator, [&longer, &new]), (1, Says::Free));
    }

    #[test]
    fn of_equal_copies_the_one_with_an_unspent_log_coin_counts() {
        let mut operator = Operator::new(regtest_rules(2), START);
        sell(&mut operator, "alice", 1);
        sell(&mut operator, "bob", 2);
        let before = files_of(&operator);
        // the link drops the last append, so each copy has one append in the chain
        operator.link(Takes::Coin);
        let after = files_of(&operator);
        let read =
            |files: &LogFiles| best(std::slice::from_ref(files), None, &Known::default(), &operator.chain).unwrap().1;
        assert_eq!(
            [&before, &after].map(|files| (read(files).all, read(files).coin.is_some())),
            [(1, false), (1, true)]
        );
        assert_eq!(choice(&operator, [&before, &after]), (1, Says::Free));
    }

    #[test]
    fn a_copy_of_another_root_does_not_count() {
        let operator = Operator::new(regtest_rules(2), START);
        let nothing = LogFiles::new(NETWORK, RULE_SET, operator.root());
        let read = |copies: &[LogFiles]| best(copies, None, &Known::default(), &operator.chain).map(|(at, _)| at);
        assert_eq!(read(&[nothing.clone(), files_of(&operator)]), Ok(1));
        assert_eq!(read(&[nothing]), Err(ReadError::NoRoot));
        assert_eq!(read(&[]), Err(ReadError::NoRoot));
    }

    /// The place of the best copy for a program that wants one name, what it says, and how many outputs the read of
    /// this name and a read of all names ask for. Both reads give the same answer.
    fn alone(operator: &Operator, copies: &[LogFiles], name: &str) -> (usize, Says, [usize; 2]) {
        let read = |only| {
            operator.chain.asked();
            let (at, names) = best(copies, only, &Known::default(), &operator.chain).unwrap();
            let asked = operator.chain.asked().into_iter();
            let coins = asked.filter(|question| matches!(question, Question::Unspent { .. })).count();
            (at, names.says(name.as_bytes()), coins)
        };
        let (one, all) = (read(Some(name.as_bytes())), read(None));
        assert_eq!(one.1, all.1, "{name}");
        (one.0, one.1, [one.2, all.2])
    }

    #[test]
    fn a_program_that_wants_one_name_asks_for_no_log_coin_without_need() {
        let mut operator = Operator::new(regtest_rules(2), START);
        for (name, token) in [("alice", 1), ("bob", 2), ("carol", 3)] {
            sell(&mut operator, name, token);
        }
        let old = files_of(&operator);
        sell(&mut operator, "dave", 4);
        sell(&mut operator, "erin", 5);
        operator.chain.mine();
        let new = files_of(&operator);
        let copies = [old, new.clone(), new.clone()];
        for name in ["alice", "bob"] {
            let (at, says, coins) = alone(&operator, &copies, name);
            assert!(matches!(says, Says::Held(_)));
            assert_eq!((at, coins[0]), (1, 0), "{name}");
            assert!(coins[1] >= copies.len());
        }
        // the old copy cannot prove the sale of carol and has none of dave
        for name in ["carol", "dave"] {
            assert!(matches!(alone(&operator, &copies, name), (1, Says::Held(_), [(1..), _])), "{name}");
        }
        // copies that agree are read once
        let (at, says, [one, all]) = alone(&operator, &[new.clone(), new], "zoe");
        assert_eq!((at, says, one), (0, Says::Free, all));
        assert!(all > 0);
    }

    #[test]
    fn the_newest_end_of_a_name_counts_in_each_order_of_the_copies() {
        let mut operator = Operator::new(regtest_rules(2), START);
        sell(&mut operator, "alice", 1);
        sell(&mut operator, "bob", 2);
        let (old, end) = (files_of(&operator), START + 54);
        operator.append(&[entry(&[renewal(operator.root(), "alice", 1, end)])]);
        sell(&mut operator, "carol", 3);
        operator.chain.mine();
        let new = files_of(&operator);
        for copies in [[old.clone(), new.clone()], [new, old]] {
            let (_, says, _) = alone(&operator, &copies, "alice");
            assert!(matches!(says, Says::Held(held) if held.end == end), "{says:?}");
        }
    }
}
