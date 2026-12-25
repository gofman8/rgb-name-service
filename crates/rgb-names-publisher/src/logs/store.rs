//! The logs in the database: one row for each operation, so that a new one costs one write.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use bitcoin::BlockHash;
use bitcoin::hashes::Hash;
use rgb_names::audit_log::file::{self, MAX_FILE};
use rgb_names::audit_log::{Id, Log, Tx};
use rgb_names_verify::log_files::OtherForm;
use rgbstd::ContractId;
use rgbstd::containers::WitnessBundle;
use rusqlite::{OptionalExtension, params};

use super::state::{BLOCKS, Key, State};
use crate::store::{Store, StoreError};

/// `file` is a part of the log: the genesis alone, or with this one operation. An operation without a place is a
/// version that another one has replaced.
pub const SCHEMA: &str = "
CREATE TABLE logs (id BLOB PRIMARY KEY, file BLOB NOT NULL) STRICT;
CREATE TABLE operations (
    log BLOB NOT NULL, tx BLOB NOT NULL, place INTEGER, file BLOB NOT NULL, PRIMARY KEY (log, tx)
) STRICT;
CREATE TABLE log_blocks (height INTEGER PRIMARY KEY, hash BLOB NOT NULL) STRICT;
";

/// The key of the transactions that no log shows, in the table `facts`.
const OTHERS: &str = "log_others";

type Operation = (Option<usize>, Vec<u8>);

/// The changes of the logs in the form of the database.
pub struct Rows {
    logs: Vec<(ContractId, Vec<u8>)>,
    /// None: the operation is gone.
    operations: Vec<(Key, Option<Operation>)>,
    others: Option<String>,
    /// The height of the first changed block, and all blocks from there on.
    blocks: Option<(u32, Vec<(u32, BlockHash)>)>,
}

fn broken<E>(what: &'static str) -> impl Fn(E) -> StoreError {
    move |_| StoreError::Broken(what)
}

impl Rows {
    pub fn new(state: &State) -> Result<Self, StoreError> {
        let changes = state.changes();
        let mut logs = vec![];
        for log in &changes.logs {
            logs.push((*log, part(state, *log, None)?));
        }
        let mut places: HashMap<Key, usize> = HashMap::new();
        for log in changes.operations.iter().map(|(log, _)| *log).collect::<BTreeSet<_>>() {
            let txs = state.files().log(log).map_or(&[][..], Log::txs);
            places.extend(txs.iter().enumerate().map(|(at, tx)| ((log, tx.id()), at)));
        }
        let mut operations = vec![];
        for key in &changes.operations {
            let place = places.get(key).copied();
            let shown = place.and_then(|at| state.files().file(key.0)?.bundles.get(at));
            let file = shown.or_else(|| state.versions().get(key)).map(|witness| part(state, key.0, Some(witness)));
            operations.push((*key, file.transpose()?.map(|file| (place, file))));
        }
        let others: Vec<_> = state.files().copy().others.iter().map(OtherForm::from).collect();
        let others = changes.others.then(|| serde_json::to_string(&others).map_err(broken("a transaction")));
        let blocks = |from| state.blocks().range(from..).map(|(height, hash)| (*height, *hash)).collect();
        let blocks = changes.blocks.map(|from| (from, blocks(from)));
        Ok(Rows { logs, operations, others: others.transpose()?, blocks })
    }
}

/// The genesis of a log, alone or with one operation.
fn part(state: &State, log: ContractId, operation: Option<&WitnessBundle>) -> Result<Vec<u8>, StoreError> {
    let genesis = &state.files().file(log).ok_or(StoreError::Broken("a log"))?.genesis;
    let part = file::assemble(genesis, operation.into_iter().cloned().collect());
    part.and_then(|part| file::save(&part)).map_err(broken("a part of a log"))
}

impl Store {
    pub fn save_logs(&mut self, rows: &Rows) -> Result<(), StoreError> {
        let tx = self.db.transaction()?;
        for (log, file) in &rows.logs {
            tx.execute("INSERT OR IGNORE INTO logs VALUES (?1, ?2)", params![log.to_byte_array(), file])?;
        }
        for ((log, id), operation) in &rows.operations {
            let key = (log.to_byte_array(), id.to_byte_array());
            match operation {
                Some((place, file)) => {
                    let place = place.map(i64::try_from).transpose().map_err(broken("a place"))?;
                    let sql = "INSERT OR REPLACE INTO operations (log, tx, place, file) VALUES (?1, ?2, ?3, ?4)";
                    tx.prepare_cached(sql)?.execute(params![key.0, key.1, place, file])?
                }
                None => tx.prepare_cached("DELETE FROM operations WHERE log = ?1 AND tx = ?2")?.execute(key)?,
            };
        }
        if let Some(others) = &rows.others {
            tx.execute("INSERT OR REPLACE INTO facts VALUES (?1, ?2)", params![OTHERS, others])?;
        }
        if let Some((from, blocks)) = &rows.blocks {
            tx.execute("DELETE FROM log_blocks WHERE height >= ?1", [from])?;
            let mut insert = tx.prepare_cached("INSERT INTO log_blocks VALUES (?1, ?2)")?;
            for (height, hash) in blocks {
                insert.execute(params![height, hash.to_byte_array()])?;
            }
            let last = "DELETE FROM log_blocks WHERE height <= (SELECT max(height) FROM log_blocks) - ?1";
            tx.execute(last, [BLOCKS as i64])?;
        }
        Ok(tx.commit()?)
    }

    /// The logs of the database. RGB and the rules check every operation again.
    pub fn logs(&self, rule_set: Id, root: ContractId) -> Result<State, StoreError> {
        let mut state = State::new(self.rules.roots.network, rule_set, root);
        let part = |bytes: Vec<u8>| file::load(&bytes, MAX_FILE).map_err(broken("a part of a log"));
        let mut query = self.db.prepare("SELECT file FROM logs")?;
        for log in query.query_map([], |row| row.get(0))? {
            state.add_log(&part(log?)?.genesis).map_err(broken("the genesis of a log"))?;
        }
        let mut query = self.db.prepare("SELECT log, place IS NOT NULL, file FROM operations ORDER BY log, place")?;
        for row in query.query_map([], |row| Ok((row.get::<_, Id>(0)?, row.get(1)?, row.get(2)?)))? {
            let (log, has_place, file) = row?;
            let witness = part(file)?.bundles.pop().ok_or(StoreError::Broken("an operation of a log"))?;
            state.load(ContractId::from(log), witness, has_place).map_err(broken("an operation of a log"))?;
        }
        let sql = "SELECT value FROM facts WHERE key = ?1";
        let others: Option<String> = self.db.query_row(sql, [OTHERS], |row| row.get(0)).optional()?;
        let wrong = || StoreError::Broken("a transaction that spent a log coin");
        let others: Vec<OtherForm> =
            others.map_or(Ok(vec![]), |json| serde_json::from_str(&json).map_err(|_| wrong()))?;
        let others = others.iter().map(OtherForm::read).collect::<Option<Vec<Tx>>>().ok_or_else(wrong)?;
        let mut query = self.db.prepare("SELECT height, hash FROM log_blocks")?;
        let blocks = query.query_map([], |row| Ok((row.get(0)?, BlockHash::from_byte_array(row.get(1)?))))?;
        state.load_rest(others, blocks.collect::<Result<BTreeMap<_, _>, _>>()?);
        Ok(state)
    }
}
