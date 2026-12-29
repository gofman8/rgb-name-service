//! The database of a nameserver. The result of a block, of a check or of an upload and everything that follows from it
//! go into it in one transaction.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::{BlockHash, OutPoint, ScriptBuf};
use rgb_names::alias;
use rgb_names::label::has_alias_form;
use rgb_names::select::Context;
use rgb_names::text::Signed;
use rgb_names_verify::Proof;
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use crate::config::{Limits, Roots};
use crate::logs;
use crate::names::Proved;
use crate::plan::{self, Planned};
use crate::texts::{self, Checked, Outcome, Report};

pub(crate) const VERSION: i64 = 3;
const DAY: u64 = 24 * 60 * 60;

/// `sale` to `why` belong to a readable name. `made` is the height of a block behind which no transaction of the token
/// stands, and it is missing if the name needs a new proof. `spent` is the height of the block that spends `output`.
/// `due`: the database can have missed this block. A token that never moved has no file of a consignment.
const SCHEMA: &str = "
CREATE TABLE facts (key TEXT PRIMARY KEY, value ANY NOT NULL) STRICT;
CREATE TABLE names (
    name TEXT PRIMARY KEY,
    free INTEGER NOT NULL,
    holder TEXT NOT NULL,
    held INTEGER NOT NULL,
    output BLOB, script BLOB, sale TEXT, made INTEGER, spent INTEGER,
    due INTEGER NOT NULL DEFAULT 0,
    expiry INTEGER,
    why TEXT,
    record BLOB, delegation BLOB,
    live_until INTEGER NOT NULL DEFAULT 0,
    plan_at INTEGER
) STRICT;
CREATE INDEX names_output ON names (output);
CREATE INDEX names_made ON names (made);
CREATE INDEX names_spent ON names (spent);
CREATE INDEX names_plan ON names (plan_at);
CREATE INDEX names_live ON names (free, live_until);
CREATE TABLE consignments (name TEXT PRIMARY KEY, hash BLOB NOT NULL, file BLOB) STRICT;
CREATE TABLE texts (
    name TEXT NOT NULL, holder TEXT NOT NULL, record INTEGER NOT NULL, signer TEXT NOT NULL,
    text TEXT NOT NULL,
    accepted INTEGER NOT NULL, day INTEGER NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (name, holder, record, signer)
) STRICT;
CREATE TABLE zone (
    name TEXT PRIMARY KEY,
    uri TEXT, ends INTEGER, ttl INTEGER, until INTEGER,
    shown INTEGER NOT NULL, sent INTEGER NOT NULL, change INTEGER NOT NULL,
    served_until INTEGER
) STRICT;
CREATE INDEX zone_sent ON zone (sent);
CREATE TABLE changes (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE) STRICT;
CREATE TABLE copies (
    name TEXT PRIMARY KEY, free INTEGER NOT NULL, due INTEGER NOT NULL, tries INTEGER NOT NULL
) STRICT;
CREATE INDEX copies_due ON copies (free, due, name);
CREATE INDEX copies_tries ON copies (free, tries);
CREATE TABLE copied (free INTEGER PRIMARY KEY, feed TEXT NOT NULL, place INTEGER NOT NULL) STRICT;
";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the database: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("the database belongs to another root")]
    OtherRoot,
    #[error("the database has the version {0}, which this program does not know")]
    Version(i64),
    #[error("the database holds a wrong value: {0}")]
    Broken(&'static str),
    #[error("the nameserver does not serve the root of this name")]
    NotServed,
}

/// What the last reading of the chain gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainState {
    /// The program has just started.
    NotRead,
    Known,
    Unknown,
}

/// The rules that the store applies beside its content.
#[derive(Clone, Debug)]
pub struct Rules {
    pub roots: Roots,
    pub limits: Limits,
    pub unknown_seconds: u64,
}

pub struct Store {
    pub(crate) db: Connection,
    pub(crate) rules: Rules,
    pub(crate) chain: ChainState,
    /// True while the plans do not follow the last change of `chain`, because the database took no write.
    replan: bool,
    /// The names whose removal went to the server while the database took no write. True after its answer.
    pub(crate) removed: BTreeMap<String, bool>,
    /// The database did not take the last blocks.
    misses: bool,
    /// The names whose token moved in these blocks.
    pub(crate) spent: BTreeSet<String>,
    /// False after a round of plans that failed as a whole.
    pub(crate) plans: bool,
}

/// Numbers of the database are signed.
pub(crate) fn int(number: u64) -> i64 {
    i64::try_from(number).unwrap_or(i64::MAX)
}

/// A number of the database, which holds none below 0.
pub(crate) fn number(row: &Row, column: &str) -> rusqlite::Result<u64> {
    Ok(u64::try_from(row.get::<_, i64>(column)?).unwrap_or(0))
}

pub(crate) fn optional(row: &Row, column: &str) -> rusqlite::Result<Option<u64>> {
    Ok(row.get::<_, Option<i64>>(column)?.map(|value| u64::try_from(value).unwrap_or(0)))
}

/// One row of the table `names`.
#[derive(Clone, Debug)]
pub struct Name {
    pub name: String,
    pub free: bool,
    pub holder: String,
    output: Option<Vec<u8>>,
    script: Option<Vec<u8>>,
    /// The nameserver has a proof whose transactions stand in the chain.
    has_proof: bool,
    /// The last height of the term.
    pub expiry: Option<u64>,
    /// The log gave the name to the token at the last look, and no later block spends the output of the token.
    pub held: bool,
    pub why: Option<String>,
    pub record: Option<[u8; 32]>,
    pub live_until: u64,
}

impl Name {
    fn of(row: &Row) -> rusqlite::Result<Self> {
        let spent = optional(row, "spent")?;
        let spent = spent.map(|height| format!("at the block {height} the output that holds the token is spent"));
        Ok(Name {
            name: row.get("name")?,
            free: row.get("free")?,
            holder: row.get("holder")?,
            output: row.get("output")?,
            script: row.get("script")?,
            has_proof: row.get::<_, Option<i64>>("made")?.is_some(),
            expiry: optional(row, "expiry")?,
            held: spent.is_none() && row.get("held")?,
            why: spent.map_or_else(|| row.get("why"), |spent| Ok(Some(spent)))?,
            record: row.get("record")?,
            live_until: number(row, "live_until")?,
        })
    }

    pub fn context(&self, roots: &Roots) -> Result<Context, StoreError> {
        if self.free {
            roots.free.ok_or(StoreError::NotServed)?;
            return free_context(roots, &self.name).ok_or(StoreError::Broken("an alias"));
        }
        let root = roots.log_root().ok_or(StoreError::NotServed)?;
        let broken = || StoreError::Broken("the output of a readable name");
        let output: OutPoint = deserialize(self.output.as_ref().ok_or_else(broken)?).map_err(|_| broken())?;
        let script = ScriptBuf::from_bytes(self.script.clone().ok_or_else(broken)?);
        Ok(Context::readable(root, roots.network, &self.name, output, script))
    }

    /// None if the nameserver does not serve the root of the name.
    fn served(&self, roots: &Roots) -> Result<Option<Context>, StoreError> {
        match self.context(roots) {
            Err(StoreError::NotServed) => Ok(None),
            context => context.map(Some),
        }
    }
}

/// None if the nameserver does not serve the free root or if the name is no alias.
pub fn free_context(roots: &Roots, name: &str) -> Option<Context> {
    Some(Context::free(roots.free?, roots.network, alias::decode(name).ok()?))
}

pub(crate) fn name(db: &Connection, name: &str) -> Result<Option<Name>, StoreError> {
    Ok(db.prepare_cached("SELECT * FROM names WHERE name = ?1")?.query_row([name], Name::of).optional()?)
}

/// Gives the name a new place at the end of the feed.
pub(crate) fn changed(db: &Connection, name: &str) -> Result<(), StoreError> {
    db.prepare_cached("INSERT OR REPLACE INTO changes (name) VALUES (?1)")?.execute([name])?;
    Ok(())
}

pub(crate) fn hash_of(file: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(file).to_byte_array()
}

/// An upload that the store does not take.
#[derive(Debug, thiserror::Error)]
pub enum NotStored {
    #[error("the nameserver does not have the name")]
    NoName,
    /// The new text would change the zone while the state of the name is unknown.
    #[error("the nameserver has not read the last blocks")]
    Unknown,
    /// The chain that the check read is not the chain of the store.
    #[error("new blocks arrived during the check")]
    Moved,
    #[error("the nameserver takes no more free names")]
    Aliases,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<rusqlite::Error> for NotStored {
    fn from(e: rusqlite::Error) -> Self {
        NotStored::Store(e.into())
    }
}

impl Store {
    pub fn open(file: &Path, rules: Rules, now: u64) -> Result<Self, StoreError> {
        Self::with(Connection::open(file)?, rules, now)
    }

    pub(crate) fn with(mut db: Connection, rules: Rules, now: u64) -> Result<Self, StoreError> {
        // a journal of its own keeps the file whole after a stop at any time
        db.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        db.execute_batch("PRAGMA synchronous = FULL")?;
        let tx = db.transaction()?;
        match tx.query_row("PRAGMA user_version", [], |row| row.get(0))? {
            0 => {
                tx.execute_batch(SCHEMA)?;
                tx.execute_batch(logs::SCHEMA)?;
                tx.pragma_update(None, "user_version", VERSION)?;
                tx.execute("INSERT INTO facts VALUES ('read_at', ?1)", [int(now)])?;
                tx.execute("INSERT INTO facts VALUES ('feed', lower(hex(randomblob(16))))", [])?;
            }
            VERSION => {}
            other => return Err(StoreError::Version(other)),
        }
        for (key, id) in rules.roots.ids() {
            let Some(id) = id else { continue };
            tx.execute("INSERT OR IGNORE INTO facts VALUES (?1, ?2)", params![key, id])?;
            let stored: Vec<u8> = tx.query_row("SELECT value FROM facts WHERE key = ?1", [key], |row| row.get(0))?;
            if stored != id {
                return Err(StoreError::OtherRoot);
            }
        }
        // the texts can have other ends for a new version of the program
        tx.execute("UPDATE names SET plan_at = 0", [])?;
        tx.commit()?;
        let (chain, removed) = (ChainState::NotRead, BTreeMap::new());
        Ok(Store { db, rules, chain, replan: false, removed, misses: false, spent: BTreeSet::new(), plans: true })
    }

    pub fn name(&self, name: &str) -> Result<Option<Name>, StoreError> {
        self::name(&self.db, name)
    }

    /// Why this name has no plan, whatever its state is.
    pub fn fault(&self, name: &Name) -> Option<StoreError> {
        let context = name.context(&self.rules.roots);
        context.and_then(|_| texts::current(&self.db, &name.name, &name.holder)).err()
    }

    /// The state of the name is the one at the last block of the chain.
    pub fn is_known(&self, name: &Name) -> bool {
        plan::is_known(name, self.chain)
    }

    // the chain

    /// The last block that the nameserver has read.
    pub fn last(&self) -> Result<Option<(u64, BlockHash)>, StoreError> {
        last(&self.db)
    }

    /// True if the database misses a state of the chain or a block, so that the plans do not follow them.
    pub fn is_behind(&self) -> bool {
        self.replan || self.misses
    }

    /// Notes if the database takes the last blocks. The spends count also if it does not.
    pub(crate) fn note_spent(&mut self, taken: bool, spent: &[(u32, OutPoint)]) -> Result<(), StoreError> {
        self.misses = !taken;
        self.spent = if taken { BTreeSet::new() } else { self.spent_names(spent)? };
        Ok(())
    }

    pub fn consignment(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let mut query = self.db.prepare_cached("SELECT file FROM consignments WHERE name = ?1")?;
        Ok(query.query_row([name], |row| row.get(0)).optional()?.flatten())
    }

    /// Notes that every name is read at the last block of the chain, or that the node failed. The state counts also if
    /// the database takes no write.
    pub fn set_chain(&mut self, state: ChainState, now: u64) -> Result<(), StoreError> {
        self.replan |= state != self.chain;
        self.chain = state;
        let tx = self.db.transaction()?;
        if state == ChainState::Known {
            tx.execute("UPDATE facts SET value = ?1 WHERE key = 'read_at'", [int(now)])?;
        }
        if self.replan {
            tx.execute("UPDATE names SET plan_at = 0 WHERE free = 0", [])?;
        }
        tx.commit()?;
        self.replan = false;
        Ok(())
    }

    // the uploads

    /// The holder whose texts count now. None if the nameserver has no good proof of the name. A free name needs none.
    pub fn holder(&self, name: &str) -> Result<Option<Context>, StoreError> {
        if has_alias_form(name) {
            return Ok(free_context(&self.rules.roots, name));
        }
        let row = self.name(name)?.filter(|row| row.held);
        row.map_or(Ok(None), |row| row.served(&self.rules.roots))
    }

    /// The delegation of this holder that the nameserver has.
    pub fn delegation(&self, holder: &Context) -> Result<Option<Signed>, StoreError> {
        texts::delegation(&self.db, holder.name(), &holder.signer().to_string())
    }

    /// True if the nameserver has the consignment of the name with this hash and knows that the proof is still good.
    pub fn has_proof(&self, name: &str, consignment: &[u8; 32]) -> Result<bool, StoreError> {
        let Some(row) = self.name(name)?.filter(|row| row.held && self.is_known(row)) else { return Ok(false) };
        let mut query = self.db.prepare_cached("SELECT hash FROM consignments WHERE name = ?1")?;
        let stored: Option<Vec<u8>> = query.query_row([&row.name], |row| row.get(0)).optional()?;
        Ok(stored.is_some_and(|hash| hash == consignment))
    }

    /// Stores a proof that passed the checks, and its texts by the rules for each signer.
    pub fn add_proof(
        &mut self,
        label: &str,
        proved: &Proved,
        consignment: Option<&[u8]>,
        hash: &[u8; 32],
        texts: &Checked,
        now: u64,
    ) -> Result<Vec<Report>, NotStored> {
        let (chain, rules) = (self.chain, &self.rules);
        let is_behind = self.is_behind();
        let tx = self.db.transaction()?;
        // a later block can spend the output, and nobody looked for this name in it
        if is_behind || last(&tx)? != Some(proved.tip) {
            return Err(NotStored::Moved);
        }
        let (holder, output) = (format!("utxo:{}", proved.output), serialize(&proved.output));
        let before = self::name(&tx, label)?;
        let same = before.is_some_and(|before| before.has_proof && before.output.as_ref() == Some(&output));
        if !same {
            tx.execute("INSERT OR REPLACE INTO consignments VALUES (?1, ?2, ?3)", params![label, hash, consignment])?;
        }
        let Proved { script, sale, end, made, .. } = proved;
        tx.execute(
            "INSERT INTO names (name, free, holder, held, output, script, sale, made, expiry)
             VALUES (?1, 0, ?2, 1, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (name) DO UPDATE SET holder = ?2, held = 1, output = ?3, script = ?4, sale = ?5, made = ?6,
             expiry = ?7, spent = NULL, due = 0, why = NULL",
            params![label, holder, output, script.as_bytes(), sale, int(*made), int(*end)],
        )?;
        let reports = texts::add(&tx, rules, chain, label, texts, now)?;
        // two mirrors of each other would else never come to an end
        if !same {
            changed(&tx, label)?;
        }
        tx.commit()?;
        Ok(reports)
    }

    /// Stores texts of a name that the nameserver has, or of a free name.
    pub fn add_texts(&mut self, name: &str, texts: &Checked, now: u64) -> Result<Vec<Report>, NotStored> {
        let (chain, rules) = (self.chain, &self.rules);
        let tx = self.db.transaction()?;
        let before = self::name(&tx, name)?;
        let new = before.is_none();
        if has_alias_form(name) {
            let context = free_context(&rules.roots, name).ok_or(NotStored::NoName)?;
            let left = now.saturating_sub(rules.limits.alias_days.saturating_mul(DAY));
            if before.is_none_or(|before| before.live_until <= left) {
                let sql = "SELECT count(*) FROM names WHERE free = 1 AND live_until > ?1";
                if tx.query_row(sql, [int(left)], |row| row.get::<_, i64>(0))? >= int(rules.limits.aliases) {
                    return Err(NotStored::Aliases);
                }
            }
            let sql = "INSERT OR IGNORE INTO names (name, free, holder, held) VALUES (?1, 1, ?2, 1)";
            tx.execute(sql, params![name, context.signer().to_string()])?;
        } else if !before.is_some_and(|before| before.held) {
            return Err(NotStored::NoName);
        }
        let reports = texts::add(&tx, rules, chain, name, texts, now)?;
        if !new || reports.iter().any(|report| report.outcome == Outcome::Kept) {
            tx.commit()?;
        }
        Ok(reports)
    }

    /// True if the alias would be a new one for the limits.
    pub fn is_new_alias(&self, name: &str, now: u64) -> Result<bool, StoreError> {
        let left = now.saturating_sub(self.rules.limits.alias_days.saturating_mul(DAY));
        Ok(self.name(name)?.is_none_or(|row| row.live_until <= left))
    }

    // the answers

    /// The plan of the name, and whether the server of the zone has it.
    pub fn zone(&self, name: &str) -> Result<Option<(Planned, bool)>, StoreError> {
        let Some(plan) = plan::planned(&self.db, name)? else { return Ok(None) };
        let sent = "SELECT sent FROM zone WHERE name = ?1";
        Ok(Some((plan, self.db.query_row(sent, [name], |row| row.get(0))?)))
    }

    /// The proof of a name without its consignment. None if the name has no good proof.
    fn good_name(&self, name: &str) -> Result<Option<Proof>, StoreError> {
        let Some(row) = self.name(name)?.filter(|row| row.held) else { return Ok(None) };
        let Some(context) = row.served(&self.rules.roots)? else { return Ok(None) };
        let root = *context.root();
        let texts = texts::current(&self.db, name, &row.holder)?.iter().map(|text| text.encode()).collect();
        Ok(Some(Proof { root, name: name.into(), consignment: None, texts }))
    }

    /// The hash of everything that [`Store::proof`] gives.
    pub fn proof_tag(&self, name: &str) -> Result<Option<[u8; 32]>, StoreError> {
        let Some(proof) = self.good_name(name)? else { return Ok(None) };
        let mut query = self.db.prepare_cached("SELECT hash FROM consignments WHERE name = ?1")?;
        let mut all: Vec<u8> = query.query_row([name], |row| row.get(0)).optional()?.unwrap_or_default();
        // no text has a byte 0
        proof.texts.iter().for_each(|text| all.extend([&[0], text.as_bytes()].concat()));
        Ok(Some(hash_of(&all)))
    }

    pub fn proof(&self, name: &str) -> Result<Option<Proof>, StoreError> {
        let Some(proof) = self.good_name(name)? else { return Ok(None) };
        Ok(Some(Proof { consignment: self.consignment(name)?, ..proof }))
    }

    // the lists

    /// The identity of the feed. A new database starts a new feed, whose places mean other changes.
    pub fn feed(&self) -> Result<String, StoreError> {
        Ok(self.db.query_row("SELECT value FROM facts WHERE key = 'feed'", [], |row| row.get(0))?)
    }

    /// The names that changed after this place in the feed, with their new places.
    pub fn changes(&self, after: u64, count: u64) -> Result<Vec<(u64, String)>, StoreError> {
        let mut query = self.db.prepare_cached("SELECT id, name FROM changes WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        let rows = query.query_map([int(after), int(count)], |row| Ok((number(row, "id")?, row.get("name")?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The names with a record that counts, behind the name `after`, in the order of their bytes: the name, the holder,
    /// the last height of the term of a readable name, the digest of the delegation and the digest of the record. The plan gives no
    /// record to a name that is not held.
    pub fn directory(&self, free: bool, after: &str, count: u64, now: u64) -> Result<Vec<Entry>, StoreError> {
        let mut query = self.db.prepare_cached(
            "SELECT * FROM names WHERE free = ?1 AND name > ?2 AND record IS NOT NULL AND live_until > ?3
             ORDER BY name LIMIT ?4",
        )?;
        let rows = query.query_map(params![free, after, int(now), int(count)], |row| {
            let expiry = if free { None } else { optional(row, "expiry")? };
            let (delegation, record) = (row.get("delegation")?, row.get("record")?);
            Ok(Entry { name: row.get("name")?, holder: row.get("holder")?, expiry, delegation, record })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// One line of the directory of a root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub holder: String,
    pub expiry: Option<u64>,
    pub delegation: Option<[u8; 32]>,
    pub record: [u8; 32],
}

fn last(db: &Connection) -> Result<Option<(u64, BlockHash)>, StoreError> {
    let mut query = db.prepare_cached("SELECT height, hash FROM log_blocks ORDER BY height DESC LIMIT 1")?;
    let last = query.query_row([], |row| Ok((number(row, "height")?, row.get::<_, [u8; 32]>("hash")?))).optional()?;
    Ok(last.map(|(height, hash)| (height, BlockHash::from_byte_array(hash))))
}

/// The time at which the nameserver last knew the state of every name.
pub(crate) fn read_at(db: &Connection) -> Result<u64, StoreError> {
    let value: Value = db.query_row("SELECT value FROM facts WHERE key = 'read_at'", [], |row| row.get(0))?;
    match value {
        Value::Integer(time) => Ok(u64::try_from(time).unwrap_or(0)),
        _ => Err(StoreError::Broken("the time of the last reading")),
    }
}

pub(crate) type Tx<'a> = Transaction<'a>;
