//! The database of a publisher. The result of a block, of a check or of an upload and everything that follows from it
//! go into it in one transaction.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::{Block, BlockHash, OutPoint, ScriptBuf};
use rgb_names::address::NameAddresses;
use rgb_names::alias;
use rgb_names::label::has_alias_form;
use rgb_names::select::Context;
use rgb_names::text::Signed;
use rgb_names_chain::Tip;
use rgb_names_verify::Proof;
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use crate::chain::{Fate, Known, Proved, Scripts};
use crate::config::{Limits, Roots};
use crate::plan::{self, Planned};
use crate::texts::{self, Checked, Outcome, Report};

pub(crate) const VERSION: i64 = 1;
/// So many hashes of blocks stay. After a deeper reorganization every name is read again.
const BLOCKS: u64 = 1_000;
const DAY: u64 = 24 * 60 * 60;
/// The names whose state has to be read at the height `?1`. A spent output needs no reading.
const DUE: &str = "free = 0 AND spent IS NULL AND (due = 1 OR next <= ?1)";
/// The state of a name is unknown from the block `?1` on, which came at the time `?2`, until a reading at this block.
const TOUCH: &str = "due = 1, touched = ?1, unknown_since = coalesce(unknown_since, ?2), plan_at = 0";

const SCHEMA: &str = "
CREATE TABLE facts (key TEXT PRIMARY KEY, value ANY NOT NULL) STRICT;
CREATE TABLE blocks (height INTEGER PRIMARY KEY, hash BLOB NOT NULL) STRICT;
CREATE TABLE names (
    name TEXT PRIMARY KEY,
    free INTEGER NOT NULL,
    holder TEXT NOT NULL,
    owner BLOB, output BLOB, script BLOB, claim BLOB, renewal BLOB, mark BLOB,
    expiry INTEGER,
    held INTEGER NOT NULL,
    why TEXT,
    spent INTEGER,
    checked INTEGER NOT NULL DEFAULT 0,
    touched INTEGER NOT NULL DEFAULT 0,
    next INTEGER,
    due INTEGER NOT NULL DEFAULT 0,
    unknown_since INTEGER,
    record BLOB, delegation BLOB,
    live_until INTEGER NOT NULL DEFAULT 0,
    plan_at INTEGER
) STRICT;
CREATE INDEX names_claim ON names (claim);
CREATE INDEX names_renewal ON names (renewal);
CREATE INDEX names_output ON names (output);
CREATE INDEX names_due ON names (due);
CREATE INDEX names_next ON names (next);
CREATE INDEX names_plan ON names (plan_at);
CREATE INDEX names_live ON names (free, live_until);
CREATE TABLE consignments (name TEXT PRIMARY KEY, hash BLOB NOT NULL, file BLOB NOT NULL) STRICT;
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
    #[error("the publisher does not serve the root of this name")]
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
    /// The names whose token moved in a block that the database did not take.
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
    owner: Option<Vec<u8>>,
    output: Option<Vec<u8>>,
    script: Option<Vec<u8>>,
    pub expiry: Option<u64>,
    /// The proof was good at the last check, and no later block spends the output that holds the token.
    pub held: bool,
    pub why: Option<String>,
    /// The height of the tip at the last check.
    checked: u64,
    /// The time of the first block or failure since the last complete reading.
    pub unknown_since: Option<u64>,
    pub record: Option<[u8; 32]>,
    pub live_until: u64,
}

impl Name {
    fn of(row: &Row) -> rusqlite::Result<Self> {
        let spent = optional(row, "spent")?;
        let spent = spent.map(|height| format!("the block {height} spends the output that holds the token"));
        Ok(Name {
            name: row.get("name")?,
            free: row.get("free")?,
            holder: row.get("holder")?,
            owner: row.get("owner")?,
            output: row.get("output")?,
            script: row.get("script")?,
            expiry: optional(row, "expiry")?,
            held: spent.is_none() && row.get("held")?,
            why: spent.map_or_else(|| row.get("why"), |spent| Ok(Some(spent)))?,
            checked: number(row, "checked")?,
            unknown_since: optional(row, "unknown_since")?,
            record: row.get("record")?,
            live_until: number(row, "live_until")?,
        })
    }

    fn outpoint(bytes: &Option<Vec<u8>>) -> Result<OutPoint, StoreError> {
        let bytes = bytes.as_ref().ok_or(StoreError::Broken("a paid name without an output"))?;
        deserialize(bytes).map_err(|_| StoreError::Broken("an output"))
    }

    fn known(&self) -> Result<Known, StoreError> {
        let (owner, output) = (Self::outpoint(&self.owner)?, Self::outpoint(&self.output)?);
        Ok(Known { label: self.name.clone(), owner, output })
    }

    /// The output that holds the token, with its script.
    pub fn token_output(&self) -> Option<(OutPoint, ScriptBuf)> {
        Some((Self::outpoint(&self.output).ok()?, ScriptBuf::from_bytes(self.script.clone()?)))
    }

    pub fn context(&self, roots: &Roots) -> Result<Context, StoreError> {
        if self.free {
            roots.free.ok_or(StoreError::NotServed)?;
            return free_context(roots, &self.name).ok_or(StoreError::Broken("an alias"));
        }
        let root = roots.paid.as_ref().ok_or(StoreError::NotServed)?.contract_id();
        let script = self.script.clone().ok_or(StoreError::Broken("a paid name without a script"))?;
        // a name that the watch cannot read again must not stay in the zone
        let Known { output, .. } = self.known()?;
        Ok(Context::paid(root, roots.network, &self.name, output, ScriptBuf::from_bytes(script)))
    }

    /// None if the publisher does not serve the root of the name.
    fn served(&self, roots: &Roots) -> Result<Option<Context>, StoreError> {
        match self.context(roots) {
            Err(StoreError::NotServed) => Ok(None),
            context => context.map(Some),
        }
    }
}

/// None if the publisher does not serve the free root or if the name is no alias.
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
    #[error("the publisher does not have the name")]
    NoName,
    /// The new text would change the zone while the state of the name is unknown.
    #[error("the publisher has not read the last blocks")]
    Unknown,
    /// The chain that the check read is not the chain of the store.
    #[error("new blocks arrived during the check")]
    Moved,
    #[error("the publisher takes no more free names")]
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
                tx.pragma_update(None, "user_version", VERSION)?;
                tx.execute("INSERT INTO facts VALUES ('read_at', ?1)", [int(now)])?;
                tx.execute("INSERT INTO facts VALUES ('feed', lower(hex(randomblob(16))))", [])?;
            }
            VERSION => {}
            other => return Err(StoreError::Version(other)),
        }
        for (key, id) in
            [("paid_root", rules.roots.paid.as_ref().map(|r| r.contract_id())), ("free_root", rules.roots.free)]
        {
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
        Ok(Store { db, rules, chain, replan: false, removed, spent: BTreeSet::new(), plans: true })
    }

    pub fn name(&self, name: &str) -> Result<Option<Name>, StoreError> {
        self::name(&self.db, name)
    }

    /// Why this name has no plan, whatever its state is.
    pub fn fault(&self, name: &Name) -> Option<StoreError> {
        let context = name.context(&self.rules.roots);
        context.and_then(|_| texts::current(&self.db, &name.name, &name.holder)).err()
    }

    /// The state of the name is the one at the tip that the watch knows.
    pub fn is_known(&self, name: &Name) -> bool {
        plan::is_known(name, self.chain)
    }

    // the watch

    /// The last blocks, from the highest one.
    pub fn blocks(&self) -> Result<Vec<(u64, BlockHash)>, StoreError> {
        let mut query = self.db.prepare_cached("SELECT height, hash FROM blocks ORDER BY height DESC")?;
        let rows = query.query_map([], |row| Ok((number(row, "height")?, row.get::<_, [u8; 32]>("hash")?)))?;
        rows.map(|row| row.map(|(height, hash)| (height, BlockHash::from_byte_array(hash))).map_err(Into::into))
            .collect()
    }

    /// The height of the last block.
    pub fn last(&self) -> Result<u64, StoreError> {
        let last: Option<i64> = self.db.query_row("SELECT max(height) FROM blocks", [], |row| row.get(0))?;
        Ok(last.and_then(|last| u64::try_from(last).ok()).unwrap_or(0))
    }

    /// True if the database misses a state of the chain or a block, so that the plans do not follow them.
    pub fn is_behind(&self) -> bool {
        self.replan || !self.spent.is_empty()
    }

    /// True if this tip is the last block and no name was checked above it.
    pub fn is_at(&self, tip: &Tip) -> Result<bool, StoreError> {
        let sql = "SELECT EXISTS (SELECT 1 FROM names WHERE free = 0 AND checked > ?1)";
        let above: bool = self.db.query_row(sql, [int(tip.height)], |row| row.get(0))?;
        Ok(!above && self.spent.is_empty() && self.blocks()?.first() == Some(&(tip.height, tip.hash)))
    }

    /// Forgets the blocks above `fork` and what they spent. Every name that was checked above it is due, also at a block
    /// that the watch never saw.
    pub fn rewind(&mut self, fork: u64, now: u64) -> Result<(), StoreError> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM blocks WHERE height > ?1", [int(fork)])?;
        tx.execute("UPDATE names SET touched = ?1 WHERE free = 0 AND touched > ?1", [int(fork)])?;
        let sql = "UPDATE names SET due = 1, checked = ?1, spent = NULL, unknown_since = coalesce(unknown_since, ?2),
                   plan_at = 0 WHERE free = 0 AND checked > ?1";
        tx.execute(sql, [int(fork), int(now)])?;
        tx.commit()?;
        self.spent.clear();
        Ok(())
    }

    /// Starts again at this block. Every paid name is due.
    pub fn restart(&mut self, height: u64, hash: &BlockHash, now: u64) -> Result<(), StoreError> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM blocks", [])?;
        add_hash(&tx, height, hash)?;
        let sql = format!("UPDATE names SET {TOUCH}, checked = 0, spent = NULL WHERE free = 0");
        tx.execute(&sql, [int(height), int(now)])?;
        tx.commit()?;
        self.spent.clear();
        Ok(())
    }

    /// The paid names with their scripts.
    pub fn scripts(&self) -> Result<(Vec<String>, Vec<Scripts>), StoreError> {
        let mut query = self.db.prepare_cached(
            "SELECT name, claim, renewal, script FROM names
             WHERE free = 0 AND claim IS NOT NULL AND renewal IS NOT NULL AND script IS NOT NULL",
        )?;
        let script = |row: &Row, column| Ok::<_, rusqlite::Error>(ScriptBuf::from_bytes(row.get(column)?));
        let rows = query.query_map([], |row| {
            Ok((row.get("name")?, [script(row, "claim")?, script(row, "renewal")?, script(row, "script")?]))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Stores the hash of the tip of a source without blocks. Every name with another mark than before is due.
    pub fn add_tip(&mut self, tip: &Tip, marks: &[(String, Option<[u8; 32]>)], now: u64) -> Result<(), StoreError> {
        let tx = self.db.transaction()?;
        for (name, mark) in marks {
            let sql = format!("UPDATE names SET {TOUCH}, mark = ?3 WHERE name = ?4 AND (?3 IS NULL OR mark IS NOT ?3)");
            tx.prepare_cached(&sql)?.execute(params![int(tip.height), int(now), mark, name])?;
        }
        add_hash(&tx, tip.height, &tip.hash)?;
        Ok(tx.commit()?)
    }

    /// Stores the hash of the next block. Every name with a payment in the block is due. The record of a name whose
    /// output the block spends ends here: a later reading can fail, and only a reorganization undoes the spend.
    pub fn add_block(&mut self, height: u64, hash: &BlockHash, block: &Block, now: u64) -> Result<(), StoreError> {
        let (chain, rules) = (self.chain, &self.rules);
        let tx = self.db.transaction()?;
        {
            let mut paid = tx.prepare_cached(&format!("UPDATE names SET {TOUCH} WHERE claim = ?3 OR renewal = ?3"))?;
            let sql = "UPDATE names SET spent = ?2, checked = ?2 WHERE output = ?1 RETURNING name";
            let mut spent = tx.prepare_cached(sql)?;
            for transaction in &block.txdata {
                for output in &transaction.output {
                    paid.execute(params![int(height), int(now), output.script_pubkey.as_bytes()])?;
                }
                for input in &transaction.input {
                    let names = spent.query_map(params![serialize(&input.previous_output), int(height)], |row| {
                        row.get::<_, String>(0)
                    })?;
                    for name in names {
                        plan::renew(&tx, rules, chain, &name?, now)?;
                    }
                }
            }
        }
        add_hash(&tx, height, hash)?;
        Ok(tx.commit()?)
    }

    /// Notes in memory the names whose token moves in a block that the database does not take.
    pub fn note_spent(&mut self, block: &Block) -> Result<(), StoreError> {
        let mut query = self.db.prepare_cached("SELECT name FROM names WHERE output = ?1")?;
        for input in block.txdata.iter().flat_map(|transaction| &transaction.input) {
            for name in query.query_map([serialize(&input.previous_output)], |row| row.get(0))? {
                self.spent.insert(name?);
            }
        }
        Ok(())
    }

    /// The names whose state has to be read at the tip with this height. Those whose term can have ended come first.
    pub fn due(&self, tip: u64) -> Result<Vec<Known>, StoreError> {
        let mut query = self.db.prepare_cached(&format!("SELECT * FROM names WHERE {DUE} ORDER BY due, name"))?;
        let names = query.query_map([int(tip)], Name::of)?.collect::<Result<Vec<_>, _>>()?;
        // a name with a wrong value has no plan, and it does not stop the others
        Ok(names.iter().filter_map(|name| name.known().ok()).collect())
    }

    /// So many names wait for a reading at the last block.
    pub fn waiting(&self) -> Result<u64, StoreError> {
        let mut query = self.db.prepare_cached(&format!("SELECT count(*) AS n FROM names WHERE {DUE}"))?;
        Ok(query.query_row([int(self.last()?)], |row| number(row, "n"))?)
    }

    pub fn consignment(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let mut query = self.db.prepare_cached("SELECT file FROM consignments WHERE name = ?1")?;
        Ok(query.query_row([name], |row| row.get(0)).optional()?)
    }

    /// Stores what a reading gave. False if it does not count, because its tip left the chain. The name stays due.
    pub fn add_reading(
        &mut self,
        known: &Known,
        (fate, hash): &(Fate, Option<BlockHash>),
        now: u64,
    ) -> Result<bool, StoreError> {
        if let Fate::Held { tip, .. } | Fate::Gone { tip, .. } | Fate::Waits { tip, .. } = fate {
            let Some(hash) = hash else { return Ok(false) };
            let mut query = self.db.prepare_cached("SELECT hash FROM blocks WHERE height = ?1")?;
            let stored: Option<[u8; 32]> = query.query_row([int(*tip)], |row| row.get(0)).optional()?;
            // the reading can be ahead of the watch
            if stored.map_or(self.last()? >= *tip, |stored| stored != hash.to_byte_array()) {
                return Ok(false);
            }
        }
        self.set_fate(known, fate, now)?;
        Ok(true)
    }

    /// Stores the state of a name. It does not count if an upload brought another output or a later check meanwhile, or
    /// if a later block touched the name.
    pub fn set_fate(&mut self, known: &Known, fate: &Fate, now: u64) -> Result<(), StoreError> {
        let (chain, rules) = (self.chain, &self.rules);
        let tx = self.db.transaction()?;
        let output = serialize(&known.output);
        let changes = match fate {
            Fate::Unknown(_) => tx.execute(
                "UPDATE names SET due = 1, unknown_since = coalesce(unknown_since, ?3), plan_at = 0
                 WHERE name = ?1 AND output = ?2",
                params![known.label, output, int(now)],
            )?,
            Fate::Held { tip, .. } | Fate::Gone { tip, .. } | Fate::Waits { tip, .. } => {
                let (expiry, why) = match fate {
                    Fate::Held { expiry, .. } => (Some(int(*expiry)), None),
                    Fate::Gone { why, .. } | Fate::Waits { why, .. } => (None, Some(why.as_str())),
                    Fate::Unknown(_) => (None, None),
                };
                let waits = matches!(fate, Fate::Waits { .. });
                tx.execute(
                    "UPDATE names SET due = 0, unknown_since = NULL, plan_at = 0, held = ?4 IS NOT NULL,
                     expiry = coalesce(?4, expiry), why = ?5, checked = ?3,
                     next = CASE WHEN ?7 OR ?3 < touched + ?6 THEN ?3 + 1 WHEN ?4 IS NOT NULL THEN ?4 + 1 END
                     WHERE name = ?1 AND output = ?2 AND checked <= ?3 AND touched <= ?3",
                    params![known.label, output, int(*tip), expiry, why, int(waiting(rules)), waits],
                )?
            }
        };
        if changes > 0 {
            plan::renew(&tx, rules, chain, &known.label, now)?;
        }
        Ok(tx.commit()?)
    }

    /// Notes that the watch has every block up to the tip, or that the source failed. The state counts also if the
    /// database takes no write.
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

    /// The holder whose texts count now. None if the publisher has no good proof of the name. A free name needs none.
    pub fn holder(&self, name: &str) -> Result<Option<Context>, StoreError> {
        if has_alias_form(name) {
            return Ok(free_context(&self.rules.roots, name));
        }
        let row = self.name(name)?.filter(|row| row.held);
        row.map_or(Ok(None), |row| row.served(&self.rules.roots))
    }

    /// The delegation of this holder that the publisher has.
    pub fn delegation(&self, holder: &Context) -> Result<Option<Signed>, StoreError> {
        texts::delegation(&self.db, holder.name(), &holder.signer().to_string())
    }

    /// True if the publisher has the consignment of the name with this hash and knows that it is still good.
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
        consignment: &[u8],
        hash: &[u8; 32],
        texts: &Checked,
        now: u64,
    ) -> Result<Vec<Report>, NotStored> {
        let (chain, rules) = (self.chain, &self.rules);
        let root = rules.roots.paid.as_ref().ok_or(StoreError::NotServed)?;
        let addresses = NameAddresses::new(root.key(), &root.contract_id(), label);
        let addresses = addresses.map_err(|_| StoreError::Broken("the addresses of a name"))?;
        let tx = self.db.transaction()?;
        let last = "SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1";
        let last =
            tx.query_row(last, [], |row| Ok((number(row, "height")?, row.get::<_, [u8; 32]>("hash")?))).optional()?;
        // the watch matched its blocks without this name
        if let Some((height, hash)) = last
            && (height > proved.tip.0 || (height == proved.tip.0 && hash != proved.tip.1.to_byte_array()))
        {
            return Err(NotStored::Moved);
        }
        let before = self::name(&tx, label)?;
        // a slow check must not replace the result of a later one
        if before.as_ref().is_some_and(|before| before.checked > proved.tip.0) {
            return Err(NotStored::Moved);
        }
        let (holder, output) = (format!("utxo:{}", proved.output), serialize(&proved.output));
        let same = before.as_ref().is_some_and(|before| before.output.as_ref() == Some(&output));
        if !same {
            tx.execute("INSERT OR REPLACE INTO consignments VALUES (?1, ?2, ?3)", params![label, hash, consignment])?;
        }
        let tip = int(proved.tip.0);
        let next = if waiting(rules) > 0 { tip + 1 } else { int(proved.expiry) + 1 };
        tx.execute(
            "INSERT INTO names (name, free, holder, owner, output, script, claim, renewal, expiry, held, checked, touched, next)
             VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?9, ?10)
             ON CONFLICT (name) DO UPDATE SET holder = ?2, owner = ?3, output = ?4, script = ?5, expiry = ?8, held = 1,
             why = NULL, spent = NULL, checked = ?9, touched = ?9, next = ?10, due = 0, unknown_since = NULL",
            params![
                label,
                holder,
                serialize(&proved.owner),
                output,
                proved.script.as_bytes(),
                addresses.claim.as_bytes(),
                addresses.renewal.as_bytes(),
                int(proved.expiry),
                tip,
                next,
            ],
        )?;
        let reports = texts::add(&tx, rules, chain, label, texts, now)?;
        // two mirrors of each other would else never come to an end
        if !same {
            changed(&tx, label)?;
        }
        tx.commit()?;
        Ok(reports)
    }

    /// Stores texts of a name that the publisher has, or of a free name.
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
    /// the expiry height of a paid name, the digest of the delegation and the digest of the record. The plan gives no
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

/// So many blocks after a payment its effect can still change.
fn waiting(rules: &Rules) -> u64 {
    rules.roots.paid.as_ref().map_or(0, |root| root.numbers().confirmations.saturating_sub(1))
}

fn add_hash(tx: &Tx, height: u64, hash: &BlockHash) -> Result<(), StoreError> {
    tx.execute("INSERT INTO blocks VALUES (?1, ?2)", params![int(height), hash.to_byte_array()])?;
    tx.execute("DELETE FROM blocks WHERE height <= ?1", [int(height) - int(BLOCKS)])?;
    Ok(())
}

/// The time at which the watch last had every block.
pub(crate) fn read_at(db: &Connection) -> Result<u64, StoreError> {
    let value: Value = db.query_row("SELECT value FROM facts WHERE key = 'read_at'", [], |row| row.get(0))?;
    match value {
        Value::Integer(time) => Ok(u64::try_from(time).unwrap_or(0)),
        _ => Err(StoreError::Broken("the time of the last reading")),
    }
}

pub(crate) type Tx<'a> = Transaction<'a>;
