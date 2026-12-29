//! The readable names in the database: how a proof, a block and a look at the log change them.
//!
//! A spend and a block that leaves the chain change the names in the transaction that stores the block. A look then says
//! for each name if the log still gives it to the token.
use std::collections::BTreeSet;

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::{BlockHash, OutPoint, ScriptBuf};
use rgb_names::audit_log::FirstCoin;
use rgb_names_verify::{Proof, Refusal};
use rusqlite::{Row, params};

use crate::logs::NotTaken;
use crate::nameserver::Shared;
use crate::plan;
use crate::store::{ChainState, Rules, Store, StoreError, Tx, int, number, optional};

/// Follows the chain and the log for the readable names. In the program the [`Follower`](crate::logs::Follower) does it.
pub trait Reader: Send + Sync {
    /// Reads the new blocks and looks at every name. Gives the height of the last block.
    fn follow(&self, shared: &Shared) -> Result<u32, NotTaken>;

    /// Runs the six checks at the last block.
    fn verify(&self, shared: &Shared, proof: &Proof) -> Result<Proved, NotProved>;
}

/// A proof that passed the six checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proved {
    /// The output that holds the token, with its script.
    pub output: OutPoint,
    pub script: ScriptBuf,
    /// The sale, by [`sale_text`].
    pub sale: String,
    /// The last height of the term.
    pub end: u64,
    /// No later block has a transaction of the token.
    pub made: u64,
    /// The newest block of the checks.
    pub tip: (u64, BlockHash),
}

/// The three values that tell the token of a sale from the one of another sale of the label.
pub fn sale_text(first: &FirstCoin) -> String {
    format!("{}:{}:{}", first.first_coin, first.time, first.random_number)
}

/// Why a proof does not count.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotProved {
    /// The number of the first check that fails, and its reason.
    #[error("check {check}: {why}")]
    Refused { check: u8, why: String },
    /// This check has no result, and a later try can pass.
    #[error("check {check}: {why}")]
    Unknown { check: u8, why: String },
}

impl From<Refusal> for NotProved {
    fn from(refusal: Refusal) -> Self {
        let (check, why) = (refusal.check, refusal.reason.to_string());
        if refusal.is_unknown() { NotProved::Unknown { check, why } } else { NotProved::Refused { check, why } }
    }
}

/// A name whose token stands on an unspent output, as far as the database knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watched {
    pub name: String,
    pub output: OutPoint,
    pub sale: String,
    pub made: u64,
    /// The database can have missed a spend of the output.
    pub due: bool,
    held: bool,
    end: Option<u64>,
    why: Option<String>,
}

impl Watched {
    /// None for a row with a wrong output. The plan of such a name is empty, and it does not stop the others.
    fn of(row: &Row) -> rusqlite::Result<Option<Self>> {
        let Ok(output) = deserialize(&row.get::<_, Vec<u8>>("output")?) else { return Ok(None) };
        Ok(Some(Watched {
            name: row.get("name")?,
            output,
            sale: row.get::<_, Option<_>>("sale")?.unwrap_or_default(),
            made: number(row, "made")?,
            due: row.get("due")?,
            held: row.get("held")?,
            end: optional(row, "expiry")?,
            why: row.get("why")?,
        }))
    }

    /// The look says what the database has.
    fn is(&self, look: &Look) -> bool {
        !self.due
            && match look {
                Look::Held(end) => self.held && self.end == Some(*end),
                Look::Gone(why) => !self.held && self.why.as_ref() == Some(why),
                Look::Spent => false,
            }
    }
}

/// What the chain and the log say about a name at the last block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Look {
    /// The token has the name up to this height.
    Held(u64),
    /// The name can come back.
    Gone(String),
    /// A transaction with a block spends the output.
    Spent,
}

impl Store {
    pub fn watched(&self) -> Result<Vec<Watched>, StoreError> {
        let sql = "SELECT * FROM names WHERE free = 0 AND made IS NOT NULL AND spent IS NULL ORDER BY name";
        let mut query = self.db.prepare_cached(sql)?;
        let rows = query.query_map([], Watched::of)?;
        Ok(rows.filter_map(Result::transpose).collect::<Result<_, _>>()?)
    }

    /// Stores what a look at the block with this height gave. It does not count for a name whose token has moved to
    /// another output meanwhile. True if a name has changed.
    pub fn add_looks(&mut self, looks: &[(Watched, Look)], height: u64, now: u64) -> Result<bool, StoreError> {
        let (chain, rules) = (self.chain, &self.rules);
        let tx = self.db.transaction()?;
        let mut changed = false;
        for (Watched { name, output, .. }, look) in looks.iter().filter(|(name, look)| !name.is(look)) {
            let (end, why, spent) = match look {
                Look::Held(end) => (Some(int(*end)), None, None),
                Look::Gone(why) => (None, Some(why), None),
                Look::Spent => (None, None, Some(int(height))),
            };
            let sql =
                "UPDATE names SET held = ?3 IS NOT NULL, expiry = coalesce(?3, expiry), why = ?4, spent = ?5, due = 0
                       WHERE name = ?1 AND output = ?2 AND made IS NOT NULL AND spent IS NULL";
            if tx.prepare_cached(sql)?.execute(params![name, serialize(output), end, why, spent])? > 0 {
                plan::renew(&tx, rules, chain, name, now)?;
                changed = true;
            }
        }
        tx.commit()?;
        Ok(changed)
    }

    /// The names whose token these spends move.
    pub(crate) fn spent_names(&self, spent: &[(u32, OutPoint)]) -> Result<BTreeSet<String>, StoreError> {
        let mut query = self.db.prepare_cached("SELECT name FROM names WHERE output = ?1")?;
        let mut found = BTreeSet::new();
        for (_, output) in spent {
            for name in query.query_map([serialize(output)], |row| row.get(0))? {
                found.insert(name?);
            }
        }
        Ok(found)
    }
}

/// The blocks from this height on have changed. A name whose token moved in them needs a new proof, because the block
/// proofs of the old one can be wrong. A spend in them is undone, and the next look says what holds.
pub fn rewind(tx: &Tx, rules: &Rules, chain: ChainState, from: u32, now: u64) -> Result<(), StoreError> {
    let moved = "UPDATE names SET made = NULL, held = 0,
                 why = 'a block with a transaction of the token has left the chain, so the name needs a new proof'
                 WHERE made >= ?1 RETURNING name";
    let spent = "UPDATE names SET spent = NULL, due = 1, held = 0,
                 why = 'the block that spent the output of the token has left the chain'
                 WHERE spent >= ?1 RETURNING name";
    for sql in [moved, spent] {
        let mut query = tx.prepare_cached(sql)?;
        let names = query.query_map([from], |row| row.get(0))?.collect::<Result<Vec<String>, _>>()?;
        names.iter().try_for_each(|name| plan::renew(tx, rules, chain, name, now))?;
    }
    Ok(())
}

/// A block at this height spends the output. The record of its name ends here, whatever the next look gives.
pub fn spend(
    tx: &Tx,
    rules: &Rules,
    chain: ChainState,
    (height, output): (u32, OutPoint),
    now: u64,
) -> Result<(), StoreError> {
    let sql = "UPDATE names SET spent = ?2 WHERE output = ?1 RETURNING name";
    let mut query = tx.prepare_cached(sql)?;
    let names = query.query_map(params![serialize(&output), height], |row| row.get(0))?;
    let names = names.collect::<Result<Vec<String>, _>>()?;
    names.iter().try_for_each(|name| plan::renew(tx, rules, chain, name, now))
}

/// The nameserver did not see each block. The next look asks for every output.
pub fn miss(tx: &Tx) -> Result<(), StoreError> {
    tx.execute("UPDATE names SET due = 1 WHERE free = 0", [])?;
    Ok(())
}

#[cfg(test)]
mod tests;
