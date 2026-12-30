//! The entries of an append: one byte for the kind, and behind it lines of this kind.
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Txid};

use super::{Fields, Id};
/// The three values of a sale that make its token: first coin, time and random number.
pub use crate::token::Sale as FirstCoin;

/// The most bytes of an entry.
pub const MAX_ENTRY: usize = 65_533;

/// The entry of an append that only makes the append before it final. It has no line.
pub const NO_LINE: [u8; 1] = [SALE];

const SALE: u8 = 1;
const RENEWAL: u8 = 2;
const KEY: u8 = 3;
const SETTINGS: u8 = 4;
const ZONE: u8 = 5;

/// One line of an entry. Its form is right; `State::apply` decides if it has an effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// The end is a height. The label can break the label rules.
    Sale {
        label: Vec<u8>,
        first: FirstCoin,
        end: u32,
    },
    Renewal {
        label: Vec<u8>,
        token: Id,
        end: u32,
    },
    /// The next offer key. The bytes can be no valid key.
    Key(Id),
    /// The maximum term, the grace period and the hash of the text with the terms.
    Settings {
        term: u32,
        grace: u32,
        terms: Id,
    },
    /// The contract ID of the first log of the names below this name.
    Zone {
        label: Vec<u8>,
        root: Id,
    },
}

/// Why lines form no entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    #[error("an entry needs a line")]
    NoLine,
    #[error("the lines of an entry have one kind")]
    OtherKind,
    #[error("a label of {0} bytes does not fit into a line")]
    Label(usize),
    #[error("an entry of {0} bytes is longer than {MAX_ENTRY}")]
    TooLong(usize),
}

impl Line {
    fn kind(&self) -> u8 {
        match self {
            Line::Sale { .. } => SALE,
            Line::Renewal { .. } => RENEWAL,
            Line::Key(_) => KEY,
            Line::Settings { .. } => SETTINGS,
            Line::Zone { .. } => ZONE,
        }
    }

    /// The label of a line about a name.
    pub fn label(&self) -> Option<&[u8]> {
        match self {
            Line::Sale { label, .. } | Line::Renewal { label, .. } | Line::Zone { label, .. } => Some(label),
            Line::Key(_) | Line::Settings { .. } => None,
        }
    }

    fn write(&self, entry: &mut Vec<u8>) -> Result<(), EntryError> {
        if let Some(label) = self.label() {
            entry.push(u8::try_from(label.len()).map_err(|_| EntryError::Label(label.len()))?);
            entry.extend(label);
        }
        match self {
            Line::Sale { first, end, .. } => {
                entry.extend(first.first_coin.txid.to_byte_array());
                entry.extend(first.first_coin.vout.to_le_bytes());
                entry.extend(first.time.to_le_bytes());
                entry.extend(first.random_number.to_le_bytes());
                entry.extend(end.to_le_bytes());
            }
            Line::Renewal { token, end, .. } => {
                entry.extend(token);
                entry.extend(end.to_le_bytes());
            }
            Line::Key(key) => entry.extend(key),
            Line::Settings { term, grace, terms } => {
                entry.extend(term.to_le_bytes());
                entry.extend(grace.to_le_bytes());
                entry.extend(terms);
            }
            Line::Zone { root, .. } => entry.extend(root),
        }
        Ok(())
    }

    fn read(kind: u8, fields: &mut Fields) -> Option<Self> {
        Some(match kind {
            SALE => {
                let label = fields.text()?.to_vec();
                let first_coin = OutPoint::new(Txid::from_byte_array(fields.take()?), fields.number()?);
                let time = i64::from_le_bytes(fields.take()?);
                let random_number = u64::from_le_bytes(fields.take()?);
                Line::Sale { label, first: FirstCoin { first_coin, time, random_number }, end: fields.number()? }
            }
            RENEWAL => Line::Renewal { label: fields.text()?.to_vec(), token: fields.take()?, end: fields.number()? },
            KEY => Line::Key(fields.take()?),
            SETTINGS => Line::Settings { term: fields.number()?, grace: fields.number()?, terms: fields.take()? },
            ZONE => Line::Zone { label: fields.text()?.to_vec(), root: fields.take()? },
            _ => return None,
        })
    }
}

/// The entry with these lines, which have to be of one kind.
pub fn write_entry(lines: &[Line]) -> Result<Vec<u8>, EntryError> {
    let kind = lines.first().ok_or(EntryError::NoLine)?.kind();
    let mut entry = vec![kind];
    for line in lines {
        if line.kind() != kind {
            return Err(EntryError::OtherKind);
        }
        line.write(&mut entry)?;
    }
    if entry.len() > MAX_ENTRY { Err(EntryError::TooLong(entry.len())) } else { Ok(entry) }
}

/// The lines of an entry. None: an unknown kind or another form, so the whole entry has no effect.
pub fn read_entry(entry: &[u8]) -> Option<Vec<Line>> {
    let (kind, rest) = entry.split_first()?;
    let (mut fields, mut lines) = (Fields(rest), vec![]);
    while !fields.0.is_empty() {
        lines.push(Line::read(*kind, &mut fields)?);
    }
    Some(lines)
}
