//! The public log of a registrar: its schema, its entries, and the rules that read them. No question to the chain.
//!
//! `Log` checks the operations of one file, `State` applies the entries, and `writer` makes the operations.
use amplify::ByteArray;
use bitcoin::hex::DisplayHex;
use rgbstd::ContractId;

pub mod address;
pub mod entry;
pub mod file;
pub mod log;
pub mod rules;
pub mod schema;
pub mod state;
pub mod writer;

pub use address::{DAILY_WITNESS, Leaf, LogKeys, NODE, SpendError};
pub use entry::{EntryError, FirstCoin, Line, NO_LINE, read_entry, write_entry};
pub use log::{Append, Link, Log, LogError, Refused, Tx, has_append, is_whole};
pub use rules::{Limits, Rules, RulesError, reader_depth};
pub use state::{Held, OfferKey, State};

/// 32 bytes in the order in which RGB computes them: a contract ID, a key or a hash.
pub type Id = [u8; 32];

/// The state `format` of every log of names.
pub const FORMAT: &str = "rgb-names/1";

/// The state `name` of a first log of names. Only such a log can be a root.
pub const NAME: &str = "names";

/// The state `name` of a log: `names` for a first one, else the contract ID of the log before it in 64 hexadecimal
/// digits. So nobody takes a next log for a root, and only a link of the log before it leads to it.
pub fn log_name(before: Option<ContractId>) -> String {
    before.map_or_else(|| NAME.into(), |id| id.to_byte_array().to_lower_hex_string())
}

/// Reads fields from the front of the bytes. None: the bytes end too early.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (now, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*now)
    }

    fn number(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }

    /// Bytes behind one byte with their number.
    fn text(&mut self) -> Option<&'a [u8]> {
        let [length] = self.take()?;
        let (now, rest) = self.0.split_at_checked(length.into())?;
        self.0 = rest;
        Some(now)
    }
}
