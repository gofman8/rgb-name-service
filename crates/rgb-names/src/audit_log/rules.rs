//! The rules field of a log: the bounds that its registrar cannot change.
use bitcoin::XOnlyPublicKey;
use rgbstd::ChainNet;

use super::{Fields, Id};
use crate::label::MAX_LABEL;

/// The bytes of the rules field.
pub const LENGTH: usize = 91;
/// The largest maximum term that a root can have, in blocks: ten years.
pub const MAX_TERM: u32 = 525_600;
/// The largest grace period that a root can have, in blocks: one year.
pub const MAX_GRACE: u32 = 52_560;

/// The confirmation depth of a reader: the one that its user wants, or else 6. On regtest it is the smallest one of the
/// root then.
pub fn reader_depth(network: ChainNet, wanted: Option<u8>) -> u8 {
    wanted.unwrap_or(if network == ChainNet::BitcoinRegtest { 1 } else { 6 })
}

/// A number of blocks that a settings line can change between two bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub first: u32,
    pub smallest: u32,
    pub largest: u32,
}

impl Limits {
    pub fn allow(&self, value: u32) -> bool {
        (self.smallest..=self.largest).contains(&value)
    }
}

/// The content of the rules field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub rule_set: Id,
    /// The smallest confirmation depth that a reader can take.
    pub smallest_depth: u8,
    pub smallest_label: u8,
    pub largest_label: u8,
    /// The maximum term.
    pub term: Limits,
    /// The grace period.
    pub grace: Limits,
    /// The offer key until the first key line.
    pub offer_key: XOnlyPublicKey,
}

/// Why a rules field is refused: one reason for each bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RulesError {
    #[error("the rules field has {0} bytes and not {LENGTH}")]
    Length(usize),
    #[error("the rules field names another rule set")]
    RuleSet,
    #[error("the smallest confirmation depth is 0")]
    Depth,
    #[error("the smallest length of a label is 0")]
    SmallestLabel,
    #[error("the largest length of a label is {0}, above {MAX_LABEL}")]
    LargestLabel(u8),
    #[error("the smallest length of a label, {smallest}, is above the largest one, {largest}")]
    LabelRange { smallest: u8, largest: u8 },
    #[error("the smallest maximum term is 0")]
    SmallestTerm,
    #[error("the largest maximum term is {0} blocks, above {MAX_TERM}")]
    LargestTerm(u32),
    #[error("the first maximum term, {first}, is below the smallest one, {smallest}")]
    TermBelowSmallest { first: u32, smallest: u32 },
    #[error("the first maximum term, {first}, is above the largest one, {largest}")]
    TermAboveLargest { first: u32, largest: u32 },
    #[error("the smallest grace period is 0")]
    SmallestGrace,
    #[error("the largest grace period is {0} blocks, above {MAX_GRACE}")]
    LargestGrace(u32),
    #[error("the first grace period, {first}, is below the smallest one, {smallest}")]
    GraceBelowSmallest { first: u32, smallest: u32 },
    #[error("the first grace period, {first}, is above the largest one, {largest}")]
    GraceAboveLargest { first: u32, largest: u32 },
    #[error("the first offer key is no valid x-only key")]
    OfferKey,
}

impl Rules {
    /// The bytes of the field. Only `read` checks the bounds.
    pub fn write(&self) -> Vec<u8> {
        let numbers = |limits: &Limits| [limits.first, limits.smallest, limits.largest].map(u32::to_le_bytes).concat();
        let bytes = [self.smallest_depth, self.smallest_label, self.largest_label];
        let key = self.offer_key.serialize();
        [&self.rule_set[..], &bytes, &numbers(&self.term), &numbers(&self.grace), &key].concat()
    }

    /// Reads the field of a log whose rules have the hash `rule_set`.
    pub fn read(bytes: &[u8], rule_set: &Id) -> Result<Self, RulesError> {
        let length = RulesError::Length(bytes.len());
        if bytes.len() != LENGTH {
            return Err(length);
        }
        let mut fields = Fields(bytes);
        let found: Id = fields.take().ok_or(length)?;
        let [smallest_depth, smallest_label, largest_label] = fields.take().ok_or(length)?;
        let mut limits = || {
            let [first, smallest, largest] = [fields.number()?, fields.number()?, fields.number()?];
            Some(Limits { first, smallest, largest })
        };
        let (term, grace) = (limits().ok_or(length)?, limits().ok_or(length)?);
        let key: Id = fields.take().ok_or(length)?;
        if found != *rule_set {
            return Err(RulesError::RuleSet);
        }
        if smallest_depth == 0 {
            return Err(RulesError::Depth);
        }
        match (smallest_label, largest_label) {
            (0, _) => return Err(RulesError::SmallestLabel),
            (_, largest) if usize::from(largest) > MAX_LABEL => return Err(RulesError::LargestLabel(largest)),
            (smallest, largest) if smallest > largest => return Err(RulesError::LabelRange { smallest, largest }),
            _ => {}
        }
        match term {
            Limits { smallest: 0, .. } => return Err(RulesError::SmallestTerm),
            Limits { largest, .. } if largest > MAX_TERM => return Err(RulesError::LargestTerm(largest)),
            Limits { first, smallest, .. } if first < smallest => {
                return Err(RulesError::TermBelowSmallest { first, smallest });
            }
            Limits { first, largest, .. } if first > largest => {
                return Err(RulesError::TermAboveLargest { first, largest });
            }
            _ => {}
        }
        match grace {
            Limits { smallest: 0, .. } => return Err(RulesError::SmallestGrace),
            Limits { largest, .. } if largest > MAX_GRACE => return Err(RulesError::LargestGrace(largest)),
            Limits { first, smallest, .. } if first < smallest => {
                return Err(RulesError::GraceBelowSmallest { first, smallest });
            }
            Limits { first, largest, .. } if first > largest => {
                return Err(RulesError::GraceAboveLargest { first, largest });
            }
            _ => {}
        }
        let offer_key = XOnlyPublicKey::from_slice(&key).map_err(|_| RulesError::OfferKey)?;
        Ok(Rules { rule_set: found, smallest_depth, smallest_label, largest_label, term, grace, offer_key })
    }
}
