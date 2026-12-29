//! What the entries of a list do to the names. The token of a sale is computed only if a renewal needs it.
use std::collections::{HashMap, HashSet};

use super::entry::{FirstCoin, Line, read_entry};
use super::log::Append;
use super::{Id, Rules};
use crate::label::label_ok;

/// The last token that got a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub first: FirstCoin,
    /// The last height of the term.
    pub end: u32,
    /// The last grace block.
    pub last: u64,
    /// The place in the list of the append with the newest line that had an effect on the name.
    pub append: usize,
}

impl Held {
    /// The last grace block is below this height: the name is free.
    pub fn is_over(&self, height: u64) -> bool {
        self.last < height
    }
}

/// An offer key and the height from which it counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfferKey {
    pub from: u32,
    /// The bytes of a key line. If they are no valid key, no offer verifies.
    pub key: Id,
}

/// Gives the token ID of a sale, or None if no token can have this label.
pub type TokenId<'a> = &'a dyn Fn(&[u8], &FirstCoin) -> Option<Id>;

/// The names, the settings and the offer keys behind the appends of a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// Every name that was sold, also those that are free again.
    pub names: HashMap<Vec<u8>, Held>,
    /// The contract ID of the first log of the names below a name.
    pub zones: HashMap<Vec<u8>, Id>,
    /// The names that the newest append sold.
    pub new: HashSet<Vec<u8>>,
    /// The key of the rules field and the one of each key line. The last one is the offer key.
    pub keys: Vec<OfferKey>,
    /// The maximum term.
    pub term: u32,
    /// The grace period.
    pub grace: u32,
    /// The height of the last append.
    pub height: u32,
    /// The number of appends.
    pub appends: usize,
}

impl State {
    /// The state behind the genesis of the first log.
    pub fn new(rules: &Rules) -> Self {
        State {
            names: HashMap::new(),
            zones: HashMap::new(),
            new: HashSet::new(),
            keys: vec![OfferKey { from: 0, key: rules.offer_key.serialize() }],
            term: rules.term.first,
            grace: rules.grace.first,
            height: 0,
            appends: 0,
        }
    }

    pub fn is_free(&self, label: &[u8], height: u64) -> bool {
        self.names.get(label).is_none_or(|held| held.is_over(height))
    }

    /// Applies the next append of the list. `only`: sales and renewals of other names are left out.
    pub fn apply(&mut self, append: &Append, rules: &Rules, only: Option<&[u8]>, token_id: TokenId) {
        self.height = append.lock.map_or(self.height, |lock| self.height.max(lock.saturating_add(1)));
        self.new.clear();
        for line in append.entries.iter().filter_map(|entry| read_entry(entry)).flatten() {
            if only.is_none() || line.label().is_none_or(|label| only == Some(label)) {
                self.apply_line(line, rules, token_id);
            }
        }
        self.appends += 1;
    }

    fn apply_line(&mut self, line: Line, rules: &Rules, token_id: TokenId) {
        let (height, grace) = (u64::from(self.height), u64::from(self.grace));
        // the end of a line, but at most the maximum term away
        let cut = |end: u32| u32::try_from((height + u64::from(self.term)).min(end.into())).unwrap_or(end);
        match line {
            Line::Sale { label, first, end } => {
                let good = label_ok(&label, rules.smallest_label, rules.largest_label) && !first.first_coin.is_null();
                if good && u64::from(end) > height && self.is_free(&label, height) {
                    let end = cut(end);
                    let held = Held { first, end, last: u64::from(end) + grace, append: self.appends };
                    self.zones.remove(&label);
                    self.new.insert(label.clone());
                    self.names.insert(label, held);
                }
            }
            Line::Renewal { label, token, end } => {
                let end = Some(end).filter(|end| u64::from(*end) > height).map(cut);
                let Some((held, end)) = self.names.get_mut(&label).zip(end) else { return };
                if !held.is_over(height) && token_id(&label, &held.first) == Some(token) {
                    held.end = held.end.max(end);
                    held.last = held.last.max(u64::from(held.end) + grace);
                    held.append = self.appends;
                }
            }
            Line::Key(key) => self.keys.push(OfferKey { from: self.height, key }),
            Line::Settings { term, grace, .. } => {
                if rules.term.allow(term) && rules.grace.allow(grace) {
                    (self.term, self.grace) = (term, grace);
                }
            }
            Line::Zone { label, root } => {
                if self.new.contains(&label) {
                    self.zones.entry(label).or_insert(root);
                }
            }
        }
    }
}
