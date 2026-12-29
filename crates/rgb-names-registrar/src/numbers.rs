//! The numbers of a root as a file, and the rules field that they give.
use bitcoin::XOnlyPublicKey;
use rgb_names::audit_log::{Limits, Rules, RulesError};
use rgb_names::spec::RULE_SET;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Range {
    first: u32,
    smallest: u32,
    largest: u32,
}

impl From<Range> for Limits {
    fn from(Range { first, smallest, largest }: Range) -> Self {
        Limits { first, smallest, largest }
    }
}

/// The numbers of a rules field. All terms are in blocks.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Numbers {
    smallest_depth: u8,
    smallest_label: u8,
    largest_label: u8,
    maximum_term: Range,
    grace_period: Range,
}

impl Numbers {
    /// The rules of this rule set with the numbers and the first offer key.
    pub fn rules(&self, offer_key: XOnlyPublicKey) -> Result<Rules, RulesError> {
        let rules = Rules {
            rule_set: RULE_SET,
            smallest_depth: self.smallest_depth,
            smallest_label: self.smallest_label,
            largest_label: self.largest_label,
            term: self.maximum_term.into(),
            grace: self.grace_period.into(),
            offer_key,
        };
        Rules::read(&rules.write(), &RULE_SET)
    }
}
