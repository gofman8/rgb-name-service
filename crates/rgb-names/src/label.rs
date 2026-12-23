//! The label rule of the paid root. Every other part calls this module.
use crate::alias::ALIAS_LEN;

/// The longest label: one label of a DNS name.
pub const MAX_LABEL: usize = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    #[error("the label is empty")]
    Empty,
    #[error("the label has more than 63 bytes")]
    TooLong,
    #[error("the label has a character other than a-z, 0-9 and hyphen")]
    Character,
    #[error("the label starts with xn--")]
    Punycode,
    #[error("the label has the form of an alias: 60 bytes that start with k1")]
    AliasForm,
    #[error("the label is shorter than the minimum of the root")]
    BelowMinimum,
    #[error("the label is longer than the maximum of the root")]
    AboveMaximum,
    #[error("the label is on the reserved list of the root")]
    Reserved,
}

/// 60 bytes that start with `k1`, whatever the checksum is.
pub fn has_alias_form(label: &str) -> bool {
    label.len() == ALIAS_LEN && label.starts_with("k1")
}

/// The rule that holds for every paid root.
pub fn check_form(label: &str) -> Result<(), LabelError> {
    match label {
        "" => Err(LabelError::Empty),
        l if l.len() > MAX_LABEL => Err(LabelError::TooLong),
        l if !l.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')) => Err(LabelError::Character),
        l if l.starts_with("xn--") => Err(LabelError::Punycode),
        l if has_alias_form(l) => Err(LabelError::AliasForm),
        _ => Ok(()),
    }
}

/// The rule of one root: its range of lengths and its reserved list, sorted by bytes.
pub fn check(label: &str, min: u8, max: u8, reserved: &[String]) -> Result<(), LabelError> {
    check_form(label)?;
    if label.len() < usize::from(min) {
        return Err(LabelError::BelowMinimum);
    }
    if label.len() > usize::from(max) {
        return Err(LabelError::AboveMaximum);
    }
    match reserved.binary_search_by(|r| r.as_bytes().cmp(label.as_bytes())) {
        Ok(_) => Err(LabelError::Reserved),
        Err(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgb_names_check::{equal, refused};

    fn rule(label: &str) -> Result<(), LabelError> {
        check(label, 1, 63, &["admin".into(), "root".into()])
    }

    #[test]
    fn labels_that_the_rule_takes_and_refuses() {
        let single: String = (0..=0x7f_u8).map(char::from).filter(|c| rule(&c.to_string()).is_ok()).collect();
        equal("REQ-06", "length-1-ok", single.as_str(), "-0123456789abcdefghijklmnopqrstuvwxyz", &single);
        let (longest, too_long) = ("a".repeat(63), "a".repeat(64));
        equal("REQ-06", "length-63-ok", rule(&longest), Ok(()), format!("{} bytes", longest.len()));
        let hyphens: Vec<_> = ["-a-", "-", "a--b", "---"].into_iter().filter(|l| rule(l).is_ok()).collect();
        equal("REQ-06", "hyphen-at-both-ends-ok", hyphens.len(), 4, hyphens.join(" "));
        refused("REQ-06", "empty-refused", rule(""), "is empty");
        refused("REQ-06", "length-64-refused", rule(&too_long), "more than 63 bytes");
        refused("REQ-06", "uppercase-refused", rule("Alice"), "a-z, 0-9 and hyphen");
        refused("REQ-06", "underscore-refused", rule("al_ice"), "a-z, 0-9 and hyphen");
        refused("REQ-06", "non-ascii-refused", rule("alicé"), "a-z, 0-9 and hyphen");
        assert_eq!((rule("alice"), check("abc", 3, 8, &[]), check("abcdefgh", 3, 8, &[])), (Ok(()), Ok(()), Ok(())));
        refused("REQ-06", "below-root-minimum-refused", check("ab", 3, 8, &[]), "shorter than the minimum");
        refused("REQ-06", "above-root-maximum-refused", check("abcdefghi", 3, 8, &[]), "longer than the maximum");
    }

    #[test]
    fn labels_that_no_root_sells() {
        assert_eq!((rule("xn-"), rule("axn--b"), rule("admins")), (Ok(()), Ok(()), Ok(())));
        refused("REQ-07", "xn-refused", rule("xn--bcher-kva"), "starts with xn--");
        refused("REQ-07", "reserved-refused", rule("admin"), "reserved list");
    }

    #[test]
    fn labels_with_the_form_of_an_alias() {
        let alias = "k1wa9w07zc49q3uhh5y34hp3j643tynxqtuhqh3ydmastcjhdqpr9sunz4z2";
        let broken = alias.replace("z4z2", "z4z3");
        assert!(crate::alias::decode(alias).is_ok() && crate::alias::decode(&broken).is_err());
        refused("REQ-08", "valid-alias-refused", rule(alias), "form of an alias");
        refused("REQ-08", "bad-checksum-refused", rule(&broken), "form of an alias");
        equal("REQ-08", "length-59-ok", (alias[..59].len(), rule(&alias[..59])), (59, Ok(())), &alias[..59]);
        assert_eq!(rule(&format!("{alias}a")), Ok(()));
    }
}
