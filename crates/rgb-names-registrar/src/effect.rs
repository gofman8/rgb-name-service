//! Says if a line would do exactly what it says. The signers, the writer and the service ask the same function.
use std::collections::{HashMap, HashSet};

use bitcoin::hashes::Hash;
use bitcoin::{Txid, XOnlyPublicKey};
use rgb_names::audit_log::{Append, EntryError, FirstCoin, Held, Id, Line, State, write_entry};
use rgb_names::label::label_ok;
use rgb_names_verify::logs::Names;
use rgbstd::OpId;

/// Why a line would not do what it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoEffect {
    #[error("no name can have this label")]
    Label,
    #[error("the first coin of the token is the null output")]
    NullOutput,
    #[error("the name is taken")]
    Taken,
    #[error("no token has the name")]
    Free,
    #[error("another token has the name")]
    OtherToken,
    #[error("the end is not above the height of the append")]
    Over,
    #[error("the token has the name until this end or a later one already")]
    NotLater,
    #[error("the rules cut the end to {0}")]
    Cut(u32),
    #[error("the key line holds no valid key")]
    Key,
    #[error("the settings are outside of the bounds of the root")]
    Settings,
    #[error("this program writes no zone line")]
    Zone,
    #[error("the line fits into no entry: {0}")]
    Entry(#[from] EntryError),
}

/// The state behind all waiting appends with no other name than this one.
fn state_of(names: &Names, label: Option<&[u8]>) -> State {
    let later = &names.later;
    let held = label.and_then(|label| Some((label.to_vec(), *later.names.get(label)?)));
    State {
        names: held.into_iter().collect::<HashMap<_, _>>(),
        zones: HashMap::new(),
        new: HashSet::new(),
        keys: vec![],
        term: later.term,
        grace: later.grace,
        height: later.height,
        appends: later.appends,
    }
}

fn token(names: &Names, label: &[u8], first: &FirstCoin) -> Option<Id> {
    let held = Held { first: *first, end: 0, last: 0, append: 0 };
    names.token(label, &held).ok().map(|token| token.to_byte_array())
}

/// Ok if the line does exactly what it says in the next append with this lock time. `names` are the names behind the
/// last append.
pub fn check(names: &Names, line: &Line, lock: u32) -> Result<(), NoEffect> {
    let mut state = state_of(names, line.label());
    let held = |state: &State| line.label().and_then(|label| state.names.get(label)).copied();
    let (before, place) = (held(&state), state.appends);
    let entries = vec![write_entry(std::slice::from_ref(line))?];
    let append = Append { operation: OpId::from([0; 32]), tx: Txid::all_zeros(), lock: Some(lock), entries };
    state.apply(&append, &names.rules, None, &|label, first| token(names, label, first));
    let (after, height) = (held(&state).filter(|held| held.append == place), u64::from(state.height));
    let is_held = before.is_some_and(|held| !held.is_over(height));
    let same_end = |held: Held, end: u32| if held.end == end { Ok(()) } else { Err(NoEffect::Cut(held.end)) };
    match line {
        Line::Sale { label, first, end } => match after {
            Some(held) => same_end(held, *end),
            None if !label_ok(label, names.rules.smallest_label, names.rules.largest_label) => Err(NoEffect::Label),
            None if first.first_coin.is_null() => Err(NoEffect::NullOutput),
            None if is_held => Err(NoEffect::Taken),
            None => Err(NoEffect::Over),
        },
        Line::Renewal { end, .. } => match (after, before) {
            (Some(after), Some(before)) if after.end > before.end => same_end(after, *end),
            (Some(after), _) if after.end < *end => Err(NoEffect::Cut(after.end)),
            (Some(_), _) => Err(NoEffect::NotLater),
            _ if !is_held => Err(NoEffect::Free),
            _ if u64::from(*end) <= height => Err(NoEffect::Over),
            _ => Err(NoEffect::OtherToken),
        },
        Line::Key(key) => XOnlyPublicKey::from_slice(key).map(|_| ()).map_err(|_| NoEffect::Key),
        Line::Settings { term, grace, .. } => {
            let allowed = names.rules.term.allow(*term) && names.rules.grace.allow(*grace);
            if allowed { Ok(()) } else { Err(NoEffect::Settings) }
        }
        Line::Zone { .. } => Err(NoEffect::Zone),
    }
}

/// The line that a lost line becomes when it is written again: a renewal of a name that is free by then is a sale to
/// the same token.
pub fn again(names: &Names, line: Line, lock: u32) -> Line {
    let Line::Renewal { label, token: id, end } = &line else { return line };
    let Some(held) = names.later.names.get(label) else { return line };
    let height = names.later.height.max(lock.saturating_add(1));
    if held.is_over(height.into()) && token(names, label, &held.first) == Some(*id) {
        return Line::Sale { label: label.clone(), first: held.first, end: *end };
    }
    line
}

#[cfg(test)]
mod tests {
    use bitcoin::OutPoint;
    use rgb_names_testkit::{Registrar, entry, first_coin, regtest_rules, sale};

    use super::*;

    const HEIGHT: u32 = 100;

    fn token_of(names: &Names, label: &str, first: u64) -> Id {
        token(names, label.as_bytes(), &first_coin(first)).unwrap()
    }

    /// The name alice belongs to the token 1 until the height 110. Its last grace block is 118.
    fn names(height: u32) -> Names {
        let mut registrar = Registrar::new(regtest_rules(2), HEIGHT - 1);
        registrar.append(&[entry(&[sale("alice", 1, 110)])]);
        registrar.chain.mine_to(height);
        registrar.names()
    }

    #[test]
    fn a_sale() {
        let names = names(HEIGHT + 1);
        let ask = |line| check(&names, &line, HEIGHT + 1);
        // the append gets the height 102, and the maximum term is 55
        assert_eq!(ask(sale("bob", 2, 157)), Ok(()));
        assert_eq!(ask(sale("bob", 2, 158)), Err(NoEffect::Cut(157)));
        assert_eq!((ask(sale("bob", 2, 103)), ask(sale("bob", 2, 102))), (Ok(()), Err(NoEffect::Over)));
        assert_eq!(ask(sale("alice", 2, 150)), Err(NoEffect::Taken));
        assert_eq!(ask(sale("Bob", 2, 150)), Err(NoEffect::Label));
        let first = FirstCoin { first_coin: OutPoint::null(), ..first_coin(1) };
        assert_eq!(ask(Line::Sale { label: b"bob".into(), first, end: 150 }), Err(NoEffect::NullOutput));
        assert!(matches!(ask(sale(&"a".repeat(256), 2, 150)), Err(NoEffect::Entry(_))));
        // the lock time gives the height, so a name is free behind its last grace block
        assert_eq!(check(&names, &sale("alice", 2, 150), 117), Err(NoEffect::Taken));
        assert_eq!(check(&names, &sale("alice", 2, 150), 118), Ok(()));
    }

    #[test]
    fn a_renewal() {
        let names = names(HEIGHT + 1);
        let renewal =
            |label: &str, first, end| Line::Renewal { label: label.into(), token: token_of(&names, label, first), end };
        let ask = |line, lock| check(&names, &line, lock);
        assert_eq!(ask(renewal("alice", 1, 157), 101), Ok(()));
        assert_eq!(ask(renewal("alice", 1, 158), 101), Err(NoEffect::Cut(157)));
        assert_eq!(ask(renewal("alice", 1, 110), 101), Err(NoEffect::NotLater));
        assert_eq!(ask(renewal("alice", 1, 102), 101), Err(NoEffect::Over));
        assert_eq!(ask(renewal("alice", 2, 150), 101), Err(NoEffect::OtherToken));
        assert_eq!(ask(renewal("bob", 1, 150), 101), Err(NoEffect::Free));
        // in the last grace block and behind it
        assert_eq!(
            (ask(renewal("alice", 1, 150), 117), ask(renewal("alice", 1, 150), 118)),
            (Ok(()), Err(NoEffect::Free))
        );
        let line = renewal("alice", 1, 150);
        assert_eq!(again(&names, line.clone(), 117), line);
        assert_eq!(again(&names, line, 118), sale("alice", 1, 150));
        let other = renewal("alice", 2, 150);
        assert_eq!(again(&names, other.clone(), 118), other);
    }

    #[test]
    fn a_key_line_and_a_settings_line() {
        let names = names(HEIGHT + 1);
        let settings = |term, grace| check(&names, &Line::Settings { term, grace, terms: [1; 32] }, 101);
        assert_eq!((settings(11, 4), settings(110, 26)), (Ok(()), Ok(())));
        for (term, grace) in [(10, 4), (111, 4), (11, 3), (11, 27)] {
            assert_eq!(settings(term, grace), Err(NoEffect::Settings), "{term} {grace}");
        }
        let key = rgb_names_testkit::public_key(8).serialize();
        assert_eq!(
            (check(&names, &Line::Key(key), 101), check(&names, &Line::Key([0xff; 32]), 101)),
            (Ok(()), Err(NoEffect::Key))
        );
    }

    #[test]
    fn a_waiting_line_counts() {
        let mut registrar = Registrar::new(regtest_rules(2), HEIGHT);
        let tx = registrar.write(&[entry(&[sale("alice", 1, 150)])], &Default::default());
        registrar.send(&tx);
        let names = registrar.names();
        assert_eq!(check(&names, &sale("alice", 2, 150), HEIGHT), Err(NoEffect::Taken));
        assert_eq!(
            names.token(b"alice", &names.later.names[&b"alice"[..]]).unwrap().to_byte_array(),
            token_of(&names, "alice", 1)
        );
    }
}
