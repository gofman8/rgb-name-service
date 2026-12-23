//! Replays the chains of payments that `scripts/check_replay.py` writes to the standard input, one for each line.
//!
//! Line: the numbers of the root, the label, the tip, and `kind:height:index:vout:value:owner:ages` for each payment.
//! Answer: holder, expiry, first free height, state at the tip, and `height:index:vout:effect` for each payment.
use std::collections::HashMap;
use std::convert::Infallible;
use std::io::{BufWriter, Write, stdin, stdout};

use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, ScriptBuf, Txid};
use rgb_names::numbers::Numbers;
use rgb_names::replay::{Effect, Kind, Owner, Payment, Position, Replay, fill_commit_ages, replay, standing};

fn list(text: &str) -> Option<Vec<u64>> {
    text.split(',').filter(|part| !part.is_empty()).map(|part| part.parse().ok()).collect()
}

fn numbers(fields: &mut dyn Iterator<Item = &str>) -> Option<Numbers> {
    let (min_label, max_label) = (fields.next()?.parse().ok()?, fields.next()?.parse().ok()?);
    let prices = list(fields.next()?)?;
    let mut next = || fields.next()?.parse().ok();
    Some(Numbers {
        min_label,
        max_label,
        prices,
        term_unit: next()?,
        grace: next()?,
        max_ahead: next()?,
        commit_min: next()?,
        commit_max: next()?,
        premium: next()?,
        premium_half: next()?,
        premium_window: next()?,
        confirmations: next()?,
        start_height: next()?,
    })
}

/// The number of the owner stands in the output index of its outpoint.
fn payment(text: &str) -> Option<Payment> {
    let [kind, height, index, vout, value, owner, ages] = text.split(':').collect::<Vec<_>>().try_into().ok()?;
    let txid = Txid::all_zeros();
    let kind = match (kind, owner) {
        ("renew", _) => Kind::Renewal,
        ("claim", "") => Kind::Claim { owner: None, commit_ages: list(ages)? },
        ("claim", number) => {
            let outpoint = OutPoint { txid, vout: number.parse().ok()? };
            Kind::Claim { owner: Some(Owner { outpoint, script: ScriptBuf::new() }), commit_ages: list(ages)? }
        }
        _ => return None,
    };
    let at = Position { height: height.parse().ok()?, index: index.parse().ok()?, vout: vout.parse().ok()? };
    Some(Payment { at, txid, value: value.parse().ok()?, kind })
}

/// The replay after `fill_commit_ages` has asked for the ages of the claims that need them.
fn replay_on_demand(numbers: &Numbers, label: &str, payments: &[Payment]) -> Replay {
    let (mut ages, mut bare) = (HashMap::new(), payments.to_vec());
    for payment in &mut bare {
        if let Kind::Claim { commit_ages, .. } = &mut payment.kind {
            ages.insert(payment.at, std::mem::take(commit_ages));
        }
    }
    let read = |payment: &Payment| Ok::<_, Infallible>(ages.get(&payment.at).cloned().unwrap_or_default());
    let Ok(()) = fill_commit_ages(numbers, label, &mut bare, read);
    replay(numbers, label, &bare)
}

fn answer(line: &str) -> Option<String> {
    let mut fields = line.split(' ');
    let numbers = numbers(&mut fields)?;
    let (label, tip) = (fields.next()?, fields.next()?.parse().ok()?);
    let payments: Vec<_> = fields.map(payment).collect::<Option<_>>()?;
    let result = replay(&numbers, label, &payments);
    if replay_on_demand(&numbers, label, &payments) != result {
        return Some("the commit ages on demand give another result".into());
    }
    let mut out = match &result.state.holder {
        Some(holder) => format!("{} {}", holder.owner.outpoint.vout, holder.expiry),
        None => "- -".into(),
    };
    let state = standing(&numbers, label, &payments, tip).state;
    out += &format!(" {} {state:?}", result.state.free_since);
    for (at, effect) in result.effects {
        let effect = match effect {
            Ok(Effect::Claim { expiry }) => format!("claim{expiry}"),
            Ok(Effect::Renewal { expiry }) => format!("renew{expiry}"),
            Err(_) => "none".into(),
        };
        out += &format!(" {}:{}:{}:{effect}", at.height, at.index, at.vout);
    }
    Some(out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = BufWriter::new(stdout().lock());
    for line in stdin().lines() {
        let line = line?;
        writeln!(out, "{}", answer(&line).ok_or_else(|| format!("no chain: {line}"))?)?;
    }
    Ok(out.flush()?)
}
