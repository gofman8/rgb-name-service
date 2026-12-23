//! The commit of a claim.
use std::collections::BTreeSet;

use bitcoin::{Script, ScriptBuf, Transaction, Txid, opcodes};

use crate::hash::{TAG_COMMIT, label_hash, tagged};
use crate::numbers::Numbers;
use crate::replay::{Kind, Payment};

/// The value that a commit carries for a label and the script of the future owner output.
pub fn value(contract_id: &[u8; 32], label: &str, owner_script: &Script) -> [u8; 32] {
    tagged(TAG_COMMIT, &[contract_id, &label_hash(label), owner_script.as_bytes()])
}

/// The script of the commit output: `6a20` and the value.
pub fn script(value: &[u8; 32]) -> ScriptBuf {
    ScriptBuf::new_op_return(value)
}

/// Exactly one output of a commit starts with `OP_RETURN`, and its script is the script of the value.
pub fn carries(tx: &Transaction, value: &[u8; 32]) -> bool {
    let op_return = [opcodes::all::OP_RETURN.to_u8()];
    let mut outputs = tx.output.iter().map(|o| &o.script_pubkey).filter(|s| s.as_bytes().starts_with(&op_return));
    matches!((outputs.next(), outputs.next()), (Some(only), None) if *only == script(value))
}

/// Why the commit ages of a claim are unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Missing {
    #[error("the source does not give the transaction {0} that a claim needs")]
    Transaction(Txid),
    #[error("the source does not prove the height of the commit {0}")]
    Height(Txid),
}

/// The ages of the commits for the label and the owner output that the claim spends. One good age is enough.
/// `transaction` reads the claim and its parents, `height` the proven height of a commit. None is a missing answer.
pub fn ages<E: From<Missing>>(
    contract_id: &[u8; 32],
    numbers: &Numbers,
    label: &str,
    claim: &Payment,
    mut transaction: impl FnMut(&Txid) -> Result<Option<Transaction>, E>,
    mut height: impl FnMut(&Txid) -> Result<Option<u64>, E>,
) -> Result<Vec<u64>, E> {
    let Kind::Claim { owner: Some(owner), .. } = &claim.kind else {
        return Ok(vec![]);
    };
    let tx = transaction(&claim.txid)?.ok_or(Missing::Transaction(claim.txid))?;
    // the input of a coinbase transaction has no parent
    if tx.is_coinbase() {
        return Ok(vec![]);
    }
    let value = value(contract_id, label, &owner.script);
    let parents: BTreeSet<_> = tx.input.iter().map(|input| input.previous_output.txid).collect();
    let (mut ages, mut missing) = (vec![], None);
    for txid in parents {
        match transaction(&txid)? {
            // no commit at any height
            Some(parent) if !carries(&parent, &value) => {}
            // a height above the claim is no proven height
            Some(_) => match height(&txid)?.and_then(|height| claim.at.height.checked_sub(height)) {
                Some(age) if numbers.is_commit_age(age) => return Ok(vec![age]),
                Some(age) => ages.push(age),
                None => missing = missing.or(Some(Missing::Height(txid))),
            },
            None => missing = missing.or(Some(Missing::Transaction(txid))),
        }
    }
    missing.map_or(Ok(ages), |missing| Err(missing.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::{Owner, Position};
    use bitcoin::{Amount, OutPoint, TxIn, TxOut, absolute, transaction};

    const VALUE: [u8; 32] = [7; 32];
    const CLAIMED: u64 = 100;

    fn transaction(spent: &[OutPoint], scripts: &[&[u8]]) -> Transaction {
        let output = |s: &&[u8]| TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from(s.to_vec()) };
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: spent.iter().map(|o| TxIn { previous_output: *o, ..Default::default() }).collect(),
            output: scripts.iter().map(output).collect(),
        }
    }

    fn carries_value(scripts: &[&[u8]]) -> bool {
        carries(&transaction(&[], scripts), &VALUE)
    }

    #[test]
    fn one_exact_output_at_any_place() {
        let good = [&[0x6a, 0x20][..], &VALUE].concat();
        assert_eq!(script(&VALUE).as_bytes(), good);
        assert!(carries_value(&[&good]) && carries_value(&[&good, &[0x51]]) && carries_value(&[&[], &[0x51], &good]));

        let long_push = [&[0x6a, 0x4c, 0x20][..], &VALUE].concat();
        let other_value = [&[0x6a, 0x20][..], &[8; 32]].concat();
        let more = [&good[..], &[0]].concat();
        for bad in [&good[..33], &long_push, &other_value, &more, &good[1..], &[0x6a], &[]] {
            assert!(!carries_value(&[bad]), "{bad:02x?}");
        }
        assert!(!carries_value(&[]) && !carries_value(&[&good, &good]) && !carries_value(&[&good, &[0x6a]]));
    }

    /// The parent of one input: if it is a commit, and its height. None is a missing answer.
    type Parent = (Option<bool>, Option<u64>);

    /// The ages for a claim at the height `CLAIMED`, and the number of questions for a height.
    fn ages_of(parents: &[Parent]) -> (Result<Vec<u64>, Missing>, usize) {
        let (id, label, owner) = ([1; 32], "alice", ScriptBuf::from(vec![0x51]));
        let commit = script(&value(&id, label, &owner));
        let of = |n: usize| {
            let own = [u8::try_from(n).expect("few parents")];
            let first = if parents[n].0 == Some(true) { commit.as_bytes() } else { &[] };
            transaction(&[], &[first, &own])
        };
        let txids: Vec<_> = (0..parents.len()).map(|n| of(n).compute_txid()).collect();
        let spent: Vec<_> = txids.iter().map(|txid| OutPoint { txid: *txid, vout: 1 }).collect();
        let tx = transaction(&spent, &[&[], owner.as_bytes()]);
        let (at, txid) = (Position { height: CLAIMED, index: 1, vout: 0 }, tx.compute_txid());
        let owner = Some(Owner { outpoint: OutPoint { txid, vout: 1 }, script: owner });
        let claim = Payment { at, txid, value: 0, kind: Kind::Claim { owner, commit_ages: vec![] } };

        let place = |txid: &Txid| txids.iter().position(|found| found == txid);
        let read = |txid: &Txid| match place(txid) {
            Some(n) => Ok(parents[n].0.map(|_| of(n))),
            None => Ok((*txid == claim.txid).then(|| tx.clone())),
        };
        let mut asked = 0;
        let height = |txid: &Txid| {
            asked += 1;
            Ok(place(txid).and_then(|n| parents[n].1))
        };
        (ages(&id, &Numbers::regtest(), label, &claim, read, height), asked)
    }

    #[test]
    fn a_missing_answer_counts_only_without_a_good_commit() {
        let (good, old, other) =
            ((Some(true), Some(CLAIMED - 5)), (Some(true), Some(CLAIMED - 20)), (Some(false), None));
        let (missing, no_height, above) = ((None, None), (Some(true), None), (Some(true), Some(CLAIMED + 1)));
        assert_eq!(ages_of(&[good]), (Ok(vec![5]), 1));
        assert_eq!(ages_of(&[old]), (Ok(vec![20]), 1));
        // only a commit needs its height
        assert_eq!(ages_of(&[other, other]), (Ok(vec![]), 0));
        assert!(matches!(ages_of(&[missing]), (Err(Missing::Transaction(_)), 0)));
        for unproven in [no_height, above] {
            assert!(matches!(ages_of(&[unproven]), (Err(Missing::Height(_)), 1)));
        }
        for bad in [missing, no_height, above] {
            // the parents have the order of their IDs, so each place of the good commit counts
            for n in 0..8 {
                let mut parents = vec![bad; 8];
                parents[n] = good;
                assert_eq!(ages_of(&parents).0, Ok(vec![5]));
            }
            assert!(ages_of(&[bad, old, other]).0.is_err());
        }
    }
}
