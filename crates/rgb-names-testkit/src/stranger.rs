//! What a stranger does to the files of an operator before a reader gets them: one random change at a time.
use std::num::NonZeroU32;

use amplify::confinement::Confined;
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::{Transaction, TxMerkleNode};
use rgb_names::audit_log::schema::{APPEND, APPEND_RIGHT, LINK, LINK_RIGHT, MOVE};
use rgb_names::audit_log::{Tx, file};
use rgbstd::Operation;
use rgbstd::containers::{SpvProof, Transfer, WitnessBundle};

use crate::dice::Dice;
use crate::files::Files;
use crate::forge::{hiding, showing};

/// Changes the transactions of a file.
fn rewrite(file: &mut Transfer, change: impl FnOnce(&mut Vec<WitnessBundle>)) {
    let mut bundles = file.bundles.to_vec();
    change(&mut bundles);
    *file = file::assemble(&file.genesis, bundles).expect("a short file");
}

/// The place of a transaction in a file, mostly one of the last ones.
fn place(dice: &mut Dice, length: usize) -> usize {
    let back = if dice.one_in(3) { dice.below(length as u32) } else { dice.below(3) };
    (length - 1).saturating_sub(back as usize)
}

/// The proof that gives a second place to a node which its level of the tree repeats. None: no level repeats one.
fn second_place(tx: &Transaction, proof: &SpvProof) -> Option<SpvProof> {
    let mut node = tx.compute_txid().to_raw_hash();
    for (level, beside) in proof.merkle.iter().enumerate() {
        let beside = beside.to_raw_hash();
        if beside == node {
            return Some(SpvProof { pos: proof.pos | 1 << level, ..proof.clone() });
        }
        let pair = if proof.pos >> level & 1 == 1 { [beside, node] } else { [node, beside] };
        node = sha256d::Hash::hash(&pair.map(|hash| hash.to_byte_array()).concat());
    }
    None
}

/// A good block proof with one fault. None: this one has no place for the fault.
fn forge(dice: &mut Dice, proof: &SpvProof) -> Option<SpvProof> {
    let (mut forged, height) = (proof.clone(), proof.block_height.get());
    let mut branch = forged.merkle.to_vec();
    match dice.below(6) {
        0 => forged.pos ^= 1 << dice.below(3),
        // the bits above the branch lead nowhere
        1 => forged.pos |= 1 << branch.len(),
        2 => forged.block_height = NonZeroU32::new(height + 1 + dice.below(3))?,
        3 => forged.block_height = NonZeroU32::new(height - 1)?,
        4 => branch.push(TxMerkleNode::from_byte_array(dice.bytes())),
        _ => drop(branch.pop()),
    }
    forged.merkle = Confined::try_from(branch).expect("a short branch");
    Some(forged)
}

/// Every transaction of the files with its block proof.
fn proofs(files: &Files) -> Vec<(Transaction, SpvProof)> {
    let bundles = files.logs.iter().flat_map(|file| file.bundles.iter());
    let bundles = bundles.filter_map(|witness| Some((witness.tx.clone(), witness.spv_proof.clone()?)));
    bundles.chain(files.others.iter().filter_map(|tx| Some((tx.tx().clone(), tx.proof.clone()?)))).collect()
}

/// The files have this proof for the transaction.
fn put_proof(files: &mut Files, tx: &Transaction, proof: Option<SpvProof>) {
    let id = tx.compute_txid();
    for log in &mut files.logs {
        if log.bundles.iter().any(|witness| witness.tx.compute_txid() == id) {
            rewrite(log, |all| {
                let own = all.iter_mut().filter(|witness| witness.tx.compute_txid() == id);
                own.for_each(|witness| witness.spv_proof = proof.clone());
            });
        }
    }
    files.others.iter_mut().filter(|other| other.id() == id).for_each(|other| other.proof = proof.clone());
}

/// A change of the block proofs.
fn change_proofs(dice: &mut Dice, files: &mut Files, old: &[Files]) -> Option<&'static str> {
    let all = proofs(files);
    let (tx, proof) = all.get(place(dice, all.len().max(1)))?.clone();
    match dice.below(12) {
        0..3 => {
            put_proof(files, &tx, None);
            Some("proof left out")
        }
        3 => {
            // the proof of a link shows more than one transaction in front of it
            let links = files.logs.iter().flat_map(|file| file.bundles.iter()).filter(|witness| {
                let mut known = witness.bundle.known_transitions.iter();
                witness.spv_proof.is_some() && known.any(|known| known.transition.transition_type == LINK)
            });
            let links: Vec<_> = links.map(|witness| witness.tx.clone()).collect();
            let kept = if links.is_empty() || dice.one_in(2) { tx } else { dice.pick(&links) };
            for (other, _) in all.iter().filter(|(other, _)| *other != kept) {
                put_proof(files, other, None);
            }
            Some("one proof alone")
        }
        4 => {
            put_proof(files, &tx, Some(dice.pick(&all).1));
            Some("proof of another transaction")
        }
        5 => {
            // a reorganization can have moved the transaction to another block
            let found = old.iter().flat_map(proofs).find(|(other, old)| *other == tx && *old != proof)?;
            put_proof(files, &tx, Some(found.1));
            Some("proof of another branch")
        }
        6 | 7 => {
            // it shows every transaction that it spends from
            for file in &mut files.logs {
                rewrite(file, |all| all.iter_mut().rev().skip(1).for_each(|witness| witness.spv_proof = None));
            }
            Some("proof of the last transaction alone")
        }
        _ => {
            let twice = all.iter().filter_map(|(tx, proof)| Some((tx.clone(), second_place(tx, proof)?)));
            let twice: Vec<_> = twice.collect();
            let is_twice = !twice.is_empty() && dice.one_in(3);
            let (tx, forged) = if is_twice { dice.pick(&twice) } else { (tx, forge(dice, &proof)?) };
            put_proof(files, &tx, Some(forged));
            Some("proof forged")
        }
    }
}

/// A change of the other transactions. `strange`: transactions that have nothing to do with the logs.
fn change_others(dice: &mut Dice, files: &mut Files, strange: &[Tx]) -> Option<&'static str> {
    if dice.one_in(3) && !files.others.is_empty() {
        let at = dice.below(files.others.len() as u32) as usize;
        files.others.remove(at);
        return Some("other transaction left out");
    }
    if dice.one_in(4) && !strange.is_empty() {
        files.others.push(dice.pick(strange));
        return Some("other transaction added");
    }
    let log = dice.below(files.logs.len() as u32) as usize;
    let at = place(dice, files.logs[log].bundles.len().max(1));
    let witness = files.logs[log].bundles.get(at)?.clone();
    files.others.push(Tx::new(witness.tx, witness.spv_proof));
    if dice.one_in(3) {
        return Some("transaction of an operation added");
    }
    // the operation is gone, and its transaction shows only that it spent a coin
    rewrite(&mut files.logs[log], |all| if dice.one_in(2) { all.truncate(at) } else { drop(all.remove(at)) });
    Some("operation nobody can read")
}

/// A change of the list of files.
fn change_logs(dice: &mut Dice, files: &mut Files, old: &[Files]) -> Option<&'static str> {
    let at = dice.below(files.logs.len() as u32) as usize;
    match dice.below(4) {
        0 => {
            let is_root = files.logs[at].genesis.contract_id() == files.root;
            (!is_root).then(|| files.logs.remove(at)).map(|_| "log left out")
        }
        1 => {
            let to = dice.below(files.logs.len() as u32) as usize;
            files.logs.swap(at, to);
            Some("logs in another order")
        }
        2 => {
            // of two files with one ID the first one counts
            let mut second = files.logs[at].clone();
            rewrite(&mut second, |all| all.truncate(dice.below(all.len() as u32 + 1) as usize));
            files.logs.insert(if dice.one_in(2) { at } else { files.logs.len() }, second);
            Some("second file of a log")
        }
        _ => {
            let id = files.logs[at].genesis.contract_id();
            let logs = old.iter().flat_map(|files| &files.logs);
            let logs: Vec<_> = logs.filter(|log| log.genesis.contract_id() == id).cloned().collect();
            files.logs[at] = (!logs.is_empty()).then(|| dice.pick(&logs))?;
            Some("older file of a log")
        }
    }
}

/// A change of the operations of one file.
fn change_operations(dice: &mut Dice, files: &mut Files) -> Option<&'static str> {
    let log = dice.below(files.logs.len() as u32) as usize;
    let length = files.logs[log].bundles.len();
    let (at, other) = (place(dice, length.max(1)), dice.below(length.max(1) as u32) as usize);
    let witness = files.logs[log].bundles.get(at)?.clone();
    let mut done = None;
    let kind = dice.below(12);
    rewrite(&mut files.logs[log], |all| {
        done = Some(match kind {
            0..3 => {
                all.truncate(at);
                "file cut"
            }
            3 | 4 => {
                all.remove(at);
                "operation left out"
            }
            5 | 6 => {
                all.insert(dice.below(length as u32 + 1) as usize, witness);
                "operation repeated"
            }
            7 => {
                all.swap(at, other);
                "operations in another order"
            }
            8 | 9 => {
                all[at] = hiding(&witness, dice.pick(&[APPEND_RIGHT, LINK_RIGHT]));
                "output of a right hidden"
            }
            10 => {
                let Some(part) = showing(&witness, dice.pick(&[APPEND, LINK, MOVE])) else { return };
                all[at] = part;
                "operation of a transaction left out"
            }
            _ => {
                all[at].tx = all[other].tx.clone();
                "operation with another transaction"
            }
        });
    });
    done
}

/// Makes one random change and gives its name. None: the files have no place for the change.
pub fn change(dice: &mut Dice, files: &mut Files, old: &[Files], strange: &[Tx]) -> Option<&'static str> {
    match dice.below(10) {
        0..4 => change_operations(dice, files),
        4..7 => change_proofs(dice, files, old),
        7 | 8 => change_others(dice, files, strange),
        _ => change_logs(dice, files, old),
    }
}
