//! The commit of a claim.
use bitcoin::{Script, ScriptBuf, Transaction, opcodes};

use crate::hash::{TAG_COMMIT, label_hash, tagged};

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

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Amount, TxOut, absolute, transaction};

    const VALUE: [u8; 32] = [7; 32];

    fn carries_value(scripts: &[&[u8]]) -> bool {
        let output = |s: &&[u8]| TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from(s.to_vec()) };
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: scripts.iter().map(output).collect(),
        };
        carries(&tx, &VALUE)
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
}
