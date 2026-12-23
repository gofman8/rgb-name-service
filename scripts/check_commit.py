#!/usr/bin/env python3
"""REQ-11: computes the value of a commit without the Rust code and compares it with the commit transaction.

  python3 -I scripts/check_commit.py <root ID> <label> <owner script> <transaction>

All arguments but the label are hex digits. The transaction is the raw commit that the wallet sent.
"""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

TAG = "rgb-names/1/commit"
OP_RETURN, PUSH_32 = 0x6A, 0x20


def sha(data):
    return hashlib.sha256(data).digest()


def value(root, label, owner):
    return sha(sha(TAG.encode()) * 2 + root + sha(label.encode()) + owner)


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, size):
        part = self.data[self.at:self.at + size]
        if len(part) != size:
            raise ValueError("the transaction is cut")
        self.at += size
        return part

    def number(self, size):
        return int.from_bytes(self.take(size), "little")

    def compact(self):
        first = self.number(1)
        return first if first < 253 else self.number({253: 2, 254: 4, 255: 8}[first])


def output_scripts(raw):
    """The scripts of all outputs of a transaction with or without witnesses."""
    tx = Reader(raw)
    tx.take(4)
    inputs = tx.compact()
    witness = inputs == 0
    if witness:
        if tx.number(1) != 1:
            raise ValueError("the flag of the witnesses is wrong")
        inputs = tx.compact()
    for _ in range(inputs):
        tx.take(36)
        tx.take(tx.compact())
        tx.take(4)
    scripts = []
    for _ in range(tx.compact()):
        tx.take(8)
        scripts.append(tx.take(tx.compact()))
    if witness:
        for _ in range(inputs):
            for _ in range(tx.compact()):
                tx.take(tx.compact())
    tx.take(4)
    if tx.at != len(raw):
        raise ValueError("bytes follow the transaction")
    return scripts


def main():
    root, label, owner, raw = sys.argv[1:]
    expected = value(bytes.fromhex(root), label, bytes.fromhex(owner))
    returns = [script for script in output_scripts(bytes.fromhex(raw)) if script[:1] == bytes([OP_RETURN])]
    cases.equal("REQ-11", "one-op-return", len(returns), 1, f"{len(returns)} OP_RETURN output in the commit")
    found = returns[0].hex()
    cases.equal("REQ-11", "value-equal-in-python", found, bytes([OP_RETURN, PUSH_32]).hex() + expected.hex(), found)


if __name__ == "__main__":
    main()
