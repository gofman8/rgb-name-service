#!/usr/bin/env python3
"""RUN-04: no mark of unfinished work and no path of a user directory in the files of the project.

It also fails if a file without `test` in its path holds a secret key or a seed. The vectors of the free rules and
the examples of the messages have test keys too.
"""
import re
import subprocess
import sys
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

# the parts stand apart, so that this file does not match itself
MARKS = re.compile(rb"\b(?:TO" rb"DO|TB" rb"D|FIX" rb"ME)\b|\b(?:to" rb"do|un" rb"implemented)!")
PATHS = re.compile(rb"/(?:Us" rb"ers|ho" rb"me)/[A-Za-z0-9_.-]+|[A-Za-z]:\\Us" rb"ers\\")

SECRETS = re.compile(rb"(?i)(?:secret|private|seed|entropy|password)[^\n]{0,40}?"
                     rb"\b(?:[0-9a-f]{64}|[A-Za-z0-9+/]{43}=)(?![0-9A-Za-z])"
                     rb"|BEGIN [A-Z ]*PRIVATE" rb" KEY|\b[KLc][1-9A-HJ-NP-Za-km-z]{51}\b")
VECTORS = {"spec/free-v1/aliases.json", "spec/free-v1/records.json", "spec/messages.json"}


def files():
    """The files of the project without the code of other people."""
    listed = subprocess.run(["git", "-C", str(TOP), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            stdout=subprocess.PIPE, check=True).stdout.decode().split("\0")
    # Git names a file with a merge conflict more than once
    names = sorted(f for f in set(listed) if f and not f.startswith("vendor/"))
    return [f for f in names if (TOP / f).is_file()]


def main():
    names = [f for f in files() if f != "tests/acceptance.tsv"]
    for sample in (b"// TO" b"DO later", b"to" b"do!()", b"un" b"implemented!()", b"a TB" b"D b", b"FIX" b"ME:"):
        assert MARKS.search(sample), sample
    for sample in (b"/Us" b"ers/name/x", b"/ho" b"me/name", b"C:\\Us" b"ers\\name"):
        assert PATHS.search(sample), sample
    for sample in (b'"secret": "' + b"0a" * 32 + b'"', b"seed = " + b"A" * 43 + b"=", b"BEGIN PRIVATE" b" KEY", b"c" + b"N" * 51):
        assert SECRETS.search(sample), sample
    marks, paths, secrets = [], [], []
    for name in names:
        text = (TOP / name).read_bytes()
        marks += [f"{name}: {m.group().decode()}" for m in MARKS.finditer(text)]
        paths += [f"{name}: {m.group().decode('utf-8', 'replace')}" for m in PATHS.finditer(text)]
        if "test" not in name.lower() and name not in VECTORS:
            secrets += [name for _ in SECRETS.finditer(text)]
    if secrets:
        sys.exit(f"a secret stands in a file without `test` in its path: {', '.join(secrets)}")
    cases.equal("RUN-04", "no-unfinished-marks", marks, [], f"{len(names)} files, {len(marks)} marks")
    cases.equal("RUN-04", "no-local-paths", paths, [], f"{len(names)} files, {len(paths)} paths")


if __name__ == "__main__":
    main()
