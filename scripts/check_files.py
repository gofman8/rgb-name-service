#!/usr/bin/env python3
"""RUN-12: no mark of unfinished work and no path of a user directory in the files of the project."""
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


def main():
    listed = subprocess.run(["git", "-C", str(TOP), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            stdout=subprocess.PIPE, check=True).stdout.decode().split("\0")
    files = [f for f in listed if f and not f.startswith("vendor/") and f != "tests/acceptance.tsv" and (TOP / f).is_file()]
    for sample in (b"// TO" b"DO later", b"to" b"do!()", b"un" b"implemented!()", b"a TB" b"D b", b"FIX" b"ME:"):
        assert MARKS.search(sample), sample
    for sample in (b"/Us" b"ers/name/x", b"/ho" b"me/name", b"C:\\Us" b"ers\\name"):
        assert PATHS.search(sample), sample
    marks, paths = [], []
    for name in files:
        text = (TOP / name).read_bytes()
        marks += [f"{name}: {m.group().decode()}" for m in MARKS.finditer(text)]
        paths += [f"{name}: {m.group().decode('utf-8', 'replace')}" for m in PATHS.finditer(text)]
    cases.equal("RUN-12", "no-unfinished-marks", marks, [], f"{len(files)} files, {len(marks)} marks")
    cases.equal("RUN-12", "no-local-paths", paths, [], f"{len(files)} files, {len(paths)} paths")


if __name__ == "__main__":
    main()
