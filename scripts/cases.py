"""Prints one line for each acceptance case and ends the check at the first wrong value."""
import sys


def _line(rid, case, word, text):
    text = " ".join(str(text).split()).replace("CASE ", "case ")
    sys.stdout.write(f"\nCASE {rid} {case} {word} {text}\n")
    sys.stdout.flush()


def equal(rid, case, found, expected, fact):
    if found != expected:
        _line(rid, case, "FAIL", f"expected {expected!r}, found {found!r}")
        sys.exit(1)
    _line(rid, case, "ok", fact)


def holds(rid, case, condition, fact):
    _line(rid, case, "ok" if condition else "FAIL", fact)
    if not condition:
        sys.exit(1)
