#!/usr/bin/env python3
"""RUN-13: no file of the project holds a word of the former design."""
import re
import sys
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402
import check_files  # noqa: E402

WORDS = ["claim address", "renewal address", "commit transaction", "commit age", "release premium", "reserved label",
         "replay", "scanblocks", "blockfilterindex"]
LEFT_OUT = ("vendor/", "patches/", "figures/", "pdf/", "DETAILS.md", "tests/acceptance.tsv", "scripts/check_old_rules.py")
# the text above this heading belongs to the documents that the check leaves out
README_PART = "## In this repository"

# also with a line break between two words, and in the name of a type, a variable or a file
OLD = re.compile("|".join(word.replace(" ", r"[\W_]*") for word in WORDS), re.I)


def hits(name, text):
    if name == "README.md":
        start = text.index(README_PART)
        text = "\n" * text.count("\n", 0, start) + text[start:]
    found = [(text.count("\n", 0, m.start()) + 1, " ".join(m.group().split())) for m in OLD.finditer(text)]
    return [f"{name}: {m.group()}" for m in OLD.finditer(name)] + [f"{name}:{line}: {word}" for line, word in found]


def main():
    for word in WORDS:
        first, *rest = word.split()
        forms = [word, word.upper(), "\n/// ".join([first, *rest]), "_".join([first, *rest]), first + "".join(rest).title()]
        assert all(len(hits("a", f"a {form}s")) == 1 for form in forms), word
        assert len(hits("README.md", f"{word}\n{README_PART}\n{word}\n")) == 1, word
    files = [name for name in check_files.files() if not name.startswith(LEFT_OUT)]
    found = [hit for name in files for hit in hits(name, (TOP / name).read_text("utf-8", "replace"))]
    cases.equal("RUN-13", "no-old-rule-left", found, [], f"{len(WORDS)} words in {len(files)} files, {len(found)} hits")


if __name__ == "__main__":
    main()
