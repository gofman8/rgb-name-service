#!/usr/bin/env python3
"""RUN-01, REQ-10 and REQ-28: the Python reader of a registrar's log agrees with the vectors of spec/registrar-v1."""
import json
import re
import subprocess
import sys
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

SPEC = TOP / "spec" / "registrar-v1"
WORKED = ["renewal-in-time", "renewal-in-grace", "sold-after-grace", "sold-one-block-earlier", "sold-twice",
          "end-too-far", "wrong-payment", "repair-by-a-link", "unreadable-append-dropped", "link-cannot-drop-two",
          "shorter-grace-period", "old-copy", "own-depth", "names-below-a-name"]
# the refused forms of a rules field that the program makes: length 2, hash 1, depth 1, label 3, term 4, grace 4, key 2
REFUSED = 17


def word(answer):
    return f"{answer['token'][:8]} until {answer['end']}" if isinstance(answer, dict) else answer


def main():
    run = subprocess.run([sys.executable, "-I", str(TOP / "model" / "audit_log_model.py")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    lines = run.stdout.decode("utf-8", "replace").splitlines() or [""]
    print("\n".join(line[:200] for line in lines))
    found = re.findall(r"^(.+): (\d+) checked$", "\n".join(lines), re.M)
    checked = {name: int(count) for name, count in found}
    cases.equal("RUN-01", "model-passes", (run.returncode, lines[-1]), (0, "ALL CHECKS PASS"),
                f"exit code {run.returncode}, last line {lines[-1]!r}; checked: "
                + "; ".join(f"{count} {name}" for name, count in checked.items()))

    # how much the files hold, counted without the program
    entries = json.loads((SPEC / "entries.json").read_text("utf-8"))
    kinds = {line["kind"] for item in entries["entries"] for line in item["lines"]}
    assert kinds == {"sale", "renewal", "key", "settings", "zone"}, kinds
    rules, count, no_effect = len(entries["rules"]), len(entries["entries"]), len(entries["noEffect"])
    expected = {"rules fields, bytes": rules, "rules fields, values": rules, "refused rules fields": REFUSED,
                "entries, bytes": count, "entries, values": count, "entries without effect": no_effect}
    cases.equal("REQ-10", "python-equal", {name: checked.get(name) for name in expected}, expected,
                f"{count} entries with lines of {len(kinds)} kinds and {rules} rules fields read and written, "
                f"{no_effect} entries without effect, {REFUSED} rules fields refused")

    copies = json.loads((SPEC / "worked-cases.json").read_text("utf-8"))["cases"]
    assert sorted({copy["name"].split(" ")[0] for copy in copies}) == sorted(WORKED)
    given = dict(line.split(": ", 1) for line in lines if line.split(" ")[0] in WORKED)
    for row in WORKED:
        rows = [copy for copy in copies if copy["name"].split(" ")[0] == row]
        read = [json.loads(given[copy["name"]]) for copy in rows]
        answers = [{name: answer.get(name) for name in copy["answers"]} for copy, answer in zip(rows, read)]
        fact = "; ".join(copy["name"][len(row) + 1:] + ": "
                         + ", ".join(f"{name} {word(said)}" for name, said in answer["names"].items())
                         for copy, answer in zip(rows, answers))
        cases.equal("REQ-28", row, answers, [copy["answers"] for copy in rows], f"{len(rows)} copies; {fact}")


if __name__ == "__main__":
    main()
