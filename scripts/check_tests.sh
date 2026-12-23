#!/usr/bin/env bash
# RUN-03: every test of the workspace runs, with 0 failed and 0 ignored.
set -euo pipefail
cd "$(dirname "$0")/.."
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
cargo test --workspace --locked -- --nocapture 2>&1 | tee "$log"
python3 - "$log" <<'P'
import re
import sys

sys.path.insert(0, "scripts")
import cases

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
runs = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored; \d+ measured; (\d+) filtered out", text)
passed, failed, ignored, filtered = (sum(int(r[i]) for r in runs) for i in range(1, 5))
assert passed > 0 and all(r[0] == "ok" for r in runs)
cases.equal("RUN-03", "tests-pass-none-ignored", (failed, ignored, filtered), (0, 0, 0),
            f"{passed} passed, {failed} failed, {ignored} ignored in {len(runs)} programs")
P
