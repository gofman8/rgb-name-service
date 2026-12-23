#!/usr/bin/env bash
# RUN-03: the workspace is formatted and clippy gives no warning about it.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
files="$(git ls-files -co --exclude-standard 'crates/*.rs' | wc -l | tr -d ' ')"
python3 -c 'import sys; sys.path.insert(0, "scripts"); import cases; cases.holds("RUN-03", "format-clean", int(sys.argv[1]) > 0, sys.argv[1] + " files formatted")' "$files"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
cargo clippy --workspace --all-targets --locked -- -D warnings >"$log" 2>&1 || { cat "$log"; exit 1; }
warnings="$(awk '/^ *--> crates\// {n++} END {print n + 0}' "$log")"
[ "$warnings" = 0 ] || cat "$log"
packages="$(find crates -name Cargo.toml | wc -l | tr -d ' ')"
python3 -c 'import sys; sys.path.insert(0, "scripts"); import cases; cases.equal("RUN-03", "clippy-clean", int(sys.argv[1]), 0, sys.argv[2] + " packages, " + sys.argv[1] + " warnings")' "$warnings" "$packages"
