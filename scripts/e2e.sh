#!/usr/bin/env bash
# Runs one regtest scenario of crates/rgb-names-e2e on new services and removes them at the end.
set -euo pipefail
cd "$(dirname "$0")/.."
scenario="${1:?usage: scripts/e2e.sh <scenario>}"
cargo build --locked -p rgb-names-e2e --bin "$scenario"
trap 'scripts/stack.sh down' EXIT
scripts/stack.sh up
variables="$(scripts/stack.sh env)"
eval "$variables"
cargo run --locked -p rgb-names-e2e --bin "$scenario"
