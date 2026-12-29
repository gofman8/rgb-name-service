#!/usr/bin/env bash
# Runs one regtest scenario of crates/rgb-names-e2e on new services and removes them at the end.
# The second argument names the services as in scripts/stack.sh up.
set -euo pipefail
cd "$(dirname "$0")/.."
scenario="${1:?usage: scripts/e2e.sh <scenario> [dns|only-dns]}"
cargo build --locked -p rgb-names-cli --bin rgb-names
cargo build --locked -p rgb-names-registrar --bin rgb-names-registrar
cargo build --locked -p rgb-names-e2e --bin "$scenario"
trap 'scripts/stack.sh down' EXIT
scripts/stack.sh up ${2:+"$2"}
variables="$(scripts/stack.sh env)"
eval "$variables"
cargo run --locked -p rgb-names-e2e --bin "$scenario"
