#!/usr/bin/env bash
# Regtest services of the scenarios. up: start fresh, down: remove, env: print the variables, check: is Docker there.
# RNS_RUN (accept, here, faults) and RNS_SLOT (0 to 9) choose the project name and the ports.
set -euo pipefail
cd "$(dirname "$0")/.."
run="${RNS_RUN:-here}" slot="${RNS_SLOT:-0}"
case "$run" in
  accept) base=21000 ;;
  here) base=22000 ;;
  faults) base=23000 ;;
  *) echo "RNS_RUN must be accept, here or faults" >&2; exit 2 ;;
esac
case "$slot" in [0-9]) ;; *) echo "RNS_SLOT must be 0 to 9" >&2; exit 2 ;; esac
base=$((base + 100 * slot))
export RNS_PROJECT="rns-$run-$slot"
export RNS_BITCOIND_PORT="$base" RNS_ELECTRS_PORT="$((base + 1))" RNS_PROXY_PORT="$((base + 2))"
command -v docker >/dev/null || export PATH="$HOME/bin:$HOME/.local/bin:$PATH"
if [ -z "${DOCKER_HOST:-}" ] && [ -S "$HOME/.colima/default/docker.sock" ]; then
  export DOCKER_HOST="unix://$HOME/.colima/default/docker.sock"
fi
dc() { docker compose -p "$RNS_PROJECT" -f tests/compose.yaml "$@"; }
check() { docker version --format 'docker {{.Server.Version}}'; }
# A second live process with the same RNS_RUN and RNS_SLOT is refused: "up" and "down" would remove the stack of the first one.
owner="${TMPDIR:-/tmp}/$RNS_PROJECT.owner"
claim() {
  local pid; pid="$(cat "$owner" 2>/dev/null || true)"
  if [ -n "$pid" ] && [ "$pid" != "$PPID" ] && kill -0 "$pid" 2>/dev/null; then
    echo "$RNS_PROJECT belongs to the running process $pid: take another RNS_SLOT" >&2; exit 1
  fi
}
cli() { dc exec -T -u blits bitcoind bitcoin-cli -regtest "$@"; }
retry() { for _ in $(seq 60); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; echo "timeout: $*" >&2; dc logs --tail 40 >&2; return 1; }
electrs_ready() { python3 - "$RNS_ELECTRS_PORT" <<'P'
import json, socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3); s.settimeout(3)
s.sendall(b'{"id":0,"method":"blockchain.headers.subscribe","params":[]}\n')
sys.exit(0 if json.loads(s.makefile().readline())["result"]["height"] >= 111 else 1)
P
}
proxy_ready() { curl -fsS -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"server.info"}' "http://127.0.0.1:$RNS_PROXY_PORT/json-rpc" | grep -q '"version":"0.4.0"'; }
case "${1:-}" in
  up)
    check; claim; echo "$PPID" >"$owner"
    dc down -v --remove-orphans >/dev/null 2>&1
    dc up -d --quiet-pull --wait bitcoind
    cli createwallet miner >/dev/null
    cli -rpcwallet=miner -generate 111 >/dev/null
    dc up -d --quiet-pull
    retry electrs_ready; retry proxy_ready
    echo "stack ready: $RNS_PROJECT, ports from $base, height $(cli getblockcount)" ;;
  down) claim; dc down -v --remove-orphans; rm -f "$owner" ;;
  env)
    for v in RNS_PROJECT RNS_BITCOIND_PORT RNS_ELECTRS_PORT RNS_PROXY_PORT DOCKER_HOST PATH; do
      [ -z "${!v:-}" ] || printf 'export %s=%q\n' "$v" "${!v}"
    done ;;
  check) check ;;
  *) echo "usage: $0 up|down|env|check" >&2; exit 2 ;;
esac
