#!/usr/bin/env bash
# Regtest services of the scenarios. up: start fresh, down: remove, env: print the variables, check: is Docker there.
# up starts the Bitcoin services, up dns also Knot DNS with the signed zones of tests/knot, up only-dns Knot DNS alone.
# The second node follows the first one. second prune: start it again as a pruned node without an index,
# second leave: cut it off, second join: connect it again. cli: bitcoin-cli of the first node with these arguments.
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
export RNS_KNOT_PORT="$((base + 3))" RNS_SECOND_PORT="$((base + 4))"
command -v docker >/dev/null || export PATH="$HOME/bin:$HOME/.local/bin:$PATH"
if [ -z "${DOCKER_HOST:-}" ] && [ -S "$HOME/.colima/default/docker.sock" ]; then
  export DOCKER_HOST="unix://$HOME/.colima/default/docker.sock"
fi
dc() { docker compose -p "$RNS_PROJECT" -f tests/compose.yaml "$@"; }
remove() { dc --profile dns down -v --remove-orphans; }
check() { docker version --format 'docker {{.Server.Version}}'; }
# A second live process with the same RNS_RUN and RNS_SLOT is refused: "up" and "down" would remove the stack of the first one.
owner="${TMPDIR:-/tmp}/$RNS_PROJECT.owner"
claim() {
  local pid; pid="$(cat "$owner" 2>/dev/null || true)"
  if [ -n "$pid" ] && [ "$pid" != "$PPID" ] && kill -0 "$pid" 2>/dev/null; then
    echo "$RNS_PROJECT belongs to the running process $pid: take another RNS_SLOT" >&2; exit 1
  fi
}
cli_of() { dc exec -T -u blits "$1" bitcoin-cli -regtest "${@:2}"; }
cli() { cli_of bitcoind "$@"; }
retry() { for _ in $(seq 60); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; echo "timeout: $*" >&2; dc --profile dns logs --tail 40 >&2; return 1; }
electrs_ready() { python3 - "$RNS_ELECTRS_PORT" <<'P'
import json, socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3); s.settimeout(3)
s.sendall(b'{"id":0,"method":"blockchain.headers.subscribe","params":[]}\n')
sys.exit(0 if json.loads(s.makefile().readline())["result"]["height"] >= 111 else 1)
P
}
proxy_ready() { curl -fsS -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"server.info"}' "http://127.0.0.1:$RNS_PROXY_PORT/json-rpc" | grep -q '"version":"0.4.0"'; }
second_follows() { [ "$(cli_of second getbestblockhash)" = "$(cli getbestblockhash)" ]; }
second_alone() { [ "$(cli_of second getconnectioncount)" = 0 ]; }
# The start script of the image sets the index and keeps every block. fastprune makes block files that are soon full.
second_prune() {
  local script=/usr/local/bin/start-bitcoind.sh
  dc exec -T -u root second sed -i 's/ -txindex / /; s/ -prune=0/ -prune=1 -fastprune/' "$script"
  dc exec -T -u root second grep -q -e ' -prune=1 -fastprune' "$script"
  dc restart second
  retry second_pruned && retry second_follows
}
second_pruned() {
  local info; info="$(cli_of second getblockchaininfo)" && grep -q '"pruned": true' <<<"$info" &&
    info="$(cli_of second getindexinfo)" && [ "$(tr -d '[:space:]' <<<"$info")" = '{}' ]
}
start_bitcoin() {
  dc up -d --quiet-pull --wait bitcoind &&
    cli createwallet miner >/dev/null &&
    cli -rpcwallet=miner -generate 111 >/dev/null &&
    dc up -d --quiet-pull && retry electrs_ready && retry proxy_ready && retry second_follows &&
    echo "height $(cli getblockcount)"
}
# A failed start is repeated with new containers.
bitcoin_up() {
  local attempt
  for attempt in 1 2 3; do
    start_bitcoin && return 0
    echo "start $attempt of 3 failed" >&2
    dc ps -a --format '{{.Service}} {{.Status}}' >&2
    remove >/dev/null 2>&1
  done
  return 1
}
knot() { dc exec -T knot "$1" -c /config/knot.conf "${@:2}"; }
# The DS record of a signed zone: key tag, algorithm, type and digest. Type 2 is SHA-256.
ds() { knot keymgr "$1" ds | awk '$(NF-1) == 2 {print $(NF-3), $(NF-2), $(NF-1), $NF}'; }
has_ds() { [ -n "$(ds "$1")" ]; }
knot_up() {
  local mac=() id child parent
  # the archive of macOS otherwise holds attributes that the container refuses
  if tar --version | grep bsdtar >/dev/null; then mac=(--no-xattrs --no-mac-metadata); fi
  dc --profile dns up --no-start --quiet-pull knot
  id="$(dc --profile dns ps -aq knot)"
  COPYFILE_DISABLE=1 tar ${mac[@]+"${mac[@]}"} -C tests/knot -cf - knot.conf test-keys.conf | docker cp -q - "$id:/config"
  (cd tests/knot && COPYFILE_DISABLE=1 tar ${mac[@]+"${mac[@]}"} -cf - ./*.zone) | docker cp -q - "$id:/storage"
  dc --profile dns start knot
  retry has_ds .
  # the parent signs the key of each child
  for child in names.example. other.example. cases.example. example.; do
    retry has_ds "$child"
    parent="${child#*.}"; parent="${parent:-.}"
    knot knotc zone-begin "$parent"
    knot knotc zone-set "$parent" "$child" 60 DS "$(ds "$child")"
    knot knotc zone-commit "$parent"
  done >/dev/null
}
case "${1:-} ${2:-}" in
  'up ' | 'up dns' | 'up only-dns')
    check; claim; echo "$PPID" >"$owner"
    remove >/dev/null 2>&1
    [ "${2:-}" = only-dns ] || bitcoin_up
    [ -z "${2:-}" ] || knot_up
    echo "stack ready: $RNS_PROJECT, ports from $base${2:+, $2}" ;;
  'second prune') second_prune ;;
  'second leave') cli_of second setnetworkactive false >/dev/null; retry second_alone ;;
  'second join')
    cli_of second setnetworkactive true >/dev/null
    cli_of second addnode bitcoind onetry
    retry second_follows ;;
  'down ') claim; remove; rm -f "$owner" ;;
  'env ')
    # the root key of the test zones, if Knot runs
    RNS_DNS_ANCHOR="$(ds . 2>/dev/null || true)"
    for v in RNS_PROJECT RNS_BITCOIND_PORT RNS_ELECTRS_PORT RNS_PROXY_PORT RNS_KNOT_PORT RNS_SECOND_PORT \
      RNS_DNS_ANCHOR DOCKER_HOST PATH; do
      [ -z "${!v:-}" ] || printf 'export %s=%q\n' "$v" "${!v}"
    done ;;
  'check ') check ;;
  'cli '*) cli "${@:2}" ;;
  *) echo "usage: $0 up [dns|only-dns] | second prune|leave|join | down | env | check | cli ARGUMENT ..." >&2; exit 2 ;;
esac
