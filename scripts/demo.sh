#!/usr/bin/env bash
# Shows the life of names on Bitcoin regtest: a root, a registration, a record, payments, a free name and a sale.
# usage: scripts/demo.sh [--keep]    --keep leaves the services running until Ctrl-C
# It needs Docker, Rust and Python 3.
set -euo pipefail
case "$*" in
  '') keep='' ;;
  --keep) keep=yes ;;
  *) echo "usage: scripts/demo.sh [--keep]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
top="$PWD" folder='' stack='' processes=''
# a signal can come while the output of a step goes to a file
exec 3>&1 4>&2

# Ends everything that this program started, also after an error or a signal.
finish() {
  local code=$? process
  trap - EXIT
  trap '' INT TERM HUP
  exec >&3 2>&4
  cd "$top"
  for process in $processes; do
    if kill "$process" 2>/dev/null; then wait "$process" 2>/dev/null || true; fi
  done
  if [ -n "$stack" ]; then
    printf '\nThe demo stops its services ...\n'
    if scripts/stack.sh down >"$folder/down.log" 2>&1; then
      echo 'The services have ended, and the folder of the demo is gone.'
    else
      cat "$folder/down.log" >&2
      code=1
    fi
  fi
  [ -z "$folder" ] || rm -rf "$folder"
  exit "$code"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  printf '\nThe demo stops: %s\n' "$1" >&2
  exit 1
}

# Runs a command of the preparation. Only an error shows its output, with a sentence that says what is wrong.
prepare() {
  local wrong="$1"
  shift
  "$@" >"$folder/prepare.log" 2>&1 || { tail -n 40 "$folder/prepare.log" >&2; fail "$wrong"; }
}

# Shows what the last command printed. A very long word, such as an invoice, is cut.
show() {
  awk '{ for (i = 1; i <= NF; i++) if (length($i) > 100) $i = substr($i, 1, 60) "...(" length($i) " characters)"
         print "  " $0 }
       END { if (!NR) print "  (it prints nothing)" }' result
}

title() { printf '\n\n== %s ==\n' "$1"; }

# True if the result holds the text. The text "nothing" stands for an empty result.
is_right() {
  if [ "$1" = nothing ]; then [ ! -s result ]; else grep -qF -- "$1" result; fi
}

# Shows a sentence and a command, runs the command in this shell and shows its result, which must hold the text.
step() {
  local name
  printf '\n%s\n$ %s\n' "$1" "$2"
  if ! eval "$2" >result 2>&1; then
    show
    fail 'this command has failed'
  fi
  case "$2" in
    [a-z]*=\$\(*) name="${2%%=*}"; printf '%s\n' "${!name}" >result ;;
  esac
  show
  is_right "$3" || fail "the expected result is: $3"
}

# The same for a result that needs the work of the publisher: the command runs again until the text is there.
later() {
  local end=$((SECONDS + 60))
  printf '\n%s\n$ %s\n' "$1" "$2"
  until eval "$2" >result 2>&1 || true; is_right "$3"; do
    [ "$SECONDS" -lt "$end" ] || { show; fail "after 60 seconds the expected result is still missing: $3"; }
    sleep 0.5
  done
  show
}

# Starts a program of the preparation in the background.
background() {
  "$@" &
  processes="$processes $!"
}

for program in cargo python3; do
  command -v "$program" >/dev/null || fail "it needs the program $program"
done
folder="$(mktemp -d "${TMPDIR:-/tmp}/rgb-names-demo.XXXXXX")"
folder="$(cd "$folder" && pwd -P)"
mkdir "$folder/bin"

echo 'This demo registers, publishes, pays and sells a name on a Bitcoin test chain of its own. No real money moves.'
echo "It works in the folder $folder"
printf '\nIt builds the program and starts the services in Docker. The first time this takes some minutes ...\n'
prepare 'Docker does not answer: install it or start it first' scripts/stack.sh check
cargo build --locked --message-format=json-render-diagnostics -p rgb-names-cli -p rgb-names-e2e \
  --bin rgb-names --bin regtest >"$folder/parts.json" 2>"$folder/prepare.log" ||
  { tail -n 40 "$folder/prepare.log" >&2; fail 'the build has failed'; }
# only these two programs of the target folder go into the PATH
python3 -I - "$folder" <<'P'
import json, os, sys
folder = sys.argv[1]
with open(folder + "/parts.json", encoding="utf-8") as parts:
    for file in filter(None, (json.loads(part).get("executable") for part in parts)):
        os.symlink(file, folder + "/bin/" + os.path.basename(file))
P
stack=yes
prepare 'the services do not start' scripts/stack.sh up dns
variables="$(scripts/stack.sh env)"
eval "$variables"
export PATH="$folder/bin:$PATH"

NODE="http://127.0.0.1:$RNS_BITCOIND_PORT" ELECTRUM="127.0.0.1:$RNS_ELECTRS_PORT"
RGB_PROXY="rpc://127.0.0.1:$RNS_PROXY_PORT/json-rpc" PUBLISHER="http://127.0.0.1:$((RNS_BITCOIND_PORT + 10))"
DNS="127.0.0.1:$((RNS_BITCOIND_PORT + 11))" DNS_ROOT="$RNS_DNS_ANCHOR"
ROOT_KEY=4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa
cd "$folder"
umask 077
background regtest dns "${DNS#*:}" "127.0.0.1:$RNS_KNOT_PORT"
echo user:default_password >node-login
awk '$3 == "names" { found = 1 } found && $1 == "secret:" { print "hmac-sha256:names:" $2; exit }' \
  "$top/tests/knot/test-keys.conf" >zone-key
sed 's/"startHeight": [0-9]*/"startHeight": 100/' "$top/spec/regtest.json" >numbers.json

about() { printf '  %-9s = %-35s %s\n' "$1" "${!1}" "$2"; }
printf '\nEverything is ready. The commands use these names:\n'
about NODE 'the Bitcoin node'
about ELECTRUM 'the Electrum server, which shows a wallet its coins'
about RGB_PROXY 'the RGB proxy, which passes transfers from wallet to wallet'
about PUBLISHER 'the publisher, which starts in part 1'
about DNS 'the DNS server that a payer asks'
echo "  DNS_ROOT  = $DNS_ROOT, the root key of this DNS"
echo "  ROOT_KEY  = $ROOT_KEY, the public key of the operator"
echo 'The program "regtest" exists only in this demo. It mines blocks and gives away test coins.'
echo 'A line with "$" is the exact command, and its result stands below it. Long values are cut and show their length.'

title '1. The rules and the publisher'
step 'An operator makes a root. This is a contract that fixes the prices, the terms and every other rule for good.' \
  'rgb-names root issue --parameters numbers.json --network regtest --root-key "$ROOT_KEY" --timestamp "$(date +%s)" --out root.rgb' \
  'contract ID: '
root_id="$(sed -n 's/^contract ID: //p' result)"
step 'Everybody can read the rules in its file. These lines matter for the name "alice", which has 5 letters.' \
  'rgb-names root show root.rgb | grep -E "length 5|^term unit|^minimum commit|^confirmation"' \
  'price of a term unit, length 5: 1000 sat'

cat >publisher.json <<J
{
  "network": "regtest",
  "domain": "names.example",
  "url": "$PUBLISHER",
  "listen": "${PUBLISHER#http://}",
  "database": "publisher.sqlite",
  "paidRoot": { "file": "root.rgb", "id": "$root_id" },
  "source": { "core": { "url": "$NODE", "loginFile": "node-login" } },
  "dns": { "server": "127.0.0.1:$RNS_KNOT_PORT", "keyFile": "zone-key" },
  "pollSeconds": 1
}
J
cat >domains.json <<J
{ "domains": { "names.example": { "paidRoot": { "id": "$root_id", "file": "root.rgb" }, "publisher": "$PUBLISHER" } } }
J
step 'The publisher checks names and puts their records into the DNS, here for the domain names.example. The demo has written its configuration.' \
  'rgb-names publisher check --config publisher.json' 'the configuration is good'
step 'The publisher starts and works in the background.' \
  'rgb-names publisher run --config publisher.json >publisher.log 2>&1 &' nothing
publisher=$!
processes="$processes $publisher"
later 'It writes what it does into this file.' 'cat publisher.log' 'listening on'

title '2. The wallets of Alice and Bob'
step 'Alice makes a wallet. It gets the root, the addresses of the servers and the publisher.' \
  'rgb-names wallet create --wallet alice-wallet --root root.rgb --electrum "$ELECTRUM" --core "$NODE" --core-login node-login \
    --rgb-proxy "$RGB_PROXY" --publisher "$PUBLISHER"' 'created the wallet in alice-wallet'
step 'She needs bitcoin for the price of the name and for fees.' \
  'regtest coins "$(rgb-names wallet address --wallet alice-wallet)" 100000' 'sent 100000 sat'
step 'Bob makes a wallet too. He will only pay, so his wallet needs no publisher.' \
  'rgb-names wallet create --wallet bob-wallet --root root.rgb --electrum "$ELECTRUM" --core "$NODE" --core-login node-login \
    --rgb-proxy "$RGB_PROXY"' 'created the wallet in bob-wallet'
step 'He needs bitcoin for fees.' \
  'regtest coins "$(rgb-names wallet address --wallet bob-wallet)" 100000' 'sent 100000 sat'
step 'A new block confirms both payments.' 'regtest mine 1' 'the chain has the height'
step 'Somebody issues an RGB asset for tests and sends 1000 units of it to Bob. This is the ID of the asset.' \
  'asset=$(regtest asset bob-wallet 1000)' 'rgb:'
step 'Now Bob has something to pay with.' 'rgb-names wallet assets --wallet bob-wallet' 'settled 1000, '

title '3. Alice registers the name "alice"'
step 'First her wallet sends a commit. It hides the name, so that nobody who watches the chain can take it before her.' \
  'rgb-names wallet register --wallet alice-wallet alice --fee-rate 2' 'alice: sent the commit'
step 'The rules ask for a commit that is 3 blocks old.' 'regtest mine 3' 'the chain has the height'
step 'Now the wallet sends the claim. This payment to the operator buys the name for one term.' \
  'rgb-names wallet advance --wallet alice-wallet' 'which pays 1000 sat'
step 'The claim counts when it has 2 confirmations.' 'regtest mine 2' 'the chain has the height'
step 'The wallet now holds the token of the name. This is an RGB asset that exists once, and who has it holds the name. The guide says when to make a backup file.' \
  'rgb-names wallet advance --wallet alice-wallet' 'alice: the name is registered until height'
step 'These are the names of Alice.' 'rgb-names wallet names --wallet alice-wallet' 'alice: until height'

title '4. Alice publishes how to pay her'
step 'The wallet makes an invoice, signs a record with it and sends the record to the publisher.' \
  'rgb-names wallet record publish --wallet alice-wallet alice' 'alice: published the record 1'
later 'Everybody finds the invoice in the DNS now. This is the light mode: it checks the signatures of the DNS and trusts the publisher.' \
  'rgb-names resolve alice@names.example --server "$DNS" --anchor "$DNS_ROOT" --network regtest' \
  'checked: only the DNS, not the root and the holder of the name'
invoice_of_alice="$(grep '^invoice: ' result)"
step 'The full mode does not trust the publisher. It also checks with a Bitcoin node that Alice has paid for the name, holds its token and has signed this record.' \
  'rgb-names resolve alice@names.example --server "$DNS" --anchor "$DNS_ROOT" --network regtest \
    --full domains.json --core "$NODE" --core-login node-login' \
  'checked: the DNS, and the proof of the name against the local root file'

title '5. Bob pays the name'
step 'Before the payment Alice has no asset.' 'rgb-names wallet assets --wallet alice-wallet' nothing
step 'Bob pays 25 units to the name. The program first checks the name in the full mode.' \
  'rgb-names pay alice@names.example --wallet bob-wallet --asset "$asset" --amount 25 --fee-rate 2 \
    --server "$DNS" --anchor "$DNS_ROOT" --full domains.json --core "$NODE" --core-login node-login' \
  'the payment is on its way'
step 'The wallet of Alice accepts the transfer.' 'rgb-names wallet advance --wallet alice-wallet' \
  'alice: the incoming transfer'
step 'Then the wallet of Bob sends the Bitcoin transaction.' 'rgb-names wallet advance --wallet bob-wallet' \
  'has no confirmation yet'
step 'A new block confirms it.' 'regtest mine 1' 'the chain has the height'
step 'The wallet of Bob sees the block.' 'rgb-names wallet advance --wallet bob-wallet' 'is complete'
step 'The wallet of Alice sees it too.' 'rgb-names wallet advance --wallet alice-wallet' 'is complete'
step 'The payment has arrived: Alice has 25 units.' 'rgb-names wallet assets --wallet alice-wallet' 'settled 25, '

title '6. A free name'
step 'Alice also has a free name. It is a public key, written in letters and digits. It costs nothing and never ends.' \
  'free_name=$(rgb-names wallet alias --wallet alice-wallet)' 'k1'
step 'She publishes a record for it in the same way.' \
  'rgb-names wallet record publish --wallet alice-wallet "$free_name"' "$free_name: published the record 1"
later 'The full mode checks it without a Bitcoin node, because the name itself is the key that signs.' \
  'rgb-names resolve "$free_name@names.example" --server "$DNS" --anchor "$DNS_ROOT" --network regtest --full domains.json' \
  'checked: the DNS, and the record against the key in the alias'
step 'Bob pays 7 units to the free name.' \
  'rgb-names pay "$free_name@names.example" --wallet bob-wallet --asset "$asset" --amount 7 --fee-rate 2 \
    --server "$DNS" --anchor "$DNS_ROOT" --full domains.json' 'the payment is on its way'
step 'The wallet of Alice accepts the transfer.' 'rgb-names wallet advance --wallet alice-wallet' \
  "$free_name: the incoming transfer"
step 'The wallet of Bob sends the Bitcoin transaction.' 'rgb-names wallet advance --wallet bob-wallet' \
  'has no confirmation yet'
step 'A new block confirms it.' 'regtest mine 1' 'the chain has the height'
step 'The wallet of Bob sees the block.' 'rgb-names wallet advance --wallet bob-wallet' 'is complete'
step 'The wallet of Alice sees it too.' 'rgb-names wallet advance --wallet alice-wallet' 'is complete'
step 'Alice has 32 units now: 25 from the first payment and 7 from this one.' \
  'rgb-names wallet assets --wallet alice-wallet' 'settled 32, '
step 'Bob has the rest, 968 units.' 'rgb-names wallet assets --wallet bob-wallet' 'settled 968, '

title '7. Alice sells the name to Carol'
step 'Carol makes a wallet.' \
  'rgb-names wallet create --wallet carol-wallet --root root.rgb --electrum "$ELECTRUM" --core "$NODE" --core-login node-login \
    --rgb-proxy "$RGB_PROXY" --publisher "$PUBLISHER"' 'created the wallet in carol-wallet'
step 'She makes an invoice that takes only the token of this name.' \
  'invoice=$(rgb-names wallet name invoice --wallet carol-wallet alice)' 'rgb:'
step 'Alice sends the token to this invoice. How Carol pays her is a matter between the two, and no part of the program.' \
  'rgb-names wallet name sell --wallet alice-wallet alice "$invoice" --fee-rate 2' 'an asset moved'
step 'The wallet of Carol accepts the transfer.' 'rgb-names wallet advance --wallet carol-wallet' \
  'alice: the incoming transfer'
step 'The wallet of Alice sends the Bitcoin transaction.' 'rgb-names wallet advance --wallet alice-wallet' \
  'alice: the outgoing transfer'
step 'Two new blocks confirm it.' 'regtest mine 2' 'the chain has the height'
step 'The wallet of Carol checks the name once more and takes it.' \
  'rgb-names wallet name accept --wallet carol-wallet alice' 'alice: this wallet holds the name'
step 'The wallet of Alice sees that the name is gone.' 'rgb-names wallet advance --wallet alice-wallet' \
  'alice: the name is sold'
later 'The record of Alice does not count any more, so the publisher has taken it out of the DNS.' \
  'rgb-names resolve alice@names.example --server "$DNS" --anchor "$DNS_ROOT" --network regtest' \
  'error: the DNS server says that the name has no record'
step 'Carol publishes a record of her own.' 'rgb-names wallet record publish --wallet carol-wallet alice' \
  'alice: published the record'
later 'From now on who pays the name pays Carol: the invoice is another one.' \
  'rgb-names resolve alice@names.example --server "$DNS" --anchor "$DNS_ROOT" --network regtest' \
  'checked: only the DNS'
[ "$(grep '^invoice: ' result)" != "$invoice_of_alice" ] || fail 'the DNS still has the invoice of Alice'

printf '\n\nThe demo is complete, and every step gave the expected result. docs/GUIDE.md explains the steps.\n'
if [ -n "$keep" ]; then
  export NODE ELECTRUM RGB_PROXY PUBLISHER DNS DNS_ROOT ROOT_KEY asset free_name
  { printf 'cd %q\n' "$folder"
    for name in PATH RNS_BITCOIND_PORT RNS_ELECTRS_PORT RNS_PROXY_PORT NODE ELECTRUM RGB_PROXY PUBLISHER DNS DNS_ROOT ROOT_KEY \
      asset free_name; do printf 'export %s=%q\n' "$name" "${!name}"; done; } >play
  cat <<T

The services still run. To play on, open another terminal and type:
  . $folder/play
Then every command of this demo works there. For example, look at the wallet of Carol, or mine a block:
  rgb-names wallet status --wallet carol-wallet
  regtest mine 1
To stop the services and delete the wallets, press Ctrl-C here.
T
  trap 'exit 0' INT TERM
  while kill -0 "$publisher" 2>/dev/null; do sleep 1; done
  fail 'the publisher has ended'
fi
