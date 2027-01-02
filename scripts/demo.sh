#!/usr/bin/env bash
# RUN-12: shows on Bitcoin regtest how a registrar sells names, and how people pay a name while the registrar is away.
# usage: scripts/demo.sh [--by-hand | --keep]
#   --by-hand  starts only the servers for the commands of docs/GUIDE.md, until Ctrl-C
#   --keep     shows everything and leaves the programs running until Ctrl-C
# It needs Docker, Rust, Python 3 and openssl.
set -euo pipefail
case "$*" in
  '' | --by-hand | --keep) mode="$*" ;;
  *) echo "usage: scripts/demo.sh [--by-hand | --keep]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
top="$PWD" folder='' stack='' fact='' reason='the demo was stopped' steps=0
# a signal can come while the output of a step goes to a file
exec 3>&1 4>&2

# Ends everything that this script started, also after an error or a signal.
finish() {
  local code=$? process
  trap - EXIT
  trap '' INT TERM HUP
  exec >&3 2>&4
  cd "$top"
  # the jobs of this shell are the programs that it started
  for process in $(jobs -rp); do
    if kill "$process" 2>/dev/null; then wait "$process" 2>/dev/null || true; fi
  done
  if [ -n "$stack" ]; then
    printf '\nThe demo stops its services ...\n'
    if scripts/stack.sh down >"$folder/down.log" 2>&1; then
      echo 'The services have ended, and the folder of the demo is gone.'
    else
      cat "$folder/down.log" >&2
      code=1 reason='the services do not end'
    fi
  fi
  [ -z "$folder" ] || rm -rf "$folder"
  if [ "$code" != 0 ]; then
    printf '\nCASE RUN-12 demo-runs FAIL %s\n' "$reason"
  elif [ -n "$fact" ]; then
    printf '\nCASE RUN-12 demo-runs ok %s, in %s seconds\n' "$fact" "$SECONDS"
  fi
  exit "$code"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  reason="$1"
  printf '\nThe demo stops: %s\n' "$1" >&2
  exit 1
}

# Runs a command of the preparation. Only an error shows its output, with a sentence that says what is wrong.
prepare() {
  local wrong="$1"
  shift
  "$@" >"$folder/prepare.log" 2>&1 || { tail -n 40 "$folder/prepare.log" >&2; fail "$wrong"; }
}

title() { printf '\n\n== %s ==\n' "$1"; }

# Prints a sentence and the command below it, as a terminal shows it.
say() {
  steps=$((steps + 1))
  printf '\n%s\n' "$1"
  printf '%s\n' "$2" | sed '1s/^/$ /; 2,$s/^/> /'
}

# Shows the result. A very long word, such as an invoice, is cut.
show() {
  awk '{ for (i = 1; i <= NF; i++) if (length($i) > 100) $i = substr($i, 1, 60) "...(" length($i) " characters)"
         print "  " $0 }
       END { if (!NR) print "  (it prints nothing)" }' "$folder/result"
}

# True if the result holds the text.
has() { grep -qF -- "$1" "$folder/result"; }

# Runs commands in this shell. Each of them has to work, and the result must hold the text.
step() {
  local is_wrong=
  say "$1" "$2"
  set +e
  trap 'is_wrong=1' ERR
  eval "$2" >"$folder/result" 2>&1
  trap - ERR
  set -e
  show
  [ -z "$is_wrong" ] || fail 'this command has failed'
  [ -z "${3:-}" ] || has "$3" || fail "the expected result is: $3"
}

# The same for a result that needs the work of another program: the command runs again until the text is there.
later() {
  local end=$((SECONDS + 60))
  say "$1" "$2"
  until eval "$2" >"$folder/result" 2>&1; has "$3"; do
    [ "$SECONDS" -lt "$end" ] || { show; fail "after 60 seconds the expected result is still missing: $3"; }
    sleep 0.5
  done
  show
}

# Runs a command that the program must refuse with this text.
refused() {
  say "$1" "$2"
  if eval "$2" >"$folder/result" 2>&1; then
    show
    fail 'this command had to be refused'
  fi
  show
  has "$3" || fail "the expected refusal is: $3"
}

# Starts a program in the background and waits until its file holds the text.
start() {
  local end=$((SECONDS + 60)) process
  say "$1" "$2"
  eval "$2"
  process=$!
  until cat "$3" >"$folder/result" 2>/dev/null; has "$4"; do
    { [ "$SECONDS" -lt "$end" ] && kill -0 "$process" 2>/dev/null; } || { show; fail "the program does not start"; }
    sleep 0.2
  done
  show
}

# Leaves everything running until Ctrl-C. The file "play" gives another terminal the names of the commands.
stay() {
  local name count
  fact=''
  { printf 'cd %q\numask 077\n' "$folder"
    declare -f mine || true
    for name in PATH RNS_RUN RNS_SLOT RNS_BITCOIND_PORT RNS_ELECTRS_PORT RNS_PROXY_PORT RNS_SECOND_PORT NODE NODE_2 \
      ELECTRUM RGB_PROXY REGISTRAR SIGNER_1 SIGNER_2 COPY DNS DNS_ZONE DNS_ROOT ASSET ASSET_HEX \
      ROOT_ID RULES DAILY_1 DAILY_2 DAILY_3 OFFLINE_1 OFFLINE_2 OFFLINE_3 OFFER_KEY; do
      [ -z "${!name:-}" ] || printf 'export %s=%q\n' "$name" "${!name}"
    done; } >play
  printf '\nTo type commands of docs/GUIDE.md yourself, open another terminal and begin with this line:\n  . %s\n' "$folder/play"
  echo 'To stop everything and to delete the folder, press Ctrl-C here.'
  trap 'exit 0' INT TERM
  count="$(jobs -rp | wc -l)"
  while [ "$(jobs -rp | wc -l)" = "$count" ]; do sleep 1; done
  fail 'a program has ended'
}

for program in cargo python3 openssl; do
  command -v "$program" >/dev/null || fail "it needs the program $program"
done
folder="$(mktemp -d "${TMPDIR:-/tmp}/rgb-names-demo.XXXXXX")"
folder="$(cd "$folder" && pwd -P)"
mkdir "$folder/bin" "$folder/issuer"

echo 'This demo sells names on a Bitcoin test chain of its own, and pays a name. No real money moves.'
echo "It works in the folder $folder"
printf '\nIt builds the programs and starts the services in Docker. The first time this takes some minutes ...\n'
prepare 'Docker does not answer: install it or start it first' scripts/stack.sh check
cargo build --locked --message-format=json-render-diagnostics -p rgb-names-cli -p rgb-names-registrar -p rgb-names-e2e \
  --bin rgb-names --bin rgb-names-registrar --bin regtest >"$folder/parts.json" 2>"$folder/prepare.log" ||
  { tail -n 40 "$folder/prepare.log" >&2; fail 'the build has failed'; }
# only these programs of the target folder go into the PATH
python3 -I - "$folder" <<'P'
import json, os, sys
folder = sys.argv[1]
with open(folder + "/parts.json", encoding="utf-8") as parts:
    for file in filter(None, (json.loads(part).get("executable") for part in parts)):
        os.symlink(file, folder + "/bin/" + os.path.basename(file))
P
printf '#!/bin/sh\nexec "%s/scripts/stack.sh" cli "$@"\n' "$top" >"$folder/bin/bitcoin-cli"
chmod +x "$folder/bin/bitcoin-cli"
stack=yes
prepare 'the services do not start' scripts/stack.sh up dns
variables="$(scripts/stack.sh env)"
eval "$variables"
export PATH="$folder/bin:$PATH"

port() { echo "127.0.0.1:$((RNS_BITCOIND_PORT + $1))"; }
NODE="http://$(port 0)" NODE_2="http://127.0.0.1:$RNS_SECOND_PORT" ELECTRUM="127.0.0.1:$RNS_ELECTRS_PORT"
RGB_PROXY="rpc://127.0.0.1:$RNS_PROXY_PORT/json-rpc"
SIGNER_1="$(port 11)" SIGNER_2="$(port 12)" COPY="$(port 13)" REGISTRAR="$(port 15)"
DNS="$(port 16)" DNS_ROOT="$RNS_DNS_ANCHOR" DNS_ZONE="127.0.0.1:$RNS_KNOT_PORT"
cd "$folder"
umask 077
ln -s "$top/spec" spec
echo user:default_password >login
awk '$3 == "names" { found = 1 } found && $1 == "secret:" { print "hmac-sha256:names:" $2; exit }' \
  "$top/tests/knot/test-keys.conf" >zone.key
regtest dns "${DNS#*:}" "$DNS_ZONE" &
prepare 'the test money is not there' regtest issue issuer 1000
ASSET="$(awk '/^asset: / { print $2 }' prepare.log)" ASSET_HEX="$(awk '/^hex: / { print $2 }' prepare.log)"
cp "$(sed -n 's/^contract file: //p' prepare.log)" test-dollar.rgb

about() { printf '  %-11s = %-36s %s\n' "$1" "${!1}" "$2"; }
printf '\nEverything is ready. The commands use these names:\n'
about NODE 'a Bitcoin node'
about NODE_2 'a second Bitcoin node'
about ELECTRUM 'the server that shows a wallet its coins'
about RGB_PROXY 'the mailbox between two wallets'
about REGISTRAR 'here the registrar will sell names and show the log'
about SIGNER_1 'here the first signer will answer'
about SIGNER_2 'here the second signer will answer'
about COPY 'here Dana will show the log after the registrar'
about DNS 'the DNS server that a payer asks'
about DNS_ZONE 'the DNS server of the domain names.example'
echo "  DNS_ROOT    = $DNS_ROOT, the root key of this DNS"
echo "  ASSET       = $ASSET, the test dollar"
echo "  ASSET_HEX   = $ASSET_HEX, the same ID in other digits"
echo 'The program "regtest" exists only in this demo. It gives away test dollars.'
echo 'The bitcoin comes from "miner", a wallet of the first Bitcoin node.'
if [ "$mode" = --by-hand ]; then stay; fi

title '1. A registrar opens a shop for names'
step 'The registrar makes seven secret keys. Each folder stands for another computer, so that a thief never finds two.' \
  'for place in signer-1 signer-2 spare offline-1 offline-2 offline-3 registrar; do
  mkdir "$place" && rgb-names-registrar key --new "$place/key"
done'
step 'Each secret key has a public key, which everybody may know.' \
  'DAILY_1="$(rgb-names-registrar key signer-1/key)"
DAILY_2="$(rgb-names-registrar key signer-2/key)"
DAILY_3="$(rgb-names-registrar key spare/key)"
OFFLINE_1="$(rgb-names-registrar key offline-1/key)"
OFFLINE_2="$(rgb-names-registrar key offline-2/key)"
OFFLINE_3="$(rgb-names-registrar key offline-3/key)"
OFFER_KEY="$(rgb-names-registrar key registrar/key)"
printf "%s\n" "$DAILY_1" "$DAILY_2" "$DAILY_3" "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" "$OFFER_KEY"'
step 'The rules say how long a name can last. They never change.' \
  'cat spec/regtest.json
RULES="$(rgb-names-registrar rules --numbers spec/regtest.json --offer-key "$OFFER_KEY")"' 'maximumTerm'
step 'Six keys make two bitcoin addresses. Money on them moves only if two keys of three sign.' \
  'rgb-names-registrar addresses --network regtest --daily "$DAILY_1" "$DAILY_2" "$DAILY_3" \
  --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" | tee addresses' 'link address: '
step 'The registrar pays both addresses with one payment.' \
  'LOG_ADDRESS="$(sed -n "s/^log address: //p" addresses)" LINK_ADDRESS="$(sed -n "s/^link address: //p" addresses)"
PAYMENT="$(bitcoin-cli -rpcwallet=miner sendmany "" "{\"$LOG_ADDRESS\": 0.01, \"$LINK_ADDRESS\": 0.02}")"
echo "$PAYMENT"'
step 'Blocks confirm a payment. Everybody can make blocks on a test chain, so the demo makes two and prints their number.' \
  'mine() { bitcoin-cli -rpcwallet=miner -generate "$1" >/dev/null && bitcoin-cli getblockcount; }
mine 2'
step 'This payment starts the public log. That is the list of all sold names, and everybody can check it.' \
  'rgb-names-registrar new-log --network regtest --rules "$RULES" --payment "$PAYMENT" --node "$NODE" \
  --node-login login --daily "$DAILY_1" "$DAILY_2" "$DAILY_3" --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" \
  --folder registrar --out log.rgb | tee new-log' 'contract ID: '
step 'The ID of this log is the root. Who knows the root can check every name of this registrar.' \
  'ROOT_ID="$(sed -n "s/^contract ID: //p" new-log)"
rgb-names root show log.rgb' 'names of a registrar'

step 'Now the settings of the first signer. A signer has one daily key, and signs a line of the log only if it is right.' \
  'cp login signer-1
cat >signer-1/settings.json <<END
{
  "network": "regtest",
  "root": "$ROOT_ID",
  "node": { "url": "$NODE", "loginFile": "login" },
  "keys": {
    "daily": ["$DAILY_1", "$DAILY_2", "$DAILY_3"],
    "offline": ["$OFFLINE_1", "$OFFLINE_2", "$OFFLINE_3"]
  },
  "keyFile": "key",
  "highestFeeRate": 100,
  "listen": "$SIGNER_1"
}
END'
step 'The second signer has the same settings, but its own key, its own Bitcoin node and its own address.' \
  'cp login signer-2
sed "s|$NODE|$NODE_2|; s|$SIGNER_1|$SIGNER_2|" signer-1/settings.json >signer-2/settings.json
grep -e url -e listen signer-2/settings.json' "$SIGNER_2"
start 'The first signer starts.' \
  'rgb-names-registrar signer --folder signer-1 >signer-1/output 2>&1 & SIGNER_1_PROCESS=$!' \
  signer-1/output 'listens on'
start 'The second signer starts.' \
  'rgb-names-registrar signer --folder signer-2 >signer-2/output 2>&1 & SIGNER_2_PROCESS=$!' \
  signer-2/output 'listens on'

step 'The registrar needs 12 secret words for the wallet of the shop. A new wallet makes them, and its folder can go.' \
  'rgb-names wallet create --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" --wallet words
mv words/seed registrar/seed
rm -r words' 'created the wallet'
step 'The registrar writes down the terms and the prices: 11 blocks cost 20 test dollars or 10000 satoshis.' \
  'cp login zone.key test-dollar.rgb registrar
mkdir registrar/wallet copy
openssl rand -hex 16 >registrar/password
echo "We sell a name to the first one who orders it. A wrong payment goes back." >registrar/terms.txt
cat >registrar/settings.json <<END
{
  "log": {
    "network": "regtest",
    "root": "$ROOT_ID",
    "node": { "url": "$NODE", "loginFile": "login" },
    "signers": ["http://$SIGNER_1", "http://$SIGNER_2"],
    "feeRate": 2,
    "copy": "../copy"
  },
  "sales": {
    "listen": "$REGISTRAR",
    "questionsPerMinute": 600,
    "offerKeyFile": "key",
    "termsFile": "terms.txt",
    "refusedNames": ["admin"],
    "termUnit": 11,
    "bitcoin": 10000,
    "assets": [{ "id": "$ASSET_HEX", "units": 20, "contractFile": "test-dollar.rgb" }],
    "confirmations": 3,
    "payBlocks": 6,
    "appendBlocks": 12,
    "lowestFeeRate": 1,
    "exchange": { "openOrders": 10, "openOrdersPerClient": 3, "payBlocks": 12, "largestTerm": 55 },
    "promiseRenewals": true,
    "wallet": { "folder": "wallet", "seedFile": "seed", "electrum": "$ELECTRUM" },
    "copyPasswordFile": "password"
  },
  "names": {
    "url": "http://$REGISTRAR",
    "domain": "names.example",
    "dns": { "server": "$DNS_ZONE", "keyFile": "zone.key" },
    "lists": true,
    "pollSeconds": 1
  }
}
END'
step 'The wallet of the registrar gets some bitcoin. It pays the fees when money goes back to a buyer.' \
  'rgb-names-registrar wallet --folder registrar | tee wallet-address
bitcoin-cli -rpcwallet=miner sendtoaddress "$(sed -n "s/^address: //p" wallet-address)" 0.01
mine 1' 'address: '
start 'The registrar opens the shop. The same program shows the log to everybody, and writes into the DNS.' \
  'rgb-names-registrar serve --folder registrar >registrar/output 2>&1 & REGISTRAR_PROCESS=$!' \
  registrar/output 'the service listens on'
step 'The terms have to stand in the log. A person allows this at each signer, and then orders it at the registrar.' \
  'rgb-names-registrar allow --folder signer-1 settings --term 55 --grace 8 --terms registrar/terms.txt
rgb-names-registrar allow --folder signer-2 settings --term 55 --grace 8 --terms registrar/terms.txt
rgb-names-registrar line --folder registrar settings --term 55 --grace 8 --terms registrar/terms.txt' \
  'the next free step writes this line'

step 'The registrar works after each new block.' 'mine 1'
later 'The terms are on their way into the log. Both signers have signed them, and everybody can read them.' \
  'cat registrar/output' 'is in the network'

title '2. Anna and Ben buy names'
step 'Anna, Ben and Carla each make a wallet. It knows the root and the registrar, and can check a name itself.' \
  'for person in anna ben carla; do
  rgb-names wallet create --wallet "$person" --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" \
    --core "$NODE" --core-login login --registrar "http://$REGISTRAR" --domain names.example \
    --rgb-proxy "$RGB_PROXY"
done' 'created the wallet in carla'
step 'Each wallet gets five coins of 60000 satoshis.' \
  'for person in anna ben carla; do
  for coin in 1 2 3 4 5; do
    bitcoin-cli -rpcwallet=miner sendtoaddress "$(rgb-names wallet address --wallet "$person")" 0.0006
  done
done
mine 1'
step 'Anna and Carla also get 100 test dollars each. Their wallets write invoices, which say where the money goes.' \
  'for person in anna carla; do
  regtest give issuer "$ASSET" 100 "$(rgb-names wallet receive --fee-rate 2 --wallet "$person")"
  rgb-names wallet advance --wallet "$person"
done
mine 3' 'the incoming transfer'
later 'The money has arrived at Anna.' \
  'rgb-names wallet advance --wallet anna
rgb-names wallet assets --wallet anna' 'settled 100'
later 'It has arrived at Carla too.' \
  'rgb-names wallet advance --wallet carla
rgb-names wallet assets --wallet carla' 'settled 100'

step 'Anna asks for the price of the name "bakery" for 33 blocks, in test dollars.' \
  'rgb-names wallet price bakery --term 33 --currency "$ASSET" --wallet anna' 'price: 60 '
step 'Anna orders the name for not more than this price, and pays nothing yet.' \
  'rgb-names wallet buy bakery --term 33 --currency "$ASSET" --at-most 60 --fee-rate 5 --wallet anna' \
  'the registrar has time up to block'
lines() {
  later "$1" 'grep -c "is in the network" registrar/output' "$2"
}
lines 'The registrar writes the line for "bakery" first. An empty entry behind it makes it final.' 3
step 'A line counts when two blocks have confirmed it. It is final when the next entry has them too.' 'mine 2'
later 'Now one transaction moves the name to Anna and 60 test dollars to the registrar. Anna signs first, the registrar last.' \
  'rgb-names wallet advance --wallet anna' 'the registrar accepted the payment'
step 'Two blocks confirm the transaction.' 'mine 2'
later 'The name "bakery" belongs to Anna. The registrar cannot take it back.' \
  'rgb-names wallet advance --wallet anna
rgb-names wallet names --wallet anna' 'final, token'
step 'Ben asks for the price of the name "flowers" in bitcoin, for a payment that comes first.' \
  'rgb-names wallet price flowers --term 33 --currency bitcoin --pay-first --wallet ben' 'price: 30000 sat'
step 'Ben buys the name and pays at once. Until the line stands in the log, Ben has only the signed promise.' \
  'rgb-names wallet buy flowers --term 33 --currency bitcoin --at-most 30000 --fee-rate 5 --pay-first --wallet ben' \
  'the registrar accepted the payment'
step 'The registrar waits until three blocks have confirmed the payment.' 'mine 3'
lines 'Then it writes the line for "flowers", the fourth entry of the log.' 4
step 'The line needs its two blocks.' 'mine 2'
later 'The name "flowers" works for Ben. The newest sale becomes final as soon as the next entry stands in the log.' \
  'rgb-names wallet advance --wallet ben
rgb-names wallet names --wallet ben' 'working, final with the next append'
end="$(sed -n 's/^flowers: until height \([0-9]*\),.*/\1/p' result)"

title '3. Carla pays the bakery'
step 'Anna publishes the name with an invoice of the own wallet. The registrar writes it into the DNS.' \
  'rgb-names wallet record publish bakery --wallet anna' 'published the record'
later 'Everybody finds this invoice now with a DNS server. This needs no wallet.' \
  'rgb-names resolve bakery@names.example --network regtest --server "$DNS" --anchor "$DNS_ROOT"' 'invoice: '
step 'The DNS also says where the log is. With the root and an own Bitcoin node everybody can check the invoice.' \
  'rgb-names resolve bakery@names.example --network regtest --server "$DNS" --anchor "$DNS_ROOT" \
  --root-id "$ROOT_ID" --core "$NODE" --core-login login' "proof from: http://$REGISTRAR"
step 'Carla pays 10 test dollars to the name. The wallet checks in the log who holds the name, and asks no DNS.' \
  'rgb-names pay bakery@names.example --asset "$ASSET" --amount 10 --fee-rate 2 --wallet carla' \
  'the payment is on its way'
arrive() {
  later 'The wallet of Anna accepts the payment.' 'rgb-names wallet advance --wallet anna' 'the incoming transfer'
  later 'Then the wallet of Carla sends it to the Bitcoin network.' 'rgb-names wallet advance --wallet carla' \
    'the outgoing transfer'
  step 'A block confirms it.' 'mine 1'
  later 'Carla has paid.' \
    'rgb-names wallet advance --wallet carla
rgb-names wallet assets --wallet carla' "settled $2"
  later 'Anna has the money.' \
    'rgb-names wallet advance --wallet anna
rgb-names wallet assets --wallet anna' "settled $1"
}
arrive 50 90

title '4. Ben renews a name'
step 'The registrar has promised Ben the same time once more for the same price. The wallet keeps this signed promise.' \
  'rgb-names wallet status --wallet ben' 'the registrar promised 33 more blocks for at most 30000 sat'
step 'Ben needs only 11 more blocks and asks for their price.' \
  'rgb-names wallet price flowers --term 11 --currency bitcoin --renewal --wallet ben' 'price: 10000 sat'
step 'Ben pays for them. The payment and the new line of the log are one transaction, and the registrar signs last.' \
  'rgb-names wallet renew flowers --term 11 --currency bitcoin --at-most 10000 --fee-rate 5 --wallet ben' \
  'the registrar accepted the payment'
lines 'The renewal is the fifth entry of the log.' 5
step 'It needs two blocks.' 'mine 2'
later 'The name now ends 11 blocks later.' \
  'rgb-names wallet advance --wallet ben
rgb-names wallet names --wallet ben' "flowers: until height $((end + 11)),"

title '5. The registrar disappears, and the names go on'
step 'The program of the registrar and both signers stop for good. Now nobody shows the log.' \
  'kill "$REGISTRAR_PROCESS" "$SIGNER_1_PROCESS" "$SIGNER_2_PROCESS"'
wait "$REGISTRAR_PROCESS" "$SIGNER_1_PROCESS" "$SIGNER_2_PROCESS" 2>/dev/null || true
step 'Dana has nothing to do with the registrar, and wants to show the log again. Dana knows only its ID.' \
  'mkdir dana && cp login dana
cat >dana/nameserver.json <<END
{
  "network": "regtest",
  "url": "http://$COPY",
  "listen": "$COPY",
  "database": "store",
  "logRoot": { "id": "$ROOT_ID" },
  "source": { "core": { "url": "$NODE_2", "loginFile": "login" } },
  "pollSeconds": 1
}
END
rgb-names nameserver check --config dana/nameserver.json' 'the configuration is good'
start 'The program of Dana starts empty. It will check everything with a Bitcoin node of its own.' \
  'rgb-names nameserver run --config dana/nameserver.json >dana/output 2>&1 &' \
  dana/output 'the chain and the log are read'
filled="gave the nameserver http://$COPY the part of the log that it lacked"
step 'Anna names the copy of Dana. The wallet of Anna gives it the log as far as the wallet has read it.' \
  'rgb-names wallet nameservers add "http://$COPY" --wallet anna' "$filled"
step 'The wallet of Ben has read one more line, the renewal, and adds it.' \
  'rgb-names wallet nameservers add "http://$COPY" --wallet ben' "$filled: 1 transaction"
step 'Carla needs only the address. And no wallet has to ask the registrar any more.' \
  'rgb-names wallet nameservers add "http://$COPY" --wallet carla
for person in anna ben carla; do
  rgb-names wallet nameservers remove "http://$REGISTRAR" --wallet "$person"
done'
step 'Carla pays the bakery again. Nobody needs the registrar for this.' \
  'rgb-names pay bakery@names.example --asset "$ASSET" --amount 10 --fee-rate 2 --wallet carla' \
  'the payment is on its way'
arrive 60 80
balance="$(sed -n 's/.*settled \([0-9]*\),.*/\1/p' result)"
step 'Anna sells the name "bakery" to Ben for 20000 satoshis. The wallet of Anna writes a file with the name and the price.' \
  'rgb-names wallet name offer bakery --price 20000 --currency bitcoin --out bakery-offer.json --wallet anna' \
  'bakery-offer.json'
step 'Ben gets the file. The wallet of Ben checks the name in the log, and signs the payment into a second file.' \
  'rgb-names wallet name buy bakery-offer.json --currency bitcoin --at-most 20000 --fee-rate 5 --out bakery-payment.json --wallet ben' \
  'bakery-payment.json'
step 'Anna gets this file and signs last. One transaction moves the name and the money, or nothing moves.' \
  'rgb-names wallet name sign bakery-payment.json --wallet anna' 'fee'
step 'Two blocks confirm it.' 'mine 2'
later 'The name "bakery" belongs to Ben now.' \
  'rgb-names wallet advance --wallet ben
rgb-names wallet names --wallet ben' 'bakery: until height'
step 'Ben publishes the name with an invoice of the own wallet. From now on the payments go to Ben.' \
  'rgb-names wallet record publish bakery --wallet ben' 'bakery: published the record'

title '6. Ben loses a computer, and Anna proves a payment'
step 'Ben saves the wallet: the 12 secret words on paper, and a backup file with a password on another disk.' \
  'cp ben/seed ben-words
openssl rand -hex 16 >ben-password
rgb-names wallet backup --out ben.backup --password-file ben-password --wallet ben' 'wrote ben.backup'
step 'The computer of Ben is lost. The words and the file bring both names back on a new one.' \
  'rm -r ben
rgb-names wallet restore --seed ben-words --backup ben.backup --password-file ben-password --wallet ben \
  --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" --core "$NODE" --core-login login \
  --registrar "http://$REGISTRAR" --domain names.example --rgb-proxy "$RGB_PROXY" --nameserver "http://$COPY"' 'bakery'
step 'Anna writes a proof of the payment for "bakery" into a file.' \
  'rgb-names wallet payment proof bakery --out payment.json --wallet anna' 'wrote payment.json'
step 'Everybody can check this file, for example a judge. It shows what the registrar has promised and got.' \
  'rgb-names wallet payment check payment.json --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" \
  --core "$NODE" --core-login login --nameserver "http://$COPY"' \
  'entry: stands in the log'

title '7. A name ends'
later 'The full check of a name shows its last block. It also works without a DNS server.' \
  'rgb-names resolve bakery@names.example --network regtest --root-id "$ROOT_ID" --nameserver "http://$COPY" \
  --core "$NODE" --core-login login | tee answer' 'end of the name: block'
step 'The demo makes the blocks until then, and one more.' \
  'END="$(sed -n "s/^end of the name: block \([0-9]*\);.*/\1/p" answer)"
mine "$((END + 1 - $(bitcoin-cli getblockcount)))"'
refused 'Nobody can pay the name by mistake any more.' \
  'rgb-names pay bakery@names.example --asset "$ASSET" --amount 10 --fee-rate 2 --wallet carla' \
  'the term of the name has ended'
step 'Ben sees it too. In the next 8 blocks only a renewal can save the name, and then everybody can buy it.' \
  'rgb-names wallet status --wallet ben' 'bakery: ended, '

# shellcheck disable=SC2154
fact="$steps commands: two names sold, two payments to bakery make $balance test dollars, the name ends at height $END"
printf '\n\nThe demo is complete, and every command gave the expected result. docs/GUIDE.md explains them.\n'
if [ "$mode" = --keep ]; then stay; fi
