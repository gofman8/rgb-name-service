# Guide

## What this is

A name such as `bakery@names.example` stands for an invoice. An invoice says where money goes, here an RGB asset on Bitcoin. An operator sells such names for a time and writes each sale into a public log, which is a list that everybody can check. A publisher shows this log and puts the invoice of each name into the DNS, the address book of the internet. Whoever pays a name needs only the name: the program finds the invoice, checks who holds the name, and pays.

There are also free names. A free name is a public key, a long word that nobody can remember. It costs nothing, needs no operator and never ends.

**This software runs on Bitcoin regtest only.** Regtest is a test chain on your own computer, and its coins have no value. The software has no external audit. Do not use it with real money.

## What you need

- macOS or Linux, with Docker, Rust with `rustup`, Python 3 and `openssl`.
- This repository. All commands start in its folder.

The demo starts everything else: two Bitcoin nodes, an Electrum server, which shows a wallet its coins, an RGB proxy, which is a mailbox between two wallets, and a DNS server.

There are two programs. `rgb-names` is for people with names, for payers and for publishers. `rgb-names-operator` is for the operator. In the words of DNS, the operator is the registrar, who sells names, and a publisher is a nameserver, which answers for them. Each command explains its arguments with `--help`.

### Your own Bitcoin node

A program can only check something if it has a Bitcoin node that you trust. The demo has two Bitcoin Core nodes of the version in `tests/compose.yaml`, with an index of all transactions (`-txindex`).

- A publisher needs no index, and its node may delete old blocks (`-prune`).
- The full check of a payer needs no index either.
- A wallet with `--core` needs a node with `-txindex`, because it looks up single transactions.
- Give the shop and the signers a node with `-txindex` too, as in the demo.

### Run the demo

```
scripts/demo.sh
```

The first start takes some minutes, because it builds the programs. Later the demo takes about two minutes. It shows a sentence, the command and the result for each step. At the end, or after Ctrl-C, it stops everything that it has started, and deletes its folder.

This guide shows the same commands in the same order. You can type them yourself:

```
scripts/demo.sh --by-hand
```

It starts only the servers and prints a line for a second terminal. After this line the commands of this guide work there. `scripts/demo.sh --keep` does the same after the last step of the demo, so that you can play on. Ctrl-C in the first terminal stops everything.

If another demo or a test runs on this computer, take other ports with a number from 1 to 9: `RNS_SLOT=1 scripts/demo.sh`.

The commands use these names:

| Name | Meaning |
| --- | --- |
| `$NODE`, `$NODE_2` | Two Bitcoin nodes, each as `http://host:port` |
| `$ELECTRUM` | The Electrum server as `host:port` |
| `$RGB_PROXY` | The RGB proxy |
| `$SIGNER_1`, `$SIGNER_2`, `$OPERATOR` | The addresses of the programs of the operator, each as `host:port` |
| `$PUBLISHER_1`, `$PUBLISHER_2` | The addresses of the two publishers |
| `$DNS`, `$DNS_ROOT` | The DNS server that a payer asks, and the key of its root |
| `$DNS_ZONE` | The DNS server that holds the domain `names.example` |
| `$ASSET`, `$ASSET_HEX` | The ID of the test dollar, once as wallets show it and once as 64 digits |

- `miner` is a wallet of the Bitcoin node in the demo. It has the test coins.
- `regtest` is a helper of the demo. It gives away test dollars.
- `login` is a file with the user and the password of the Bitcoin nodes as `user:password`. All programs read secrets from files and refuse a secret file that other users can read. The demo makes each new file private with `umask 077`.
- `--fee-rate 2` pays 2 satoshis for each virtual byte of a transaction. A satoshi is the smallest unit of bitcoin. Without it the program asks the servers for an estimate, and a test chain has none.

## Run an operator

The operator runs three programs all the time: two signers and the shop. They need a Bitcoin node and an Electrum server of the operator. Better are two Bitcoin nodes, one for each signer. Then one wrong node cannot fool both.

### The keys, and the computer of each one

Seven secret keys belong to an operator. Never keep two of the first six on one computer.

| Keys | Where | What they do |
| --- | --- | --- |
| Three daily keys | Two on the computers of the two signers. The third one is a spare on paper or on a disk in a safe | Two of them write a line into the log |
| Three offline keys | Three places without internet | Two of them end a log and start the next one. They repair what a lost daily key breaks |
| One offer key | The computer of the shop | It signs what the shop promises to a buyer. It cannot write into the log |

```sh
for place in signer-1 signer-2 spare offline-1 offline-2 offline-3 operator; do
  mkdir "$place" && rgb-names-operator key --new "$place/key"
done
```

The command prints the public key of each secret key. A public key is not secret, and the programs need it. Without `--new` the command prints the public key of a file that exists:

```sh
DAILY_1="$(rgb-names-operator key signer-1/key)"
DAILY_2="$(rgb-names-operator key signer-2/key)"
DAILY_3="$(rgb-names-operator key spare/key)"
OFFLINE_1="$(rgb-names-operator key offline-1/key)"
OFFLINE_2="$(rgb-names-operator key offline-2/key)"
OFFLINE_3="$(rgb-names-operator key offline-3/key)"
OFFER_KEY="$(rgb-names-operator key operator/key)"
printf "%s\n" "$DAILY_1" "$DAILY_2" "$DAILY_3" "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" "$OFFER_KEY"
```

### The first log

First choose the numbers of the rules. They stand in the first log and never change. [The numbers of the rules](#the-numbers-of-the-rules) says what each one means.

```sh
cat spec/regtest.json
RULES="$(rgb-names-operator rules --numbers spec/regtest.json --offer-key "$OFFER_KEY")"
```

The six keys make two bitcoin addresses. On the log address lies the money that pays the fee of each line. On the link address lies the money that starts the next log one day. The link address needs at least as much as the log address. Both amounts must come from one payment.

```sh
rgb-names-operator addresses --network regtest --daily "$DAILY_1" "$DAILY_2" "$DAILY_3" \
  --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" | tee addresses
```

```sh
LOG_ADDRESS="$(sed -n "s/^log address: //p" addresses)" LINK_ADDRESS="$(sed -n "s/^link address: //p" addresses)"
PAYMENT="$(bitcoin-cli -rpcwallet=miner sendmany "" "{\"$LOG_ADDRESS\": 0.01, \"$LINK_ADDRESS\": 0.02}")"
echo "$PAYMENT"
```

Now the payment needs its blocks. On a test chain you make them yourself. On a real chain you would wait.

```sh
mine() { bitcoin-cli -rpcwallet=miner -generate "$1" >/dev/null && bitcoin-cli getblockcount; }
mine 2
```

The next command writes the first log into a file. The file is public: give it to your publishers.

```sh
rgb-names-operator new-log --network regtest --rules "$RULES" --payment "$PAYMENT" --node "$NODE" \
  --node-login login --daily "$DAILY_1" "$DAILY_2" "$DAILY_3" --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" \
  --folder operator --out log.rgb | tee new-log
```

The contract ID in the result is the **root** of all your names. Tell it to everybody, for example on your website. A payer who knows the root needs to trust nobody else. The second command shows everything that the file holds.

```sh
ROOT_ID="$(sed -n "s/^contract ID: //p" new-log)"
rgb-names root show log.rgb
```

Keep these texts: the root, the six public keys, and `$RULES`. The next log needs them again.

### The two signers

A signer reads the complete log before each signature. It signs a line only if the line does what it says, for example if the name is really free. So a thief in the shop cannot give away a name that belongs to somebody.

```sh
cp login signer-1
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
END
```

```sh
cp login signer-2
sed "s|$NODE|$NODE_2|; s|$SIGNER_1|$SIGNER_2|" signer-1/settings.json >signer-2/settings.json
grep -e url -e listen signer-2/settings.json
```

```sh
rgb-names-operator signer --folder signer-1 >signer-1/output 2>&1 & SIGNER_1_PROCESS=$!
```

```sh
rgb-names-operator signer --folder signer-2 >signer-2/output 2>&1 & SIGNER_2_PROCESS=$!
```

A signer listens only on its own computer. If the shop runs on another one, connect the two with a tunnel, for example with `ssh -L`.

### The shop

The shop has a wallet that takes the money. Its secret is a list of 12 words, the seed. Copy these words onto paper.

```sh
rgb-names wallet create --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" --wallet words
mv words/seed operator/seed
rm -r words
```

Then write the terms, the prices and all other settings. [The settings of the shop](#the-settings-of-the-shop) explains every line. The folder `copy` belongs on another disk, because it brings the shop back if this computer is lost.

```sh
cp login test-dollar.rgb operator
mkdir operator/wallet copy
openssl rand -hex 16 >operator/password
echo "We sell a name to the first one who pays for it. A wrong payment goes back." >operator/terms.txt
cat >operator/settings.json <<END
{
  "log": {
    "network": "regtest",
    "root": "$ROOT_ID",
    "node": { "url": "$NODE", "loginFile": "login" },
    "signers": ["http://$SIGNER_1", "http://$SIGNER_2"],
    "publishers": ["http://$PUBLISHER_1", "http://$PUBLISHER_2"],
    "feeRate": 2,
    "copy": "../copy"
  },
  "sales": {
    "listen": "$OPERATOR",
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
    "wallet": { "folder": "wallet", "seedFile": "seed", "electrum": "$ELECTRUM" },
    "copyPasswordFile": "password"
  }
}
END
```

The wallet needs a little bitcoin. It pays the fees when money goes back to a buyer.

```sh
rgb-names-operator wallet --folder operator | tee wallet-address
bitcoin-cli -rpcwallet=miner sendtoaddress "$(sed -n "s/^address: //p" wallet-address)" 0.01
mine 1
```

```sh
rgb-names-operator serve --folder operator >operator/output 2>&1 & OPERATOR_PROCESS=$!
```

Last, the terms have to stand in the log. The log holds only their hash, a fingerprint of the text. The same line sets two numbers: the maximum term, which says how many blocks ahead a name can be paid, and the grace period, which says how many blocks are left for a late renewal. A signer never signs such a line without a person, so allow it at both signers first. Then order it at the shop.

```sh
rgb-names-operator allow --folder signer-1 settings --term 55 --grace 8 --terms operator/terms.txt
rgb-names-operator allow --folder signer-2 settings --term 55 --grace 8 --terms operator/terms.txt
rgb-names-operator line --folder operator settings --term 55 --grace 8 --terms operator/terms.txt
```

The shop writes the line after the next block, as soon as two publishers run. At its start the shop warns you if the log does not hold the terms of its file.

For the internet put a web server with a certificate in front of the shop, because it speaks HTTP without encryption and listens only on its own computer.

## Run a publisher

A publisher keeps the log and the invoices of the names, and shows them to everybody. The shop writes nothing before two publishers have the new line, so no sale can stay hidden. Better are three publishers, so that one can be silent. At least one should belong to somebody else.

This publisher also writes the invoices into the DNS of its domain:

```sh
mkdir publisher-1 && cp login zone.key log.rgb publisher-1
cat >publisher-1/publisher.json <<END
{
  "network": "regtest",
  "domain": "names.example",
  "url": "http://$PUBLISHER_1",
  "listen": "$PUBLISHER_1",
  "database": "store",
  "logRoot": { "id": "$ROOT_ID", "file": "log.rgb" },
  "source": { "core": { "url": "$NODE", "loginFile": "login" } },
  "dns": { "server": "$DNS_ZONE", "keyFile": "zone.key" },
  "pollSeconds": 1
}
END
rgb-names publisher check --config publisher-1/publisher.json
```

The second one has no domain:

```sh
mkdir publisher-2 && cp login log.rgb publisher-2
cat >publisher-2/publisher.json <<END
{
  "network": "regtest",
  "url": "http://$PUBLISHER_2",
  "listen": "$PUBLISHER_2",
  "database": "store",
  "logRoot": { "id": "$ROOT_ID", "file": "log.rgb" },
  "source": { "core": { "url": "$NODE_2", "loginFile": "login" } },
  "pollSeconds": 1
}
END
rgb-names publisher check --config publisher-2/publisher.json
```

`rgb-names publisher check` reads the settings with all their files and changes nothing. [The settings of a publisher](#the-settings-of-a-publisher) explains every line.

```sh
rgb-names publisher run --config publisher-1/publisher.json >publisher-1/output 2>&1 &
```

```sh
rgb-names publisher run --config publisher-2/publisher.json >publisher-2/output 2>&1 &
```

```sh
mine 1
```

Now the shop can write its first line, the one with the terms:

```sh
cat operator/output
```

### The DNS server

The first publisher needs the DNS server that holds the domain, for example Knot DNS. The demo uses `tests/knot/knot.conf`. This server has to do three things:

- It signs the domain with DNSSEC, which protects DNS answers with signatures. The domain above it must know the key.
- The key in `zone.key` may change the TXT records below `user._bitcoin-payment` of the domain.
- The same key may read the complete domain with a zone transfer over TCP. The publisher uses it to compare.

### The web server in front

A publisher speaks HTTP without encryption. For the internet put a web server with a certificate in front of it. Wallets refuse an address without `https://`, but for their own computer.

All questions then come from the web server. So it must write the address of each client into a header, and the setting `clientHeader` names this header, for example `x-forwarded-for`. Let nobody reach the port of the publisher past the web server. The same is true for the shop.

A payer who knows no publisher looks for one at `https://<domain>/.well-known/rgb-names.json`. So the web server of the domain must pass this address on to the publisher.

### A mirror

A mirror is a publisher that copies another one. The other one must have `"lists": true`. The mirror has the same settings as the second publisher above, and this line:

```json
"mirrorOf": { "url": "https://publisher.example" }
```

## Buy a name

Each person has a wallet, which is a folder. It knows the root, the shop and two publishers. With your own wallet you run this command once and write your folder in the place of `"$person"`.

```sh
for person in anna ben carla; do
  rgb-names wallet create --wallet "$person" --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" \
    --core "$NODE" --core-login login --operator "http://$OPERATOR" --rgb-proxy "$RGB_PROXY" \
    --publisher "http://$PUBLISHER_1" --publisher "http://$PUBLISHER_2"
done
```

The wallet needs some bitcoin in several small coins, because a coin that is on its way cannot pay again before the next block. This gives the three wallets some coins:

```sh
for person in anna ben carla; do
  for coin in 1 2 3 4 5; do
    bitcoin-cli -rpcwallet=miner sendtoaddress "$(rgb-names wallet address --wallet "$person")" 0.0006
  done
done
mine 1
```

Anna and Carla also get test dollars. The operator takes only money that has rested for some blocks, here three.

```sh
for person in anna carla; do
  regtest give issuer "$ASSET" 100 "$(rgb-names wallet receive --fee-rate 2 --wallet "$person")"
  rgb-names wallet advance --wallet "$person"
done
mine 3
```

A wallet works only when you start it. `wallet advance` does everything that can be done now, and ends. `wallet run` does the same after each new block until you stop it. `settled` is the money that has arrived for good.

```sh
rgb-names wallet advance --wallet anna
rgb-names wallet assets --wallet anna
```

```sh
rgb-names wallet advance --wallet carla
rgb-names wallet assets --wallet carla
```

Now Anna buys a name with test dollars, and Ben buys one with bitcoin. `--term` is the time in blocks. A Bitcoin block takes about ten minutes.

First ask for the price. This orders nothing and pays nothing.

```sh
rgb-names wallet price bakery --term 33 --currency "$ASSET" --wallet anna
```

Then buy with this price as the limit: `--at-most` is the most that the wallet pays, in units of the asset or in satoshis. The network fee comes on top. If the shop asks for more, the wallet pays nothing.

```sh
rgb-names wallet buy bakery --term 33 --currency "$ASSET" --at-most 60 --fee-rate 5 --wallet anna
```

```sh
rgb-names wallet price flowers --term 33 --currency bitcoin --wallet ben
```

```sh
rgb-names wallet buy flowers --term 33 --currency bitcoin --at-most 30000 --fee-rate 5 --wallet ben
```

In this moment the shop has promised the name with a signature, and has taken the payment. Then come three blocks for the payment, the line in the log, and two blocks for the line:

```sh
mine 3
```

```sh
grep -c "is in the network" operator/output
```

```sh
mine 2
```

```sh
rgb-names wallet advance --wallet anna
rgb-names wallet names --wallet anna
```

```sh
rgb-names wallet advance --wallet ben
rgb-names wallet names --wallet ben
```

- **working**: the name is yours and can be paid.
- **final**: the operator cannot take the sale back any more. This comes with the next line in the log, whatever it is about.

## Publish the name

The wallet makes an invoice, signs it with the key of the name, and sends it to all its publishers.

```sh
rgb-names wallet record publish bakery --wallet anna
```

Now everybody finds it. A DNS server needs a moment, so repeat the question if the answer is still missing.

```sh
rgb-names resolve bakery@names.example --network regtest --server "$DNS" --anchor "$DNS_ROOT"
```

Keep your wallet running from now on, for example with `rgb-names wallet run --wallet anna`:

- **A payment waits for you.** Your wallet must accept it before the payer can send it to Bitcoin. If it does not within one hour, the payment ends, and the payer keeps the money.
- **An invoice ends** after 14 days. `--hours` of `wallet record publish` changes this, up to 719 hours. The wallet writes a new one in time, but only if it runs.

`wallet record withdraw` ends the invoice of a name.

A free name works the same way. The wallet prints it, and you publish and pay it like every other name:

```bash
FREE_NAME="$(rgb-names wallet alias --wallet anna)"
rgb-names wallet record publish "$FREE_NAME" --wallet anna
```

## Pay a name

Carla pays with the name, the asset and the amount. The amount counts in the smallest unit of the asset.

```sh
rgb-names pay bakery@names.example --asset "$ASSET" --amount 10 --fee-rate 2 --wallet carla \
  --server "$DNS" --anchor "$DNS_ROOT"
```

**Start this command only once for each payment.** Each start pays again.

Then both wallets have to work: the one of Anna accepts the payment, and the one of Carla sends it. After one block Anna has the money.

```sh
rgb-names wallet advance --wallet anna
```

```sh
rgb-names wallet advance --wallet carla
```

If your wallet says `nothing is paid yet`, it had no small coin for the rest of your money and has just made one. Start the command again after the next block.

### What the program checks

| | Light check | Full check |
| --- | --- | --- |
| When | `rgb-names resolve`, or `rgb-names pay` with `--light` | `rgb-names pay` with the root of your wallet, or both commands with `--root-id` or `--full` |
| It checks | The signatures of the DNS | Also the log: who holds the name, until when, and that this holder has signed the invoice |
| You trust | The owner of the domain, who can show any invoice | Only your own Bitcoin node |

For a name of another operator the program needs its root and its publishers. They can stand in a file, which `--full` names:

```json
{ "domains": { "names.example": { "root": "<64 digits>", "publishers": ["https://publisher.example"] } } }
```

Take the root from the operator, and not from the DNS or from a publisher. On the internet leave `--anchor` out, and the key of the public DNS counts. The full check of a name needs an own Bitcoin node with `--core` and `--core-login`, or an Electrum server that you trust with `--electrum` and `--trust-electrum`.

## Renew a name

Every name ends at a block. `wallet names` shows it. The wallet does not renew by itself. A renewal has a price like a purchase, so ask for it and give it as the limit again.

```sh
rgb-names wallet price flowers --term 11 --currency bitcoin --renewal --wallet ben
```

```sh
rgb-names wallet renew flowers --term 11 --currency bitcoin --at-most 10000 --fee-rate 5 --wallet ben
```

The new blocks come behind the old end, so an early renewal loses nothing. After three blocks for the payment and two for the line in the log, `wallet names` shows the new end. Anybody can renew a name for somebody else, with the ID of its token in `--token`.

## The operator can disappear

All names work without the operator until they end. Only a sale and a renewal need the shop. Here the operator stops everything:

```sh
kill "$OPERATOR_PROCESS" "$SIGNER_1_PROCESS" "$SIGNER_2_PROCESS"
```

Carla can still pay the bakery with the same commands as above.

## Pass a name on

A name belongs to its token, which is an RGB asset that exists once, a UDA. Who gets the token gets the name. The buyer makes an invoice that takes only this token:

```sh
INVOICE="$(rgb-names wallet name invoice bakery --fee-rate 2 --wallet ben)"
echo "$INVOICE"
```

The wallet prints until when the name is paid. Agree on the price with each other: the program moves the name and not the money for it.

```sh
rgb-names wallet name sell bakery "$INVOICE" --fee-rate 2 --wallet anna
```

Again both wallets have to work, first the one that gets the name:

```sh
rgb-names wallet advance --wallet ben
```

After two blocks the new holder takes the name, and publishes an own invoice. The invoice of the old holder counts no more.

```sh
rgb-names wallet name accept bakery --wallet ben
rgb-names wallet names --wallet ben
```

```sh
rgb-names wallet record publish bakery --wallet ben
```

## If something goes wrong

### One daily key is lost

Nothing stops for good, because two daily keys are left.

1. Put the spare key into the place of the lost one: copy it into the file `key` of that signer, and start the signer again. Now the shop sells again.
2. Make a new daily key. Then make a new log with it. This is the same work as for the first log, with the same rules and the same offline keys:

```bash
mkdir new-daily
NEW_DAILY="$(rgb-names-operator key --new new-daily/key)"
rgb-names-operator addresses --network regtest --daily "$NEW_DAILY" "$DAILY_2" "$DAILY_3" \
  --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3"
```

3. Pay both addresses with one payment, as before. All money of the old log moves to the new one. So the new link address needs at least as much as the new log address and the two old addresses together. Wait for two blocks.

```bash
rgb-names-operator new-log --network regtest --rules "$RULES" --payment "$NEW_PAYMENT" --node "$NODE" \
  --node-login login --daily "$NEW_DAILY" "$DAILY_2" "$DAILY_3" --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" \
  --folder operator --out log-2.rgb
```

4. Now end the old log with a link, a last line that names the new log. The shop writes the request into a file:

```bash
rgb-names-operator link --folder operator --out request.json
```

5. Carry this file to two offline keys. Each one has a folder with its `key` and a file `settings.json`:

```json
{ "network": "regtest", "root": "<64 digits>", "keyFile": "key" }
```

The first command only shows what the request does. Read it, and compare the keys and the transactions. The second command signs it.

```bash
rgb-names-operator offline --folder offline-1 --request request.json
rgb-names-operator offline --folder offline-1 --request request.json --yes "$TRANSACTION" --out signature-1.json
```

6. Do the same with the second offline key. Then bring both files back:

```bash
rgb-names-operator finish --folder operator --request request.json --signatures signature-1.json signature-2.json
```

7. After two blocks write the new daily key into `keys` of the settings of both signers, put it into the file `key` of its signer, and start them again. The root stays the same, and nobody else has to change anything.

### Two daily keys are lost or stolen

Do the steps 2 to 7 at once, with new keys in the place of the lost ones. If the keys are only lost, nobody can sell or renew until then. A thief with two daily keys can write into the log, for example sell free names. But the thief cannot take a name that is final and has not ended.

### One offline key is lost

Make a new one, and start a new log with the other two and the new one. This changes who controls the log, so you have to say it twice: with `--new-offline-keys` when you make the log, and again at each offline key.

```bash
rgb-names-operator new-log --network regtest --rules "$RULES" --payment "$NEW_PAYMENT" --node "$NODE" \
  --node-login login --daily "$DAILY_1" "$DAILY_2" "$DAILY_3" --offline "$OFFLINE_1" "$OFFLINE_2" "$NEW_OFFLINE" \
  --folder operator --new-offline-keys --out log-2.rgb
rgb-names-operator offline --folder offline-1 --request request.json --new-offline-keys
```

All other steps are the ones above. If two offline keys are lost, the log still works, but it can never get new keys. So replace the first lost key at once.

### The offer key is stolen

A thief with this key can promise names in your place and take the money for them. The thief cannot write into the log and cannot take a name. Make a new key, allow it at both signers and order it at the shop, which must run:

```bash
mkdir new-offer
NEW_OFFER_KEY="$(rgb-names-operator key --new new-offer/key)"
rgb-names-operator allow --folder signer-1 key "$NEW_OFFER_KEY"
rgb-names-operator allow --folder signer-2 key "$NEW_OFFER_KEY"
rgb-names-operator line --folder operator key "$NEW_OFFER_KEY"
```

When the line has its two blocks, copy the new key into the file `key` of the shop and start it again. A next log still takes the old `$RULES`, with the first offer key in them.

### The computer of the shop is lost

Make the folder again with the settings, the keys, the 12 words, the terms and an empty folder for the wallet. Then fill it from the copy, and start the shop:

```bash
rgb-names-operator take-copy --folder operator
```

Never run two shops with the same keys.

### The money of the log runs out

This command says what happened last, and how many lines the money still pays for:

```bash
rgb-names-operator look --folder operator
```

To add money, pay to the log address, and name this payment with its transaction ID and its output number. The next line takes it. Without this command the program never touches such a payment.

```bash
rgb-names-operator refill --folder operator --coin "$TRANSACTION:0"
```

### A payment goes wrong

- **The wallet pays only an answer of the shop that it has checked.** If the shop refuses the payment, the wallet says `refused` with a word, and the money is free again. `young-history` means that your units have moved a short time ago: wait for some blocks and buy again. `late` means that the time to pay is over. `taken` means that the name has another buyer.
- **A payment that comes too late goes back by itself.** The shop sends it to the wallet that paid. From bitcoin it takes the fee of this transaction off. The wallet then says how much the shop paid back, and how much of the payment is missing.
- **Money without an order stays where it is.** Never send money by hand to an address of the shop. Always use `wallet buy` or `wallet renew`.
- **An order that is not paid** ends with `give-up`. A payment of `wallet send` without a block comes back with `take-back`:

```bash
rgb-names wallet give-up garden --wallet anna
rgb-names wallet take-back "$TRANSACTION" --fee-rate 20 --wallet anna
```

- **The operator takes the money and writes nothing.** The wallet says `the operator broke its promise`. Then [prove your payment](#prove-a-payment).

### A publisher is silent

- **The shop** waits as long as fewer than two publishers have the new line, and it says so. Add another publisher to its settings and start it again.
- **A wallet** also needs the log from two publishers before it pays the shop. A new invoice can wait up to one day for a silent publisher. Take it out, and add another one:

```bash
rgb-names wallet publishers remove https://silent.example --wallet anna
rgb-names wallet publishers add https://publisher.example --wallet anna
```

- **A payer** can name more publishers with `--publisher`.

## Restore a wallet

Two things bring a wallet back: its 12 words, and its newest backup file. Keep both away from the computer.

```sh
cp ben/seed ben-words
openssl rand -hex 16 >ben-password
rgb-names wallet backup --out ben.backup --password-file ben-password --wallet ben
```

- The words alone bring back the bitcoin and each name that this wallet has bought from the operator and never moved. They do not bring back test dollars, or a name from another person.
- The file does not hold the words. You need both, and the password.
- **Only the newest file is good.** The wallet says `an asset moved, so make a new backup file` each time when the old one is out of date.

```sh
rm -r ben
rgb-names wallet restore --seed ben-words --backup ben.backup --password-file ben-password --wallet ben \
  --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" --core "$NODE" --core-login login \
  --operator "http://$OPERATOR" --rgb-proxy "$RGB_PROXY" \
  --publisher "http://$PUBLISHER_1" --publisher "http://$PUBLISHER_2"
```

A restore goes into a new folder. Name all servers again, because the file does not hold them. Never use two copies of one wallet.

- Publish each name again with `wallet record publish`.
- The new wallet can say that some outputs can hold an asset that it does not know. An output is a place for money in Bitcoin. Until you answer, the wallet sends no asset and buys no name. If the file was the newest one, these outputs are empty, and this command ends the wait. If not, look for a newer file first, because the asset in such an output can get lost.

```bash
rgb-names wallet accept-loss --wallet ben
```

## Prove a payment

Anna can prove to everybody what the operator has promised and what Anna has paid. This also works after the operator has disappeared.

```sh
rgb-names wallet payment proof bakery --out payment.json --wallet anna
```

Whoever gets the file needs the root, a log and a Bitcoin node, but no wallet. It needs a payment with three blocks.

```sh
rgb-names wallet payment check payment.json --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" \
  --core "$NODE" --core-login login --publisher "http://$PUBLISHER_1" --publisher "http://$PUBLISHER_2"
```

The last line says if the operator has kept the promise: the entry `stands in the log`, `waits`, or is `missing`.

## When a name ends

The full check shows the last block of a name:

```sh
rgb-names resolve bakery@names.example --network regtest --server "$DNS" --anchor "$DNS_ROOT" \
  --root-id "$ROOT_ID" --publisher "http://$PUBLISHER_1" --publisher "http://$PUBLISHER_2" \
  --core "$NODE" --core-login login | tee answer
```

```sh
END="$(sed -n "s/^end of the name: block \([0-9]*\);.*/\1/p" answer)"
mine "$((END + 1 - $(bitcoin-cli getblockcount)))"
```

After this block nobody can pay the name any more, and the program refuses with `the term of the name has ended`. The grace period starts. In this time only a renewal can save the name. After it everybody can buy the name.

```sh
rgb-names wallet status --wallet ben
```

## All settings

Each program reads one JSON file. It refuses a line that it does not know. A path starts at the folder of the file.

### The numbers of the rules

They stand in `spec/regtest.json`. All times are in blocks. `spec/recommended.json` has numbers for a real chain, where 52,560 blocks are about one year.

| Setting | Meaning | Here |
| --- | --- | --- |
| `confirmationDepth` | A line of the log counts after so many blocks | 2 |
| `smallestLabel`, `largestLabel` | The length of a name in letters | 1, 63 |
| `maximumTerm` | A name can be paid so many blocks ahead. `first` counts from the start. A line of the operator can change it later, but not below `smallest` or above `largest` | 55, 11 to 110 |
| `gracePeriod` | Blocks after the end in which only a renewal works. `first`, `smallest` and `largest` work the same way | 8, 4 to 26 |

### The settings of a signer

`settings.json` in the folder of the signer:

| Setting | Meaning |
| --- | --- |
| `network` | The Bitcoin network, here `regtest` |
| `root` | The ID of the first log |
| `node` | The own Bitcoin node: its address `url`, and `loginFile`, the file with `user:password` |
| `keys` | The public keys of the present log: three as `daily` and three as `offline`, in the order of `new-log` |
| `keyFile` | The file with the secret key of this signer, 64 digits |
| `highestFeeRate` | The signer refuses a line that would pay more satoshis for each virtual byte |
| `listen` | The address of this program, only on its own computer |

The folder of an offline key has only `network`, `root` and `keyFile`.

### The settings of the shop

`settings.json` in the folder of the operator has two parts. `log` is for the lines of the log:

| Setting | Meaning |
| --- | --- |
| `network`, `root`, `node` | As for a signer |
| `signers` | The addresses of the two signers |
| `publishers` | The addresses of at least two publishers |
| `feeRate` | A line pays so many satoshis for each virtual byte. With 2, a line costs about 430 satoshis |
| `copy` | A folder on another disk, which gets a copy of everything important. You can leave it out |

`sales` is for the sale:

| Setting | Meaning |
| --- | --- |
| `listen` | The address of the shop, only on its own computer |
| `clientHeader` | The header in which the web server names the client. Leave it out without a web server |
| `questionsPerMinute` | One client can ask so many questions in a minute |
| `offerKeyFile` | The file with the secret offer key |
| `termsFile` | The text with the terms. Its hash has to stand in the log |
| `refusedNames` | Names that the shop does not sell |
| `termUnit` | The smallest time in blocks. Buyers can take it once, twice and so on |
| `bitcoin` | The price of one `termUnit` in satoshis. Without it the shop takes no bitcoin |
| `assets` | The RGB assets that the shop takes. Each has its `id` with 64 digits, `units` as the price of one `termUnit`, and `contractFile`, the file of the asset. An asset that is locked on another chain also has `chain` with the `id` and the `server` of this chain |
| `confirmations` | A payment counts after so many blocks |
| `payBlocks` | A buyer has so many blocks to pay |
| `appendBlocks` | The shop has so many blocks to write the line. After them the money goes back. It must be more than `confirmations` and one, and at most 144 |
| `lowestFeeRate` | The shop refuses a payment with fewer satoshis for each virtual byte |
| `wallet` | The wallet of the shop: its `folder`, its 12 words in `seedFile`, and the Electrum server in `electrum` |
| `copyPasswordFile` | The password for the wallet in the copy. It stands here only together with `copy` |

### The settings of a publisher

| Setting | Meaning | Without it |
| --- | --- | --- |
| `network` | The Bitcoin network, here `regtest` | needed |
| `domain` | The domain behind the names. It needs `dns` too | no DNS |
| `url` | The address that clients use, without a slash at the end | needed |
| `listen` | The address of this program | `127.0.0.1:8353` |
| `database` | The file for all data. The program makes it | needed |
| `logRoot` | The operator: `id` is the root, and `file` is the file of the first log. Without `file` the log comes from `mirrorOf` or from the shop | only free names |
| `freeRoot` | Show free names too | `true` |
| `source` | The own Bitcoin node as `core` with `url` and `loginFile`. A log needs it | none |
| `dns` | The DNS server of the domain as `server`, and `keyFile` with its key as `hmac-sha256:NAME:SECRET` | no DNS |
| `mirrorOf` | Copy the publisher with this `url`, and ask it every `pollSeconds` | no copy, 60 |
| `pollSeconds` | Seconds between two looks for a new block | 10 |
| `compareSeconds` | Seconds between two comparisons of the DNS with the database | 3600 |
| `unknownSeconds` | Without a Bitcoin node the names leave the DNS after so many seconds | 86400 |
| `lists` | Show the list of all names to everybody. A mirror needs it | `false` |
| `clientHeader` | The header in which the web server names the client | none |
| `limits` | What strangers can use up, see below | the defaults |

`source` can also name an `electrum` server with `address` and `trusted`, but a publisher of a log takes only `core`.

An address in the next table is one IPv4 address, or one IPv6 network.

| Setting in `limits` | Meaning | Default |
| --- | --- | --- |
| `uriBytes` | Bytes of an invoice in the DNS | 900 |
| `texts` | Signed texts of one name in one upload | 8 |
| `textBytes` | Bytes of these texts | 8192 |
| `consignmentBytes` | Bytes of the history of a token | 5242880 |
| `receivingBytes` | Bytes of all uploads at one time. They can need four times this memory | 134217728 |
| `writesPerMinute` | Uploads of one address | 30 |
| `readsPerMinute` | Questions of one address | 300 |
| `textSeconds` | Seconds between two texts of one kind for a name | 10 |
| `textsPerDay` | Texts for a name in one day | 200 |
| `parallelChecks` | Checks at one time | 4 |
| `queue` | Uploads that wait for a check | 100 |
| `parallelUploads` | Uploads of one address at one time, fewer than `parallelChecks` | 2 |
| `checkSeconds` | Seconds for one check, from 1 to 3600 | 60 |
| `newAliasesPerDay` | New free names of one address in one day | 20 |
| `aliases` | All free names of this publisher | 100000 |
| `aliasDays` | A free name without an invoice is forgotten after so many days | 30 |
| `connections` | Connections at one time | 1000 |
| `connectionsPerAddress` | Connections of one address. It does not count with `clientHeader` | 100 |
| `proofs` | Large proofs that clients read at one time | 100 |
| `proofsPerAddress` | Proofs that one address reads at one time | 10 |

### The settings of a wallet

`wallet create` and `wallet restore` take them as arguments:

| Argument | Meaning |
| --- | --- |
| `--wallet` | The folder of the wallet |
| `--network`, `--root-id` | The network, and the root of the operator |
| `--electrum` | The Electrum server, which shows the coins of the wallet |
| `--trust-electrum` | Believe this server also about names. Use it only without an own Bitcoin node |
| `--core`, `--core-login` | The own Bitcoin node, and the file with `user:password`. It shows who holds a name |
| `--operator` | The address of the shop. Without it the wallet cannot buy or renew |
| `--rgb-proxy` | The mailbox for assets. Without it the wallet cannot send or get one |
| `--publisher` | A publisher. Repeat it for each one. A purchase needs two |
| `--chain` | A server of another chain, for an asset that is locked there |
| `--seed` | A file with 12 words. Without it `wallet create` makes new ones |
| `--backup`, `--password-file` | Only for `wallet restore`: the backup file and the file with its password |
