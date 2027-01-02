# Guide

## What this is

A name such as `bakery@names.example` stands for an invoice. An invoice says where money goes, here an RGB asset on Bitcoin. A registrar sells such names for a time and writes each sale into a public log, which is a list that everybody can check. The registrar also shows this log to everybody and puts the invoice of each name into the DNS, the address book of the internet. Whoever pays types only the name, and the program finds the invoice. A program that also knows the ID of the log and has a Bitcoin node checks who holds the name before it pays. [`HOW-IT-WORKS.md`](HOW-IT-WORKS.md) shows each step as a diagram.

There are also free names. A free name is a public key, a long word that nobody can remember. It costs nothing, needs no registrar and never ends.

At the start of this guide nobody owns a name. These people come in it:

- **Anna** has a bakery and buys the name `bakery`.
- **Ben** buys the name `flowers`, and later the name `bakery` from Anna.
- **Carla** pays the bakery.
- **Dana** has nothing to do with the registrar, and shows the log when the registrar has stopped.

**This software runs on Bitcoin regtest only.** Regtest is a test chain on your own computer, and its coins have no value. The software has no external audit. Do not use it with real money.

## What you need

- macOS or Linux, with Docker, Rust with `rustup`, Python 3 and `openssl`.
- This repository. All commands start in its folder.

The demo starts everything else: two Bitcoin nodes, an Electrum server, which shows a wallet its coins, an RGB proxy, which is a mailbox between two wallets, and a DNS server.

There are two programs. `rgb-names-registrar` is for the registrar. `rgb-names` is for people with names, for payers, and for everybody who wants to show a copy of a log. The words come from DNS, and [`DETAILS.md`](../DETAILS.md) compares each role with its role in normal DNS. Each command explains its arguments with `--help`.

### Your own Bitcoin node

A program can only check something if it has a Bitcoin node that you trust. The demo has two Bitcoin Core nodes of the version in `tests/compose.yaml`, with an index of all transactions (`-txindex`).

- Give the shop and the signers a node with an index.
- A wallet with `--core` needs one too, because it looks up single transactions.
- The full check of a payer needs no index.
- A copy of a log needs no index either, and its node may delete old blocks (`-prune`).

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
| `$SIGNER_1`, `$SIGNER_2`, `$REGISTRAR` | The addresses of the programs of the registrar, each as `host:port` |
| `$COPY` | The address of the copy of the log that Dana shows |
| `$DNS`, `$DNS_ROOT` | The DNS server that a payer asks, and the key of its root |
| `$DNS_ZONE` | The DNS server that holds the domain `names.example` |
| `$ASSET`, `$ASSET_HEX` | The ID of the test dollar, once as wallets show it and once as 64 digits |

- `miner` is a wallet of the Bitcoin node in the demo. It has the test coins.
- `regtest` is a helper of the demo. It gives away test dollars.
- `login` is a file with the user and the password of the Bitcoin nodes as `user:password`.
- The programs read secrets from files, and only you should be able to read these files (mode 0600). A program refuses a secret key, the 12 words or a password in a file that other users can read. Look after `login` and `zone.key` yourself, because not every program checks them. The demo makes each new file private with `umask 077`.
- `--fee-rate 2` pays 2 satoshis for each virtual byte of a transaction. A satoshi is the smallest unit of bitcoin. Without it the program asks the servers for an estimate, and a test chain has none.

## Run a registrar

The registrar runs three programs all the time: two signers and the shop. The shop sells the names, and it also shows the log and the names to everybody. The programs need a Bitcoin node and an Electrum server of the registrar. Better are two Bitcoin nodes, one for each signer. Then one wrong node cannot fool both.

### The keys, and the computer of each one

Seven secret keys belong to a registrar. Never keep two of the first six on one computer.

| Keys | Where | What they do |
| --- | --- | --- |
| Three daily keys | Two on the computers of the two signers. The third one is a spare on paper or on a disk in a safe | Two of them write a line into the log |
| Three offline keys | Three places without internet | Two of them end a log and start the next one. They repair what a lost daily key breaks |
| One offer key | The computer of the shop | It signs what the shop promises to a buyer. It cannot write into the log |

```sh
for place in signer-1 signer-2 spare offline-1 offline-2 offline-3 registrar; do
  mkdir "$place" && rgb-names-registrar key --new "$place/key"
done
```

The command prints the public key of each secret key. A public key is not secret, and the programs need it. Without `--new` the command prints the public key of a file that exists:

```sh
DAILY_1="$(rgb-names-registrar key signer-1/key)"
DAILY_2="$(rgb-names-registrar key signer-2/key)"
DAILY_3="$(rgb-names-registrar key spare/key)"
OFFLINE_1="$(rgb-names-registrar key offline-1/key)"
OFFLINE_2="$(rgb-names-registrar key offline-2/key)"
OFFLINE_3="$(rgb-names-registrar key offline-3/key)"
OFFER_KEY="$(rgb-names-registrar key registrar/key)"
printf "%s\n" "$DAILY_1" "$DAILY_2" "$DAILY_3" "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" "$OFFER_KEY"
```

### The first log

First choose the numbers of the rules. They stand in the first log and never change. [The numbers of the rules](#the-numbers-of-the-rules) says what each one means.

```sh
cat spec/regtest.json
RULES="$(rgb-names-registrar rules --numbers spec/regtest.json --offer-key "$OFFER_KEY")"
```

The six keys make two bitcoin addresses. On the log address lies the money that pays the fee of each line. On the link address lies the money that starts the next log one day. The link address needs at least as much as the log address. Both amounts must come from one payment.

```sh
rgb-names-registrar addresses --network regtest --daily "$DAILY_1" "$DAILY_2" "$DAILY_3" \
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

The next command writes the first log into a file. The file is public, and later the shop shows everybody the log.

```sh
rgb-names-registrar new-log --network regtest --rules "$RULES" --payment "$PAYMENT" --node "$NODE" \
  --node-login login --daily "$DAILY_1" "$DAILY_2" "$DAILY_3" --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" \
  --folder registrar --out log.rgb | tee new-log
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
rgb-names-registrar signer --folder signer-1 >signer-1/output 2>&1 & SIGNER_1_PROCESS=$!
```

```sh
rgb-names-registrar signer --folder signer-2 >signer-2/output 2>&1 & SIGNER_2_PROCESS=$!
```

A signer listens only on its own computer. If the shop runs on another one, connect the two with a tunnel, for example with `ssh -L`.

### The shop

The shop has a wallet that takes the money. Its secret is a list of 12 words, the seed. Copy these words onto paper.

```sh
rgb-names wallet create --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" --wallet words
mv words/seed registrar/seed
rm -r words
```

Then write the terms, the prices and all other settings. [The settings of the shop](#the-settings-of-the-shop) explains every line. The folder `copy` belongs on another disk, because it helps to bring the shop back if this computer is lost. It holds none of the files that you make here. So keep the 12 words in `seed` and the password in `password` in another place too.

```sh
cp login zone.key test-dollar.rgb registrar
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
END
```

The part `names` makes the shop a nameserver too:

- It shows the log and the names to everybody, at the address where it sells them.
- It takes the signed invoices of the owners, checks each one, and writes the good ones into the [DNS](#the-dns-server) of its `domain`.
- With `lists` it also shows the list of all names, so that everybody can [keep a copy](#keep-a-copy-all-the-time).

Two lines of the part `sales` are a choice of the shop:

- `exchange` lets a buyer pay in the same transaction that hands over the name. For such an order the shop writes the name into the log before the money comes, and this costs the shop a fee. So the line also limits the open orders and their time. Without it every buyer pays first.
- `promiseRenewals` puts a promise into each offer: the next renewal for the same time costs no more than this one.

The wallet needs a little bitcoin. It pays the fees when money goes back to a buyer.

```sh
rgb-names-registrar wallet --folder registrar | tee wallet-address
bitcoin-cli -rpcwallet=miner sendtoaddress "$(sed -n "s/^address: //p" wallet-address)" 0.01
mine 1
```

```sh
rgb-names-registrar serve --folder registrar >registrar/output 2>&1 & REGISTRAR_PROCESS=$!
```

Last, the terms have to stand in the log. The log holds only their hash, a fingerprint of the text. The same line sets two numbers: the maximum term, which says how many blocks ahead a name can be paid, and the grace period, which says how many blocks are left for a late renewal. A signer never signs such a line without a person, so allow it at both signers first. Then order it at the shop.

```sh
rgb-names-registrar allow --folder signer-1 settings --term 55 --grace 8 --terms registrar/terms.txt
rgb-names-registrar allow --folder signer-2 settings --term 55 --grace 8 --terms registrar/terms.txt
rgb-names-registrar line --folder registrar settings --term 55 --grace 8 --terms registrar/terms.txt
```

The shop writes the line after the next block. Before it sends a line to Bitcoin, it shows the line to everybody, so no sale can stay hidden. At its start the shop warns you if the log does not hold the terms of its file.

```sh
mine 1
```

```sh
cat registrar/output
```

### The DNS server

The shop needs the DNS server that holds the domain, for example Knot DNS. The demo uses `tests/knot/knot.conf`. This server has to do three things:

- It signs the domain with DNSSEC, which protects DNS answers with signatures. The domain above it must know the key.
- The key in `zone.key` may change the TXT records below `user._bitcoin-payment` of the domain, and the one at `_rgb-names`. The first ones are the invoices of the names. The other one holds the address in `url`, so that a payer finds the log.
- The same key may read the complete domain with a zone transfer over TCP. The shop uses it to compare.

### The web server in front

The shop speaks HTTP without encryption, and listens only on its own computer. For the internet put a web server with a certificate in front of it, and write the address of this web server into `url`. Wallets refuse an address without `https://`, but for their own computer.

The web server passes on every question, also the one for `/.well-known/rgb-names.json`, which a wallet asks before it sends its first invoice.

All questions then come from the web server. So it must write the address of each client into a header, and the setting `clientHeader` of the part `sales` names this header, for example `x-forwarded-for`. Let nobody reach the port of the shop past the web server.

If a part of the shop fails, the whole program ends with an error. So let the computer start it again when it ends. It loses nothing and goes on where it stopped.

## Buy a name

Each person has a wallet, which is a folder. It knows the root, the address and the domain of the registrar. With your own wallet you run this command once and write your folder in the place of `"$person"`.

```sh
for person in anna ben carla; do
  rgb-names wallet create --wallet "$person" --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" \
    --core "$NODE" --core-login login --registrar "http://$REGISTRAR" --domain names.example \
    --rgb-proxy "$RGB_PROXY"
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

Anna and Carla also get test dollars. The registrar takes only money that has rested for some blocks, here three.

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

Then order the name with this price as the limit: `--at-most` is the most that the wallet pays, in units of the asset or in satoshis. The network fee comes on top. If the shop asks for more, the wallet pays nothing.

```sh
rgb-names wallet buy bakery --term 33 --currency "$ASSET" --at-most 60 --fee-rate 5 --wallet anna
```

Nothing is paid yet. First the shop writes the name into the log, with a token that it still holds itself. An empty entry behind it makes this line final. Repeat this command until it says 3, for the terms, the line and the empty entry. In its output the shop calls an entry an append:

```sh
grep -c "is in the network" registrar/output
```

```sh
mine 2
```

Now Anna's wallet sees the final line. It builds one transaction that moves the name to Anna and the money to the shop, and signs it. The shop signs last and sends it. So the money can move only together with the name.

```sh
rgb-names wallet advance --wallet anna
```

After two more blocks, with `mine 2` again, the name belongs to Anna:

```sh
rgb-names wallet advance --wallet anna
rgb-names wallet names --wallet anna
```

- **working**: the name is yours and can be paid.
- **final**: the registrar cannot take the sale back any more. This comes with the next entry in the log, whatever it is about.

On this test chain two blocks are enough. On a real chain a wallet waits for 6 confirmations before it believes a line, or for your own number in `--confirmations` of `wallet create`.

### Pay first

Ben takes the other way with `--pay-first`: the wallet pays at once, and the shop writes the line afterwards. A shop can sell in this way only, or for a longer time than in the other one. Until the line stands in the log, Ben has only the signed promise of the shop. In return the 12 words alone bring this name back later.

```sh
rgb-names wallet price flowers --term 33 --currency bitcoin --pay-first --wallet ben
```

```sh
rgb-names wallet buy flowers --term 33 --currency bitcoin --at-most 30000 --fee-rate 5 --pay-first --wallet ben
```

In this moment the shop has promised the name with a signature, and has taken the payment. It waits for three blocks:

```sh
mine 3
```

Then the shop writes the line into the log, and the line needs its two blocks. So wait until its output shows a new entry, and use `mine 2` again:

```sh
rgb-names wallet advance --wallet ben
rgb-names wallet names --wallet ben
```

A wallet never changes from one way to the other on its own.

## Publish the name

The wallet makes an invoice, signs it with the key of the name, and sends it to the registrar. The registrar checks the signature and writes the invoice into the DNS.

```sh
rgb-names wallet record publish bakery --wallet anna
```

Now everybody finds it. A DNS server needs a moment, so repeat the question if the answer is still missing.

```sh
rgb-names resolve bakery@names.example --network regtest --server "$DNS" --anchor "$DNS_ROOT"
```

This answer is as good as the domain, because its owner can write any invoice there. The full check proves who has signed the invoice. The DNS also says where the log is, so the program needs only the root and a Bitcoin node of its own. The line `proof from` shows where it got the log:

```sh
rgb-names resolve bakery@names.example --network regtest --server "$DNS" --anchor "$DNS_ROOT" \
  --root-id "$ROOT_ID" --core "$NODE" --core-login login
```

Nobody has to trust this address. If it is wrong, the program finds no log with this root, and says so.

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
rgb-names pay bakery@names.example --asset "$ASSET" --amount 10 --fee-rate 2 --wallet carla
```

**Start this command only once for each payment.** Each start pays again.

Then both wallets have to work. First Anna's wallet accepts the payment, with the same `wallet advance` as before. Then the one of Carla sends it, and after one block Anna has the money:

```sh
rgb-names wallet advance --wallet carla
```

If your wallet says `nothing is paid yet`, it had no small coin for the rest of your money and has just made one. Start the command again after the next block.

### What the program checks

| | Light check | Full check |
| --- | --- | --- |
| When | `rgb-names resolve`, or `rgb-names pay` with `--light` | `rgb-names pay` with the root of your wallet, or both commands with `--root-id` or `--full` |
| It checks | The signatures of the DNS | The log: who holds the name, until when, and that this holder has signed the invoice |
| It asks the DNS | Always. `--server` names the DNS server | Only if you name one with `--server` |
| You trust | The owner of the domain, who can show any invoice | Only your own Bitcoin node |

The full check finds out itself which invoice the holder has signed. For this it needs the log:

- **If the program has an address, it asks there.** Your wallet has the one of its registrar. `--nameserver` names another one, for example a copy.
- **If it has none, the DNS says where the log is.** For this it needs a DNS server with `--server`.

With `--server` the program also compares the signed invoice with the one in the DNS, and pays neither if they differ. This shows a wrong DNS, but then the owner of the domain can also stop your payment.

**The domain says which registrar you mean**, because another registrar can have sold a `bakery` too. So without a DNS server your wallet pays only names of the domains that you gave it with `--domain`. For a name of another registrar the program needs its root. The root can stand in a file, which `--full` names. An address in `nameservers` is only needed without a DNS server:

```json
{ "domains": { "names.example": { "root": "<64 digits>", "nameservers": ["https://names.example"] } } }
```

Take the root and the domain from the registrar itself, for example from its website, and never from the DNS or from an address that the DNS names. On the internet leave `--anchor` out, and the key of the public DNS counts. The full check of a name needs an own Bitcoin node with `--core` and `--core-login`, or an Electrum server that you trust with `--electrum` and `--trust-electrum`.

A free name needs neither a root nor a node. The name itself is the public key, and with it the program checks the signature of the invoice. For this it needs the address of a nameserver, from `--nameserver` or from your wallet. With `--server` alone it takes the invoice from the DNS, as in the light check.

## Renew a name

Every name ends at a block. `wallet names` shows it. The wallet does not renew by itself.

With the sale, this shop has promised the next renewal: the same time once more, for no more than the same price. The wallet keeps the signed promise and shows it:

```sh
rgb-names wallet status --wallet ben
```

A renewal has a price like a purchase. Ask for it and give it as the limit again. Ben needs less time than the promise is about:

```sh
rgb-names wallet price flowers --term 11 --currency bitcoin --renewal --wallet ben
```

```sh
rgb-names wallet renew flowers --term 11 --currency bitcoin --at-most 10000 --fee-rate 5 --wallet ben
```

Ben's wallet writes the new line of the log itself and puts the money into the same Bitcoin transaction. The shop signs last, so the money moves only together with the line. After two blocks `wallet names` shows the new end. The new blocks come behind the old end, so an early renewal loses nothing.

The transaction is a part of the public log, so everybody can see for ever which coins paid. With `--pay-first` the wallet pays in a transaction of its own, before the line, and then Ben has to trust the shop for some blocks. Anybody can renew a name for somebody else, with the ID of its token in `--token`.

If the shop asks for more than it has promised, or does not renew at all, the wallet says `the registrar broke its promise`. Nobody can force the shop, but everybody can [check the promise](#prove-a-payment).

## The registrar can disappear

Every name belongs to its owner until it ends, with or without the registrar. Only a sale and a renewal need the shop. Here the registrar stops everything:

```sh
kill "$REGISTRAR_PROCESS" "$SIGNER_1_PROCESS" "$SIGNER_2_PROCESS"
```

Now nobody shows the log. But it is not lost: the wallet of each owner keeps what it has read of it. Somebody only has to show it again, and this can be everybody. Dana has nothing to do with the registrar, and starts a nameserver, which is the program for a copy of the log:

```sh
mkdir dana && cp login dana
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
rgb-names nameserver check --config dana/nameserver.json
```

`logRoot` names the root. `rgb-names nameserver check` reads the settings with all their files and changes nothing. [The settings of a nameserver](#the-settings-of-a-nameserver) explains every line.

```sh
rgb-names nameserver run --config dana/nameserver.json >dana/output 2>&1 &
```

Wait until the file `dana/output` says `the chain and the log are read to the block …`. Dana's copy is still empty. Anna's wallet fills it as soon as it knows the address:

```sh
rgb-names wallet nameservers add "http://$COPY" --wallet anna
```

The wallet says `gave the nameserver … the part of the log that it lacked`, and sends the signed invoice of the bakery too. Dana's program believes nothing: it checks each line and the invoice with its own Bitcoin node.

Anna's wallet gives the log as it last read it. Ben's wallet has read one more line, its own renewal, and adds it:

```sh
rgb-names wallet nameservers add "http://$COPY" --wallet ben
```

Carla's wallet has no name and brings nothing, so it needs only the address. Anna's and Ben's wallets also say that they have no connection to the registrar, so all three forget its address:

```sh
rgb-names wallet nameservers add "http://$COPY" --wallet carla
for person in anna ben carla; do
  rgb-names wallet nameservers remove "http://$REGISTRAR" --wallet "$person"
done
```

Carla can still pay the bakery with the same commands as above.

- **A wallet knows the log only up to its last look.** `wallet run` looks at each new block, and `wallet advance` when you start it. While the newest lines are missing in the copy, the last name that it shows has to wait too. All names before it work.
- **Until somebody shows a copy, nobody can check a name.** Then nobody pays it by the full check, although it still belongs to its owner.
- **The DNS of the registrar stays as it was.** Whoever asks only this DNS gets the last invoice until it ends, even if the name has a new owner. So use the full check with `--nameserver` and the address of a copy, and leave `--server` out.

### Keep a copy all the time

A copy that runs while the registrar still answers is never behind, and it has the invoices of all names. It also helps when the registrar is silent or refuses an invoice. Dana adds one line to the settings, with the address of the registrar or of another copy:

```json
"mirrorOf": { "url": "https://names.example" }
```

- With `"lists": true` in its settings others can copy it in turn.
- For the internet a copy needs [a web server in front](#the-web-server-in-front), like the shop.
- With a `domain` and a DNS server of its own it also writes the invoices into the DNS there.

## Pass a name on

A name belongs to its token, which is an RGB asset that exists once, a UDA. Who gets the token gets the name. Nobody needs the registrar for this.

Anna sells the name `bakery` to Ben. Anna's wallet writes the name and the price into a file:

```sh
rgb-names wallet name offer bakery --price 20000 --currency bitcoin --out bakery-offer.json --wallet anna
```

This file goes to Ben, for example by mail. Ben's wallet checks the name in the log, says until when it is paid, and signs the payment into a second file:

```sh
rgb-names wallet name buy bakery-offer.json --currency bitcoin --at-most 20000 --fee-rate 5 --out bakery-payment.json --wallet ben
```

Nothing has moved yet. The second file goes back to Anna. Anna's wallet checks the price, signs last and sends one transaction that moves the name and the money:

```sh
rgb-names wallet name sign bakery-payment.json --wallet anna
```

After two blocks and `wallet advance` the name belongs to Ben. The invoice of Anna counts no more, so Ben publishes an own one:

```sh
rgb-names wallet record publish bakery --wallet ben
```

- **The two files are safe to send.** Without the signature of Anna's wallet nothing moves, and it signs only for the price of its own file.
- **Anna can let the time pass.** `--blocks` of `wallet name offer` says how many blocks the sale is open, and 144 are normal. After them the next `wallet advance` of Ben takes the money back with a transaction of its own, so that nobody can use the old payment any more. With `wallet give-up bakery` Ben can do this earlier. If Anna signs in the same moment, the name still comes.
- **Take a good `--fee-rate`.** Nobody can raise the fee of this transaction later.
- `it has no block yet` means that Ben's money is still on its way. Anna signs the same file after the next block.

A name can also go to somebody without a price. The new holder makes an invoice that takes only this token, and the old one sends the token there. Here Anna has bought one more name, `garden`, and gives it to Ben. Both wallets have to work, first the one that gets the name:

```bash
INVOICE="$(rgb-names wallet name invoice garden --fee-rate 2 --wallet ben)"
rgb-names wallet name sell garden "$INVOICE" --fee-rate 2 --wallet anna
rgb-names wallet advance --wallet ben
rgb-names wallet advance --wallet anna
rgb-names wallet name accept garden --wallet ben
```

## If something goes wrong

### One daily key is lost

Nothing stops for good, because two daily keys are left.

1. Put the spare key into the place of the lost one: copy it into the file `key` of that signer, and start the signer again. Now the shop sells again.
2. Make a new daily key. Then make a new log with it. This is the same work as for the first log, with the same rules and the same offline keys:

```bash
mkdir new-daily
NEW_DAILY="$(rgb-names-registrar key --new new-daily/key)"
rgb-names-registrar addresses --network regtest --daily "$NEW_DAILY" "$DAILY_2" "$DAILY_3" \
  --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3"
```

3. Pay both addresses with one payment, as before. All money of the old log moves to the new one. So the new link address needs at least as much as the new log address and the two old addresses together. Wait for two blocks.

```bash
rgb-names-registrar new-log --network regtest --rules "$RULES" --payment "$NEW_PAYMENT" --node "$NODE" \
  --node-login login --daily "$NEW_DAILY" "$DAILY_2" "$DAILY_3" --offline "$OFFLINE_1" "$OFFLINE_2" "$OFFLINE_3" \
  --folder registrar --after "$ROOT_ID" --out log-2.rgb
```

`--after` names the log that ends. For the first repair this is the root. For a later one it is the ID of the present log, which `rgb-names-registrar look --folder registrar` shows.

4. Now end the old log with a link, a last line that names the new log. The shop writes the request into a file:

```bash
rgb-names-registrar link --folder registrar --out request.json
```

5. Carry this file to two offline keys. Each one has a folder with its `key` and a file `settings.json`:

```json
{ "network": "regtest", "root": "<64 digits>", "keyFile": "key" }
```

The first command only shows what the request does. Read it, and compare the keys and the transactions. The second command signs it.

```bash
rgb-names-registrar offline --folder offline-1 --request request.json
rgb-names-registrar offline --folder offline-1 --request request.json --yes "$TRANSACTION" --out signature-1.json
```

6. Do the same with the second offline key. Then bring both files back:

```bash
rgb-names-registrar finish --folder registrar --request request.json --signatures signature-1.json signature-2.json
```

7. After two blocks write the new public key `$NEW_DAILY` into `keys` of the settings of both signers, in the place of the lost one. Copy the new secret key `new-daily/key` into the file `key` of the signer that has the spare key now, and bring the spare key back to its safe place. Then start both signers again. The root stays the same, and nobody else has to change anything.

### Two daily keys are lost or stolen

Do the steps 2 to 7 at once, with new keys in the place of the lost ones. If the keys are only lost, nobody can sell or renew until then. A thief with two daily keys can write into the log, for example sell names that nobody has. But the thief cannot take a name that is final and has not ended.

While a renewal waits for its block, the shop refuses the link, because the payer of the renewal could end it. Here you cannot wait, so add `--at-once` to the commands `link` and `finish`. If the payer ends the link after all, `look` shows an alarm, and you make the link again.

If no nameserver takes the link because their Bitcoin nodes want a higher fee, the shop raises an alarm and names the reason. Then make the link again with a higher fee: with `--fee 3000` it pays 3,000 satoshis.

### One offline key is lost

Make a new one, and start a new log with the other two and the new one. This changes who controls the log, so you have to say it twice: with `--new-offline-keys` when you make the log, and again at each offline key.

```bash
rgb-names-registrar new-log --network regtest --rules "$RULES" --payment "$NEW_PAYMENT" --node "$NODE" \
  --node-login login --daily "$DAILY_1" "$DAILY_2" "$DAILY_3" --offline "$OFFLINE_1" "$OFFLINE_2" "$NEW_OFFLINE" \
  --folder registrar --after "$ROOT_ID" --new-offline-keys --out log-2.rgb
rgb-names-registrar offline --folder offline-1 --request request.json --new-offline-keys
```

All other steps are the ones above. If two offline keys are lost, the log still works, but it can never get new keys. So replace the first lost key at once.

### The offer key is stolen

A thief with this key can promise names in your place and take the money for them. The thief cannot write into the log and cannot take a name. Make a new key, allow it at both signers and order it at the shop, which must run:

```bash
mkdir new-offer
NEW_OFFER_KEY="$(rgb-names-registrar key --new new-offer/key)"
rgb-names-registrar allow --folder signer-1 key "$NEW_OFFER_KEY"
rgb-names-registrar allow --folder signer-2 key "$NEW_OFFER_KEY"
rgb-names-registrar line --folder registrar key "$NEW_OFFER_KEY"
```

When the line has its two blocks, copy the new key into the file `key` of the shop and start it again. A next log still takes the old `$RULES`, with the first offer key in them.

### The computer of the shop is lost

Make the folder again with every file that its settings name: the settings, the key, the 12 words, the password of the copy, `login`, `zone.key`, the terms, the files of the assets, and an empty folder for the wallet. The copy holds none of them. Then fill the folder from the copy, and start the shop:

```bash
rgb-names-registrar take-copy --folder registrar
```

The signed invoices of the names do not stand in this copy. A wallet that runs notices within an hour that its invoice is missing, and sends it again.

Never run two shops with the same keys.

### The money of the log runs out

This command says what happened last, and how many lines the money still pays for:

```bash
rgb-names-registrar look --folder registrar
```

To add money, pay to the log address, and name this payment with its transaction ID and its output number. The next line takes it. Without this command the program never touches such a payment.

```bash
rgb-names-registrar refill --folder registrar --coin "$TRANSACTION:0"
```

### A payment goes wrong

- **The wallet pays only an answer of the shop that it has checked.** If the shop refuses the order or the payment, the wallet says `refuses` or `refused` with a word, and the money is free. `late` means that the time to pay is over. `taken` means that the name has another buyer. `open-orders` means that too many names wait for their payment, so try again later. `in-stock` with a number means that the shop sells this name only for so many blocks or more. `exchange` means that the shop sells only with `--pay-first`.
- **Money that has just arrived** has to rest for some blocks before a shop takes it. The wallet says `the money of the payment moved a short time ago`, keeps the payment, and hands it in again.
- **In an exchange the money moves only together with the name, and in a renewal only together with the new line.** If the shop never signs, the wallet takes the money back after the last block for the payment, and pays one more fee for this. The wallet says that the payment `has no signature of the seller`, or for a renewal that it `takes its money back`. It has to run for this, so call `wallet advance` or leave `wallet run` on while a payment waits.
- **Another line can come before a renewal.** Then nothing was paid. The wallet says `another line went into the log first`, and builds the payment again by itself. If the shop has already said yes, the wallet says that the payment `is over` with the word `void`. The order ends when the other line has its confirmations. Then order the renewal again.
- **The shop names the lowest fee rate for a renewal,** and `wallet price` prints it with `--renewal`. If your `--fee-rate` is lower, the wallet pays nothing and says `the registrar takes the renewal only at a fee rate of` so many satoshis. Without `--fee-rate` this happens only above 10 satoshis, and only if the rate is more than twice the estimate of your server. If you agree to the rate, order the renewal again with this `--fee-rate`.
- `a purchase in units also needs one bitcoin coin` means that the wallet has test dollars, but no bitcoin coin that is large enough for the fee, or for the fee of taking the payment back. Send it some.
- **A payment that comes first, and too late, goes back by itself.** The shop sends it to the wallet that paid. From bitcoin it takes the fee of this transaction off. The wallet then says how much the shop paid back, and how much of the payment is missing.
- **Money without an order stays where it is.** Never send money by hand to an address of the shop. Always use `wallet buy` or `wallet renew`.
- **An order that is not paid** ends with `give-up`. A payment of `wallet send` without a block comes back with `take-back`. The same command gives a higher fee to a transaction that takes money back:

```bash
rgb-names wallet give-up garden --wallet anna
rgb-names wallet take-back "$TRANSACTION" --fee-rate 20 --wallet anna
```

- **The registrar takes the money and writes nothing.** The wallet says `the registrar broke its promise`. Then [prove your payment](#prove-a-payment).

### A nameserver is silent

- **The shop** shows its lines itself. If its settings name other nameservers too, each one gets the new line. One that is silent stops nothing, and gets the line later, when it answers again. The shop asks each one again once an hour, so one that has lost its data gets everything back. The output of the shop says which one stays behind. If no nameserver at all has the line, the shop waits, and says so.
- **A wallet** needs the log from one nameserver before it pays the shop, and this can be the shop. If none answers, it signs nothing and says `needs the log from a nameserver, and none gave it`. The order waits until the shop is back, or until you end it with `give-up`. A new invoice can wait up to one day for a silent nameserver. Take it out, and add another one:

```bash
rgb-names wallet nameservers remove https://silent.example --wallet anna
rgb-names wallet nameservers add https://nameserver.example --wallet anna
```

- `may lack a part of the log` means that a nameserver gave no answer, or did not take everything from the wallet. The wallet says why. After the next block `wallet run` asks it again by itself. Without `wallet run`, start `wallet advance` again then.
- **A payer** can name a copy with `--nameserver`.

## Restore a wallet

Two things bring a wallet back: its 12 words, and its newest backup file. Keep both away from the computer.

```sh
cp ben/seed ben-words
openssl rand -hex 16 >ben-password
rgb-names wallet backup --out ben.backup --password-file ben-password --wallet ben
```

- The words alone bring back the bitcoin, and each name that this wallet has bought with `--pay-first` and never moved. They do not bring back test dollars, or a name that has moved to this wallet: from an exchange with the shop or from another person.
- The file does not hold the words. You need both, and the password.
- The file does not hold the log. The new wallet reads it from a nameserver, so somebody has to show it.
- **Only the newest file is good.** The wallet says `an asset moved, so make a new backup file` each time when the old one is out of date.

```sh
rm -r ben
rgb-names wallet restore --seed ben-words --backup ben.backup --password-file ben-password --wallet ben \
  --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" --core "$NODE" --core-login login \
  --registrar "http://$REGISTRAR" --domain names.example --rgb-proxy "$RGB_PROXY" --nameserver "http://$COPY"
```

A restore goes into a new folder. Name all servers and the domain again, because the file does not hold them. Never use two copies of one wallet.

- Publish each name again with `wallet record publish`.
- The new wallet can say that some outputs can hold an asset that it does not know. An output is a place for money in Bitcoin. Until you answer, the wallet sends no asset and buys no name. If the file was the newest one, these outputs are empty, and this command ends the wait. If not, look for a newer file first, because the asset in such an output can get lost.

```bash
rgb-names wallet accept-loss --wallet ben
```

## Prove a payment

Anna can prove to everybody what the registrar has promised and what Anna has paid. This matters for a payment that came first, and for a promise to renew. It also works after the registrar has disappeared.

```sh
rgb-names wallet payment proof bakery --out payment.json --wallet anna
```

Whoever gets the file needs the root, a log and a Bitcoin node, but no wallet. It needs a payment with three blocks.

```sh
rgb-names wallet payment check payment.json --network regtest --root-id "$ROOT_ID" --electrum "$ELECTRUM" \
  --core "$NODE" --core-login login --nameserver "http://$COPY"
```

The line `entry` says if the registrar has kept the promise:

- `stands in the log`: it has.
- `waits` or `not in the log`: the line needs more blocks, or the registrar still has time.
- `missing`: the time is over, and there is no line.
- `not proven`: this copy of the log can be an old one, so ask another one.

The line `renewal` shows a promise to renew, and from which block on it counts. With `--registrar` and the address of the shop the program also asks the shop for this renewal, and says if the shop keeps its promise.

## When a name ends

The full check shows the last block of a name:

```sh
rgb-names resolve bakery@names.example --network regtest --root-id "$ROOT_ID" --nameserver "http://$COPY" \
  --core "$NODE" --core-login login | tee answer
```

```sh
END="$(sed -n "s/^end of the name: block \([0-9]*\);.*/\1/p" answer)"
mine "$((END + 1 - $(bitcoin-cli getblockcount)))"
```

After this block nobody can pay the name any more, and the program refuses with `the term of the name has ended`. The grace period starts, and `wallet status` shows it. In this time only a renewal can save the name. After it everybody can buy the name.

## All settings

Each program reads one JSON file. It refuses a line that it does not know. A path starts at the folder of the file.

### The numbers of the rules

They stand in `spec/regtest.json`. All times are in blocks. `spec/recommended.json` has numbers for a real chain, where 52,560 blocks are about one year.

| Setting | Meaning | Here |
| --- | --- | --- |
| `smallestDepth` | A line of the log counts after so many blocks, or later if a reader asks for more | 2 |
| `smallestLabel`, `largestLabel` | The length of a name in letters | 1, 63 |
| `maximumTerm` | A name can be paid so many blocks ahead. `first` counts from the start. A line of the registrar can change it later, but not below `smallest` or above `largest` | 55, 11 to 110 |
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
| `confirmationDepth` | A line counts for this program after so many blocks. Without it 6, and on a test chain the smallest number of the rules. All other programs of this guide have the same setting |
| `listen` | The address of this program, only on its own computer |

The folder of an offline key has only `network`, `root` and `keyFile`, and `confirmationDepth` if you want.

### The settings of the shop

`settings.json` in the folder of the registrar has three parts. `log` is for the lines of the log:

| Setting | Meaning |
| --- | --- |
| `network`, `root`, `node` | As for a signer |
| `signers` | The addresses of the two signers |
| `nameservers` | The addresses of other nameservers, which get each new line too. You can leave it out if the part `names` is there |
| `feeRate` | A line pays so many satoshis for each virtual byte. With 2, a line costs about 430 satoshis. A payer who writes the line of a renewal pays at least the same rate. If you set a lower rate, a line that the signers have already signed with a higher fee still goes out with it |
| `confirmationDepth` | As for a signer |
| `copy` | A folder on another disk, which gets a copy of everything important. You can leave it out |

`sales` is for the sale:

| Setting | Meaning |
| --- | --- |
| `listen` | The address of the shop, only on its own computer |
| `clientHeader` | The header in which the web server names the client. Leave it out without a web server |
| `questionsPerMinute` | One client can ask so many questions for a price, an order or a payment in a minute, and 16 at one time. Questions for the log and the names count for `limits` in the part `names` |
| `offerKeyFile` | The file with the secret offer key |
| `termsFile` | The text with the terms. Its hash has to stand in the log |
| `refusedNames` | Names that the shop does not sell. It renews them only if it has promised to |
| `termUnit` | The smallest time in blocks. Buyers can take it once, twice and so on |
| `bitcoin` | The price of one `termUnit` in satoshis. Without it the shop takes no bitcoin |
| `assets` | The RGB assets that the shop takes. Each has its `id` with 64 digits, `units` as the price of one `termUnit`, and `contractFile`, the file of the asset. An asset that is locked on another chain also has `chain` with the `id` and the `server` of this chain |
| `confirmations` | A payment counts after so many blocks |
| `payBlocks` | A buyer has so many blocks to pay |
| `appendBlocks` | The shop has so many blocks to write the line. After them the money goes back. It must be more than `confirmations` and one, and at most 144 |
| `lowestFeeRate` | The shop refuses a payment with fewer satoshis for each virtual byte |
| `exchange` | The shop hands over the name and takes the money in one transaction. Without it every buyer pays first. `openOrders` names can wait for their payment and its block, and `openOrdersPerClient` of them for one client: an IPv4 address, or an IPv6 network of 56 bits. A buyer has `payBlocks` blocks after the last block for the line. `largestTerm` is the longest time of such a sale in blocks |
| `promiseRenewals` | With `true` each offer promises the next renewal for the same time and no higher price. The shop keeps such a promise also after a change of its prices |
| `wallet` | The wallet of the shop: its `folder`, its 12 words in `seedFile`, and the Electrum server in `electrum` |
| `copyPasswordFile` | The password for the wallet in the copy. It stands here only together with `copy` |

`names` makes the shop a nameserver. It takes the settings of the next table, but for five of them that follow from the other two parts: `network`, `logRoot`, `confirmationDepth`, `listen` and `clientHeader`. Without `source` it asks the node of the part `log`, and without `database` its file is `names.db`.

### The settings of a nameserver

They stand in the part `names` of the shop, and in the file of a copy.

| Setting | Meaning | Without it |
| --- | --- | --- |
| `network` | The Bitcoin network, here `regtest` | needed |
| `domain` | The domain behind the names. It needs `dns` too | no DNS |
| `url` | The address that clients use. It starts with `https://` and has no slash at the end. An address of this computer can start with `http://`, but with a `domain` it is good only for a test | needed |
| `listen` | The address of this program | `127.0.0.1:8353` |
| `database` | The file for all data. The program makes it | needed |
| `logRoot` | The registrar: `id` is the root, and `file` is the file of the first log. Without `file` the log comes from the shop, from `mirrorOf` or from the wallets | only free names |
| `freeRoot` | Show free names too | `true` |
| `source` | The own Bitcoin node as `core` with `url` and `loginFile`. A log needs it | none |
| `dns` | The DNS server of the domain as `server`, and `keyFile` with its key as `hmac-sha256:NAME:SECRET` | no DNS |
| `mirrorOf` | Copy the nameserver with this `url`, and ask it every `pollSeconds` | no copy, 60 |
| `pollSeconds` | Seconds between two looks for a new block | 10 |
| `confirmationDepth` | A line of the log counts after so many blocks | 6, and on a test chain the smallest number of the rules |
| `compareSeconds` | Seconds between two comparisons of the DNS with the database | 3600 |
| `unknownSeconds` | Without a Bitcoin node the names leave the DNS after so many seconds | 86400 |
| `lists` | Show the list of all names to everybody. A nameserver that others copy needs it, the copy itself does not | `false` |
| `clientHeader` | The header in which the web server names the client | none |
| `limits` | What strangers can use up, see below | the defaults |

`source` can also name an `electrum` server with `address` and `trusted`, but a nameserver of a log takes only `core`.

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
| `aliases` | All free names of this nameserver | 100000 |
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
| `--network`, `--root-id` | The network, and the root of the registrar |
| `--electrum` | The Electrum server, which shows the coins of the wallet. Take electrs 0.12 or newer, which needs Bitcoin Core 31 or newer. With `--trust-electrum` an older version answers too slowly for a long log |
| `--trust-electrum` | Believe this server also about names. Use it only without an own Bitcoin node |
| `--core`, `--core-login` | The own Bitcoin node, and the file with `user:password`. It shows who holds a name |
| `--registrar` | The address of the shop. Without it the wallet cannot buy or renew |
| `--rgb-proxy` | The mailbox for assets. Without it the wallet cannot send or get one |
| `--nameserver` | Where the wallet reads the log and sends its invoices. Repeat it for each one. Without it this is the shop. If you name a copy, name the shop too, because only the shop writes into the DNS |
| `--domain` | A domain whose names are from this registrar. Repeat it for each one. The wallet pays such a name without a DNS server |
| `--chain` | A server of another chain, for an asset that is locked there |
| `--confirmations` | A line of the log counts for this wallet after so many blocks. Without it 6, and on a test chain the smallest number of the rules. `rgb-names resolve`, `rgb-names pay` and `rgb-names wallet payment check` take it too |
| `--seed` | A file with 12 words. Without it `wallet create` makes new ones |
| `--backup`, `--password-file` | Only for `wallet restore`: the backup file and the file with its password |
