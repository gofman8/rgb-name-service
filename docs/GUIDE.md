# Guide

A name such as `alice@names.example` stands for an instruction how to pay its owner with RGB assets. The owner registers the name with a Bitcoin payment and signs a record with the invoice. A publisher puts the record into the DNS. A payer types the name, and the program finds the invoice, checks it and pays.

The software runs on Bitcoin regtest only, which is a test chain on your own computer. It has no external audit. Do not use it with real money.

## The programs

Everything is one program, `rgb-names`. Each group of commands is for one task:

- `rgb-names root` makes and shows a root. A root is an RGB contract that fixes the prices, the terms and all other rules for names. Nobody can change it later, not even its maker.
- `rgb-names wallet` is the wallet of an owner or a payer, in one folder. It registers, renews, buys and sells names, publishes their records, and receives and sends RGB assets.
- `rgb-names publisher` is the server of an operator. It checks the proof of each name, puts the record into the DNS zone of its domain, and gives the proofs to everybody over HTTP. A mirror is a publisher that copies the proofs of another one.
- `rgb-names resolve` finds the invoice of a name and checks it. It pays nothing.
- `rgb-names pay` does the same and then pays the invoice from a wallet.
- `rgb-names token` computes the contract ID of the token of a name.

Each command explains its options with `--help`.

The program needs other servers: a Bitcoin node, an Electrum server, an RGB proxy, which passes transfers from wallet to wallet, and a recursive DNS server. The demo starts all of them.

## Run the demo

You need Docker, Rust with `rustup`, and Python 3, on macOS or Linux. Start Docker. Then run this in the folder of the repository:

```
scripts/demo.sh
```

The first start takes some minutes, because cargo builds the program and Docker loads the services. Later the demo takes one to two minutes. It shows one sentence, the exact command and its result for each step, and it stops with an error if a result is not the expected one. At the end it stops everything that it started and deletes its folder. Ctrl-C does the same at any time.

To try commands of your own, keep the services running:

```
scripts/demo.sh --keep
```

At the end the demo then prints a line that you type into a second terminal. After it the names below, such as `$NODE`, and the commands `rgb-names` and `regtest` work there. Ctrl-C in the first terminal stops the services and deletes the folder.

A second demo or a test on the same computer needs other ports. Give it a number from 1 to 9, for example `RNS_SLOT=1 scripts/demo.sh`.

## The demo step by step

These are the commands of the demo in their order. They use these names:

- `$NODE`, `$ELECTRUM`, `$RGB_PROXY`: the Bitcoin node, the Electrum server and the RGB proxy.
- `$PUBLISHER`: the address of the publisher.
- `$DNS`, `$DNS_ROOT`: the recursive DNS server that a payer asks, and the root key of its DNS. On the internet you leave `--anchor` out, and the keys of the public DNS root count.
- `$ROOT_KEY`: the public key of the operator. The payments for names go to addresses that come from this key.
- `node-login`: a file with `user:password` for the node. The programs read secrets from files, never from the command line.

`regtest` is a small helper that exists only in the demo. It mines blocks, gives away test coins and issues a test asset. With `--fee-rate 2` a transaction pays 2 satoshis for each virtual byte, because the test chain has no estimate of fees.

### 1. The rules and the publisher

The operator makes the root once. `numbers.json` holds the numbers of `spec/regtest.json` with an earlier start height. The contract ID names this root everywhere: in the configuration of the publisher and in the local file of a payer.

```sh
rgb-names root issue --parameters numbers.json --network regtest --root-key "$ROOT_KEY" --timestamp "$(date +%s)" --out root.rgb
rgb-names root show root.rgb | grep -E "length 5|^term unit|^minimum commit|^confirmation"
```

The first command checks the configuration, the second one starts the publisher. [Run a publisher](#run-a-publisher) explains the configuration.

```sh
rgb-names publisher check --config publisher.json
rgb-names publisher run --config publisher.json >publisher.log 2>&1 &
cat publisher.log
```

### 2. The wallets of Alice and Bob

Each wallet is one folder with its own seed. `--publisher` names a publisher for the records of this wallet, and you can repeat it. Alice gets coins for the price and the fees.

```sh
rgb-names wallet create --wallet alice-wallet --root root.rgb --electrum "$ELECTRUM" --core "$NODE" --core-login node-login \
    --rgb-proxy "$RGB_PROXY" --publisher "$PUBLISHER"
regtest coins "$(rgb-names wallet address --wallet alice-wallet)" 100000
```

Bob gets coins for fees and 1000 units of a test asset. `$asset` is its ID. The wallet can receive RGB assets of the schemas NIA (amounts) and UDA (one token), but it issues none.

```sh
rgb-names wallet create --wallet bob-wallet --root root.rgb --electrum "$ELECTRUM" --core "$NODE" --core-login node-login \
    --rgb-proxy "$RGB_PROXY"
regtest coins "$(rgb-names wallet address --wallet bob-wallet)" 100000
regtest mine 1
asset=$(regtest asset bob-wallet 1000)
rgb-names wallet assets --wallet bob-wallet
```

### 3. Alice registers the name "alice"

A registration takes two transactions. The commit hides the name. The claim pays the price some blocks later and shows that Alice was first. Without the commit somebody who sees the claim could take the name before it confirms.

`wallet advance` takes the open work of a wallet one step further. Here it sends the claim, and two blocks later it takes the token of the name. In daily use `wallet run` does this by itself.

```sh
rgb-names wallet register --wallet alice-wallet alice --fee-rate 2
regtest mine 3
rgb-names wallet advance --wallet alice-wallet
regtest mine 2
rgb-names wallet advance --wallet alice-wallet
rgb-names wallet names --wallet alice-wallet
```

### 4. Alice publishes how to pay her

A record holds an invoice for RGB payments. The wallet signs it and sends it to the publisher with the proof that Alice holds the name.

```sh
rgb-names wallet record publish --wallet alice-wallet alice
```

Now everybody can find the invoice. The publisher needs about one second for the DNS. If the program finds no record yet, start it again. The first command uses the light mode, the second one the full mode. [What the two modes prove](#what-the-two-modes-prove) explains the difference.

```sh
rgb-names resolve alice@names.example --server "$DNS" --anchor "$DNS_ROOT" --network regtest
rgb-names resolve alice@names.example --server "$DNS" --anchor "$DNS_ROOT" --network regtest \
    --full domains.json --core "$NODE" --core-login node-login
```

`domains.json` is the local file of the payer. It names the root and a publisher for each domain.

### 5. Bob pays the name

Bob knows only the name, the asset and the amount. `pay` finds the invoice, checks it in the mode that you choose, and hands the transfer to the wallet of Alice. Do not start it twice for one payment, because each start pays.

An RGB payment needs both wallets. The wallet of Alice accepts the transfer, and only then the wallet of Bob sends the Bitcoin transaction. After one block the units belong to Alice. Bob can send the rest of his units again after his wallet has seen this block. Before it, the program says how many units he can send now and how many wait.

```sh
rgb-names wallet assets --wallet alice-wallet
rgb-names pay alice@names.example --wallet bob-wallet --asset "$asset" --amount 25 --fee-rate 2 \
    --server "$DNS" --anchor "$DNS_ROOT" --full domains.json --core "$NODE" --core-login node-login
rgb-names wallet advance --wallet alice-wallet
rgb-names wallet advance --wallet bob-wallet
regtest mine 1
rgb-names wallet advance --wallet bob-wallet
rgb-names wallet advance --wallet alice-wallet
rgb-names wallet assets --wallet alice-wallet
```

A payment needs a small bitcoin output for the rest of the units. The wallet creates this output by itself when its first units arrive, so give it a little bitcoin before. If a payment comes before the next block, it ends with `the wallet has no free coloured output` and pays nothing. Wait for one block and repeat it.

### 6. A free name

A free name is a public key, written with letters and digits. It needs no registration, no payment and no token, and it never ends. But nobody can remember it, and it cannot be sold. A wallet has 100 of them; `--index` chooses one.

```sh
free_name=$(rgb-names wallet alias --wallet alice-wallet)
rgb-names wallet record publish --wallet alice-wallet "$free_name"
rgb-names resolve "$free_name@names.example" --server "$DNS" --anchor "$DNS_ROOT" --network regtest --full domains.json
rgb-names pay "$free_name@names.example" --wallet bob-wallet --asset "$asset" --amount 7 --fee-rate 2 \
    --server "$DNS" --anchor "$DNS_ROOT" --full domains.json
rgb-names wallet advance --wallet alice-wallet
rgb-names wallet advance --wallet bob-wallet
regtest mine 1
rgb-names wallet advance --wallet bob-wallet
rgb-names wallet advance --wallet alice-wallet
rgb-names wallet assets --wallet alice-wallet
rgb-names wallet assets --wallet bob-wallet
```

### 7. Alice sells the name to Carol

Who holds the token holds the name. So a sale is a transfer of the token to an invoice of the buyer. The invoice takes only the token of this name. The program does not move the money for the sale, so agree first how the buyer pays.

```sh
rgb-names wallet create --wallet carol-wallet --root root.rgb --electrum "$ELECTRUM" --core "$NODE" --core-login node-login \
    --rgb-proxy "$RGB_PROXY" --publisher "$PUBLISHER"
invoice=$(rgb-names wallet name invoice --wallet carol-wallet alice)
rgb-names wallet name sell --wallet alice-wallet alice "$invoice" --fee-rate 2
rgb-names wallet advance --wallet carol-wallet
rgb-names wallet advance --wallet alice-wallet
regtest mine 2
rgb-names wallet name accept --wallet carol-wallet alice
rgb-names wallet advance --wallet alice-wallet
```

The term goes on for Carol: she does not pay the operator again before it ends. The record of Alice ended with the sale, and Carol publishes her own one.

```sh
rgb-names resolve alice@names.example --server "$DNS" --anchor "$DNS_ROOT" --network regtest
rgb-names wallet record publish --wallet carol-wallet alice
rgb-names resolve alice@names.example --server "$DNS" --anchor "$DNS_ROOT" --network regtest
```

Carol bought the name, so her seed words alone do not bring it back. She has to make a backup file now.

### What the messages of the wallet mean

- `settled` counts the units that belong to the wallet for good. `spendable` counts those that it can send now.
- `has no confirmation yet`: the transfer waits for the other wallet or for a block.
- `published: the record 1 is valid before the Unix time ...`: all is well, and there is nothing to do until then. The date in UTC stands beside each Unix time.
- `created a free coloured output for the next transfer`: the wallet has set aside a small bitcoin output, because an RGB transfer needs one for the rest of the asset. If the wallet has too little bitcoin for it, `advance` says how much it takes.
- `received assets look like the tokens of ...`: somebody sent the wallet a token, and the wallet has not checked its name. `rgb-names wallet name accept` checks one name.
- `an asset moved, so make a new backup file`: older backup files do not hold the present state. [Seed and backup](#seed-and-backup) explains this.
- `signed by: a record key under ...`: the holder of the name has allowed this key to sign records. The key of the token itself signs only this permission.
- `root` of a free name is always the same contract. It has no operator and no prices.

## What the owner of a name has to know

### Let the wallet run

A wallet works only while its program runs. `rgb-names wallet advance` takes all open work one step further and ends. `rgb-names wallet run` does the same after each new block until you stop it:

```sh
rgb-names wallet run --wallet alice-wallet
```

Run it all the time, or at least `advance` often, for these reasons:

- **Payments wait for you.** The transaction of a payer goes to Bitcoin only after your wallet has accepted the transfer, and then the wallet of the payer has to run once more. A payment that nobody accepts ends after one hour, and the payer keeps the asset.
- **Invoices end.** The invoice in a record is valid for 14 days; `--hours` of `wallet record publish` changes this, up to 719 hours. It takes at most 100 payments. The wallet signs a new record when a quarter of the time or of the payments is left, but only if it runs. After the end the name has no record in the DNS.
- **The name ends too.** `rgb-names wallet names` prints the height until which the name resolves. The wallet does not renew a name by itself. After the term comes a grace period: the name does not resolve, but a renewal still saves it. After that everybody can register it.

```sh
rgb-names wallet renew --wallet alice-wallet alice --units 1
```

### When a transaction does not confirm

The wallet spends only confirmed bitcoin. So a second payment can have to wait for the block with the first one.

A transaction with a low fee can wait for a long time. Do not pay again with another program. `rgb-names wallet send` prints the ID of its payment, and `advance` and `run` send an open payment again until it is confirmed. You can do two things:

- **Raise the fee.** Repeat the same `send`, `register` or `renew` with a higher `--fee-rate`. The same amount to the same address is one payment until it is in a block.
- **Take the bitcoin back.** `take-back` replaces an open payment by one to your own wallet. `give-up` ends a registration before its claim is confirmed.

```sh
rgb-names wallet take-back --wallet alice-wallet 5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456 --fee-rate 20
rgb-names wallet give-up --wallet alice-wallet bobby --fee-rate 20
```

Without `--fee-rate` the first version of a transaction pays the estimate of your servers. After that:

- **A registration or a renewal** follows a higher estimate, but only as long as the fee is not higher than the bitcoin that the transaction moves. `advance` and `run` tell you if the estimate is higher, and a call with `--fee-rate` pays more.
- **A claim, and a renewal in the grace period,** have a deadline. Their fee follows each estimate up to 300 satoshis for a virtual byte.
- **An open `send`** keeps its fee until you repeat it with a higher `--fee-rate`.
- **`take-back` and `give-up`** pay only the smallest step more than the transaction that they replace. If that one is stuck because of its fee, give a `--fee-rate`.

### Seed and backup

The file `seed` in the folder of the wallet holds the seed words. Keep a copy that nobody else can read. A backup file is the second thing that you need:

```sh
rgb-names wallet backup --wallet alice-wallet --out alice-1.backup --password-file password
```

- **The seed words alone do not bring back everything.** They bring back the bitcoin, and a name that this wallet registered itself and never moved. They do not bring back a name that you bought, and no other RGB asset: this data is only in the folder of the wallet and in a backup file.
- **The seed does not know your names.** Write them down. A restore needs each one with `--name`.
- **The seed is not in the backup file.** You need both, and the password.
- **Only the newest backup file is good.** Each asset that you send makes all older files useless, and the wallet refuses such a file. A file from before a payment or a purchase does not hold what you received. The program tells you when an asset moved and a new file is needed.

```sh
rgb-names wallet restore --wallet new-wallet --root root.rgb --electrum "$ELECTRUM" --core "$NODE" --core-login node-login \
    --rgb-proxy "$RGB_PROXY" --publisher "$PUBLISHER" --seed seed --name alice --backup alice-1.backup --password-file password
```

A restore goes into a new folder. Use only this folder from then on, and never two copies of one wallet.

- **Name your servers again.** The backup file does not hold them. A wallet without an RGB proxy cannot receive or send an asset, and only a new restore can add one.
- **Publish each record again** with `wallet record publish`. The new wallet does not renew a record of the lost one.
- **Free the assets.** The new wallet lists outputs that can hold an asset that it does not know, and moves no asset. With the newest backup file they are empty, and `accept-loss` ends the lock. With an older file, or without one, they can hold an asset that you received: look for a newer file first, because after `accept-loss` a send can destroy it.

```sh
rgb-names wallet accept-loss --wallet new-wallet
```

A restore with `--core` waits until the Electrum server has all blocks of your node. Without your own node, only this server shows what the wallet holds. If the server is behind, it can hide a payment that is not in the backup file, and a later send can then destroy these units.

### Publishers

Name more than one publisher, so that your name does not depend on one server. The wallet gives each record to all of them.

- **A silent publisher delays a new record.** Each record has a number, and the wallet asks all its publishers for the last one before it signs the next. If one of them does not answer, the wallet waits for it and says which one it is. After one day, or earlier if the invoice is short, it signs the new record for the others. A withdrawal does not wait. When the publisher answers again, it gets the newest texts.
- **A slow publisher rests.** If a publisher takes longer than ten seconds for a name, the wallet asks it again only after five minutes or more, so that other commands can use the wallet meanwhile. A new `record publish` or `record withdraw` asks it at once.
- **Take a publisher out if it stays silent.** The list can change at any time. A removed publisher can still show the last record that it has until this record ends.

```sh
rgb-names wallet publishers show --wallet alice-wallet
rgb-names wallet publishers add --wallet alice-wallet https://publisher.example
rgb-names wallet publishers remove --wallet alice-wallet https://publisher.example
```

## What the two modes prove

| | Light mode | Full mode |
| --- | --- | --- |
| You need | A recursive DNS server | Also a local file with the root of the domain, and a Bitcoin node with `-txindex` and `-blockfilterindex` |
| It checks | The DNSSEC signatures from the DNS root to the record, and the invoice: its network and its end | Also the proof of the name: the root, the payments, the token, and the signature of its holder on this same record |
| It does not show | Who holds the name. The publisher and the owner of the domain can show an invoice of their own | That no newer record exists. A publisher can show an older one until it ends |
| If something is wrong | A wrong invoice from the publisher looks good | The program refuses it and pays nothing |

- `rgb-names resolve` and `rgb-names pay` use the light mode, and with `--full` the full mode.
- Both check the DNSSEC proof, and `--show-proof` prints it too.
- Get the root file and its contract ID from a source that you trust, and not from the DNS or the publisher.
- With `--electrum` instead of `--core` the full mode trusts this server: it can hide a payment. The result then names it after `on trust of`.
- A free name needs no node and no root file in the full mode, because the name itself is the key.

## Run a publisher

A publisher needs a root file, a Bitcoin node, a DNS server for its domain, and one configuration file. `check` reads the configuration with its files and asks no server. `run` serves until Ctrl-C or SIGTERM.

```sh
rgb-names publisher check --config publisher.json
rgb-names publisher run --config publisher.json
```

`check` also reads the files that the configuration names and changes none. So run it as the same user as the publisher, and with a running node if `loginFile` is the cookie file of the node.

This is the configuration of a publisher with a zone:

```json
{
  "network": "regtest",
  "domain": "names.example",
  "url": "https://publisher.example",
  "database": "publisher.sqlite",
  "paidRoot": { "file": "root.rgb", "id": "<contract ID of the root>" },
  "source": { "core": { "url": "http://127.0.0.1:18443", "loginFile": "node-login" } },
  "dns": { "server": "127.0.0.1:53", "keyFile": "zone-key" },
  "clientHeader": "x-forwarded-for"
}
```

Every key, with its default if it has one. A path counts from the folder of the configuration file. The program refuses a key that it does not know.

| Key | Meaning |
| --- | --- |
| `network` | The Bitcoin network of the roots, here `regtest` |
| `domain` | The domain behind the names. It stands together with `dns`; a mirror can leave out both |
| `url` | The public address of the HTTP interface, without a slash at the end |
| `listen` | The address and port where the program listens. Default: `127.0.0.1:8353` |
| `database` | The database file. The program makes it |
| `paidRoot` | The root of the readable names: its `file` and its contract `id`. Without it the publisher serves only free names |
| `freeRoot` | Serve free names. Default: `true` |
| `source` | Where Bitcoin data comes from; a paid root needs it. Either `core` with the `url` of a node with `-txindex` and `-blockfilterindex` and a `loginFile` with `user:password`, or `electrum` with an `address` as `host:port` and `trusted` |
| `dns` | The `server` of the zone as `IP:port`, and a `keyFile` with its TSIG key as `hmac-sha256:NAME:SECRET` |
| `mirrorOf` | Copy the names of another publisher: its `url`, and `pollSeconds` between two questions. Default: 60 |
| `pollSeconds` | Seconds between two questions for a new block. Default: 10 |
| `compareSeconds` | Seconds between two comparisons of the zone with the database. Default: 3600 |
| `unknownSeconds` | Seconds without Bitcoin data until the records of readable names leave the zone. Default: 86400 |
| `lists` | Show the list of all names to everybody. A mirror of this publisher needs it. Default: `false` |
| `clientHeader` | The header in which the proxy in front names the client |
| `limits` | What strangers can use up. Each key below has a default |

The keys of `limits`. "Address" means one IPv4 address or one IPv6 network: 64 bits for the counts of a minute or a day, and 56 bits for everything that runs at one time.

| Key | Meaning | Default |
| --- | --- | --- |
| `uriBytes` | Bytes of the payment instruction in a record | 900 |
| `texts` | Signed texts of one name in one upload | 8 |
| `textBytes` | Bytes of these texts | 8192 |
| `consignmentBytes` | Bytes of the RGB data of the token in a proof | 5242880 |
| `receivingBytes` | Bytes of all uploads that arrive at one time. They can need four times this memory. At least the size of the largest proof | 134217728 |
| `writesPerMinute` | Uploads of one address | 30 |
| `readsPerMinute` | Questions of one address | 300 |
| `textSeconds` | Seconds between two texts of one kind for a name | 10 |
| `textsPerDay` | Texts for a name in a day | 200 |
| `parallelChecks` | Proofs that are checked at one time | 4 |
| `queue` | Complete uploads that wait for a check | 100 |
| `parallelUploads` | Uploads of one address at one time, fewer than `parallelChecks` | 2 |
| `checkSeconds` | Seconds for one check and for the wait before it, 1 to 3600. A client that stops in a transfer has the same time, but at most 20 seconds. A connection without a request ends after four times this time | 60 |
| `newAliasesPerDay` | New free names of one address in a day | 20 |
| `aliases` | Free names that the publisher keeps | 100000 |
| `aliasDays` | Days until a free name without a valid record does not count any more | 30 |
| `connections` | Open connections | 1000 |
| `connectionsPerAddress` | Open connections of one address. With `clientHeader` it does not count | 100 |
| `proofs` | Proofs that are read at one time | 100 |
| `proofsPerAddress` | Proofs that one address reads at one time | 10 |

### The DNS server

The publisher needs the primary DNS server of its domain, for example Knot DNS. The demo uses `tests/knot/knot.conf`. The server has to do this:

- sign the zone with DNSSEC, and the zone above must have the DS record of its key;
- let the TSIG key change the TXT records below `user._bitcoin-payment` of the domain;
- let the same key read the whole zone with a zone transfer over TCP, because the publisher compares the zone with its database.

The publisher adds and removes only these TXT records. It reaches the server over TCP.

### TLS and the header of the client

The publisher speaks HTTP without TLS and listens on this computer only. For the internet put a web server with a certificate in front of it, which passes the requests on to `listen`. Wallets and payers refuse an address without `https://` outside of their own computer.

All requests then come from the address of the web server, and all clients would share the limits of one address. So let the web server write the address of the client into a header, and name this header in `clientHeader`, for example `x-forwarded-for`. The last address in the header counts. Do not let anybody reach the port of `listen` past the web server, because then a client can write any address into the header.

A payer without a `publisher` in its local file looks for the interface at `https://<domain>/.well-known/rgb-names.json`. So the web server of the domain must pass on this address too.

### A mirror

A mirror copies the proofs of another publisher and checks each one itself, so it needs its own source of Bitcoin data. It helps payers if the publisher is down. The other publisher must have `lists` set to `true`. This is a mirror without a zone:

```json
{
  "network": "regtest",
  "url": "https://mirror.example",
  "database": "mirror.sqlite",
  "paidRoot": { "file": "root.rgb", "id": "<contract ID of the root>" },
  "source": { "core": { "url": "http://127.0.0.1:18443", "loginFile": "node-login" } },
  "mirrorOf": { "url": "https://publisher.example" }
}
```

It starts with the same two commands. A payer uses it with its address as `publisher` in the local file of the full mode:

```json
{ "domains": { "names.example": {
    "paidRoot": { "id": "<contract ID of the root>", "file": "root.rgb" },
    "publisher": "https://mirror.example"
} } }
```
