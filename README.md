# RGB Name Service

With RGB Name Service a wallet pays a name such as `bakery@names.example` instead of a long RGB invoice. RGB is a protocol for assets on Bitcoin.

- **Name.** A registrar sells it for a paid term, for an RGB asset or for bitcoin. The owner holds it in a wallet, as a token that exists only once (an RGB UDA).
- **Public log.** The registrar writes each sale and each renewal into it. It is an RGB contract: its lines stand in a file that everybody can copy, and Bitcoin holds only a fingerprint of each addition. With the ID of the log and an own Bitcoin node everybody can check who holds a name and until when, and has to trust nobody.
- **Invoice.** The owner signs it, and can change it without a Bitcoin transaction. The registrar checks the signature and writes the invoice into the DNS (BIP 353), where the address of the log stands too.

The software runs on Bitcoin regtest only, so not with real money yet. A [demo](README.md#in-this-repository) shows it at work.

## How it works

At the start nobody owns `bakery`. Anna buys the name, and later Carla uses it to pay Anna.

```mermaid
sequenceDiagram
    participant A as Anna (buyer)
    participant R as Registrar
    participant B as Bitcoin
    participant D as DNS
    participant C as Carla (payer)

    A->>R: order "bakery"
    R-->>A: signed offer: price and end
    R->>R: new line in the public log:<br/>"bakery has this token until block …"
    R->>B: fingerprint<br/>of the line
    A->>R: one transaction: token to Anna,<br/>money to the registrar
    R->>B: sign last, send it
    Note over A,B: Now Anna owns "bakery"
    A->>R: signed invoice
    R->>D: the invoice, next to<br/>the address of the log
    C->>D: where is the log, and where to pay "bakery"?
    D-->>C: address and invoice
    C->>R: show me the log and the proof for "bakery"
    R-->>C: here they are
    C->>B: check both
    C->>A: pay the invoice
```

1. **Root.** The start of the log. It fixes the rules for ever: the form of a name, the limits of the term, the smallest number of confirmations and the first key for offers. Its ID is the ID of the log.
2. **Log.** The right to add a line sits on one Bitcoin output. Each new line spends it and puts the right on the next one, so there is one log, and nobody can change, reorder or remove a line in the middle.
3. **Sale.** First the registrar writes the line, for a token that it still holds. Then one Bitcoin transaction moves the token and the money, so the money can move only together with the name. If the log holds two sales of one name, only the first one counts.
4. **Term.** Anyone can pay for a renewal: the new line and the money stand in one Bitcoin transaction. The offer of a sale can promise the price. After the term and a grace period the name is free again, and the registrar can sell it.
5. **Publication.** The owner signs a `bitcoin:` URI that holds the invoice. The registrar checks it and writes it into the DNS of its domain (BIP 353). The DNS also says where the log is. A payer who knows the ID of the log notices a wrong address.
6. **Without the registrar.** An owner sells a name to somebody else in the same way, with one transaction. If the registrar stops, everybody can show a copy of the log, also one that starts empty: the wallets of the owners keep the log as they last read it, and give it to the copy. So a name still gets payments and can change hands, until its paid term ends.

[How it works](docs/HOW-IT-WORKS.md) shows each step as a diagram of its own, message by message.

## Roles, compared with normal DNS

| Normal DNS | Here | Difference |
| --- | --- | --- |
| **Registrar** sells domains | **Registrar** sells and renews names | It can refuse, but it cannot take back or shorten a name whose sale is final |
| **Nameserver** answers what a domain points to | The **registrar** does this too | It shows the proofs, so a wallet can check each answer. Everybody can run a copy |
| **Registry** keeps the list of all domains | **Public log**, an RGB contract | No company can change it, and everyone can check it |
| **Registrant** has an account at the registrar | **Owner** holds the name as a token in a wallet | The owner can sell or move it without the registrar |
| **DNS editor** changes the records | **Owner's wallet** signs the record | The registrar cannot change it |
| **Resolver** looks up a domain | **Payer's wallet** looks up a name and pays | It can also check the log on its own |

In `bakery@names.example` the registrar of this system sells `bakery`. The domain `names.example` still comes from an ordinary domain registrar.

## Technical characteristics

- **Record.** A TXT record ([BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki)) with `bitcoin:?rgb=<RGB invoice>`. The owner signs it off-chain.
- **Invoice.** [rgb-lib](https://github.com/RGB-Tools/rgb-lib) `witness_receive` with a `quota` above 1; an [RGB proxy](https://github.com/RGB-Tools/rgb-proxy-server) with default settings allows 30 days and 100 transfers.
- **Name token.** A standard UDA. The output that holds it signs the record (BIP 322) or delegates to a record key.
- **Log.** The transaction of a new line has about 214 vB and needs 2 of 3 daily keys of the registrar. Its offline keys can start a next log, for a repair.
- **Confirmations.** Each reader chooses how many it wants. Without a choice it is 6, and on regtest the smallest number of the root.

## Security assumptions and limitations

Ownership rests on Bitcoin, on RGB validation and on the same rules in every verifier.

- **Registrar.** It can refuse a sale or a renewal, and it sets the prices. It can stop showing the log, or leave out an invoice. Then a payer with the full check pays nobody, until somebody shows a copy. The wallet of each owner can give the log to one. It can also drop the newest line by ending its log, even the paid line of a renewal. Everybody sees that, and the signed offer proves the debt. When the next line has enough confirmations, a line is final, and the registrar cannot take back or shorten the name.
- **Keys.** A thief with two daily keys can end the log for ever. Paid terms still last until their end.
- **Privacy.** Every name in the log, its first output and its end are public for ever, and so are the outputs that pay for a renewal.
- **DNS.** A wallet that reads only BIP 353 trusts the owner of the domain for the whole answer, and most wallets will. The name changes with the domain.
- **Invoice.** The owner's wallet must come online to rotate it. Anyone can fill its quota with junk transfers, and all payments go to one visible address.
- **Bitcoin data.** A verifying wallet needs its own node or a trusted server, which could hide the newest state.
- **Status.** Regtest only, with a test asset in the place of USDT, and no external audit.

## Comparison with ENS

| Aspect | ENS (ENSv2) | RGB Name Service |
| --- | --- | --- |
| Privacy | Every name and record is public | Every name is public; records stay off-chain until published |
| Uniqueness | Ethereum consensus | First sale in one log, in the order that Bitcoin gives |
| Registration | [Permissionless, from $8 a year](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period) | From a registrar, which sets the price and can refuse |
| Resolution | Ethereum RPC call | DNS lookup with DNSSEC, or a check of the log with a Bitcoin node |

Verifier rules, the full tables, open decisions and sources: [Details](DETAILS.md)

## In this repository

The rules, the programs of the registrar, the owners and the payers, the tests, and a demo.

To see it work, start the demo. It needs Docker, Rust, Python 3 and `openssl`:

```sh
scripts/demo.sh
```

It runs a registrar and three wallets on a test chain of its own. It sells two names and pays one of them. Then the registrar disappears, and the wallets give the log to somebody else, who shows it again. So the name still gets paid and moves to another owner. The demo explains each step. [`docs/GUIDE.md`](docs/GUIDE.md) has the same commands, to go through them by hand.

The folders:

- [`DETAILS.md`](DETAILS.md): the full tables, the comparisons, the open decisions and the sources.
- `docs/`: [`HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md) follows one name through seven diagrams, from the purchase to the day when the registrar stops. [`GUIDE.md`](docs/GUIDE.md) shows how to run each program and what to do if something goes wrong. [`REGISTRAR-LOG.md`](docs/REGISTRAR-LOG.md) describes the design in full: the parts, a sale, the keys and what happens on a bad day.
- `spec/`: the exact rules. [`registrar-v1/RULES.md`](spec/registrar-v1/RULES.md) has those of the names from a registrar, and [`free-v1/RULES.md`](spec/free-v1/RULES.md) those of free names, which are public keys and need no registrar, and of all records, each with test vectors beside it. `registrar-v1/AuditLog.rgba` is the type of the log contract for other RGB programs. [`messages.md`](spec/messages.md) has the messages between the programs. `regtest.json` has the numbers of a log for tests, and `recommended.json` those for a real one.
- `model/`: a second reader of the public log in Python. It follows the same rules without the code of the Rust programs, and its answers must be the same.
- `crates/`: the Rust workspace.
  - `rgb-names-registrar` is the program of a registrar. `rgb-names-cli` is the program `rgb-names` for owners of names, for payers, and for everybody who runs a copy of a log.
  - `rgb-names` holds the rules without network access, `rgb-names-chain` reads Bitcoin, and `rgb-names-verify` finds the state of a name and runs its six checks.
  - `rgb-names-wallet` buys, renews and passes on names, holds their tokens with rgb-lib and signs their records. `rgb-names-resolver` finds and checks the record of a name for a payer. `rgb-names-nameserver` keeps logs and records, shows them over HTTP and writes the invoices into a DNS server, inside the program of the registrar and as a copy.
  - `rgb-names-testkit` has a made-up chain for the tests, `rgb-names-e2e` the regtest scenarios, and `rgb-names-check` prints the lines of the acceptance cases.
- `vendor/`: the released crates rgb-lib 0.3.0-beta.9 (MIT) and dnssec-prover 0.6.11 (MIT or Apache-2.0), each with one added patch. `patches/` holds these patches.
- `pdf/`: this page above "In this repository" on two pages, in A4 and Letter, and the details.
- `tests/`: the acceptance list, the commands that check it and the regtest services. `scripts/`: the programs that run them, and the demo. `python3 -I scripts/accept.py --here` runs every check in the checkout, and `.github/` lets GitHub Actions run them after each push.
