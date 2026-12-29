# RGB Name Service: concept note

2026-12-29

RGB Name Service maps a name such as `alice@names.example` to an RGB reusable invoice. The name is an RGB UDA with a paid term. An operator sells and renews names for an RGB asset or for bitcoin, and writes each sale and each renewal into a public log, which is an RGB contract. Whoever has the ID of the log can check who holds a name and until when, without the operator. A publisher checks the log and the UDA and publishes the invoice (BIP 353).

## How it works

![An operator writes each sale into a public log; DNS publishes the record](figures/architecture.svg)

1. **Root.** The genesis of the log. It fixes the rules for ever: the confirmation depth, the form of a name, the limits of the term and the first key for offers. A payer needs only its contract ID to check a name.
2. **Log.** The right to add a line sits on one Bitcoin output. Each append spends it and puts it on the next one, so there is one log, and nobody can change, reorder or remove a line in the middle.
3. **Sale.** The buyer's wallet makes the name token. The operator signs an offer, the wallet pays on-chain, and the operator writes the line. The first sale of a free name wins.
4. **Term.** Anyone can pay the operator for a renewal. After the term and a grace period the name is free again, and the operator can sell it.
5. **Publication.** The owner signs a `bitcoin:` URI that holds the invoice. A publisher checks the log and the UDA, then publishes the URI under its domain (BIP 353).
6. **Without the operator.** If the operator stops, each name still resolves, gets payments and can move to another wallet until its paid term ends.

## Technical characteristics

- **Record.** A TXT record ([BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki)) with `bitcoin:?rgb=<RGB invoice>`. The owner signs it off-chain, so it rotates without a Bitcoin transaction.
- **Invoice.** [rgb-lib](https://github.com/RGB-Tools/rgb-lib) `witness_receive` with a `quota` above 1; an [RGB proxy](https://github.com/RGB-Tools/rgb-proxy-server) with default settings allows 30 days and 100 transfers.
- **Name token.** A standard UDA. The output that holds it signs the record (BIP 322) or delegates to a record key.
- **Log.** An append has about 214 vB and needs 2 of 3 daily keys. Offline keys can link to a next log, for a repair.

## Security assumptions and limitations

Ownership rests on Bitcoin, on RGB validation and on the same rules in every verifier.

- **Operator.** It can refuse a sale or a renewal, and it sets the prices. The buyer pays first; the signed offer proves a broken promise, but does not bring the money back. The operator cannot take back or shorten a name whose line is final.
- **Keys.** A thief with two daily keys can end the log for ever. Paid terms still last until their end.
- **Privacy.** Every name in the log, its first output and its end are public for ever.
- **DNS.** A wallet that reads only BIP 353 trusts the publisher's DNS zone for the whole answer, and most wallets will. The name changes with the domain.
- **Invoice.** The owner's wallet must come online to rotate it. Anyone can fill its quota with junk transfers, and all payments go to one visible address.
- **Bitcoin data.** A verifying wallet needs its own node or a trusted server, which could hide the newest state.
- **Status.** The software runs on Bitcoin regtest only, with a test asset in the place of USDT. It has no external audit.

## Comparison with ENS

| Aspect | ENS (ENSv2) | RGB Name Service |
| --- | --- | --- |
| Privacy | Every name and record is public | Every name is public; records stay off-chain until published |
| Uniqueness | Ethereum consensus | First sale in one log on Bitcoin |
| Registration | [Permissionless, from $8 a year](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period) | From an operator, which sets the price and can refuse |
| Resolution | Ethereum RPC call | DNS lookup with DNSSEC |

Verifier rules, the full tables, open decisions and sources: [Details](DETAILS.md)

## In this repository

The software of the design above: the rules, the programs of the operator, the holders, the payers and the publishers, and a demo.

- `README.md`: the concept note. It prints on two pages; `pdf/` holds the A4 and Letter prints.
- [`DETAILS.md`](DETAILS.md): the rules, the tables, the comparisons, the open decisions and the sources behind the concept note.
- [`figures/architecture.svg`](figures/architecture.svg): the diagram of the concept note.
- `docs/`: [`GUIDE.md`](docs/GUIDE.md) shows how to run each program and what to do if something goes wrong. [`OPERATOR-LOG.md`](docs/OPERATOR-LOG.md) describes the design in full: the parts, a sale, the keys and what happens on a bad day.
- `spec/`: the exact rules. [`operator-v1/RULES.md`](spec/operator-v1/RULES.md) has those of the names from an operator, and [`free-v1/RULES.md`](spec/free-v1/RULES.md) those of free names and of all records, each with test vectors beside it. [`messages.md`](spec/messages.md) has the messages between the programs. `regtest.json` has the numbers of a log for tests, and `recommended.json` those for a real one.
- `model/`: a second reader of the public log in Python. It follows the same rules without the code of the Rust programs, and its answers must be the same.
- `crates/`: the Rust workspace.
  - `rgb-names-cli` is the program `rgb-names` for holders of names, payers and publishers, and `rgb-names-operator` is the program of an operator.
  - `rgb-names` holds the rules without network access, `rgb-names-chain` reads Bitcoin, and `rgb-names-verify` finds the state of a name and runs its six checks.
  - `rgb-names-wallet` buys, renews and passes on names, holds their tokens with rgb-lib and signs their records. `rgb-names-resolver` finds and checks the record of a name for a payer. `rgb-names-publisher` keeps logs and records and serves them over DNS and HTTP, also as a mirror.
  - `rgb-names-testkit` has a made-up chain for the tests, `rgb-names-e2e` the regtest scenarios, and `rgb-names-check` prints the lines of the acceptance cases.
- `vendor/`: the released crates rgb-lib 0.3.0-beta.9 (MIT) and dnssec-prover 0.6.11 (MIT or Apache-2.0), each with one added patch. `patches/` holds these patches.
- `tests/`: the acceptance list, the commands that check it and the regtest services. `scripts/`: the programs that run them, and the demo. `python3 -I scripts/accept.py --here` runs every check in the checkout, and `.github/` lets GitHub Actions run them after each push.

`scripts/demo.sh` runs an operator, two publishers and three wallets on a test chain of its own. It sells two names, pays one of them, also without the operator, and explains each step. It needs Docker, Rust, Python 3, `openssl` and `xxd`.

The software runs on Bitcoin regtest only. It has no external audit.
