# RGB Name Service: concept note

2026-12-07

RGB Name Service maps a name such as `alice@names.example` to an RGB reusable invoice. The name is an RGB UDA with a paid term. Anyone computes two Bitcoin addresses from the root and the label `alice`: a payment to one registers the name, and payments to the other extend its term. A publisher checks the payments and the UDA and publishes the invoice (BIP 353). Registration and renewal need no permission.

## How it works

![Bitcoin payments register and renew a name; DNS publishes its record](figures/architecture.svg)

1. **Root.** An RGB contract with a genesis only. The genesis fixes the root key, the prices in satoshis, the term in blocks and every other rule.
2. **Name addresses.** A claim address and a renewal address per label. Each is the root key, tweaked with its own hash of the root contract ID and the label.
3. **Registration.** The owner commits to the label first, against front-running. Some blocks later a payment to the claim address takes a free name; the first claim wins.
4. **Term.** Anyone extends the term with a payment to the renewal address. After the term and a grace period the name is free again, for a premium that falls to zero.
5. **Name token.** An output of the claim transaction holds the UDA. Its genesis is computed from the root, the label and that output, so one claim has one UDA.
6. **Publication.** The owner signs a `bitcoin:` URI that holds the invoice. A publisher checks the payments and the UDA, then publishes the URI under its domain (BIP 353).

## Technical characteristics

- **Record.** A TXT record ([BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki)) with `bitcoin:?rgb=<RGB invoice>`. The owner signs it off-chain, so it rotates without a Bitcoin transaction.
- **Invoice.** [rgb-lib](https://github.com/RGB-Tools/rgb-lib) `witness_receive` with a `quota` above 1; an [RGB proxy](https://github.com/RGB-Tools/rgb-proxy-server) with default settings allows 30 days and 100 transfers.
- **Name token.** A standard UDA. The output that holds it signs the record (BIP 322) or delegates to a record key, such as an [SSI](https://github.com/LNP-BP/ssi) key; SSI cannot replace the UDA.

## Security assumptions and limitations

Ownership rests on Bitcoin and on the same validation rules in every verifier.

- **Root authority.** It holds the root key and collects the payments. It cannot change a rule or a registered name, but it can take any free name first, for fees only.
- **DNS.** A wallet that reads only BIP 353 trusts the publisher's DNS zone for the whole answer, and most wallets will. The name changes with the domain.
- **Invoice.** The owner's wallet must come online to rotate it. Anyone can fill its quota with junk transfers, and all payments go to one visible address.
- **Payments.** A verifying wallet reads them from its own node or a trusted server. A later claim on the same name is not refunded, and a search finds short labels.

## Comparison with ENS

| Aspect | ENS (ENSv2) | RGB Name Service |
| --- | --- | --- |
| Privacy | Every name and record is public | Off-chain records; labels can be found |
| Uniqueness | Ethereum consensus | First claim on Bitcoin |
| Registration | [Permissionless, from $8 a year](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period) | Permissionless, satoshi price per term |
| Resolution | Ethereum RPC call | DNS lookup with DNSSEC |

Open decisions, verifier rules, the full tables and sources: [Details](DETAILS.md)

## In this repository

This branch holds the design of [`docs/OPERATOR-LOG.md`](docs/OPERATOR-LOG.md), and the text above this section and [`DETAILS.md`](DETAILS.md) describe another design, the one of the branch `main`. Here an operator sells names and writes each sale into a public log.

- `README.md`: the concept note. It prints on two pages; `pdf/` holds the A4 and Letter prints.
- [`DETAILS.md`](DETAILS.md): the rules, the tables, the comparisons, the open decisions and the sources behind the concept note.
- [`figures/architecture.svg`](figures/architecture.svg): the diagram of the concept note.
- `docs/`: [`GUIDE.md`](docs/GUIDE.md) shows how to run each program and what to do if something goes wrong. [`OPERATOR-LOG.md`](docs/OPERATOR-LOG.md) describes the design.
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
