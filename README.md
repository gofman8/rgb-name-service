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

- `README.md`: the concept note. It prints on two pages; `pdf/` holds the A4 and Letter prints.
- [`DETAILS.md`](DETAILS.md): the rules for claims and renewals, the verifier rules, the wallet rules, the full tables, the comparisons with ENS, Spaces, BRC-20 and Runes, the registrar alternative, the root for free names, open decisions and sources.
- [`figures/architecture.svg`](figures/architecture.svg): the diagram of the concept note.
- [`model/name_address_model.py`](model/name_address_model.py): a reference model of the claim and renewal rules for one label, with property checks. Run it with `python3 model/name_address_model.py`.
- [`model/registrar_term_rule_check.py`](model/registrar_term_rule_check.py): a brute-force check of the term rule of the registrar alternative. Run it with `python3 model/registrar_term_rule_check.py`.
- [`spec/v1/RULES.md`](spec/v1/RULES.md): the complete rules of version 1, with test vectors beside it. A root names the hash of these files. `spec/regtest.json` and `spec/signet.json` hold the numbers of a root for tests.
- [`docs/GUIDE.md`](docs/GUIDE.md): how to run the demo and the programs, and what the owner of a name and an operator have to know.
- `crates/`: the Rust workspace of the name service. `rgb-names` holds the rules without network access, `rgb-names-chain` reads Bitcoin, `rgb-names-verify` runs the six checks of a name, `rgb-names-wallet` registers, renews, buys and sells names, holds their tokens with rgb-lib and signs their records, `rgb-names-resolver` reads the DNS and in the full mode checks the proof of the name, `rgb-names-publisher` checks proofs, keeps them and serves them over DNS and HTTP, also as a mirror, `rgb-names-cli` is the program `rgb-names`, `rgb-names-e2e` holds the regtest scenarios, and `rgb-names-check` prints the lines of the acceptance cases.
- `vendor/`: the released crates rgb-lib 0.3.0-beta.9 (MIT) and dnssec-prover 0.6.11 (MIT or Apache-2.0), each with one added patch. `patches/` holds these patches.
- `tests/`: the acceptance list, the commands that check it and the regtest services. `scripts/`: the programs that run them, and the demo. `python3 -I scripts/accept.py --here` runs every check in the checkout, and `.github/` lets GitHub Actions run them after each push.

With Docker, Rust and Python 3, `scripts/demo.sh` registers, publishes, pays and sells a name on a test chain of its own and explains each step.

The software runs on Bitcoin regtest only. It has no external audit.
