# Details

Reference material behind the concept note: the rules for claims and renewals, the checks that make a name valid, the rules for wallets, the full tables and lists, the comparisons with ENS, Spaces, BRC-20 and Runes, the registrar alternative, the root for free names, open decisions, prior art and sources.

## Claims, renewals and expiry

A label has a holder for a paid term. Bitcoin payments to the two addresses of the label set the holder and the term, by the rules of this section.

The genesis of the root fixes every number in this section: the price of one term unit by label length, the term unit, the grace period, the maximum term ahead, the two commit ages, the release premium, the confirmation depth and the start height. They count in blocks or in satoshis. A term unit is the time that one price buys. The grace period is shorter than one term unit, the maximum term ahead is at least one term unit, the minimum commit age is at least one block and lower than the maximum, and no price is below the dust limit of a Taproot output, 330 satoshis.

- **Name addresses.** A label has two Taproot addresses, the claim address and the renewal address. The internal key of each is the root key, tweaked by a tagged hash of the root key, the root contract ID and the SHA-256 hash of the label; claims and renewals use different tags. The script tree is the tree that the genesis of the root fixes, for example a multisig of the root authority. Anyone who holds the genesis of the root and the label computes both addresses, and only the root authority, the holder of the root key, spends them.
- **Commit.** A transaction with exactly one `OP_RETURN` output, which carries one 32-byte value: a tagged hash of the root contract ID, the label hash and the script of the future owner output. The value hides the label from a party that does not know that script, and the output has the form of the commitment of an RGB transfer.
- **Claim.** A payment to the claim address. The next output of the same transaction is the owner output. At least one input of the transaction spends an output of a commit that names the same label and the same owner output, and that commit was confirmed no less than the minimum and no more than the maximum commit age before the claim. A claim takes effect if the name is free and the payment covers the release premium and at least one term unit. The owner output is then the holder of the name, and the expiry height is the height of the claim plus the paid term units.
- **Renewal.** A payment of at least one term unit to the renewal address. It takes effect if the name is not free: it adds the paid term units to the expiry height and keeps the holder. Anyone can pay it.
- **Free.** A name is free if it has no holder, or if the expiry height plus the grace period has passed. In the grace period the name does not resolve, only a renewal takes effect, and a renewal counts from the old expiry height.
- **Maximum term ahead.** No payment moves the expiry height beyond the height of the payment plus the maximum term ahead.
- **Release premium.** A claim pays a premium on top of the price. The premium starts at a set amount when the name becomes free, halves at a set interval and is zero after a set window. A label that never had a holder is free from the start height of the root, so the first claims of a root pay the premium too.
- **No effect.** Every other payment has no effect, and no rule returns it.

## Verifier rules

RGB validation alone does not make a name unique: it accepts any number of contracts that carry the same label. Every publisher and verifying wallet therefore checks six things for a name under a root.

1. **Root.** The genesis of the root hashes to the root contract ID. The genesis carries the root key and its script tree, the label rules, the numbers of the section Claims, renewals and expiry, the genesis template of the name token and a hash of this rule set, so every verifier checks the same rules.
2. **Label.** The label uses the allowed alphabet and length, does not start with `xn--`, and is not on the reserved list of the genesis.
3. **Payments.** The verifier computes the claim address and the renewal address of the label and reads the history of both. A payment is an output to one of the two addresses, spent or unspent, in a transaction that is confirmed to the confirmation depth, at or after the start height of the root. For each claim the verifier also reads the transactions that the inputs of the claim spend, with their block heights. The verifier checks every transaction against the block headers.
4. **Replay.** The verifier applies the payments in the order of block height, position in the block and output index. The result is the holder of the name and the expiry height, and the expiry height has not passed.
5. **Token.** The verifier computes the genesis of the name token from the template, the root, the label and the owner output that holds the name, and accepts no other contract. RGB validation accepts the consignment of that contract, and every Bitcoin transaction in the consignment is confirmed to the confirmation depth. The consignment reveals the UTXO that holds the token, and that UTXO is unspent.
6. **Record.** A record is a fixed text: a type tag, the root contract ID, the label, a sequence number, an expiry and the URI. It names the UTXO that holds the token and carries a [BIP 322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki) signature for the script of that UTXO; or it names a delegation and carries the signature of the record key of that delegation. A delegation is a fixed text with its own type tag: the root contract ID, the label, the UTXO that holds the token, the record key, a sequence number and an expiry, with a BIP 322 signature for the script of that UTXO. Of the delegations that verify, only the one with the highest sequence number counts, and only before its expiry. Of the records that the script or the record key of that delegation signed, only the one with the highest sequence number counts, and only before its expiry.

The claim, its renewals, the consignment and the record are the proof of a name. An owner hands the proof to a publisher, and any publisher or mirror hands it to a verifying wallet.

A claim and its renewals are positive facts, which Merkle proofs show. One fact is negative: no earlier claim still holds the name. A payment keeps a name for at most the maximum term ahead plus the grace period, and the release premium ends one premium window later. So the verifier finds the latest period of that total length before the claim with no payment to either address, and it needs the complete history of the two addresses from the end of that period to the claim. An own node with a block filter index gives that history. So do the block filters of [BIP 157](https://github.com/bitcoin/bips/blob/master/bip-0157.mediawiki) and [BIP 158](https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki) with one honest peer, at about 2 GB of filters for one year of blocks. An address server, such as an Electrum server, gives it on trust only: an error means unknown, and an empty answer shows a free name only to a wallet that trusts the server.

## Uniqueness, expiry and name squatting

One name has one holder because Bitcoin orders the payments to the claim address, and the first claim that takes effect on a free name wins. A claim has one token: the genesis of the name token is computed, so a second contract on the same output is not the name.

A claim and a renewal need no permission. A renewal always takes effect on a name that is not free, and a claim loses only to an earlier claim. Nobody can take or shorten a name during its term or its grace period. A name whose owner lost the key, or stopped paying, is free again after the grace period.

The squatting controls are the price by label length, which a holder pays again for every term, the maximum term ahead, the release premium and the reserved list in the genesis. ASCII labels remove Unicode look-alikes; `0` and `o`, or `1` and `l`, remain.

The commit stops front-running in the usual case. A party that sees a claim in the mempool can test its payment against a list of labels, but it has no commit of the minimum age, so its own claim has no effect. Three cases remain:

- **Standing commits.** A party that keeps commits for chosen labels, and makes new ones before the maximum age passes, can claim such a label ahead of a pending claim. The maximum commit age sets what that costs.
- **A slow claim.** A claim that stays unconfirmed for the minimum commit age can be overtaken by a party that commits when it first sees the claim.
- **The root authority.** It collects the payments, so its own claims and renewals cost it only Bitcoin fees. With standing commits it can take any free name first, and it keeps the payment of the claim that loses.

## Technical characteristics

The values that an implementation needs.

| Item | Value |
| --- | --- |
| Name | `label@domain`; the label uses `a-z`, `0-9` and `-`, at most 63 bytes, and cannot start with `xn--`. The label belongs to a root, and the domain belongs to a publisher |
| Root | An RGB contract with a genesis, no owned state and no later operation; rgb-consensus 0.11.2-rc.2 accepts such a contract |
| Publisher | Publishes the names of one root under one DNS domain. Any party can run a publisher for the same root under another domain and build the same directory from the same proofs |
| Name addresses | Two Taproot addresses per label, the claim address and the renewal address, computed from the root key, the root contract ID and the label ([BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)) |
| Term | Counted in blocks. Examples: a term unit of 52,560 blocks (about one year), a grace period of 4,032 blocks (about 28 days), commit ages of 6 and 144 blocks (about one hour and one day) |
| DNS record | TXT at `label.user._bitcoin-payment.domain`, DNSSEC-signed, exactly one `bitcoin:` URI, TTL that ends before the invoice expires ([BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki)) |
| Record | `bitcoin:?rgb=<percent-encoded RGB invoice>`. The record adds the root, the label, a sequence number and an expiry, and the owner or a delegated record key signs all of it off-chain, so the record rotates without a Bitcoin transaction. [BIP 321](https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki) parameters such as `lno` and `sp` can sit beside `rgb` |
| Default invoice | [rgb-lib](https://github.com/RGB-Tools/rgb-lib) `witness_receive` with a `quota` above 1: one address, one proxy, an expiry, an Ed25519 key for encrypted delivery; asset and amount can stay open |
| Invoice limits | Expiry at most 10 years in rgb-lib; 30 days and 100 transfers on an [RGB proxy](https://github.com/RGB-Tools/rgb-proxy-server) with default settings |
| Name token | A standard UDA with a computed genesis; the paragraphs below this table describe the token and the signature of the record |
| Record signature | A [BIP 322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki) signature of the output that holds the token, or the signature of a delegated record key: an Ed25519 or BIP 340 public key, as in [SSI](https://github.com/LNP-BP/ssi). SSI is a key-pair identity with user IDs, signatures and encryption; it has no single-use seal, so it cannot replace the token |
| Bitcoin transactions | Two per registration (commit, claim), one output per renewal, one per transfer, none per record rotation or change of the record key |
| New work | The root schema, the genesis template of the name token, an rgb-lib issue call for a computed genesis, a wallet function that builds the commit and the claim, BIP 322 signatures for records, an export of name proofs for publishers, the replay of the payments, the publisher with a DNSSEC zone, a wallet resolver |

**Name token.** The schema is the UDA schema of rgb-schemas 0.11.2-rc.2, which has no metadata and which rgb-lib master sends and validates. The genesis follows a fixed template. The label and the root contract ID sit in the `details` field of the asset specification, and the owner output is the seal. The template fixes every other field: ticker, name, precision, terms, token data with index 0 and no media, timestamp, issuer, chain and seal blinding. Two parties therefore compute the same contract ID, and a verifier accepts no other contract on the owner output. rgb-lib master issues a UDA with the current time and a random seal blinding, so an issue call for a computed genesis is new work.

**Record signature.** A record and a delegation name the UTXO that holds the token, so they are valid for that output only: after a move of the token, the earlier records and delegations do not verify. The script of that UTXO signs as BIP 322 defines. A verifier accepts the simple or the full format with lock time 0 and sequence 0 only, and no inconclusive answer. An owner who keeps the spending key offline signs one delegation to a record key, and the record key signs the records. A change of the record key is one more delegation and no Bitcoin transaction. A verifier that does not hold the later delegation accepts the earlier one until its expiry.

## Security assumptions

Ownership rests on two assumptions: Bitcoin keeps confirmed transactions in their order, and every publisher and wallet runs the same RGB validation and the same verifier rules. Every other party is trusted for availability or for one bounded task.

| Party | Trusted for | Cannot do |
| --- | --- | --- |
| Root authority | Nothing that a registered name needs. It holds the root key and collects the payments. Its own payments return to it, so it registers and renews names for the cost of Bitcoin fees, and with standing commits it claims a free name ahead of a pending claim | Change a rule, stop a renewal, undo a payment, move, shorten or take a registered name |
| Name owner | Keeps the key of the token's UTXO and the token's RGB data, signs the record or a delegation, and pays for the next term in time | Recover a moved name from keys alone, or any name after a spend outside RGB |
| Record key holder | Sets where payments go, if the owner signed a delegation to its key | Transfer the name. Its delegation ends with its expiry or when the token moves, and a later delegation ends it for every verifier that holds the later one |
| Source of Bitcoin data | An address server is trusted to show every payment to the two addresses of a name, and to tell whether a UTXO is unspent: it can hide a payment or a spend, and so show a wrong holder or a wrong expiry height. An own node or block filters remove that trust | Invent or reorder a confirmed payment, for a verifier that checks block headers and Merkle proofs |
| Publisher and its DNS zone | A wallet that only reads BIP 353 trusts the zone and the DNSSEC chain from the DNS root for the whole answer, and so trusts a new holder of a lapsed domain. The zone can withhold a record, or serve an older one until that record expires | Forge a proof: a verifying wallet detects a wrong record |
| RGB proxy in the invoice | Availability and the transfer quota | Read an encrypted consignment or redirect a payment |

A verifying wallet needs the genesis of the root from a source other than DNS, the proof of the name from any publisher or mirror, and a source of Bitcoin data. Most payers will read BIP 353 only, and their security is the DNS zone.

## Wallet rules

A wallet that follows these rules avoids the losses that the protocol does not prevent.

- **Fresh owner output.** No server sees the script of the owner output before the claim is sent. A party that knows the script can test a commit against a list of labels.
- **Relative lock.** The input that spends the commit carries a relative lock of the minimum commit age ([BIP 68](https://github.com/bitcoin/bips/blob/master/bip-0068.mediawiki)), so Bitcoin refuses a claim that is too young.
- **Fast claim.** The claim pays for one term unit and uses a fee for the next block; a renewal adds more units after the claim confirms. The claim is a version 3 transaction ([BIP 431](https://github.com/bitcoin/bips/blob/master/bip-0431.mediawiki)), so no other party can hold it back with a large child transaction.
- **Cancel.** If another claim confirms first, or the maximum commit age comes near, the wallet spends the output of the commit in another transaction.
- **Unknown is not free.** A server error tells nothing. The wallet claims a name only when a source that it trusts shows that the name is free.
- **Own UTXO.** The name token sits on a UTXO that holds nothing else, so a transfer of another asset does not move it; in rgb-lib the setting is `max_allocations_per_utxo` of 1. After each move the wallet signs the record or the delegation again and sends the publisher a new consignment.
- **Buyer.** The wallet of a buyer imports the computed genesis of the name token and names its contract ID in its invoice, so the wallet refuses a consignment of any other contract.

## Limitations

The limits of the design, grouped by subject.

- **A payment without effect is lost.** A claim that confirms after another claim, a claim with a commit that is too young or too old, a renewal after the grace period and the units beyond the maximum term ahead buy nothing, and no rule returns them.
- **The root authority pays nothing.** Its payments return to it, so it registers and renews for the cost of fees, and with standing commits it takes any free name first. It can also spend the payment output of an unconfirmed claim; for a version 3 claim that raises the cost of a fee bump by at most the fee of a 1,000 vB child. Whoever holds the root key has these powers, and a root cannot replace its key.
- **Prices and steps are fixed.** The genesis of the root fixes the prices as satoshi amounts for ever, so they do not follow the exchange rate. A registration takes two transactions: the commit, and the claim no less than the minimum commit age later.
- **A verifier needs complete address histories.** An address server gives them on trust only. Anyone can also flood the two addresses of a name with small payments: by default the Electrum interface of the electrs server of Blockstream refuses a history of more than 500 transactions, which costs about 0.002 BTC at low fees, and Fulcrum answers with an empty history above 125,000.
- **Names are public in practice.** Anyone who holds the genesis of the root and guesses a label finds its payments, its expiry height and its owner output. One processor core computes tens of thousands of name addresses per second, so a search finds every label of up to 6 characters in about a day and of 7 characters in some weeks. When the root authority spends many payments in one transaction, an observer who knows one of them finds the others, without their labels. The names in a DNS zone can be enumerated or guessed, and the proof of a name shows the token's UTXO and transfer history. A root whose genesis stays private hides its names.
- **The record follows the output.** A record or a delegation names the UTXO that holds the token. After each move of the token the name stops resolving, until the owner signs again and the publisher holds the new consignment. A wallet that keeps another asset on the same UTXO moves the token to its change when a send spends that UTXO. Without a delegation, the key that spends the token signs every record.
- **The name depends on a DNS domain.** `alice@names.example` becomes `alice@other.example` under another domain, and a third party that registers a lapsed domain answers for every name under it. Resolvers can serve the record of the previous owner until its DNS TTL ends, and a stored DNSSEC proof stays valid until its signature expires. BIP 321 defines `lightning`, `lno`, `pay` and `sp`; a wallet without RGB support ignores an `rgb` parameter.
- **The invoice needs the owner's wallet.** The wallet must come online to rotate invoices and to accept each transfer; a proxy with default settings caps an invoice at 30 days and 100 transfers. Anyone can post junk transfers that fill the quota until the owner's wallet deletes them; the proxy's proof of work only slows the attack. A witness invoice reuses one address, so anyone who resolves the name can watch its payments until the record rotates; BIP 353 recommends rotation after each confirmed payment.
- **No upgrade.** The genesis of the root commits to the rule set, so a change of rules is a new root.
- **Narrow first version.** No subnames, no reverse lookup, no records other than payment instructions.

## Comparison with ENS

ENS, live since 2017 with [about 905,000 `.eth` names](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period), is the mature design, and it resolves names from public chain state. This design gives the same open registration and renewal on Bitcoin, and keeps records off-chain until an owner publishes them. Its costs are resolution through a DNS domain and prices fixed in satoshis. The ENS column describes ENSv2, live on Ethereum Mainnet since [2026-10-27](https://ens.domains/blog/post/ensv2-live-on-mainnet).

| Aspect | ENS | RGB Name Service |
| --- | --- | --- |
| State | Contracts on Ethereum Mainnet; every name, owner and record is public | Payments on Bitcoin that show no label; owners hold consignments |
| Root of trust | The [ENS DAO owns the root](https://docs.ens.domains/faq); in ENSv2 it holds every role over `.eth` until a [follow-up vote](https://discuss.ens.domains/t/executable-activate-ensv2/22483) | For ownership, the genesis of the root contract and Bitcoin; for a wallet that only reads BIP 353, the DNS zone of the publisher |
| Uniqueness | Ethereum consensus runs the registry | The first claim on a free name, read from Bitcoin by publishers and wallets |
| Registration | Permissionless: [commit, wait at least 60 seconds, register within about 24 hours](https://docs.ens.domains/ensv2/eth-registrar) | Permissionless: commit, wait the minimum commit age, pay to the claim address |
| Renewal | Any account renews any name | Anyone renews any name with a payment to the renewal address |
| Price | [$8 a year for 5 or more characters, $160 for 4, $640 for 3](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period), paid in USDC or DAI, plus gas | A satoshi amount per term unit by label length, fixed in the genesis of the root, plus Bitcoin fees |
| Expiry | 28 days of grace in which the name stops resolving, then a 21-day premium that falls to $0 | A grace period in which the name stops resolving, then a premium that halves to zero |
| Records | Addresses for many chains ([Bitcoin is coin type 0](https://docs.ens.domains/ensip/9)), text, content hash, reverse names | One `bitcoin:` URI with an RGB invoice, optionally a BOLT 12 offer or a silent payment address |
| Resolution | [One call to the Universal Resolver](https://docs.ens.domains/resolution) through an Ethereum Mainnet RPC endpoint; [off-chain names](https://docs.ens.domains/resolvers/ccip-read) add an HTTPS gateway | DNS lookup validated with DNSSEC; optional check of the payments and of the RGB proof |
| Name form | `alice.eth`, the same everywhere | `alice@domain`; the domain belongs to a publisher |
| Privacy | Names, owners, records and history are public | Records stay off-chain until published; a search finds the labels of a public root, and the proof of a name shows its UTXO |

## Comparison with Spaces

[Spaces](https://spacesprotocol.org/paper/) registers top-level names on Bitcoin by auction and issues handles under them off-chain. This design registers every name on Bitcoin at a set price and has no auction. The Spaces column follows the Spaces white paper.

| Part | Spaces | RGB Name Service |
| --- | --- | --- |
| Top-level name | A Space such as `@bitcoin`, won in an open auction on Bitcoin: a bid burns bitcoin, and at most 10 names enter auction per day | None: the root is a contract ID, and a DNS domain names it |
| Registration of a name | An operator issues a handle off-chain and commits one 32-byte hash of all its handles per batch | The first claim on a free name: a payment to the claim address |
| Order of the claims | Every Spaces node reads every block and keeps the state of the protocol | Bitcoin orders the payments to two addresses, and a verifier reads those two histories |
| Proof that a name is unique | A certificate: inclusion in a commitment and absence from every earlier commitment; one recursive zero-knowledge proof can replace the absence proofs | The complete payment history of the two addresses before the claim |
| Name | A handle bound to a script pubkey; it needs no coin until a UTXO binding on-chain adds key rotation or a trade | An RGB UDA on a UTXO from registration; a transfer is an RGB transfer |
| Expiry | A handle never expires. A Space expires unless a transaction that spends its UTXO renews it | Every name has a paid term and a grace period |
| Records | Off-chain, outside the core protocol | One record signed by the owner, published through BIP 353 |
| Light client | A zero-knowledge proof of the Bitcoin header chain and of the protocol rules gives one state header for every check | None: a verifier reads Bitcoin through a node, block filters or an address server |

**No auction.** A top-level name is unique in Spaces because every Spaces node reads every auction opening and every bid from the Bitcoin chain, and the rules tie the names together. This design keeps every name independent: the state of a name follows from the payments to its own two addresses, so a verifier needs no node that reads every block for the protocol. An auction does not fit, because a payment to a name address is final and a losing bid cannot be returned. The release premium takes the place of the auction.

**RGB validation cannot order the claims.** The genesis of an RGB contract is not committed to Bitcoin, so a second contract can claim the same label, and no verifier of the first contract sees it. A validation script in rgb-consensus 0.11.2-rc.2 cannot read the Bitcoin transaction that closes a seal, so it cannot check a payment. The order of the claims therefore comes from Bitcoin, and RGB carries the ownership after the claim.

**No late binding.** Spaces binds a name to a key first and to a coin later, and every Spaces node sees the binding on-chain. This design puts the name on a UTXO from registration: the owner output of the claim.

**What this design adds.** A transfer needs no binding step: it is an RGB transfer. A payment for a name shows no label, while Spaces makes the top-level names, the coins that hold them and each commitment public. Every name expires unless somebody pays for it, so a lost name is free again.

## Comparison with BRC-20, Runes and Spaces

[BRC-20](https://layer1.gitbook.io/layer1-foundation/protocols/brc-20/documentation) and [Runes](https://docs.ordinals.com/runes/specification.html) issue fungible tokens on Bitcoin, and each token has one unique identifier: a ticker in BRC-20, a rune name in Runes. [Spaces](https://spacesprotocol.org/docs/developers/spec/) gives out top-level names by auction, and handles under them. The table compares how the four protocols give out an identifier and how a party checks it. The Spaces column follows the Spaces protocol specification; the section Comparison with Spaces gives the differences of design.

| Aspect | BRC-20 | Runes | Spaces | RGB Name Service |
| --- | --- | --- | --- | --- |
| Identifier | A ticker of 4 or 5 letters, not case-sensitive | A rune name of the letters `A` to `Z`, at most 26 for a name that is not reserved; spacers only change the display | A Space such as `@bitcoin`: `a-z`, `0-9` and `-`, at most 62 bytes; handles such as `alice@bitcoin` under it | A label under a root: `a-z`, `0-9` and `-`, at most 63 bytes |
| Claim | A deploy inscription: a JSON text in a witness | An etching: a runestone in an `OP_RETURN` output | An opening bid starts a pre-auction. Every 144 blocks at most 10 Spaces, the highest bids first, go to an auction of 1,440 blocks, and each bid leaves at least 144 blocks before its end. An operator issues handles off-chain and commits one 32-byte root per batch | A commit, then a payment to the claim address of the label |
| Winner | The first deploy of a ticker; in one block, the earlier transaction | The first etching of a name: `ord` ignores an etching of a name that already exists | The highest burn, and the winner then spends the UTXO of the Space to register it. A handle: a certificate shows its leaf and its absence from every earlier commitment | The first claim that takes effect on a free name, in the order of block, position in the block and output index |
| Front-running | No commit: a party that sees a deploy in the mempool can send the same deploy with a higher fee | The etching spends a Taproot output with at least 6 confirmations whose tapscript carries the name; no maximum age | No commit: a party that sees a bid can only bid more, and the highest burn wins | The claim spends a commit of the label of at least the minimum and at most the maximum commit age |
| Price | Bitcoin fees | Bitcoin fees. Names unlock by length: 13 letters and longer at block 840,000, then the next shorter length during each 17,500 blocks, all lengths by block 1,050,000 | The winning bid, burned, plus Bitcoin fees; a handle at the price of its operator | A satoshi amount per term unit by label length, collected by the root authority, plus Bitcoin fees |
| Expiry | None | None | A Space expires 52,560 blocks after the last transfer or renewal of its UTXO, and its name can go to auction again. A handle never expires | A paid term, then a grace period, then a release premium |
| What the holder owns | Nothing after the deploy, which fixes the supply and the mint limit; with `self_mint`, only the holder of the deploy inscription mints | Nothing after the etching, which fixes the supply, the premine and the mint terms | The Space: a UTXO, sold without trust through a signed partial transaction. A handle: a certificate, and a UTXO after an optional binding | The name: a UDA on the owner output, which an RGB transfer moves |
| State | The sum of every BRC-20 inscription since the start | The replay of every runestone since block 840,000 | The state of the protocol, which every Spaces node computes from every block since block 871,222 | The payments to the two addresses of the label, and the consignment of its token |
| Check of one identifier | An indexer that reads every block, or trust in its answer | An indexer that reads every block, or trust in its answer | A Spaces node, or a light client with a zero-knowledge proof of the header chain and the rules; a handle adds its certificate | The history of two addresses from a node, block filters or an address server, and RGB validation of one consignment |
| Invalid operation | No effect: for example, a transfer above the available balance is not valid | A cenotaph: the runes in its inputs are burned | A spend of the UTXO of a Space against the rules revokes the Space; an invalid commitment stops new handles of the Space | A payment without effect is lost |
| Rule change | The validity of an inscription follows a pinned `ord` version, set by block height | The `ord` implementation is the normative specification | No process in the white paper or the specification | None: a change of rules is a new root |
| Privacy | All public | All public | Auctions, bids, the coins that hold Spaces and each commitment are public; handles and records stay off-chain | Payments show no label, but a search finds the labels of a public root; a transfer is an RGB transfer |

**One state or a state for each name.** BRC-20, Runes and Spaces keep one state for the whole protocol, and the answer for one identifier depends on every operation since the start height. A party therefore runs an indexer or a Spaces node, or trusts one; Spaces also describes a light client with a zero-knowledge proof. Here the state of a name follows from the payments to its own two addresses, so a claim is a payment to a computed address and not a message that carries the label: a message can sit in any block, and a proof that no earlier claim exists would need every block.

**The commit.** The commitment of Runes and the commit of this design stop the same attack: a party that copies a claim from the mempool has no commitment of the minimum age. Both hide the name until the claim: the commit here carries a tagged hash, and a Taproot output shows its tapscript only when a script path spends it. Runes sets no maximum age, so a party can hold commitments for chosen names, for example to etch a name in the block that unlocks it; the maximum commit age of this design puts a cost on standing commits. In Spaces a copied bid only raises the burn.

**Squatting and payment.** A BRC-20 ticker and a rune name stay taken for ever; Runes delays short names with its unlock schedule, and BRC-20 has no control. A Space costs its burned bid and stays with a holder who spends its UTXO at least once every 52,560 blocks. Here every term costs a price by label length, so a name that nobody pays for is free again; a claim address that nobody can spend would burn the claim payment as Spaces burns a bid, which is an open decision.

## Alternative: a registrar with terms

A registrar can order the registrations in the place of Bitcoin payments.

**How it works.** The root contract has a registrar right, a single-use seal on a UTXO of the root authority. The registrar collects registrations and renewals in batches. Each batch spends the registrar right in one Bitcoin transaction and appends the root hash of a sparse Merkle tree, keyed by the SHA-256 hash of the label. A leaf names the token contract and an expiry height, and a renewal is a leaf for the same token in a later batch. A leaf takes effect only if no earlier leaf of another token is still in its term or grace period. A certificate shows the leaf of the name in its batch and, for each earlier batch of the last maximum term plus grace period, the leaf at the same key.

**What it gains.** One Bitcoin transaction per batch, for any number of names. A certificate proves that a name is unique from the registry log alone, with no trust in a source of address histories. A batch shows one hash, so nobody can test a guessed label. The registrar sets prices in any currency and can change them.

**What it costs.** The registrar sees every label and can refuse a registration. It can refuse a renewal and give the name to another token after the grace period. If the registrar right is lost, every name lapses within one term.

A middle form is possible: the registrar registers the names, and payments to a renewal address renew them.

## Free names: a separate root

A free name is a public key. A separate root, the free root, defines the free names: an RGB contract with a genesis only and no registrar. The root of the other sections, the paid root, keeps the readable names, the payments and the tokens.

**Alias.** The wallet derives a name key, a [BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) key, from the seed of the user. The alias is the Bech32m encoding ([BIP 350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)) of the 32 bytes of the name key with the prefix `k`. It has 60 characters and starts with `k1`, and its checksum shows a typing error. Two users do not get the same key, so a free name needs no claim and no Bitcoin transaction.

**No expiry.** Nobody else can use the alias, so there is nothing to squat and nothing to give back. A free name has no price, no term and no renewal.

**Records.** The name key signs the records and the delegations of the section Verifier rules with a BIP 340 signature, and they name the name key in the place of the UTXO. The alias carries the key, so a wallet checks that signature with the alias alone.

**From a key to a UDA.** Each name key has a conversion address: a Taproot address whose internal key is the name key, tweaked by a tagged hash of the name key and the contract ID of the free root. The user sends bitcoin to the conversion address and then spends it. The first transaction that spends an output of the conversion address is the conversion, and its first output is the owner output. Only the holder of the name key can make that transaction, and Bitcoin orders the spends, so a name has one UDA. The genesis of the UDA follows the template of the name token, with the alias as the label and the contract ID of the free root. After the conversion the UDA holds the name, an RGB transfer moves it, and a record of the name key does not count.

| Aspect | Name held by the key | Name held by a UDA |
| --- | --- | --- |
| Cost to start | None | Two Bitcoin transactions: one to the conversion address and one that spends it |
| Transfer or sale | Not safe: the earlier holder still knows the key | An RGB transfer |
| Bitcoin | Not needed | Needed for the conversion and for each transfer |
| Recovery | From the seed | From the seed until the first transfer, then also from the RGB data |
| Lost key | The name is lost, and nobody else can take it | The name is lost, and nobody else can take it |
| Stolen key | The thief can sign records and convert the name, and the holder cannot change the key | The holder can move the UDA to a new key before the thief moves it |
| Signature of a record | BIP 340, by the name key | BIP 322, by the script of the UTXO |

**What a verifier reads.** The verifier reads the history of the conversion address. Without a confirmed spend, the name key signs the records. After a confirmed spend, the checks Token and Record of the section Verifier rules apply. An address server can hide the spend, and a wallet that does not read the history accepts the records of the name key after a sale.

**One domain for both roots.** The label rules of the paid root exclude every label of 60 characters that starts with `k1`. An alias therefore never equals a readable name, and one domain can serve both roots: `alice@names.example` and `k1…@names.example`.

**Limits.** Nobody can remember an alias, so users share it as a link, a QR code or a contact. Anyone can make any number of keys, so a publisher limits the aliases that it serves. A user whom one publisher refuses can take the same alias and the same records to another publisher.

## Open decisions

Choices that the design leaves to its owner. Where a choice has a base, the note describes the base.

- [ ] **Collect or burn the claim payment.** In this note the root authority collects every payment, and so pays nothing for a name of its own. A claim address that nobody can spend makes the root authority pay like every other party; it then collects the renewals only, and each registration leaves one unspendable output on Bitcoin.
- [ ] **The numbers of a root.** The price table, the term unit, the grace period, the maximum term ahead, the commit ages and the release premium.
- [ ] **Fixed prices or a price right.** A right of the root authority to change prices inside set bounds follows the exchange rate, and gives the root authority a power over renewals.
- [ ] **An `rgb` parameter for BIP 321.** It needs agreement among RGB wallets, or a BIP.
- [ ] **Names without a domain.** Wallets could ship root genesis files and publisher domains, and show `alice` alone.
- [ ] **A Space as the name of the root.** The owner of a Space could sign the root contract ID, so a wallet that reads Spaces finds the root without DNS. The names stay RGB tokens and are not Spaces handles, and such a wallet depends on Spaces.

## Prior art

- **BIP 353 in wallets.** [Phoenix](https://github.com/ACINQ/phoenix/releases/tag/android-v2.3.3) resolves BIP 353 names since version 2.3.3 of July 2024, and [Zeus](https://github.com/ZeusLN/zeus/pull/4361) resolves them with a DNSSEC check.
- **ENS.** The commit before a registration, the grace period and the falling premium after it follow the [ETH Registrar](https://docs.ens.domains/ensv2/eth-registrar) of ENSv2.
- **Spaces.** In [Spaces](https://spacesprotocol.org/docs/learn/subspaces/), an operator issues handles such as `alice@bitcoin` off-chain and commits one Merkle root per batch on-chain; a certificate proves that a handle was absent from every earlier root. The registrar alternative takes that certificate; the section Comparison with Spaces sets the two designs side by side.
- **RGB.** No RGB naming standard exists: [RGB-24](https://github.com/RGB-WG/RFC) and [LNPBP-57](https://github.com/LNP-BP/LNPBPs) are titles without text.

## Sources

Read on 2026-12-07, except where an item gives another date.

- [rgb-lib](https://github.com/RGB-Tools/rgb-lib) master, commit `cb740f76`: reusable invoices, UDA issuance, expiry limit, wallet scripts.
- [rgb-proxy-server](https://github.com/RGB-Tools/rgb-proxy-server) 0.4.0: quota, expiry and proof-of-work defaults.
- rgb-schemas, rgb-consensus and rgb-ops 0.11.2-rc.2 from crates.io: the UDA schema, validation rules, the fields of a genesis.
- [LNP-BP/ssi](https://github.com/LNP-BP/ssi), commit `aedcb6e`: alpha software. The published crate is `s2id` 0.3.0-alpha.1 of June 2024, and the last commit, dated 2024-09-22, is marked work in progress.
- [BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki), [BIP 321](https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki), [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki), [BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), [BIP 322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki), [BIP 157](https://github.com/bitcoin/bips/blob/master/bip-0157.mediawiki), [BIP 158](https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki), [BIP 68](https://github.com/bitcoin/bips/blob/master/bip-0068.mediawiki) and [BIP 431](https://github.com/bitcoin/bips/blob/master/bip-0431.mediawiki).
- Address servers: the default history limits in [electrs](https://github.com/Blockstream/electrs/blob/new-index/src/config.rs) of Blockstream and in [Fulcrum](https://github.com/cculianu/Fulcrum/blob/master/doc/fulcrum-example-config.conf).
- ENS: [ENSv2 live on Mainnet](https://ens.domains/blog/post/ensv2-live-on-mainnet), [pricing and grace period](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period), [ETH Registrar](https://docs.ens.domains/ensv2/eth-registrar), [FAQ](https://docs.ens.domains/faq), [activation proposal](https://discuss.ens.domains/t/executable-activate-ensv2/22483), [resolution](https://docs.ens.domains/resolution), [off-chain resolvers](https://docs.ens.domains/resolvers/ccip-read), [ENSIP-9](https://docs.ens.domains/ensip/9).
- Spaces: [white paper](https://spacesprotocol.org/paper/), updated March 2026, and [handles](https://spacesprotocol.org/docs/learn/subspaces/). Read on 2026-12-20: [acquisition](https://spacesprotocol.org/docs/top-level/acquisition/) and the [protocol specification](https://spacesprotocol.org/docs/developers/spec/).
- BRC-20: the [documentation](https://layer1.gitbook.io/layer1-foundation/protocols/brc-20/documentation) of the Layer 1 Foundation, read on 2026-12-20.
- Runes: the [specification](https://docs.ordinals.com/runes/specification.html) and the [rune updater](https://github.com/ordinals/ord/blob/54cb52c8dd088f995cc81569c673808d37e58e08/src/index/updater/rune_updater.rs) of `ord` at commit `54cb52c8`, read on 2026-12-20.
- [RGB-WG/RFC](https://github.com/RGB-WG/RFC), [LNP-BP/LNPBPs](https://github.com/LNP-BP/LNPBPs).
