# Details

Reference material for [RGB Name Service](README.md): the rules for sales and renewals, the checks that make a name valid, the rules for wallets, the full tables and lists, the comparisons with normal DNS, ENS, Spaces, BRC-20 and Runes, the root for free names, open decisions, prior art and sources.

The exact rules stand in [`spec/registrar-v1/RULES.md`](spec/registrar-v1/RULES.md) and [`spec/free-v1/RULES.md`](spec/free-v1/RULES.md). [`docs/REGISTRAR-LOG.md`](docs/REGISTRAR-LOG.md) describes the work of the registrar, its keys and the bad days. The words come from DNS: a registrar sells names, and a nameserver answers for them. Here one program of the registrar does both, and everybody can run one more nameserver as a copy. The section Comparison with normal DNS explains each role.

## Sales, renewals and expiry

A label has a holder for a paid term. The lines of a public log set the holder and the term, by the rules of this section.

The log is an RGB contract, and its genesis is the root. Its lines stand in a file that everybody can copy, and each append puts a fingerprint into a Bitcoin transaction. The genesis fixes the rule set, the smallest confirmation depth, the range of the length of a label, the limits of the maximum term and of the grace period, their first values, and the first offer key. The terms count in blocks. The price is no rule: each offer names it.

- **Log coin.** The right to add to the log sits on one Bitcoin output, the log coin. An append spends it, adds one or more lines and puts the right on the next log coin. Bitcoin spends an output once, so the appends form one chain. An append can also have no line, only to make the one before it final.
- **Height.** The height of a line is the lock time of its transaction plus one, and never less than the height of the line before it.
- **Offer.** The registrar signs the root, the name, the token, the end, the amount, where to pay, the last block for the payment and the last block for the line. For a renewal, and for a payment that comes first, it also names where a refund goes. The offer of a sale can promise the next renewal for at most a price.
- **Exchange.** The registrar writes the sale for a token that it still holds. When the line is final, one Bitcoin transaction moves the token to the buyer and the price to the registrar. The buyer builds it, and the registrar signs last. The line of a sale that is paid first is the same, so no rule of the log depends on the way of paying.
- **Sale.** A line with the label, the three values that make the name token (first coin, time and random number) and the end. It takes effect if the name is free. The token is then the holder of the name.
- **Renewal.** A line with the label, the ID of the token and a later end. It takes effect if the token is the last one that got the name, and if the grace period has not passed. It never moves the end back. Anyone can pay for it. The payer builds the append with this line and puts the payment into the same transaction, and the registrar signs last. A payer can also pay first, as for a sale; the line is the same.
- **Free.** A name is free if it was never sold, or if its end plus the grace period has passed. In the grace period the name does not resolve, and only a renewal takes effect.
- **Maximum term.** No line moves the end beyond its height plus the maximum term.
- **Settings and key.** The registrar can change the maximum term and the grace period inside the limits of the root, and its offer key, each with a line in the log. A name that is sold already keeps its end and its grace period.
- **Link.** A second right, on the link coin, names a next log if one cannot go on. A link keeps every append or drops the newest one, never an older one. The next log has the same rules, and the root ID stays.
- **Confirmation depth.** Each reader chooses how many confirmations it wants, but never fewer than the smallest depth of the root. The programs take 6 unless told otherwise, and on regtest the smallest depth of the root. No effect of a line depends on this number: a reader with a larger one only sees the line later.
- **Working and final.** A line works when its append has the confirmation depth. It is final when the next append has it too, because a link can no longer drop it.
- **Zone.** A line can name another log for the names below a name. It changes no answer about the names of this log, and no program writes it.
- **No effect.** A line that breaks these rules has no effect, ever, and blocks nothing.

## Verifier rules

RGB validation alone does not make a name valid: it shows that nobody changed or reordered the lines, but it does not know what a line means, and it accepts a file without the newest appends. Every nameserver and verifying wallet therefore checks six things for a name under a root.

1. **Root.** The genesis of the log hashes to the root contract ID, on the right network. It carries the numbers of the section Sales, renewals and expiry, and a hash of this rule set, so every verifier checks the same rules.
2. **Label.** The label uses the allowed alphabet and length, does not start with `xn--`, and does not have the form of an alias.
3. **Log.** RGB validation accepts the operations of the log, and block proofs show that the appends stand in the chain. A log that a link names goes on behind it.
4. **Held.** The verifier applies the lines in the order of the log. The result is the holder of the name and its end, with the confirmation depth of the verifier, and the end has not passed.
5. **Token.** The verifier computes the genesis of the name token from the root, the label and the three values of the sale, and accepts no other contract. For a token that never moved, the holder is the first coin of the sale. Else RGB validation accepts the consignment of the token, every Bitcoin transaction in it is confirmed to the confirmation depth, and the consignment reveals the UTXO that holds the token. That UTXO is unspent.
6. **Record.** A record is a fixed text: a type tag, the root contract ID, the label, a sequence number, an expiry and the URI. It names the UTXO that holds the token and carries a [BIP 322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki) signature for the script of that UTXO; or it names a delegation and carries the signature of the record key of that delegation. A delegation is a fixed text with its own type tag: the root contract ID, the label, the UTXO that holds the token, the record key, a sequence number and an expiry, with a BIP 322 signature for the script of that UTXO. Of the delegations and of the records that count, only the one with the highest sequence number is in force, and only before its expiry.

The log, the consignment of a moved token and the record are the proof of a name. The registrar hands them to a verifying wallet, and so does each copy that somebody runs. The DNS says where.

A copy of the log can come from anybody. It cannot add a false line, because RGB validation and the block proofs show each one. But it can be too short: an old copy does not show that a link dropped the newest append, or that a name has a later sale. So a verifier asks Bitcoin if the last log coin of its copy is still unspent, when the answer depends on it. An own node answers this question. An Electrum server answers it on trust only. If a check cannot be made, the answer is "unknown" or "not proven", and the name does not resolve.

## Uniqueness, expiry and name squatting

One name has one holder because the log is one chain of appends, and the first sale of a free name wins. A second sale of the same name stands in the same log, and every reader sees that it has no effect. A sale has one token: its genesis is computed, so no other contract is the name.

Nobody can take or shorten a name during its term or its grace period once its line is final. A name whose owner lost the token, or stopped paying, is free again after the grace period, and the registrar can sell it again.

The registrar controls squatting: it sets the price of each name, a holder pays again for every term, no term goes beyond the maximum, and the registrar can refuse a sale. ASCII labels remove Unicode look-alikes; `0` and `o`, or `1` and `l`, remain.

Nobody can overtake a buyer from the mempool, because only the registrar writes the log, and the payment shows no label. Two cases remain:

- **The registrar.** It sees each order first, and it can take any free name for the fee of an append.
- **Two orders for one name.** The first payment that the registrar accepts gets the name. The other one is refused. In an exchange its money has not moved, and a payment that came first goes back.

## Technical characteristics

The values that an implementation needs.

| Item | Value |
| --- | --- |
| Name | `label@domain`; the label uses `a-z`, `0-9` and `-`, at most 63 bytes, and cannot start with `xn--`. The label belongs to a root, and the domain to the party whose nameserver writes into its DNS, most of the time the registrar |
| Root | The genesis of the first log. Its contract ID is the root ID |
| Log | An RGB contract of the schema `AuditLog` with the format `rgb-names/1`. It has two rights, append and link, and three operations: append, link and move. RGB validation runs with rgb-consensus 0.11.2-rc.3 |
| Log coin | A Taproot output that takes 2 of 3 daily keys or 2 of 3 offline keys ([BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)). The link coin takes 2 of 3 offline keys |
| Append | About 214 vB with one line. The log coin pays the fee. In the file of the log a sale takes about 1.25 kB, with its signatures and its block proof |
| Payment | On-chain, in an RGB asset or in bitcoin. The wallet hands the signed transaction to the registrar, and no RGB proxy takes part. In an exchange it is the transaction that also moves the name token: about 400 vB for an asset and 340 vB for bitcoin. In a renewal it is the transaction that also writes the line: about 460 vB for an asset and 360 vB for bitcoin |
| Nameserver | Serves the names of one root under one DNS domain. The program of the registrar is one, and one is enough. Any party can run another one for the same root, also under another domain, and build the same directory from the same proofs |
| Term | Counted in blocks. Recommended for a real root: a smallest confirmation depth of 1 block, a maximum term of 262,800 blocks (about five years) with limits of one and ten years, and a grace period of 4,032 blocks (about 28 days) with limits of 14 and 90 days |
| DNS record | TXT at `label.user._bitcoin-payment.domain`, DNSSEC-signed, exactly one `bitcoin:` URI, TTL that ends before the invoice expires ([BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki)) |
| Address of the log | The only TXT record at `_rgb-names.domain`, DNSSEC-signed. It holds the address of a nameserver and nothing else, never the root ID |
| Record | `bitcoin:?rgb=<percent-encoded RGB invoice>`. The record adds the root, the label, a sequence number and an expiry, and the owner or a delegated record key signs all of it off-chain, so the record rotates without a Bitcoin transaction. [BIP 321](https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki) parameters such as `lno` and `sp` can sit beside `rgb` |
| Default invoice | [rgb-lib](https://github.com/RGB-Tools/rgb-lib) `witness_receive` with a `quota` above 1: one address, one proxy, an expiry, an Ed25519 key for encrypted delivery; asset and amount can stay open |
| Invoice limits | Expiry at most 10 years in rgb-lib; 30 days and 100 transfers on an [RGB proxy](https://github.com/RGB-Tools/rgb-proxy-server) with default settings |
| Name token | A standard UDA with a computed genesis; the paragraphs below this table describe the token and the signature of the record |
| Record signature | A [BIP 322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki) signature of the output that holds the token, or the signature of a delegated record key: an Ed25519 or BIP 340 public key, as in [SSI](https://github.com/LNP-BP/ssi). SSI is a key-pair identity with user IDs, signatures and encryption; it has no single-use seal, so it cannot replace the token |
| Bitcoin transactions | Two per sale: the append, and the exchange or the payment. One per renewal, which holds the line and the payment, or two if the wallet pays first. An exchange needs one more append if no other line follows its own. A wallet that pays first and has no free output needs one more transaction, and so does a wallet that takes an unsigned payment back. One per transfer, also with a price; none per record rotation or change of the record key |

**Name token.** The schema is the UDA schema of rgb-schemas 0.11.2-rc.4. The registrar makes the token with the ordinary issue call of rgb-lib, or the wallet of a buyer who pays first. The label and the root contract ID sit in the `details` field, and an output of the one who makes it, the first coin, is the seal. The log holds the first coin, the time and the random number of the token; the rules fix every other field. So every party computes the same contract ID, and a verifier accepts no other contract. A wallet that has only its seed finds the names of tokens that never moved in the log. A token that moved, also in an exchange, comes back only with a backup.

**Record signature.** A record and a delegation name the UTXO that holds the token, so they are valid for that output only: after a move of the token, the earlier records and delegations do not verify. The script of that UTXO signs as BIP 322 defines. A verifier accepts the simple or the full format with lock time 0 and sequence 0 only, and no inconclusive answer. An owner who keeps the spending key offline signs one delegation to a record key, and the record key signs the records. A change of the record key is one more delegation and no Bitcoin transaction. A verifier that does not hold the later delegation accepts the earlier one until its expiry.

## Security assumptions

Ownership rests on two assumptions: Bitcoin keeps confirmed transactions in their order, and every nameserver and wallet runs the same RGB validation and the same verifier rules. Every other party is trusted for availability or for one bounded task.

| Party | Trusted for | Cannot do |
| --- | --- | --- |
| Registrar | Whoever chooses to pay first trusts it with one payment until the line stands in the log or the refund arrives. The signed offer proves what it promised. An exchange needs no trust. The payer of a renewal trusts it not to drop the newest append with a link until the next one has its confirmations. It can refuse, set any price and stop for good | Move, shorten or take a name whose line is final, take the money of an exchange without giving the name, take the money of a renewal without its line in the same transaction, or change the rules, the limits or the smallest confirmation depth |
| Daily keys, 2 of 3 | Writing true lines. A thief with two of them can sell names that nobody has, name a false offer key and, with two unreadable appends in a row, end the log for ever | End a paid term, or write in secret: every append is a public transaction |
| Offline keys, 2 of 3 | A repair with a link. A thief with two of them can end the log or link to a log of its own | Drop more than the newest append |
| Name owner | Keeps the key of the token's UTXO and the token's RGB data, signs the record or a delegation, and pays for the next term in time | Recover a moved name from keys alone, or any name after a spend outside RGB |
| Record key holder | Sets where payments go, if the owner signed a delegation to its key | Transfer the name. Its delegation ends with its expiry or when the token moves, and a later delegation ends it for every verifier that holds the later one |
| Source of Bitcoin data | An Electrum server is trusted to show the newest blocks, and whether an output is unspent: it can hide a spend, and so make an old copy of the log look new. An own node removes that trust | Invent a line of the log or a confirmation, for a verifier that checks block headers and Merkle proofs |
| Nameserver and its DNS zone, most of the time those of the registrar | A wallet that only reads BIP 353 trusts the zone and the DNSSEC chain from the DNS root for the whole answer, and so trusts a new holder of a lapsed domain. The zone and the nameserver can withhold a record or the log, or serve an older record until it expires. If no copy shows the log, a verifying wallet pays nobody | Forge a proof: a verifying wallet detects a wrong record, a wrong address of the log, and a log without its newest lines |
| RGB proxy in the invoice | Availability and the transfer quota | Read an encrypted consignment or redirect a payment |

A verifying wallet needs the root ID from a source other than DNS, the log and the proof of the name from the registrar or from any copy, and a source of Bitcoin data. Most payers will read BIP 353 only, and their security is the DNS zone.

## Wallet rules

A wallet that follows these rules avoids the losses that the protocol does not prevent.

- **Newest log first.** Before each payment to a registrar the wallet reads the log from a nameserver and asks its source of Bitcoin data if the last log coin is unspent. An old log could show an offer key that a thief has replaced. The own copy of the wallet is not enough. One nameserver is, also the one of the registrar. A wallet that trusts an Electrum server depends on this server for the answer.
- **Compare the offer.** The wallet pays only if the offer has the signature of the newest offer key and the name, the token, the end and the refund address of its own order, for no more than the price that the user saw. In an exchange the registrar names the token, and there is no refund address.
- **Exchange behind a final line.** The wallet signs an exchange only when the line of the sale is final at its own depth, and only for a transaction that spends the output of the token that the log names. It pays only while at least half of the term is left.
- **Take an unsigned payment back.** A payment with the signature of the buyer stays good as long as its coins are unspent, so the other side could sign it when the term is nearly over. If the signature of the registrar or of the seller has not come by the last block, the wallet spends one coin of the payment itself, with a higher fee than the exchange. Each exchange has a coin for this that no other payment uses. The wallet accepts a yes only with a transaction whose signatures are all good.
- **Pay nobody else.** The wallet hands the signed payment to the registrar only. After a refusal it frees its coins, and it goes on looking if somebody sent the refused payment, so that it can ask for the refund.
- **Keep the proof.** The offer and the payment stay on disk before anybody else gets them. If neither the line nor a refund comes in time, they show the broken promise to everybody.
- **First coin.** The wallet does not spend the output of a token that it has made before the sale stands in the log.
- **Unknown is not free.** A server error tells nothing. The wallet orders a name only when a source that it trusts shows that the name is free.
- **Own UTXO.** The name token sits on a UTXO that holds nothing else, so a transfer of another asset does not move it; in rgb-lib the setting is `max_allocations_per_utxo` of 1. After each move the wallet signs the record or the delegation again and sends the nameserver a new consignment.
- **Buyer of a used name.** The wallet reads the end of the name in the log, computes the ID of the name token and names it in its invoice, so it refuses a consignment of any other contract. For a price it checks the history of the token first, and builds one transaction for the token and the money that the seller signs last. Then it makes a new backup.

## Limitations

The limits of the design, grouped by subject.

- **The registrar can refuse, and it can stop.** Then nobody renews a name, and each name ends with its paid term. A new root is a new set of names.
- **Somebody has to show the log.** Most of the time this is only the registrar. If it stops, nobody can check a name until somebody shows a copy, although the name still belongs to its owner. The wallets of the owners give the log to such a copy, each one as far as it has read it. If nobody has the newest lines any more, the names in them and the last name before them stay without an answer. The DNS keeps the last invoice until it ends, for payers who trust the domain.
- **The newest line can still be dropped.** A renewal and its payment stand in one transaction. But until the next append has its confirmations, the registrar can end its log with a link that drops this line, and keep the money. Everybody sees the link, and the signed offer proves the debt. Whoever chooses to pay first trusts the registrar from the payment on. A proof does not bring the money back, and a promise to renew forces nobody.
- **An unpaid order costs the registrar a fee.** In an exchange the line stands in the log before the buyer pays. So the registrar limits the open orders and their term, and sells an unpaid name to the next buyer.
- **A low fee holds up an exchange or a renewal.** Both sides have signed the transaction, so the programs cannot raise its fee afterwards. The next append can pay for a renewal in front of it.
- **A buyer has to come back.** Only a running wallet can take an unsigned payment back. If it is off for a long time, the other side can still sign, and the buyer then gets a name with less of its term.
- **Names are public for ever.** Everybody can read each name in the log, its first coin and its end. The append of a renewal also holds its payment, and so shows the outputs that paid. A first coin leads to the exchange of the name, and so to coins of the buyer and to a price in bitcoin, or to other coins of a wallet that has paid first. The proof of a moved name shows the token's UTXO and transfer history.
- **Stolen keys can end the log.** No rule prevents it. Paid terms last until their end, but new sales and renewals then need a new root.
- **The log grows.** A verifying wallet loads the whole log once and then only what is new. For 10,000 sales that is about 12 MB and one second of checking. One log has room for about 48,000 appends, and the registrar links to a next one in time, for example after 40,000. With each append an Electrum server needs longer to answer for the last log coin: electrs 0.12 takes some seconds after 10,000 of them, and an older version takes minutes.
- **One line in each append.** The rules allow many lines, but the program of the registrar writes one. Bitcoin Core lets at most 64 connected transactions wait for a block.
- **The record follows the output.** A record or a delegation names the UTXO that holds the token. After each move of the token the name stops resolving, until the owner signs again and the nameserver holds the new consignment. A wallet that keeps another asset on the same UTXO moves the token to its change when a send spends that UTXO. Without a delegation, the key that spends the token signs every record.
- **The name depends on a DNS domain.** `alice@names.example` becomes `alice@other.example` under another domain, and a third party that registers a lapsed domain answers for every name under it. Resolvers can serve the record of the previous owner until its DNS TTL ends, and a stored DNSSEC proof stays valid until its signature expires. BIP 321 defines `lightning`, `lno`, `pay` and `sp`; a wallet without RGB support ignores an `rgb` parameter.
- **The invoice needs the owner's wallet.** The wallet must come online to rotate invoices and to accept each transfer; a proxy with default settings caps an invoice at 30 days and 100 transfers. Anyone can post junk transfers that fill the quota until the owner's wallet deletes them; the proxy's proof of work only slows the attack. A witness invoice reuses one address, so anyone who resolves the name can watch its payments until the record rotates; BIP 353 recommends rotation after each confirmed payment.
- **No upgrade.** The genesis of the root commits to the rule set, so a change of rules is a new root.
- **Narrow first version.** No program for names below a name, no reverse lookup, no records other than payment instructions.
- **Not tried with real money.** The software runs on Bitcoin regtest only, and a test asset stands for USDT. It has no external audit.

## Comparison with normal DNS

This design uses the words of DNS where the roles are close. The table names each role, its role in normal DNS, and the difference.

| Role here | What it does here | Role in normal DNS | Difference |
| --- | --- | --- | --- |
| Registrar | Sets prices, takes payments, sells and renews names, and writes each sale into the log | A domain registrar, the company that sells a domain and renews it each year | A domain registrar can suspend a domain. Here the registrar can refuse a sale or a renewal, but it cannot take back or shorten a name whose line is final. If it stops, each name lasts until its end |
| Public log | Holds every sale and every renewal, in order | The registry of a top-level domain: the official list, kept by one organization | The log is an RGB contract: a file that everyone can copy, whose order Bitcoin fixes. Only the registrar adds lines, nobody changes an old one, and everyone can check all of it |
| Root | The contract ID of the first log, where every check begins | The root zone and its key, where every lookup begins | A payer keeps the ID in a file of its own. There can be many roots, and no central body gives them out |
| Nameserver | Keeps the log and the records, checks them, and answers with the invoice of a name. It is a part of the program of the registrar | An authoritative nameserver, which answers with the records of a domain | It gives proofs, so a wallet with the full check notices a false answer |
| Copy | One more nameserver that anyone can run, with the same answers and proofs | A secondary nameserver | Nobody needs it as long as the registrar answers. When the registrar has stopped, the wallets fill a new one. A wallet does not have to trust it either |
| Owner | Holds the name as a token on a Bitcoin output of its own | The registrant, who holds a domain through an account at the registrar | The owner moves or sells the name without the registrar. If the key is lost, no support desk can help |
| Owner's wallet | Signs the record of the name | The DNS editor on the web page of the registrar or of the DNS host | The record carries the signature of the owner, and neither the registrar nor a nameserver can change it |
| Payer's wallet | Looks up the name, checks it and pays | The resolver, and the browser that asks it | In the light mode it trusts DNSSEC, as in normal DNS. In the full mode it checks the log, the token and the signature of the owner, and needs no DNS |
| Record | A `bitcoin:` URI with an invoice, in a TXT record | An A, CNAME or MX record | It says where money goes, not where a server is. It ends with its invoice, so the wallet renews it |
| Term and grace period | Counted in blocks; the rules fix what happens after the end | The registration period, and the days after it in which only the old owner can renew | Every wallet computes the same end from the log. Nobody can end a name earlier once its line is final |

**Two registrars.** In `alice@names.example` the registrar of this design sells `alice`. The domain `names.example` comes from an ordinary domain registrar, and the registrar of this design owns it. If this domain lapses, the owner of `alice` keeps the name in the log, and a nameserver can serve it under another domain.

**What a nameserver consists of.** The program of the registrar keeps the log and the records and answers over HTTP. It hands the records of valid names and its own address to a DNS server, which signs them with DNSSEC and answers DNS queries. The DNS server alone is not enough: it checks nothing, and the log does not fit into the DNS.

## Comparison with ENS

ENS, live since 2017 with [about 905,000 `.eth` names](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period), is the mature design, and it resolves names from public chain state. This design keeps its names in one public log, an RGB contract, and records off-chain until an owner publishes them. Its costs are a registrar that can refuse a sale or a renewal, and resolution through a DNS domain. The ENS column describes ENSv2, live on Ethereum Mainnet since [2026-10-27](https://ens.domains/blog/post/ensv2-live-on-mainnet).

| Aspect | ENS | RGB Name Service |
| --- | --- | --- |
| State | Contracts on Ethereum Mainnet; every name, owner and record is public | One public log with every name and its end, in a file that everyone can copy; owners hold the tokens |
| Root of trust | The [ENS DAO owns the root](https://docs.ens.domains/faq); in ENSv2 it holds every role over `.eth` until a [follow-up vote](https://discuss.ens.domains/t/executable-activate-ensv2/22483) | For ownership, the genesis of the log and Bitcoin; for a new term, the registrar; for a wallet that only reads BIP 353, the DNS zone of the registrar |
| Uniqueness | Ethereum consensus runs the registry | The first sale of a free name in one log, which nameservers and wallets check |
| Registration | Permissionless: [commit, wait at least 60 seconds, register within about 24 hours](https://docs.ens.domains/ensv2/eth-registrar) | From a registrar, which can refuse: order, signed offer, a line in the log, then one transaction for the name and the money |
| Renewal | Any account renews any name | Anyone pays the registrar for the renewal of any name; the registrar can refuse, and an offer can promise the next one |
| Price | [$8 a year for 5 or more characters, $160 for 4, $640 for 3](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period), paid in USDC or DAI, plus gas | Each offer names it, in an RGB asset or in bitcoin, plus the Bitcoin fee of the payment |
| Expiry | 28 days of grace in which the name stops resolving, then a 21-day premium that falls to $0 | A grace period in which the name stops resolving, then the name is free and the registrar can sell it |
| Records | Addresses for many chains ([Bitcoin is coin type 0](https://docs.ens.domains/ensip/9)), text, content hash, reverse names | One `bitcoin:` URI with an RGB invoice, optionally a BOLT 12 offer or a silent payment address |
| Resolution | [One call to the Universal Resolver](https://docs.ens.domains/resolution) through an Ethereum Mainnet RPC endpoint; [off-chain names](https://docs.ens.domains/resolvers/ccip-read) add an HTTPS gateway | DNS lookup validated with DNSSEC; optional check of the log and of the RGB proof |
| Name form | `alice.eth`, the same everywhere | `alice@domain`; the domain belongs to the registrar |
| Privacy | Names, owners, records and history are public | Names, first coins and ends are public; records stay off-chain until published; the proof of a moved name shows its UTXO |

## Comparison with Spaces

[Spaces](https://spacesprotocol.org/paper/) registers top-level names on Bitcoin by auction and issues handles under them off-chain. In this design a registrar sells every name at its own price and writes each sale into a public log. It has no auction. The Spaces column follows the Spaces white paper.

| Part | Spaces | RGB Name Service |
| --- | --- | --- |
| Top-level name | A Space such as `@bitcoin`, won in an open auction on Bitcoin: a bid burns bitcoin, and at most 10 names enter auction per day | None: the root is a contract ID, and a DNS domain names it |
| Registration of a name | An operator issues a handle off-chain and commits one 32-byte hash of all its handles per batch | A registrar sells the name and writes the sale as a readable line into its log |
| Order of the claims | Every Spaces node reads every block and keeps the state of the protocol | The log coin orders the lines, and a verifier reads this one log |
| Proof that a name is unique | A certificate: inclusion in a commitment and absence from every earlier commitment; one recursive zero-knowledge proof can replace the absence proofs | The log itself: it holds every sale |
| Name | A handle bound to a script pubkey; it needs no coin until a UTXO binding on-chain adds key rotation or a trade | An RGB UDA on a UTXO from the sale; a transfer is an RGB transfer |
| Expiry | A handle never expires. A Space expires unless a transaction that spends its UTXO renews it | Every name has a paid term and a grace period |
| Records | Off-chain, outside the core protocol | One record signed by the owner, published through BIP 353 |
| Light client | A zero-knowledge proof of the Bitcoin header chain and of the protocol rules gives one state header for every check | None: a verifier reads the file of the log and its block proofs, and asks a node or an Electrum server for headers and for one output |

**No auction.** A top-level name is unique in Spaces because every Spaces node reads every auction opening and every bid from the Bitcoin chain. Here a root is one log with one registrar, and its contract ID needs no auction.

**A readable log and no certificates.** An operator of a Space commits a hash of its handles, so each holder keeps a certificate, and a proof has to show that no earlier batch has the name. Here the names stand in the log as text. The log is larger and hides no name, but it is the proof for all names at once, and a holder has no certificate to lose.

**RGB orders the lines, and the rules read them.** RGB makes sure that the right to append is spent once and that nobody changes a line. It does not know what a line means or if a payment arrived. The verifier rules say what a line does, and only the registrar checks the payment, so the currency plays no part in the validity of a name.

**No late binding.** Spaces binds a name to a key first and to a coin later, and every Spaces node sees the binding on-chain. This design puts the name on a UTXO from the sale on: the first coin of its token. A transfer needs no binding step: it is an RGB transfer.

## Comparison with BRC-20, Runes and Spaces

[BRC-20](https://layer1.gitbook.io/layer1-foundation/protocols/brc-20/documentation) and [Runes](https://docs.ordinals.com/runes/specification.html) issue fungible tokens on Bitcoin, and each token has one unique identifier: a ticker in BRC-20, a rune name in Runes. [Spaces](https://spacesprotocol.org/docs/developers/spec/) gives out top-level names by auction, and handles under them. The table compares how the four protocols give out an identifier and how a party checks it. The Spaces column follows the Spaces protocol specification; the section Comparison with Spaces gives the differences of design.

| Aspect | BRC-20 | Runes | Spaces | RGB Name Service |
| --- | --- | --- | --- | --- |
| Identifier | A ticker of 4 or 5 letters, not case-sensitive | A rune name of the letters `A` to `Z`, at most 26 for a name that is not reserved; spacers only change the display | A Space such as `@bitcoin`: `a-z`, `0-9` and `-`, at most 62 bytes; handles such as `alice@bitcoin` under it | A label under a root: `a-z`, `0-9` and `-`, at most 63 bytes |
| Claim | A deploy inscription: a JSON text in a witness | An etching: a runestone in an `OP_RETURN` output | An opening bid starts a pre-auction. Every 144 blocks at most 10 Spaces, the highest bids first, go to an auction of 1,440 blocks, and each bid leaves at least 144 blocks before its end. An operator issues handles off-chain and commits one 32-byte root per batch | An order to the registrar, a line in the log, and then one transaction for the name and the money |
| Winner | The first deploy of a ticker; in one block, the earlier transaction | The first etching of a name: `ord` ignores an etching of a name that already exists | The highest burn, and the winner then spends the UTXO of the Space to register it. A handle: a certificate shows its leaf and its absence from every earlier commitment | The first sale of a free name, in the order of the log |
| Front-running | No commit: a party that sees a deploy in the mempool can send the same deploy with a higher fee | The etching spends a Taproot output with at least 6 confirmations whose tapscript carries the name; no maximum age | No commit: a party that sees a bid can only bid more, and the highest burn wins | Nobody but the registrar sees the label before the append, and nobody else can write one. The registrar itself can take a free name first |
| Price | Bitcoin fees | Bitcoin fees. Names unlock by length: 13 letters and longer at block 840,000, then the next shorter length during each 17,500 blocks, all lengths by block 1,050,000 | The winning bid, burned, plus Bitcoin fees; a handle at the price of its operator | The price in the offer of the registrar, in an RGB asset or in bitcoin, plus Bitcoin fees |
| Expiry | None | None | A Space expires 52,560 blocks after the last transfer or renewal of its UTXO, and its name can go to auction again. A handle never expires | A paid term, then a grace period, then the registrar can sell the name again |
| What the holder owns | Nothing after the deploy, which fixes the supply and the mint limit; with `self_mint`, only the holder of the deploy inscription mints | Nothing after the etching, which fixes the supply, the premine and the mint terms | The Space: a UTXO, sold without trust through a signed partial transaction. A handle: a certificate, and a UTXO after an optional binding | The name: a UDA on an output of the holder, which an RGB transfer moves, also in one transaction with its price |
| State | The sum of every BRC-20 inscription since the start | The replay of every runestone since block 840,000 | The state of the protocol, which every Spaces node computes from every block since block 871,222 | The lines of one log, and the consignment of the token if it moved |
| Check of one identifier | An indexer that reads every block, or trust in its answer | An indexer that reads every block, or trust in its answer | A Spaces node, or a light client with a zero-knowledge proof of the header chain and the rules; a handle adds its certificate | RGB validation of the file of the log and of one consignment, block proofs, and one question to a node or an Electrum server about the last log coin |
| Invalid operation | No effect: for example, a transfer above the available balance is not valid | A cenotaph: the runes in its inputs are burned | A spend of the UTXO of a Space against the rules revokes the Space; an invalid commitment stops new handles of the Space | A line against the rules has no effect. An append that nobody can read stops the list until a link drops it |
| Rule change | The validity of an inscription follows a pinned `ord` version, set by block height | The `ord` implementation is the normative specification | No process in the white paper or the specification | None: a change of rules is a new root. The registrar can change the term and the grace period inside the limits of the root |
| Privacy | All public | All public | Auctions, bids, the coins that hold Spaces and each commitment are public; handles and records stay off-chain | Names and their ends are public; records stay off-chain until published; a transfer is an RGB transfer |

**What a verifier has to read.** BRC-20, Runes and Spaces keep one state for the whole protocol, and the answer for one identifier depends on every operation since the start height. A party therefore runs an indexer or a Spaces node, or trusts one; Spaces also describes a light client with a zero-knowledge proof. Here the state is one file, the log of one root. The log coin ties its appends together, so a verifier needs this file, block headers and block proofs, and no indexer.

**Squatting and payment.** A BRC-20 ticker and a rune name stay taken for ever; Runes delays short names with its unlock schedule, and BRC-20 has no control. A Space costs its burned bid and stays with a holder who spends its UTXO at least once every 52,560 blocks. Here every term costs a price that the registrar sets, so a name that nobody pays for is free again.

## Free names: a separate root

A free name is a public key. A separate root, the free root, defines the free names: an RGB contract with a genesis only. It has no log and no registrar. The root of the other sections keeps the readable names.

**Alias.** The wallet derives a name key, a [BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) key, from the seed of the user. The alias is the Bech32m encoding ([BIP 350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)) of the 32 bytes of the name key with the prefix `k`. It has 60 characters and starts with `k1`, and its checksum shows a typing error. Two users do not get the same key, so a free name needs no Bitcoin transaction.

**No expiry.** Nobody else can use the alias, so there is nothing to squat and nothing to give back. A free name has no price, no term and no renewal.

**Records.** The name key signs the records and the delegations of the section Verifier rules with a BIP 340 signature, and they name the name key in the place of the UTXO. The alias carries the key, so a wallet checks a record with the alias alone: it reads no Bitcoin history and no RGB data.

**One key for ever.** A free name has no token, so it cannot be sold or moved to another key. The seed restores the name. If the key is lost, the name is lost, and nobody else can take it. If the key is stolen, the thief can sign records, and the user needs a new alias. A user can keep the name key offline and sign one delegation to a record key. A user who wants to sell a name or to change its key buys a readable name.

**One domain for both roots.** The rules for readable names exclude every label of 60 characters that starts with `k1`. An alias therefore never equals a readable name, and one domain can serve both roots: `alice@names.example` and `k1…@names.example`.

**Limits.** Nobody can remember an alias, so users share it as a link, a QR code or a contact. Anyone can make any number of keys, so a nameserver limits the aliases that it serves. A user whom one nameserver refuses can take the same alias and the same records to another nameserver.

## Open decisions

Choices that the design leaves to its owner. Where a choice has a base, the note describes the base.

- [ ] **The numbers of a real root.** The smallest confirmation depth is fixed for ever, and so are the limits of the maximum term and of the grace period. [`spec/recommended.json`](spec/recommended.json) holds recommended numbers.
- [ ] **The real asset.** The registrar and every wallet that pays need the contract ID of the asset. For an asset with a bridge to another chain they also need a source of data of that chain.
- [ ] **When a next log starts.** After a number of appends, for example 40,000. The file of a log has room for about 48,000.
- [ ] **Names below a name.** A zone line can name their log. Who writes this log, and by which rules, is open.
- [ ] **An `rgb` parameter for BIP 321.** It needs agreement among RGB wallets, or a BIP.
- [ ] **Names without a domain.** Wallets could ship root IDs and the domains of nameservers, and show `alice` alone.
- [ ] **A Space as the name of the root.** The owner of a Space could sign the root contract ID, so a wallet that reads Spaces finds the root without DNS. The names stay RGB tokens and are not Spaces handles, and such a wallet depends on Spaces.

## Prior art

- **BIP 353 in wallets.** [Phoenix](https://github.com/ACINQ/phoenix/releases/tag/android-v2.3.3) resolves BIP 353 names since version 2.3.3 of July 2024, and [Zeus](https://github.com/ZeusLN/zeus/pull/4361) resolves them with a DNSSEC check.
- **ENS.** The grace period follows the [ETH Registrar](https://docs.ens.domains/ensv2/eth-registrar) of ENSv2.
- **Spaces.** In [Spaces](https://spacesprotocol.org/docs/learn/subspaces/), an operator issues handles such as `alice@bitcoin` off-chain and commits one Merkle root per batch on-chain; a certificate proves that a handle was absent from every earlier root. The section Comparison with Spaces sets the two designs side by side.
- **RGB.** No RGB naming standard exists: [RGB-24](https://github.com/RGB-WG/RFC) and [LNPBP-57](https://github.com/LNP-BP/LNPBPs) are titles without text.

## Sources

Read on 2026-12-07, except where an item gives another date.

- [rgb-lib](https://github.com/RGB-Tools/rgb-lib) 0.3.0-beta.9, the release in `vendor/`: reusable invoices, UDA issuance, expiry limit, wallet scripts.
- [rgb-proxy-server](https://github.com/RGB-Tools/rgb-proxy-server) 0.4.0: quota, expiry and proof-of-work defaults.
- rgb-schemas and rgb-ops 0.11.2-rc.4 and rgb-consensus 0.11.2-rc.3 from crates.io, the versions in `Cargo.lock`: the UDA schema, validation rules, the fields of a genesis.
- [LNP-BP/ssi](https://github.com/LNP-BP/ssi), commit `aedcb6e`: alpha software. The published crate is `s2id` 0.3.0-alpha.1 of June 2024, and the last commit, dated 2024-09-22, is marked work in progress.
- [BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki), [BIP 321](https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki), [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki), [BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), [BIP 322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki) and [BIP 350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki).
- ENS: [ENSv2 live on Mainnet](https://ens.domains/blog/post/ensv2-live-on-mainnet), [pricing and grace period](https://ens.domains/blog/post/ensv2-eth-pricing-grace-period), [ETH Registrar](https://docs.ens.domains/ensv2/eth-registrar), [FAQ](https://docs.ens.domains/faq), [activation proposal](https://discuss.ens.domains/t/executable-activate-ensv2/22483), [resolution](https://docs.ens.domains/resolution), [off-chain resolvers](https://docs.ens.domains/resolvers/ccip-read), [ENSIP-9](https://docs.ens.domains/ensip/9).
- Spaces: [white paper](https://spacesprotocol.org/paper/), updated March 2026, and [handles](https://spacesprotocol.org/docs/learn/subspaces/). Read on 2026-12-20: [acquisition](https://spacesprotocol.org/docs/top-level/acquisition/) and the [protocol specification](https://spacesprotocol.org/docs/developers/spec/).
- BRC-20: the [documentation](https://layer1.gitbook.io/layer1-foundation/protocols/brc-20/documentation) of the Layer 1 Foundation, read on 2026-12-20.
- Runes: the [specification](https://docs.ordinals.com/runes/specification.html) and the [rune updater](https://github.com/ordinals/ord/blob/54cb52c8dd088f995cc81569c673808d37e58e08/src/index/updater/rune_updater.rs) of `ord` at commit `54cb52c8`, read on 2026-12-20.
- [RGB-WG/RFC](https://github.com/RGB-WG/RFC), [LNP-BP/LNPBPs](https://github.com/LNP-BP/LNPBPs).
