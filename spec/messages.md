# Offers, messages and files

This file says how the programs of a registrar, a wallet and a nameserver talk to each other. It is no part of a rule set: it can change without a new root. `messages.json` has one example of each question and of each answer.

All bodies of the registrar and of the signers are JSON. A program refuses an unknown field. A contract ID has 64 hexadecimal digits in lower case in the order of RGB, never the form `rgb:...`. A transaction ID has the usual 64 digits. Amounts and random numbers are decimal texts, because a JSON number does not hold 64 bits everywhere. Heights, output numbers, terms and times are JSON numbers. Files are Base64 text with padding.

## 1. The offer

An offer is an ASCII text of twelve lines, with one line feed between two lines and none at the end:

```
rgb-names/1/offer
root:<contract ID>
name:<label>
token:<contract ID>
end:<height>
currency:<bitcoin, or the contract ID of the asset>
amount:<satoshis or units>
pay-to:<Bitcoin address or RGB invoice>
refund:<Bitcoin address or RGB invoice of the order, or none>
pay-until:<height>
append-until:<height>
renewal:<term>:<amount>:<height>, or none
```

- A number is decimal without a leading zero. A parser writes the text again from the fields and refuses a text that differs in one byte.
- The digest is the tagged hash of the whole text, as in BIP 340, with the first line as the tag.
- The signed form adds a line feed and the line `sig:<128 hexadecimal digits>`. This is a BIP 340 signature of the digest with the offer key that the log names.
- `end` is the end of the line that the registrar writes into the log. For a sale it is the newest block of the registrar + 1 + the term. For a renewal it is the present end + the term.
- `pay-until` is the last payment block. A payment is in time if its block is not above it.
- `append-until` is the last append block. An entry is in time if the height `r` of its append is not above it.
- An RGB invoice is a witness invoice without a transport endpoint. For the payment it names the asset and the amount.

- `renewal` is a promise for the next renewal: as long as the name ends at `end` in the log, and up to this height, the registrar takes an order for `term` more blocks of this token, for at most `amount` in the currency of the offer. Its prices and its refused names of that day do not matter. The rules of the log still count, such as the maximum term. `none` means that it promises no renewal.

There are two kinds of offers:

- **Payment first.** The offer promises an entry in the log with this name, this token and this end, or a refund.
- **Exchange.** `refund` is `none`. The registrar holds the token itself and writes the entry before anybody pays. Then the token and the payment move in one transaction, so nobody can have both. `pay-until` is above `append-until`. If the entry does not come in time, the offer ends, and nobody has paid.

## 2. The service of the registrar

The wallet always begins. It can send each question again. A refusal is `200 {"no": "<reason>"}`. A wrong form is 400, a body that comes too slowly is 408, a body above the limit is 413, too many questions of one client address are 429. 503 means that the program cannot answer now. A question for a price and an order have at most 64 KiB, a payment at most 2 MiB.

### `POST /v1/price`

| Field | Content |
| --- | --- |
| `root` | the root ID |
| `name` | the label |
| `term` | blocks, a multiple of the unit of the registrar |
| `renewal` | `true` for a renewal, `false` for a sale |
| `exchange` | only for a sale: `true` for an exchange |
| `append` | only for a renewal: `true` if its append will hold the payment |

The answer is `{"amounts": {"bitcoin": "<satoshis>", "<contract ID>": "<units>"}}` with one amount for each currency of the registrar, or a no. With `append` it also has `"feeRate": <satoshis for a virtual byte>`, the lowest fee rate that the registrar takes for this append. While an exchange of the name waits for its payment, the answer has only the currency of this exchange, and only for its term.

### `POST /v1/order`

| Field | Content |
| --- | --- |
| `root`, `name`, `term` | as above |
| `currency` | `bitcoin` or a contract ID |
| `refund` | the Bitcoin address or the RGB witness invoice of the wallet for a refund. An invoice is valid for 30 more days or longer |
| `first` | only for a sale: `txid`, `vout`, `time` and `random` of the token |
| `token` | only for a renewal: the token ID of the name |
| `exchange` | only for an exchange: `true`. The order has no `refund`, no `first` and no `token` then |

The answer is `{"offer": "<signed offer>"}` or a no. The same order gets the same offer until this offer has ended, and then a new one. An offer has ended if its last payment block has passed without an accepted payment, or if its append or its refund has a block. An exchange ends with its last payment block, or with its last append block if the entry did not come. If the registrar has signed a payment for it, it ends only when a block with the confirmations of the registrar spends one of the coins of this payment elsewhere. Two buyers with the same order of an exchange get the same offer, and the first good payment gets the name.

### `POST /v1/payment`

| Field | Content |
| --- | --- |
| `offer` | the digest of the offer, 64 hexadecimal digits |
| `transaction` | the signed transaction in hexadecimal digits. In an exchange the input with the coin of the registrar has no signature |
| `consignment` | only for an asset: the transfer file |
| `append` | only for a renewal whose append holds the payment: a file of section 4 with the genesis of the last log and this one operation |
| `keys` | only beside `append`, and always there: the internal key of each input behind input 0, in the order of the inputs, 64 hexadecimal digits each |

The answer is `{"yes": true}` or `{"no": "<reason>"}`. The wallet asks the same question again to learn more. Beside the yes stands later `"append": {"txid": "<transaction ID>", "file": "<file of section 4>"}`. Beside a yes or a no stands later `"refund": {"txid": "<transaction ID>", "consignment": "<transfer file, only for an asset>"}`.

In an exchange the buyer builds the transaction, and the registrar signs last:

- One input spends the coin that holds the token. The log names it: it is the first coin of the sale. No other input belongs to the registrar.
- One output pays the registrar at `pay-to`. In an asset it has the satoshis of this coin and the units of the offer. In bitcoin it has the satoshis of this coin and the amount of the offer.
- All other inputs, outputs and the fee are the ones of the buyer, also the output that takes the token. Each input spends an output that has a block.
- Beside the yes stands `"transaction": "<the transaction with all signatures>"`. The registrar has sent it, and never says no any more. The buyer checks the signatures and sends it too. A yes without a good transaction says nothing. A buyer without an answer finds the transaction in the chain.
- After a no the offer stays open, because nobody can send the transaction without the signature of the registrar.
- The signature of the buyer does not end by itself, so the registrar could add its own much later. A buyer that has no good yes at the last payment block spends a coin of the payment in another transaction, with a higher fee. Until that one has the confirmation depth, the exchange can still come, and then the buyer has the name.

A renewal can stand in one transaction with its payment. This transaction is the next append of the log. The payer builds it, and the signers of the log sign last:

- Input 0 spends the last log coin. No other input belongs to the registrar. Each other one spends a Taproot output without a script. This output has a block, and no waiting transaction spends it.
- `keys` shows that these outputs have no script. With a hidden script the payer could make the transaction larger behind the signatures of the log.
- Output 0 has the fingerprint of the operation, whose only line is the one of the offer. The operation has no random value: its nonce is the number of the append in this log, as section 2.1 of the rules counts it, and its blinding is 0. Output 1 pays exactly the satoshis of the last log coin to the log address.
- One output behind them pays the registrar at `pay-to`: exactly the amount of the offer in bitcoin, or its units of the asset.
- All other inputs, outputs and the whole fee are the ones of the payer. The lock time is a block that the registrar has.
- While another line of the registrar waits for its append, the answer is 503, and the payer asks again.
- After a yes the registrar asks the signers, gives the append to the nameservers and sends it. After a no it keeps nothing, and the offer is good for another transaction until the last payment block.
- Another append can take the log coin before this one has a block. Then nobody can send this one any more, and nothing was paid. The answer to the same question is then the no `void`, and the offer is over. If the chain changes and this append gets a block all the same, it counts, and the answer is the yes again.
- The signature of the payer does not end by itself. A payer that has no yes at the last payment block, or whose append is not in the chain at the last append block, spends a coin of it in another transaction.
- A payer never has two such transactions that can both count. They have a common coin, or the later one stands in the same log behind another append on the log coin of the earlier one.

### Reasons of a no

| Reason | Meaning |
| --- | --- |
| `other-root` | The registrar does not sell names of this root |
| `label` | The label breaks the label rules |
| `refused-name` | The name is on the list of names that the registrar refuses |
| `taken` | The name is not free, or another accepted payment or another exchange holds it |
| `exchange` | The registrar makes no exchange |
| `in-stock <blocks>` | The registrar holds the name itself, and for longer than this term. It sells the name for this term or a longer one |
| `open-orders` | Too many exchanges wait for their payment, or for the block of it |
| `not-held` | A renewal of a name that no token has |
| `other-token` | A renewal for another token than the one that has the name |
| `term-unit <blocks>` | The term is no multiple of this unit |
| `term-maximum` | The rules would cut the end, or the term is above the largest one of an exchange |
| `too-late` | The append could come after the last grace block |
| `currency` | The registrar does not take this currency |
| `refund` | The refund address or invoice is not for this currency and network, or the invoice is valid for less than 30 days |
| `first-coin` | The first coin does not exist, is spent, or is the null output |
| `log-coin` | The log coin cannot pay for another append |
| `stopped` | The registrar writes nothing into the log at the moment |
| `no-offer` | The registrar has no offer with this digest, or its wallet does not have the invoice of the offer |
| `late` | The last payment block has come |
| `paid` | The offer has another payment |
| `line` | The line of the offer would not do what it says any more |
| `not-written` | The entry of the exchange does not stand in the log yet |
| `token-coin` | The transaction of the exchange does not spend the coin that holds the token |
| `amount` | No output pays exactly this amount to the address or the invoice of the offer |
| `append` | The append with a payment does not hold exactly the line of the offer, belongs to another transaction, or cannot be the next append of the log |
| `log-moved` | The append with a payment does not spend the last log coin. The offer is good for a new one |
| `void` | The append with the payment gave way to another one. Nothing was paid, and the offer is over |
| `transaction <reason>` | The registrar or its Bitcoin Core node refuses the transaction |
| `low-fee` | The fee rate of the payment is too low. For an append with its payment it is below the `feeRate` of the price |
| `coin` | Another accepted payment spends a coin of this one, or the wallet of the registrar made the transaction |
| `consignment` | The transfer file is not valid for this transaction and asset, or the transaction also pays another offer |
| `young-history` | A transaction in the history of the units has too few confirmations, or an input of an exchange has no block. The same payment is good some blocks later, before the last payment block |

## 3. The signer

`POST /v1/sign` on the local interface of the computer:

| Field | Content |
| --- | --- |
| `logs` | the files of section 4, complete, in the order of the links. The new append is the last operation of the last file |
| `others` | as in `GET /v1/root` of section 5 |

The answer is `{"signatures": ["<128 hexadecimal digits>", ...]}` with one BIP 340 signature for each input in their order, `{"no": "<reason>"}`, or `{"later": "<reason>"}` if the node of the signer does not have the newest block of the append yet, or no block with a coin of the payer. An append that holds its payment gets only the signature for input 0.

## 4. The file of a log

The file is an RGB `Transfer` file with the genesis of one log and its operations in their order, each with its transaction. The block proof of a transaction stands in the field `spv_proof` of its bundle. A nameserver writes each block proof that it has. The proof of an append also proves all appends before it.

A part of a log is a file with the genesis and the operations behind a transaction.

## 5. The interface of a nameserver for the log

The program of the registrar has this interface at the same address as the one of section 2, and each copy of the log has it too.

| Request | Answer |
| --- | --- |
| `GET /v1/root` | JSON: `root`, `network`, `logs` (contract IDs in the order of the links), `others` (a list with `tx` in hexadecimal digits and `proof` with `height`, `pos` and `merkle`), `tip` (`height` and `hash`) |
| `POST /v1/root` | The body is `{"others": [...]}` in the form of `GET /v1/root`, at most 1 MiB. The nameserver takes each transaction that stands in the chain of its own node, spent a log coin and is in none of its logs, and leaves out the rest. `200 {"taken": <number>}`, 404 `no-log`, 413, 429 or 503 |
| `GET /v1/logs/{id}?after={txid}` | A part of the log with the operations of at most 1,000 transactions behind this one. Without `after` it starts at the first one. 404 `no-place` if the log does not hold this transaction |
| `POST /v1/logs/{id}` | The body is a part of the log with the new operations, at most 1 MiB. `200 {"taken": <number>}`, 409 `no-place`, 409 `refused-by-node` with the reason of the node, 409 `refused` if RGB or the rules refuse an operation, 404 `no-log`, 413, 429 or 503 |
| `GET /v1/names/{name}` | JSON: `root`, `name`, `consignment`, `texts`. `consignment` is `null` for a token that never moved |
| `POST /v1/names/{name}` | The body is the same JSON. The nameserver runs the six checks. 200, 422 `refused` with the number of the first check that fails in `check`, 409 `not-kept` if it keeps other texts, 413, 429, or 503 `unknown` if a check has no result now |
| `PUT /v1/names/{name}/record` | The body is `{"texts": ["<signed text>", ...]}`, with new texts for a name whose token the nameserver has. The answers are those of `POST`, and 404 if it does not have the token |
| `GET /.well-known/rgb-names.json` | JSON: among others `interface` (the address of the nameserver), `domain`, `root` and `freeRoot`. A wallet sends the history of a token only to a nameserver that names its root here |

- A copy also asks for `/v1/changes?after=<place>`, which names what is new. A nameserver answers this only with the setting `lists`.
- `others` holds the transactions that spent a log coin and that no file of these `logs` shows.
- A refusal is JSON with `error`, a word of the table, and `reason`, a text for a person. A body that comes too slowly is 408 `too-slow`.
- A hash of `merkle` has 64 hexadecimal digits in the order of the double SHA-256 hash, from the leaf to the root.
- A client keeps of its own copy only what has the confirmation depth by good block proofs, and of this only the part up to the append in front of the last one. It asks behind this part and adds what comes, without the transactions that it has. So each nameserver shows its last append with the block proof itself. If it lacks a block proof that the client has, the client reads the log with its own one. 1,000 transactions mean that there can be more.
- A wallet that has more of the logs than a nameserver gives it the rest: first the missing operations in the order of the logs, in parts that end with a block proof, and then the missing `others`. An operation whose block the nameserver does not prove is missing too. The wallet gives only what has the confirmation depth. So a nameserver with a new database gets the logs from the wallets, from each one as far as it has read them.
- Anybody can upload an operation. The Bitcoin Core node of the nameserver refuses a transaction without the signatures of the keys, and an append that waits has no effect on a name that is held.

### The address in the DNS

A nameserver with a domain writes its address into the DNS, as a TXT record at `_rgb-names.<domain>` with the TTL 300. The text is what stands in front of `/v1/` in the table, for example `https://names.example`. It holds nothing else, and never the root ID.

- A program that knows the root ID and no nameserver of the domain asks for this record. It takes the record only with a good DNSSEC proof, and only if it is the only TXT record at this name.
- Nobody trusts the address. The log that comes from there has to have the known root ID, and all checks stay the same.
- The address begins with `https://`. An address of the own computer counts only on regtest.

## 6. The proof of a payment

The file with which a buyer shows a third person that an accepted offer is paid. After an exchange it only matters for a promise to renew, because the buyer has the token as soon as the registrar has the payment. It is JSON with at most 16 MiB:

| Field | Content |
| --- | --- |
| `offer` | the signed offer of section 1 |
| `payment` | `{"consignment": "<Base64>"}` with the RGB transfer file of a payment in an asset, `{"bitcoin": {"tx": "<hexadecimal digits>", "proof": {...}}}` with the transaction and its block proof, in the form of `others` in section 5, or `{"exchange": {...}}` with the same content for the transaction of an exchange |

- The offer has the signature of an offer key that stands in the log, also of one that a later key line replaced.
- The transaction pays the amount of the offer to its address or its invoice. It has a block, and 3 confirmations.
- The transaction of an exchange spends the first coin of the token to which the log gives the name. For bitcoin the output at the address has at least the amount, because it also has the satoshis of this coin. For an asset the file does not show the units, but the registrar has checked them: it held this coin and signed last.
- The log then shows if the promised entry stands in it. It is missing only if the newest block is above the last append block, and if this copy of the log is not an old one.
- A promise to renew counts while the log gives the name to this token with the end of the offer, and up to the last block of the promise. If the registrar keeps it, only a new question to the registrar shows.
- The file does not show a refund, and not that the first coin was spent or too young. `rgb-names wallet payment check` says so.

## 7. The examples

`messages.json` has examples for regtest with test keys. Everybody knows these keys, so they protect nothing.

| Keys | Secret keys |
| --- | --- |
| Daily keys D1, D2, D3 | 32 times the byte 01, 02 and 03 |
| Offline keys O1, O2, O3 | 32 times the byte 04, 05 and 06 |
| Offer key | 32 times the byte 07 |

`scripts` has the output scripts of two addresses. H is `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, the key of BIP 341 for which nobody knows a secret key.

- **`log`** is the log address `tr(H,{multi_a(2,D1,D2,D3),multi_a(2,O1,O2,O3)})`. Two daily keys or two offline keys spend a log coin.
- **`link`** is the link address `tr(H,multi_a(2,O1,O2,O3))`. Two offline keys spend a link coin.

`offers` has an offer of a sale for bitcoin, an offer of a renewal for an asset, and an offer of an exchange for an asset with a promise, each with its text, its digest and its signature with the offer key.

`messages` has the questions and the answers of sections 2, 3 and 5, each answer with its status. A body that is a file stands there as Base64 text. An answer 400, 413, 429 or 503 has no example. The root, the name, the token and the first coin are the ones of `registrar-v1/tokens.json`. The other IDs, transactions and signatures are made up, and a file is a short ASCII text in the place of an RGB file.
