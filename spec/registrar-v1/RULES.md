# Names from a registrar with a public log: rules, version 1

This file, the schema file `AuditLog.rgba`, the vector files beside it and the rules of `../free-v1` are the rule set of a root for readable names. A root commits to the hash of this rule set, and a verifier that implements it refuses every other hash.

A registrar sells and renews readable names. Each sale and each renewal is a line in a public log, which is an RGB contract. This file says how a program reads the log: which token has a name, until when, and what the answer for a name is. It does not say how a buyer pays or how the registrar works.

Numbers are decimal. `||` joins bytes. SHA-256 is written as `SHA256`. Heights and terms are whole numbers of blocks. A computation never wraps around: a program uses at least 64 bits for the sum of two heights or terms.

## 1. Hashes and identifiers

- **Numbers in bytes.** In the rules field and in the entries a number has the lowest byte first and no sign, except for the time of a sale, which has a sign.
- **Contract ID.** 32 bytes in the order in which RGB computes them. In a text they are 64 hexadecimal digits in lower case, in the same order. The form `rgb:...` does not occur.
- **Transaction ID.** In an entry it has the 32 bytes in the order of the double SHA-256 hash. In a text it is the usual form of 64 hexadecimal digits in lower case, which reverses the bytes.
- **Output.** A transaction ID and an output number that counts from 0. In a text it is `<transaction ID>:<output number>`.
- **Rule-set hash.** Section 13.

## 2. The log

### 2.1 The schema

A log is an RGB contract of the schema `AuditLog` with the schema ID `599cfdbe2c19929c29be387ca51863fce7099d91d3d8066b82e1d2242ee21ee4`. It has two rights without a value and three operations. The file `AuditLog.rgba` beside this one holds the whole schema with its types, in the text form that RGB programs import.

| Global state | Number | Type | Content |
| --- | --- | --- | --- |
| `name` | 200 | `LogName` | 1 to 64 printable ASCII characters |
| `format` | 201 | `LogFormat` | 1 to 64 printable ASCII characters |
| `rules` | 202 | `FixedRules` | bytes: the rules field of section 3 |
| `entry` | 203 | `LogEntry` | 1 to 65,533 bytes: section 6 |
| `nextLog` | 204 | `LogId` | 32 bytes: a contract ID |
| `address` | 205 | `LogAddress` | bytes: the script of the log address |

| Right | Number | Default operation |
| --- | --- | --- |
| `append` | 5000 | `append` |
| `link` | 5001 | `move` |

| Operation | Number | Spends | Gives | State |
| --- | --- | --- | --- | --- |
| Genesis | | | the append right once, the link right once | `name`, `format`, `rules`, `address`, each once |
| `append` | 6000 | the append right | the append right once | one or more `entry` |
| `link` | 6001 | the link right, and the append right or not | nothing | one `nextLog` |
| `move` | 6002 | the link right | the link right once | none |

The type library is `AuditLog` and uses only the library `Std`. The types `FixedRules` and `LogAddress` allow 0 to 65,535 bytes, and `LogEntry` allows 1 to 65,535. The default assignment of the schema is `append`. In the encoded state a length stands before the content: 1 byte for `name` and `format`, 2 bytes for `rules`, `entry` and `address`. It is not part of the content. RGB allows 65,535 bytes for a state with its length, so the content of these three has 65,533 at most.

An RGB program that knows nothing of names uses the default operation for a right that it only carries to a new output. With `move` the link right survives this. The append right does not, because RGB refuses an `append` without an entry.

A registrar gives each append its number in its log as the nonce: 0 for the first one, and one more for each further one. RGB programs that sort by the nonce then show the entries in the order of the log. The creation time of a genesis is the time of the block that holds its two coins. No rule reads the nonce or the creation time.

RGB guarantees that a right is spent once, that nobody changes an operation, and that each operation follows the one whose right it spends. RGB does not know what an entry means, and it accepts a file that leaves out the newest operations. The rules below say what a file proves.

### 2.2 The words of this file

- **Log address.** The script in the state `address` of the genesis of a log.
- **Log coin.** The output that holds the append right. The genesis names the first log coin. If it hides this output, there is no first log coin. Behind an append it is output 1 of the transaction of this append.
- **Link coin.** The output that holds the link right.
- **Looks like an append.** A transaction looks like an append if it spends the last log coin and its output 1 pays the log address, whatever else it holds. Any other transaction is never an append.
- **Copy.** What a reader has: files of logs with block proofs, and other transactions with block proofs. All of it can come from anybody. The first file of a log counts, and a further file with the same contract ID gives nothing. A file whose genesis does not satisfy points 1 to 4 of section 2.3, apart from the root ID, gives nothing.
- **Transactions of a copy.** Those that RGB accepts in each of its logs, also in a log that no link names, and the other transactions. A transaction that RGB refuses belongs to the copy only if it also stands among the other transactions, and then only with the block proof that it has there. A block proof belongs to the copy if its transaction does.
- **Newest block.** The newest block of the source of Bitcoin data that the reader trusts. All questions of one answer belong to one newest block.

### 2.3 The root

The root is the genesis of the first log. Its contract ID is the root ID. A reader gets the root ID and the network from its user. It accepts a genesis as this root only if all of these hold:

1. The genesis hashes to the root ID, its schema has the ID of section 2.1, and RGB validation accepts it without a warning.
2. The network of the genesis is the given network.
3. The format is `rgb-names/1`.
4. The rules field follows section 3, and its rule-set hash is the hash that the reader expects. A reader takes the expected hash as an argument. For a real root it is the hash of section 13.
5. The state `name` is `names`.

A next log has another name (section 8.3). So nobody can give a next log as a root, with names that look free although an earlier log has sold them.

## 3. The rules field

The state `rules` has exactly 91 bytes.

| From | Bytes | Content | Refused |
| --- | --- | --- | --- |
| 0 | 32 | rule-set hash | any other hash |
| 32 | 1 | smallest confirmation depth | 0 |
| 33 | 1 | smallest length of a label | 0, or above the largest length |
| 34 | 1 | largest length of a label | above 63 |
| 35 | 4 | first maximum term | below the smallest or above the largest one |
| 39 | 4 | smallest maximum term | 0 |
| 43 | 4 | largest maximum term | above 525,600 |
| 47 | 4 | first grace period | below the smallest or above the largest one |
| 51 | 4 | smallest grace period | 0 |
| 55 | 4 | largest grace period | above 52,560 |
| 59 | 32 | first offer key | no valid x-only key of BIP 340 |

**The confirmation depth** is a number that each reader chooses for itself. If it is below the smallest confirmation depth of the root, the reader takes the smallest one instead. No rule about the effect of a line (section 9) uses this number, so two readers with other numbers read the same log. The one with the larger number only sees a line later.

`M` is the maximum term and `G` the grace period, both in blocks. In the beginning they have their first values. A settings line can change them (section 9).

## 4. Labels

A label is the readable name without a domain. It is valid if all of these hold:

- It has only the characters `a-z`, `0-9` and `-`. A hyphen can stand at each place, also at the start and at the end. A dot is none of these characters.
- Its length in bytes lies in the range of the rules field.
- It does not start with `xn--`.
- It does not have 60 bytes and start with `k1`, whatever the other bytes are. Names of this form are free names.

The rules see lower case only. A program turns the ASCII letters of the input of a user into lower case before it asks a reader. The reader takes a label as it is.

## 5. The chain

### 5.1 Standing in the chain

A block proof has the height of a block, the position of the transaction in this block and the hashes of the Merkle branch. It is good if the hashes lead from the transaction to the Merkle root of the header that the source of Bitcoin data has at this height, and if this height is not above the newest block. It has at most 32 hashes, and the position is below 2 to the power of their number. It is not good if a hash that stands on the left equals the node beside it, or if the transaction has 64 bytes without its witness data. A good block proof gives a transaction `newest block + 1 - height` confirmations.

A transaction stands in the chain in two cases:

- A good block proof shows it.
- Another transaction of the copy that stands in the chain spends one of its outputs. Then it has at least the confirmations of that one.

The highest number counts. A transaction for which neither case holds does not stand in the chain. The source of Bitcoin data gives no other proof for a transaction.

### 5.2 Height of an append

The height `r` of an append is the lock time of its transaction plus 1, but never less than the `r` of the append before it. The lock time counts only if Bitcoin enforces it: it is below 500,000,000, so it is a height, and at least one input has another sequence than 4,294,967,295. If it does not count, `r` stays as it was. Before the first append `r` is 0.

The block that holds the append plays no part in `r`.

## 6. Entries

An append has one or more entries. An entry has one byte for its kind, and behind it one or more lines of this kind until its end.

| Kind | Line | Fields and their bytes |
| --- | --- | --- |
| 1 | sale | length of the label (1), label, first coin: transaction ID (32) and output number (4), time (8, with a sign), random number (8), end (4) |
| 2 | renewal | length of the label (1), label, token ID (32), end (4) |
| 3 | key | offer key (32) |
| 4 | settings | `M` (4), `G` (4), hash of the terms (32) |
| 5 | zone | length of the label (1), label, contract ID of another root (32) |

- **Form.** The form is only the kind and the sizes. An entry whose bytes do not end with the end of a line has another form.
- **No effect of an entry.** An entry with an unknown kind, or with a line of another form, has no effect on the names, the settings and the offer key of this log, with all its lines. The other entries of its append count.
- **No effect of a line.** A line whose label breaks section 4 is no error of the form. Only this line has no effect.
- An entry that holds the kind and nothing else has no line and no effect.
- The hash of the terms is the SHA-256 of a text with the terms of the registrar. The rules do nothing with it.

## 7. The list

The list is the sequence of the appends that count. It starts in the first log, behind its genesis.

### 7.1 Order

The appends stand in the order of their log coins: the first one spends the append right of the genesis, each next one the right that the append before it gives. In an append the entries apply in the order in which the operation holds them, and in an entry the lines in their order. The list of values that an RGB library shows as the state of the contract can have another order. A reader does not use it.

### 7.2 Which appends count

An append counts if all of these hold:

1. RGB accepts the operation, and it spends the append right that the append before it, or the genesis, gives.
2. Output 1 of its transaction pays the log address of this log, and the operation puts the next append right on this output 1 of its own transaction. The file shows this. An append that hides the output of the next right does not count.
3. Its transaction stands in the chain.

The list of a log ends before the first append that does not count. No append behind it counts. A move or a link behind it still counts (section 8), if RGB accepts it. Nothing of this makes the rest of the file false.

RGB reads the transactions of a file, and the operations of one transaction, in the order in which the file holds them. A reader never sorts them. RGB takes or refuses all operations of one transaction together. It refuses them in these cases:

- one of them breaks the schema or names another contract;
- one of them spends a right that no accepted operation in front of it gives, that is spent already, or whose output the file hides;
- the transaction does not spend the outputs of these rights, or does not commit to the operations.

A reader leaves out what RGB refuses and goes on with the rights as they were before. A refused transaction that holds an append, also one that the file repeats, ends the list at its place in the file.

### 7.3 Confirmations in the list

An append in the list has the confirmations of section 5.1, but never more than an append before it or than a link behind which it stands (section 8.3).

## 8. Links

### 8.1 Move

A move puts the link right on another coin. It changes no answer for a name.

One transaction can hold a move and, behind it in the file, the link that spends the moved right. If the link stands in front of the move, RGB refuses both.

### 8.2 When a link counts

A link names the next log. It is an operation that RGB accepts and that spends the newest link right of its log. It counts only if both of these hold:

- Output 1 of its transaction does not pay the log address of its log. So no transaction is both a link and an append of one log.
- Its transaction and the transactions of all moves before it stand in the chain.

The last append below is the last append of this log that counts by section 7.2. The last log coin is output 1 of this append, or the first log coin of the genesis if there is none. A link that counts ends its log in one of three cases, in any order of the transactions:

1. **It keeps the last append.** The link also spends the append right that the last append gives, or the one of the genesis if there is no append. Nothing is dropped.
2. **It drops the newest append.** The link spends no append right. Its transaction spends output 1 of the last append, or output 1 of a transaction that looks like an append and spends the last log coin. This one transaction is then no append of this log, whatever it holds. In the first form the last append leaves the list. In the second form the list stays as it is, because the dropped transaction never stood in it. The first log coin of a genesis is no output 1 of an append: without an append in the list the first form does not exist.
3. **A wrong payment ended the log.** Another transaction than the link stands in the chain, spent the last log coin and does not look like an append. Nothing is dropped.

The cases are tried in this order. Cases 2 and 3 look only at transactions of the copy. A transaction that spends the last log coin and is itself the link is never a wrong payment.

Any other link changes nothing. Its log goes on, and the appends behind it count as before.

### 8.3 Behind a link

- The next log is the log of the copy with the contract ID that the link names. RGB validation accepts its genesis, on the same network, and its states `format` and `rules` equal those of the first log byte for byte. Its state `name` is the contract ID of the log whose link names it, in 64 hexadecimal digits, so no log comes twice. Its log address can be another one. If one of these fails, or if the copy does not hold the next log, the list ends here, and there is no last log coin.
- Else the list goes on with the appends of the next log. Heights, terms, tokens, settings and the offer key go on as in one log. The token of every sale names the root ID, which is the ID of the first log.
- The appends behind the link have at most the confirmations of the link, of each move before it and, in case 3, of the wrong payment.

## 9. What a line does

The state of a label is the last token that got the name, with its **end** and its **last grace block**, or nothing if the name was never sold. The lines of the list apply one after another. `r` is the height of the append of the line (section 5.2). `M`, `G` and the offer key are the ones that count at this place of the list.

**Free.** At the height `h` a name is free if it was never sold, or if its last grace block is below `h`.

**Sale.** A sale takes effect if all of these hold:

- the label is valid;
- the end of the line is above `r`;
- the name is free at the height `r`;
- the first coin of the line is not the null output, which is a transaction ID of 32 zero bytes and the output number 4,294,967,295. The same transaction ID with another output number is an ordinary first coin.

The token of the sale (section 10) then gets the name. Its end is the end of the line or `r + M`, whichever is less. Its last grace block is this end plus `G`. Every other sale has no effect, ever, and blocks nothing. A new sale can name the same token again.

**Renewal.** A renewal takes effect if all of these hold:

- its token ID is the ID of the last token that got the name;
- the end of the line is above `r`;
- the last grace block of the name is not below `r`.

The new end is the end of the line or `r + M`, whichever is less, but never before the old end. The new last grace block is this new end plus `G`, but never before the old last grace block.

**Key.** The 32 bytes of the line are the offer key from here on. If they are no valid x-only key of BIP 340, no offer verifies until the next key line. Before the first key line the offer key is the one of the rules field.

**Settings.** The line has no effect if its `M` is below the smallest or above the largest maximum term of the rules field, or if its `G` is below the smallest or above the largest grace period. Else both values count for the lines behind it, also in the same entry. A name that is sold already keeps its end and its last grace block.

**Zone.** The line names the first log of the names below this name by its contract ID. It takes effect if an earlier line of the same append is a sale of this label that took effect, and if no other zone line did so since this sale. The zone belongs to the name until the next sale of the label takes effect. A renewal keeps it. It changes no answer of section 11, and this rule set says nothing about the names below.

## 10. The token of a sale

The token of a name is a UDA contract of the schema `ffaae3ca67f719313ce3495be49a179b6685c04f1e5829379828ce7fe994ced1`. Its genesis is computed from the network, the root ID, the label and three values of the sale: first coin, time and random number. No other contract is the token of this sale, also not one with the same text or on the same first coin.

| Field | Value |
| --- | --- |
| Network | the network of the root |
| Issuer | `ssi:anonymous` |
| Timestamp | the time of the sale |
| Ticker, name, precision | `NAME`, `RGB name`, 0 |
| Details | `rgb-names:1:<root ID, 64 hexadecimal digits>:<label>` |
| Terms | empty text, no media |
| Token | index 0, no other field |
| Attachments | none |
| Owned state | the whole token (index 0, fraction 1) on the first coin |
| Seal | the first coin, revealed, with the random number as its blinding |

The token ID is the contract ID of this genesis. A verifier compares a genesis byte for byte: a genesis that hides its first coin has the same ID and is refused.

## 11. The answers

### 11.1 The last append

The last append of the list counts for a reader only if one of these holds:

- its log coin is unspent in the chain;
- a transaction of the copy that stands in the chain spent its log coin and looks like an append;
- a link that counts keeps it (section 8.2). A link behind which the list goes on or ends has decided about the last append already.

Else the reader takes the list without this one append. Then the longer list of section 11.2 has a last log coin only if a waiting append counts. A transaction that waits for a block does not spend a coin in this section.

### 11.2 Two lists

- **The first list** holds the appends of the list with at least as many confirmations as the confirmation depth of the reader.
- **The longer list** holds all appends of the list. Behind them come the waiting appends: the appends of the log that goes on, behind its last append in the chain, which satisfy points 1 and 2 of section 7.2 and do not stand in the chain. They continue the list without a gap, so they end before the first append of the file that fails point 1 or 2, also if this one stands in the chain. The longer list goes up to the last waiting append whose log coin exists and is unspent, where a transaction that waits for a block makes and spends coins too. If there is none, no waiting append counts. If one exists, the append that section 11.1 leaves out stands in the longer list, in front of the waiting ones.

**The last log coin of the longer list** is the log coin of its last append, or of the genesis if the log that goes on has no append. It is **open** if it exists and nothing spends it, also no transaction that waits. If the list has ended (section 8.3), there is none.

The offer key is the last one of the list as section 11.1 leaves it, whatever the confirmations are. An append that section 11.1 leaves out and a waiting append never set it.

### 11.3 The answer for a label

`T` is the height of the newest block. The first line that fits is the answer. "Unknown" is the answer for every label.

| Answer | Condition |
| --- | --- |
| Unknown | The source fails, does not answer in time, it still loads blocks or has fewer blocks than headers, or its newest block is too old: more than 3 hours behind the clock or more than 2 hours ahead of it. On regtest the clock does not count |
| Held | The first list gives the name a token whose end is not below `T` |
| Pending | The longer list gives the name a token whose end is not below `T` |
| Free | The last log coin of the longer list is open, the label is valid, and the name is free at the height `T + 1` in both lists |
| Ended | The last log coin of the longer list is open, and at the height `T + 1` the name is free in neither of the two lists |
| Not proven | Everything else |

A name resolves only with the answer "held". If a new block arrives while a reader asks its questions, it starts again.

The answer "held" for a name whose newest line stands in an append with another append of the list behind it does not depend on the state of a log coin. A reader does not have to ask for one then.

### 11.4 Limits of a copy

A reader looks at the first 100 waiting appends of the log that goes on, and at the block proofs of one copy at no more than 1,000 different heights. What is behind these limits counts as not given.

The heights have an order. First come those that give at least the confirmation depth, the highest one first. Then come the others, the lowest one first. No height is above the newest block. A height counts for the limit only if one of its block proofs, good or not, is for a transaction that the heights before it do not show in the chain. So a copy can hold a block proof for each transaction of a long log: the one of the newest append with the confirmation depth also stands for the appends before it. A transaction that has the confirmation depth needs no higher number, because no rule asks for it.

## 12. The checks of a name

A verifier accepts a readable name if these six checks pass. The first one that fails is the answer.

1. **Root.** Section 2.3.
2. **Label.** Section 4.
3. **Log.** The files of the logs, the block proofs and the links (sections 5 to 8). The copy holds the log of the root, and sections 5 to 8 give its list. A next log that is missing or does not fit ends the list and does not fail this check.
4. **Held.** The answer is "held" (section 11).
5. **Token.** The holder is the output that has the token now. For a token that never moved it is the first coin of the sale. Else RGB validation accepts the history of the token of section 10 without a warning, each Bitcoin transaction in it has a good block proof of its own with the confirmation depth, and the history reveals the output at its end. The output exists with the confirmation depth and is unspent, also by transactions that wait.
6. **Record.** Section 4 of `../free-v1/RULES.md` gives a record for the root ID, the label and the holder.

If the first coin does not exist, or was spent without a move of the token, no output has the token, check 5 fails, and the answer is "not proven". The name stays blocked until its last grace block has passed.

## 13. Rule-set hash

The manifest is a text with one line for each of these files, in this order: `RULES.md`, `AuditLog.rgba`, `entries.json`, `tokens.json`, `worked-cases.json`, `../free-v1/MANIFEST`. Each line has the SHA-256 hash of the bytes of the file as 64 hexadecimal digits in lower case, two spaces, the name of the file and a line feed. The rule-set hash is the `SHA256` of the manifest.

The vector files stand in the manifest, so they cannot hold its hash. Their rules fields name a made-up rule-set hash, 32 times the byte 11 in hexadecimal digits, and a reader that checks them gets this one as the expected hash.

- `entries.json` has rules fields and entries as bytes, each with its values. A list `noEffect` has entries of another form, with an unknown kind or without a line.
- `tokens.json` has token IDs with the values of section 10.
- `worked-cases.json` has the copies and the answers of section 14.

## 14. Worked cases

`M` is 262,800, `G` is 4,032 and the confirmation depth of the reader is 6. A height is the `r` of section 5.2. Token A is sold at 1,010,000 until 1,062,560, so its last grace block is 1,066,592.

| Case | What the log holds | Result |
| --- | --- | --- |
| Renewal in time | At 1,062,500 a renewal of A until 1,115,120 | The end is 1,115,120. The name resolves without a gap |
| Renewal in the grace period | At 1,065,000 a renewal of A until 1,115,120 | The end is 1,115,120. The name does not resolve from 1,062,561 to the block before the one that gives the renewal its sixth confirmation |
| Sold after the grace period | At 1,066,593 a sale to B until 1,119,153 | B has the name |
| Sold one block earlier | At 1,066,592 the same sale | No effect, ever |
| Sold twice | At 1,030,000 a sale to B until 1,082,560 | No effect, ever. A has the name and can renew it |
| End too far | At 1,010,000 a sale to A until 1,272,801 | The end is 1,272,800 |
| Wrong payment | At 1,020,000 a payment that is no append spends the log coin | A resolves until 1,062,560 if another append stands behind its sale. If the sale is in the newest append, the answer is "not proven" until a link counts |
| Repair by a link | Behind it at 1,021,000 a link | A renews in the next log with the same token |
| Unreadable append | At 1,020,000 a transaction that looks like an append and that nobody can read, at 1,020,100 a link that spends its output 1 | Only this transaction is dropped |
| A link behind two appends | At 1,020,000 and 1,020,150 two appends, and a link that spends output 1 of the first one | Bitcoin cannot take this link, because the second append spent the output. In a copy it has no block and changes no answer |
| Shorter grace period | At 1,020,000 a settings line with `G` 2,500 | A keeps its last grace block 1,066,592 |
| Own depth | The same sale for readers with the confirmation depths 1, 6 and 12, and a root with the smallest confirmation depth 3 for a reader with 1 | Each reader sees A from its own number of confirmations on. The last one takes 3 |
| Names below a name | At 1,020,000 zone lines for bob in front of its sale and behind it, and one for a name without a sale there | Only the first one behind the sale counts. A renewal keeps it, and the next sale of bob starts without one |
| Old copy | A copy without the renewal of A | A resolves until 1,062,560 and not longer. If the sale of A is the last append of the copy, the answer is "not proven" as soon as the next append stands in the chain |
