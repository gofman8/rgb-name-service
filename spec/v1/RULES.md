# RGB Name Service: rules, version 1

This file and the five vector files beside it are the rule set of a root. A root commits to the hash of this rule set, and a verifier that implements this rule set refuses every other hash.

Numbers are decimal. `||` joins bytes. SHA-256 is written as `SHA256`. Heights and block counts are whole numbers of blocks, and amounts are whole numbers of satoshis. A computation never wraps around: a program uses at least 64 bits for a height, a block count and an amount, and at least 128 bits for a product.

## 1. Hashes and identifiers

- **Tagged hash.** `tagged(tag, message) = SHA256(SHA256(tag) || SHA256(tag) || message)`, as in BIP 340. The tag is ASCII.
- **Contract ID.** 32 bytes. In a hash they stand in the order in which RGB computes them. In a text they are 64 hexadecimal digits in lower case, in the same order. The form `rgb:...` does not occur in a hash or in a signed text.
- **Label hash.** `SHA256` of the bytes of the label.
- **Transaction ID.** In a text it is the usual form of 64 hexadecimal digits in lower case, which reverses the bytes. An output is `<transaction ID>:<output index>`.

| Tag | Message |
| --- | --- |
| `rgb-names/1/claim` | x-only root key (32 bytes) \|\| contract ID of the root (32) \|\| label hash (32) |
| `rgb-names/1/renewal` | the same |
| `rgb-names/1/commit` | contract ID of the root (32) \|\| label hash (32) \|\| script of the owner output, without its length |
| `rgb-names/1/record` | the text of the record |
| `rgb-names/1/delegation` | the text of the delegation |

## 2. Roots

A root is an RGB contract that has a genesis only: no owned state and no transition. Two kinds exist. The paid root defines readable names. The free root defines free names.

| Root | Schema ID |
| --- | --- |
| Paid root, `NamesPaidRoot` | `a8e62a0328a54c37479a7984a98414049c34da460f20cfcac78ffb1b55d83864` |
| Free root, `NamesFreeRoot` | `bb31ced76274004947760dfd81aed3d06593a58e3ae9425791223192708ba49d` |

A verifier is given the contract ID of a root and the network. It accepts a genesis only if all of these hold:

1. The genesis hashes to the contract ID, the schema has the ID of the table, and RGB validation accepts the contract without a warning.
2. The network of the genesis is the given network.
3. The rule-set hash of the genesis is the hash of this rule set (section 11).
4. For a paid root, every bound of section 2.2 holds.

A file that holds a genesis has no bytes behind the contract.

### 2.1 Global state of the paid root

| Name | Content |
| --- | --- |
| `ruleSet` | The rule-set hash, 32 bytes |
| `rootKey` | The x-only root key of 32 bytes, and the script tree as a list of leaves in depth-first order: depth, leaf version, script. An empty list means that only the key path exists |
| `numbers` | Minimum and maximum length of a label; the prices; term unit, grace period, maximum term ahead; minimum and maximum commit age; release premium, halving interval, premium window; confirmation depth; start height |
| `tokenTemplate` | Schema, timestamp, issuer, asset specification, terms, token data and seal blinding of the name token |
| `reserved` | The reserved list: pages of labels. The labels of all pages, one page after another, are one list |

The free root has the state `ruleSet` only. Its genesis has the timestamp 1798000000, so each network has exactly one free root of this rule set.

**Prices.** Item `i` of the prices, counted from 0, is the price of one term unit for a label whose length is the minimum length plus `i`. The last item holds for every longer label.

### 2.2 Bounds of a paid root

- The minimum length of a label is at least 1 and not above the maximum length, and the maximum length is at most 63.
- There is at least one price, and there are not more prices than lengths. Each price is at least 330 and at most 2,100,000,000,000,000.
- The grace period is lower than the term unit. The term unit is not above the maximum term ahead.
- The minimum commit age is at least 1 and lower than the maximum commit age.
- The release premium is at most 2,100,000,000,000,000. The halving interval is at least 1.
- The confirmation depth is at least 1, at most 255, and not above the term unit.
- The root key is a valid x-only key of BIP 340. The script tree is empty or a complete tree of BIP 341 with valid leaf versions.
- The reserved list is sorted by bytes and has no repeats.
- The token template has the values of section 7, empty details, and the timestamp of the genesis of the root.

## 3. Labels

A label belongs to a paid root. It is valid if all of these hold:

- It has only the characters `a-z`, `0-9` and `-`. A hyphen can stand at each place.
- Its length in bytes lies in the range of the root.
- It does not start with `xn--`.
- It does not have 60 bytes and start with `k1`, whatever the other bytes are.
- It is not on the reserved list of the root.

The rules see lower case only. A program turns the ASCII letters of the input of a user into lower case first.

## 4. Name addresses

A label has two Taproot addresses under a paid root: the claim address with the tag `rgb-names/1/claim`, and the renewal address with the tag `rgb-names/1/renewal`.

1. `t` is the tagged hash of section 1, read as a number with the highest byte first. A label for which `t` is not below the order of the group has no address.
2. The internal key is the point of the x-only root key, with even Y, plus `t·G`.
3. The output key follows from the internal key and the script tree of the root by BIP 341. With an empty tree the tweak of BIP 341 hashes the internal key alone. The script tree is the same for every label.

## 5. Payments, claims and renewals

### 5.1 Payments

An output to one of the two addresses of a label is a payment, spent or unspent. Each output is one payment. Values are never added together.

A payment counts at the tip `T` if its transaction is confirmed at a height `h` with `h + depth - 1 <= T`, where `depth` is the confirmation depth of the root. The payments apply in the order of block height, position of the transaction in its block, and output index. A verifier always starts at the start height of the root and reads the complete history of both addresses from there on. It checks each transaction and its position against the block headers.

A payment to the claim address is a claim. A payment to the renewal address is a renewal. A payment below the start height has no effect.

### 5.2 Commit

The script of a commit output is the byte `6a`, the byte `20` and the 32-byte value `tagged("rgb-names/1/commit", ...)` of section 1. A transaction is a commit for a label and an owner script if exactly one of its outputs has a script that starts with `6a`, and this script is the one of the commit output with the value for this root, this label and this owner script.

An input of a claim spends a commit if the transaction whose output it spends is a commit for the label and for the script of the owner output of the claim. Each output of the commit transaction can be the one that is spent. The commit age is the height of the claim minus the height of the commit. It is good if it is at least the minimum and at most the maximum commit age. A commit can lie below the start height.

### 5.3 State

The state of a label is a holder with an expiry height, or no holder. In the beginning a label has no holder.

A name is **free** at the height `h` if `h` is not below the start height, and if it has no holder or `h > expiry + grace period`. It is free **since** the start height if it never had a holder, else since `expiry + grace period + 1`.

### 5.4 Release premium

After `d` free blocks, which is the height of a claim minus the height since which the name is free, the premium is 0 if `d` is not below the premium window. Else it is the release premium shifted right by `d / halving interval` bits, where the division rounds down. A shift by 64 bits or more gives 0.

### 5.5 Claim

The owner output of a claim is the output directly after the payment in the same transaction, with any script. A claim takes effect if all of these hold:

- the name is free at the height of the claim;
- the owner output exists;
- at least one input spends a commit of a good age for the label and the script of the owner output;
- the value of the payment is at least the premium plus the price of one term unit.

Then `units = (value - premium) / price`, rounded down. The owner output is the holder, and the expiry height is the lower one of `h + units × term unit` and `h + maximum term ahead`, where `h` is the height of the claim.

### 5.6 Renewal

A renewal takes effect if the name is not free at its height, and its value is at least the price of one term unit. Then `units = value / price`, rounded down. The holder stays, and the expiry height becomes the lower one of `expiry + units × term unit` and `h + maximum term ahead`, where `h` is the height of the renewal. No other limit on the units exists. Anybody can pay a renewal.

### 5.7 No effect

Every other payment has no effect and changes nothing. No rule returns it.

## 6. The state at a tip

`S` is the state after all payments that count at the tip `T`. `S1` is the state after all confirmed payments, as if the confirmation depth were 1.

| State | Condition |
| --- | --- |
| `held` | `S` has a holder and `T <= expiry` |
| `grace` | `S` has a holder and `expiry < T <= expiry + grace period` |
| `pending` | `S` gives a free name, and `S1` gives a name that is not free, or `T + 1` is below the start height |
| `free` | `S` and `S1` give a free name, `T + 1` is not below the start height, and the user trusts the source of the payments |
| `unknown` | The source fails or cuts its answer, its tip is too old, a transaction that the rules need is missing, or the result is `free` from a source that the user does not trust |

A name resolves only in the state `held`. An error of a source is never `free`. A payment without effect and an unconfirmed payment change no state.

A claim that has no effect for another reason than its commit needs no parent transaction. An input of a coinbase transaction carries no commit. If a parent of any other claim is missing, or a parent that is a commit for the claim has no proven height, and no other input spends a commit of a good age, the state is `unknown`.

## 7. The name token

The token of a name is a UDA contract of the schema `ffaae3ca67f719313ce3495be49a179b6685c04f1e5829379828ce7fe994ced1`. Its genesis is computed from the root, the label and the owner output that holds the name in the replay. No other contract is the name token.

| Field | Value |
| --- | --- |
| Network | the network of the root |
| Issuer | `ssi:anonymous` |
| Timestamp | the timestamp of the genesis of the root |
| Ticker, name, precision | `NAME`, `RGB name`, 0 |
| Details | `rgb-names:1:<contract ID of the root, 64 hexadecimal digits>:<label>` |
| Terms | empty text, no media |
| Token | index 0, no other field |
| Attachment types | none |
| Owned state | the whole token (index 0, fraction 1) on the owner output |
| Seal | the transaction ID and the index of the owner output, revealed, with the blinding 0 |

## 8. The checks of a paid name

A verifier accepts a name under a paid root if the six checks pass. The first one that fails is the answer.

1. **Root.** Section 2.
2. **Label.** Section 3.
3. **Payments.** The complete history of both addresses, with the commits of the claims (section 5), each transaction checked against the block headers.
4. **Replay.** The state is `held` (section 6).
5. **Token.** RGB validation accepts the consignment of the contract of section 7 without a warning. Every Bitcoin transaction in the consignment is confirmed to the confirmation depth. The consignment reveals the output that holds the token, and this output is unspent.
6. **Record.** The selection of section 9 gives a record for the output that holds the token.

## 9. Records and delegations

### 9.1 Texts

A record and a delegation are ASCII texts of seven lines. One line feed stands between two lines, and none at the end.

```
rgb-names/1/record                       rgb-names/1/delegation
root:<contract ID>                       root:<contract ID>
name:<label or alias>                    name:<label or alias>
signer:<signer>                          signer:<signer>
seq:<number>                             record-key:<type>:<key>
expires:<number>                         seq:<number>
uri:<URI>                                expires:<number>
```

- `root`: the contract ID of the paid root for a label, or of the free root for an alias.
- `signer`: `utxo:<output>` for a label, or `key:<name key, 64 hexadecimal digits>` for an alias, where the key is the key of the alias. In a record it can also be `delegation:<digest of the delegation, 64 hexadecimal digits>`.
- `record-key`: `ed25519:<64 hexadecimal digits>` or `bip340:<64 hexadecimal digits>`. A verifier refuses an Ed25519 key of low order or with an encoding that is not canonical, and a BIP 340 key that is not valid.
- `seq`: from 1 to 9007199254740991.
- `expires`: Unix time in seconds, from 0 to 9007199254740991. The text is in force while the present time is below it.
- A number has no leading zero, and hexadecimal digits are in lower case.

The digest of a text is `tagged(first line, whole text)`. The signed form is the text, a line feed and the line `sig:<signature>`. It has at most 4,096 bytes. A parser writes the text again from the fields and refuses a text that differs in one byte.

### 9.2 URI

- It is ASCII, has at most 2,048 bytes and starts with `bitcoin:?`, so its path is empty.
- Behind the question mark stand parameters `key=value`, with `&` between them. A key has at least one character and only `a-z`, `0-9` and `-`. A value is not empty.
- Exactly one key is `rgb`. No key is `bc`, `tb` or `bcrt`, and no key starts with `req-`. Other keys stay in the URI.
- A value has only the characters that a query of RFC 3986 allows, without `=` and `&`. A percent sign is followed by two hexadecimal digits in upper case.
- The value of `rgb` is the RGB invoice. It has only the unreserved characters of RFC 3986 and percent escapes, and it never escapes an unreserved character.

### 9.3 Signatures

| Signer | Signature |
| --- | --- |
| Output with a script of P2WPKH or P2TR | BIP 322 signature of the text by the script of the output |
| Name key | BIP 340 signature of the digest, 128 hexadecimal digits in lower case |
| Record key `bip340` | the same |
| Record key `ed25519` | Ed25519 signature of the digest, 128 hexadecimal digits in lower case, with strict verification |

A BIP 322 signature has the prefix `smp` for the simple or `ful` for the full format, and canonical Base64 behind it. The version is 0 or 2, the lock time is 0, the only input has the sequence 0, and the only output is the one that BIP 322 defines. A P2TR output signs through the key path only, with the hash type `SIGHASH_DEFAULT` or `SIGHASH_ALL`. A P2WPKH output signs with `SIGHASH_ALL`, and the key in its witness has 33 bytes. Every other form, script and prefix is refused, and no answer is inconclusive.

Strict verification of Ed25519 also refuses a signature whose point `R` has a small order.

### 9.4 Selection

The selection has a root, a name, its holder and the present time. The holder is the output that holds the token, or the name key of an alias. It has a set of signed texts.

1. Of the delegations for this root and name that the holder signed, the one with the highest `seq` wins. If the winner has expired, no delegation is in force, and no older one takes its place.
2. Of the records for this root and name, those count that the holder signed, and those that name the digest of the delegation in force and carry the signature of its record key. The one with the highest `seq` wins. If the winner has expired, there is no record, and no older one takes its place.
3. If two texts have one `seq`, the one with the lower digest wins, compared from the first byte.
4. The value of `rgb` of the winner must be an RGB invoice for the network of the root that has not expired. An invoice without an expiry does not expire. If it fails, there is no record, and no older one takes its place. A parser of a record does not read the invoice.

The number of texts does not change the answer, and equal texts count once.

After a move of the token the holder is another output, so the earlier texts do not count.

### 9.5 Numbers of a signer

- A delegation gets the highest `seq` of the delegations of this holder plus 1.
- A record gets the highest `seq` of the records that can still win plus 1: the records that the holder signed and those under the delegation in force.
- If the next number of a record is above 9007199254740991, or a record under the delegation in force is not from the owner, the owner first signs a new delegation to a new record key.
- A signer takes a number only from a text whose signature verifies.

## 10. Free names

A free name is a BIP 340 key, the name key. It belongs to the free root. It has no claim, no payment, no expiry and no token, and it cannot move to another key.

- **Alias.** The Bech32m text of the 32 bytes of the name key with the prefix `k`. It has 60 characters in lower case and starts with `k1`.
- **Reading an alias.** A program refuses a text that mixes upper and lower case, and turns a text in upper case into lower case. It checks the length, the prefix, the checksum of Bech32m and that the 32 bytes are a valid BIP 340 key. It writes the alias again from the key and refuses a text that differs.
- **Names of 60 characters.** A name of 60 characters that starts with `k1` in any case is an alias or an error, and never a label.
- **Records.** The name key signs records and delegations (section 9), and they name the name key as the signer. A verifier needs the alias, the free root and the texts. It reads no Bitcoin data and no RGB consignment.

**Keys from a seed.** The seed is the 64-byte seed of BIP 39 from the mnemonic with an empty passphrase. With `n` = 0 for mainnet and 1 for every test network, BIP 32 gives the name key at `m/827883'/n'/0'/i'`, a BIP 340 record key at `m/827883'/n'/1'/i'` and the key of a commit output at `m/827883'/n'/2'/i'`. The index `i` of a name key and of a commit output counts from 0. The index of a record key is random.

**Domains.** A DNS name is `<label or alias>@<domain>`. No label equals an alias, so one domain can serve a paid root and the free root. The record is the TXT record at `<label or alias>.user._bitcoin-payment.<domain>`, as BIP 353 defines, and its content is the URI of section 9.2. Which roots a domain serves does not come from DNS.

## 11. Rule-set hash

The manifest is a text with one line for each of these files, in this order: `RULES.md`, `addresses.json`, `commits.json`, `aliases.json`, `tokens.json`, `records.json`. Each line has the SHA-256 hash of the bytes of the file as 64 hexadecimal digits in lower case, two spaces, the name of the file and a line feed. The rule-set hash is `SHA256` of the manifest.

The vector files hold examples of sections 1, 4, 5.2, 7, 9 and 10. An implementation of this rule set gives the same values.
