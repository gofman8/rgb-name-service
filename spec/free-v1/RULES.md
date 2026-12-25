# Free names and records: rules, version 1

This file and the two vector files beside it are the rule set of the free root. The free root commits to the hash of this rule set, and a verifier that implements this rule set refuses every other hash.

The records of section 4 serve two kinds of names: free names, and readable names of a root for labels with rules of its own.

Numbers are decimal. `||` joins bytes. SHA-256 is written as `SHA256`.

## 1. Hashes and identifiers

- **Tagged hash.** `tagged(tag, message) = SHA256(SHA256(tag) || SHA256(tag) || message)`, as in BIP 340. The tag is ASCII.
- **Contract ID.** 32 bytes. In a text they are 64 hexadecimal digits in lower case, in the order in which RGB computes them. The form `rgb:...` does not occur in a signed text.
- **Transaction ID.** In a text it is the usual form of 64 hexadecimal digits in lower case, which reverses the bytes. An output is `<transaction ID>:<output index>`.

| Tag | Message |
| --- | --- |
| `rgb-names/1/record` | the text of the record |
| `rgb-names/1/delegation` | the text of the delegation |

## 2. The free root

The free root is an RGB contract that has a genesis only: no owned state and no transition. Its schema is `NamesFreeRoot` with the schema ID `bb31ced76274004947760dfd81aed3d06593a58e3ae9425791223192708ba49d`. Its only global state is `ruleSet`, the rule-set hash of 32 bytes. Its genesis has the timestamp 1798000000, so each network has exactly one free root of this rule set.

A verifier is given the contract ID of the root and the network. It accepts a genesis only if all of these hold:

1. The genesis hashes to the contract ID, the schema has the ID above, and RGB validation accepts the contract without a warning.
2. The network of the genesis is the given network.
3. The rule-set hash of the genesis is the hash of this rule set (section 6).

A file that holds a genesis has no bytes behind the contract.

## 3. Aliases

The alias of a free name is the Bech32m text of the 32 bytes of the name key with the prefix `k`. It has 60 characters in lower case and starts with `k1`. No label of a root for readable names has this form, also not with a wrong checksum.

## 4. Records and delegations

### 4.1 Texts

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

- `root`: the contract ID of the root for a label, or of the free root for an alias.
- `signer`: `utxo:<output>` for a label, or `key:<name key, 64 hexadecimal digits>` for an alias, where the key is the key of the alias. In a record it can also be `delegation:<digest of the delegation, 64 hexadecimal digits>`.
- `record-key`: `ed25519:<64 hexadecimal digits>` or `bip340:<64 hexadecimal digits>`. A verifier refuses an Ed25519 key of low order or with an encoding that is not canonical, and a BIP 340 key that is not valid.
- `seq`: from 1 to 9007199254740991.
- `expires`: Unix time in seconds, from 0 to 9007199254740991. The text is in force while the present time is below it.
- A number has no leading zero, and hexadecimal digits are in lower case.

The digest of a text is `tagged(first line, whole text)`. The signed form is the text, a line feed and the line `sig:<signature>`. It has at most 4,096 bytes. A parser writes the text again from the fields and refuses a text that differs in one byte.

### 4.2 URI

- It is ASCII, has at most 2,048 bytes and starts with `bitcoin:?`, so its path is empty.
- Behind the question mark stand parameters `key=value`, with `&` between them. A key has at least one character and only `a-z`, `0-9` and `-`. A value is not empty.
- Exactly one key is `rgb`. No key is `bc`, `tb` or `bcrt`, and no key starts with `req-`. Other keys stay in the URI.
- A value has only the characters that a query of RFC 3986 allows, without `=` and `&`. A percent sign is followed by two hexadecimal digits in upper case.
- The value of `rgb` is the RGB invoice. It has only the unreserved characters of RFC 3986 and percent escapes, and it never escapes an unreserved character.

### 4.3 Signatures

| Signer | Signature |
| --- | --- |
| Output with a script of P2WPKH or P2TR | BIP 322 signature of the text by the script of the output |
| Name key | BIP 340 signature of the digest, 128 hexadecimal digits in lower case |
| Record key `bip340` | the same |
| Record key `ed25519` | Ed25519 signature of the digest, 128 hexadecimal digits in lower case, with strict verification |

A BIP 322 signature has the prefix `smp` for the simple or `ful` for the full format, and canonical Base64 behind it. The version is 0 or 2, the lock time is 0, the only input has the sequence 0, and the only output is the one that BIP 322 defines. A P2TR output signs through the key path only, with the hash type `SIGHASH_DEFAULT` or `SIGHASH_ALL`. A P2WPKH output signs with `SIGHASH_ALL`, and the key in its witness has 33 bytes. Every other form, script and prefix is refused, and no answer is inconclusive.

Strict verification of Ed25519 also refuses a signature whose point `R` has a small order.

### 4.4 Selection

The selection has a root, a name, its holder and the present time. The holder is the output that holds the token, or the name key of an alias. It has a set of signed texts.

1. Of the delegations for this root and name that the holder signed, the one with the highest `seq` wins. If the winner has expired, no delegation is in force, and no older one takes its place.
2. Of the records for this root and name, those count that the holder signed, and those that name the digest of the delegation in force and carry the signature of its record key. The one with the highest `seq` wins. If the winner has expired, there is no record, and no older one takes its place.
3. If two texts have one `seq`, the one with the lower digest wins, compared from the first byte.
4. The value of `rgb` of the winner must be an RGB invoice for the network of the root that has not expired. An invoice without an expiry does not expire. If it fails, there is no record, and no older one takes its place. A parser of a record does not read the invoice.

The number of texts does not change the answer, and equal texts count once.

After a move of the token the holder is another output, so the earlier texts do not count.

### 4.5 Numbers of a signer

- A delegation gets the highest `seq` of the delegations of this holder plus 1.
- A record gets the highest `seq` of the records that can still win plus 1: the records that the holder signed and those under the delegation in force.
- If the next number of a record is above 9007199254740991, or a record under the delegation in force is not from the owner, the owner first signs a new delegation to a new record key.
- A signer takes a number only from a text whose signature verifies.

## 5. Free names

A free name is a BIP 340 key, the name key. It belongs to the free root. It cannot move to another key.

- **Alias.** The Bech32m text of the 32 bytes of the name key with the prefix `k`. It has 60 characters in lower case and starts with `k1`.
- **Reading an alias.** A program refuses a text that mixes upper and lower case, and turns a text in upper case into lower case. It checks the length, the prefix, the checksum of Bech32m and that the 32 bytes are a valid BIP 340 key. It writes the alias again from the key and refuses a text that differs.
- **Names of 60 characters.** A name of 60 characters that starts with `k1` in any case is an alias or an error, and never a label.
- **Records.** The name key signs records and delegations (section 4), and they name the name key as the signer. A verifier needs the alias, the free root and the texts. It reads no Bitcoin data and no RGB consignment.

**Keys from a seed.** The seed is the 64-byte seed of BIP 39 from the mnemonic with an empty passphrase. With `n` = 0 for mainnet and 1 for every test network, BIP 32 gives the name key at `m/827883'/n'/0'/i'` and a BIP 340 record key at `m/827883'/n'/1'/i'`. The index `i` of a name key counts from 0. The index of a record key is random. The path `m/827883'/n'/2'` is never used.

**Domains.** A DNS name is `<label or alias>@<domain>`. No label equals an alias, so one domain can serve a root for labels and the free root. The record is the TXT record at `<label or alias>.user._bitcoin-payment.<domain>`, as BIP 353 defines, and its content is the URI of section 4.2. Which roots a domain serves does not come from DNS.

## 6. Rule-set hash

The manifest is a text with one line for each of these files, in this order: `RULES.md`, `aliases.json`, `records.json`. Each line has the SHA-256 hash of the bytes of the file as 64 hexadecimal digits in lower case, two spaces, the name of the file and a line feed. The rule-set hash is `SHA256` of the manifest.

The vector files hold examples of sections 1, 3, 4 and 5. An implementation of this rule set gives the same values.
