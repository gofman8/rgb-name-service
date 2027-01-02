# How it works

The way of one name in seven diagrams: Anna buys `bakery`, says where to pay, gets a payment from Carla, renews the name and sells it to Ben. In the last one the registrar has gone, and the name goes on.

Each arrow between two programs is a real message. An arrow back to the same program is something that it does itself.

The diagrams show every step that decides about the name or the money. They leave out calls that only repeat something or look something up:

- the same question to a copy of the log that somebody else runs,
- what a program asks its own Bitcoin node on the way, for example for the newest block,
- the question of a wallet for its own coins,
- the same question once more, until the answer is there.

[`spec/messages.md`](../spec/messages.md) has the exact form of the messages, [`REGISTRAR-LOG.md`](REGISTRAR-LOG.md) the reasons behind the design, and [`GUIDE.md`](GUIDE.md) the commands.

## Who is who

**At the start nobody owns `bakery`.**

| Person | Part in the story | Owns the name |
| --- | --- | --- |
| **Anna** | Has a bakery and buys the name for it | From the end of diagram 1 to the end of diagram 6 |
| **Carla** | Buys bread and pays `bakery@names.example` | Never |
| **Ben** | Buys the name from Anna | From the end of diagram 6 |
| **Dana** | Shows the log when the registrar has gone. Has nothing to do with the registrar | Never |

| In the diagrams | Program | What it does |
| --- | --- | --- |
| **Wallet** of Anna, Ben or Carla | `rgb-names`, the same program for all three | Buys, holds, renews and sells names, and pays them |
| **Registrar** | `rgb-names-registrar serve` | Sells names, writes the log and shows it to everybody. It checks the signed invoices and writes them into the DNS |
| **Signers** | `rgb-names-registrar signer`, on two computers | Each holds one key of the log and checks a line before it signs |
| **DNS** | An ordinary DNS server for `names.example`, with DNSSEC | Gives the invoice of a name to every wallet that knows BIP 353, and says where the log is. The registrar owns this domain, but it can lose it to somebody else |
| **RGB proxy** | The mailbox of RGB wallets | Passes on transfer files |
| **Bitcoin** | The network. Each program asks the node that its user trusts | Decides what counts |

**A name has two parts.** The **log** says which token has the name, and until which block. The **token** says who the owner is: whoever holds the Bitcoin output with this token. Both are RGB contracts. The lines of the log stand in a file, and Bitcoin holds a fingerprint of each one. Each new line spends the output that the line before it has made. So the newest output, the **last coin** of the log, shows if a line is missing: then somebody has spent it.

**Nobody else is needed.** Everybody can run a copy of the log and of the invoices, with `rgb-names nameserver run`. It gives the same answers, and it helps when the registrar is silent or gone. A copy can also start empty on that day, because the wallets fill it (diagram 7).

**The calls only carry files and orders.** A wallet believes no server. It gets the log and the history of the token as RGB consignments, which are files with all proofs in them, and validates them itself with its Bitcoin node. Only the price is up to the registrar, and a signed offer fixes it before anybody pays.

## 1. Anna buys the name

Anna types `rgb-names wallet buy bakery` with the term, the currency and the highest price. `rgb-names wallet run` does the rest.

```mermaid
sequenceDiagram
    participant A as Anna's wallet<br/>(rgb-names)
    participant R as Registrar<br/>(rgb-names-registrar)
    participant S as Signers<br/>(rgb-names-registrar)
    participant B as Bitcoin

    Note over A,B: Start: nobody owns "bakery". Anna has the money

    Note over A,B: Is the name free?
    A->>R: GET /v1/root<br/>GET /v1/logs/{id}
    R-->>A: the log, as an RGB consignment
    A->>B: getblockheader, gettxout
    B-->>A: its blocks are in the chain, its last coin is unspent
    A->>A: validate the log and read it:<br/>"bakery" is free, else STOP

    Note over A,R: What does it cost?
    A->>R: POST /v1/price {name, term}
    R-->>A: the price, or no with a reason
    A->>R: POST /v1/order {name, term, currency}
    R->>R: make the token of "bakery",<br/>keep it in the own wallet
    R-->>A: signed offer: token, end, price,<br/>where to pay, last blocks
    A->>A: signed by the key of the log?<br/>Right name, term and price?<br/>else STOP

    Note over R,B: First the name: the registrar writes the line
    R->>S: POST /v1/sign<br/>{log with the new line}
    S->>S: read the log, build the same<br/>transaction, else REFUSE
    S-->>R: signatures,<br/>2 of 3 keys
    R->>R: show the new line to everybody<br/>in GET /v1/logs/{id}
    R->>B: sendrawtransaction: the fingerprint of<br/>"bakery has this token until block …"
    Note over R,B: The next line, or an empty one, makes this line final

    Note over A,B: Then the exchange: one transaction for the name and the money
    A->>R: GET /v1/logs/{id}
    R-->>A: the line is final
    A->>A: build the transaction:<br/>token to Anna, money to the registrar.<br/>Sign only for the money
    A->>R: POST /v1/payment<br/>{offer, transaction, transfer file}
    alt the registrar signs
        R->>R: check the money,<br/>sign for the token
        R->>B: sendrawtransaction
        R-->>A: yes, with the whole transaction
        Note over A,B: End: Anna owns "bakery", the registrar has the money
    else the registrar never signs
        A->>B: after the last block: sendrawtransaction, which takes the money back
        Note over A,B: End: Anna has the money, the registrar still has the name
    end
```

- **The money moves only together with the name.** Before the registrar signs, nothing has moved. Afterwards both have moved.
- **The registrar cannot show an old log.** The wallet asks its Bitcoin node if the last coin of the log is unspent. If a line is missing, this coin is spent, and the wallet pays nothing.
- **The wallet has to run until the end.** Only a running wallet can take the money back. It needs only Bitcoin for this, not the registrar.
- **Anna does not pay?** Then the registrar keeps the name and sells it to the next one who asks.
- **`--pay-first` turns the order around.** The wallet makes the token itself and pays before the line is written. Then Anna trusts the registrar for some blocks: if neither the line nor a refund comes, the signed offer proves it to everybody, but it does not bring the money back.

## 2. Anna says where to pay

Anna types `rgb-names wallet record publish bakery`.

```mermaid
sequenceDiagram
    participant A as Anna's wallet<br/>(rgb-names)
    participant R as Registrar<br/>(rgb-names-registrar)
    participant B as Bitcoin
    participant D as DNS of<br/>names.example

    Note over A,D: Start: Anna owns "bakery", and the name leads nowhere yet
    Note over R,D: When the registrar starts its program, and then every hour: where is the log?
    R->>D: UPDATE _rgb-names.names.example<br/>TXT "https://…", the address of the registrar
    Note over A,D: Now the invoice
    A->>A: make an RGB invoice,<br/>good for 14 days
    A->>A: sign it with a key that the key of the<br/>output with the token has allowed
    A->>R: POST /v1/names/bakery<br/>{history of the token,<br/>signed invoice}
    R->>B: gettxout: the output<br/>with the token
    B-->>R: unspent
    R->>R: the six checks of diagram 3,<br/>else 422 with the failed check
    R-->>A: kept
    R->>D: UPDATE bakery.user._bitcoin-payment.names.example<br/>TXT "bitcoin:?rgb=…"
    D->>D: sign the answers<br/>with DNSSEC
    Note over A,D: End: whoever knows the name can find the invoice, the log and the proof
```

- **A new invoice needs no Bitcoin transaction.** A running wallet makes one in time and sends only this invoice, with `PUT /v1/names/bakery/record`.
- **The registrar only checks the invoice and passes it on.** It cannot change where a payment goes, because Anna's wallet has signed the invoice.
- **Why two keys?** The key that holds the token allows a second key once, and this second key signs the invoices. So the more important key is hardly ever in use.

## 3. Carla checks the name

Carla types `rgb-names pay bakery@names.example` with the asset, the amount and a DNS server (`--server`). Before anything is paid, the wallet checks who gets the money.

```mermaid
sequenceDiagram
    participant C as Carla's wallet<br/>(rgb-names)
    participant D as DNS of<br/>names.example
    participant R as Registrar<br/>(rgb-names-registrar)
    participant B as Bitcoin

    Note over C,B: Start: Carla knows the name. The wallet knows the ID of the log (root ID),<br/>which came from the registrar and not from the DNS, but no address of the log

    Note over C,D: Where is the log?
    C->>D: TXT _rgb-names.names.example?
    D-->>C: an address, with DNSSEC

    Note over C,B: What does the log say?
    C->>R: GET /v1/root<br/>GET /v1/logs/{id}
    R-->>C: the log, as an RGB consignment
    C->>B: getblockheader: the blocks with its lines.<br/>gettxout: its last coin
    B-->>C: they are in the chain, the coin is unspent
    C->>C: 1 Root: it is the log with this ID<br/>2 Label: the name has a correct form<br/>3 Log: RGB accepts every line<br/>4 Held: "bakery" has a token,<br/>and the term runs

    Note over C,B: Who holds the token, and what did this owner sign?
    C->>R: GET /v1/names/bakery
    R-->>C: history of the token,<br/>signed invoice
    C->>B: gettxout: the output with the token
    B-->>C: unspent
    C->>C: 5 Token: its history starts in the log<br/>and ends at this unspent output<br/>6 Record: the key of this output, or a key<br/>that it has allowed, has signed the invoice

    Note over C,D: Does the DNS say the same?
    C->>D: TXT bakery.user._bitcoin-payment.names.example?
    D-->>C: "bitcoin:?rgb=…", with DNSSEC
    C->>C: compare two texts: the signed invoice<br/>and the invoice from the DNS.<br/>Not the same: STOP

    Note over C,B: End: all good, go on with diagram 4. If one check fails, nobody is paid
```

- **The checks form a chain.** The log names a token (4). The history of this token ends at one Bitcoin output (5). The key of this output stands behind the signature of the invoice (6). So the invoice comes from the owner, no matter who has delivered it.
- **A wallet that has an address of the log asks there,** and leaves out the first question. A wallet that was made with `--registrar` has the one of its registrar.
- **Nobody has to trust the address from the DNS.** A wrong address leads to no log or to another log. The wallet knows the ID of the right one, so check 1 stops, and nobody is paid.
- **The ID of the log never comes from the DNS**, because the owner of the domain could name another log.
- **The comparison is about two texts, letter by letter.** Both are an invoice of the form `bitcoin:?rgb=…`. One is the invoice that Anna has signed (6), the other one stands in the DNS for wallets that know only BIP 353. The registrar has copied it there (diagram 2), so they have to be the same. If they differ, the wallet pays neither of the two. The DNS can be up to five minutes behind, somebody can have changed it, or the domain belongs to another registrar than the one that the wallet knows.
- **It also works without the DNS.** Without `--server` the wallet asks none of the two questions to the DNS. It then needs an address for the log, for example of its own registrar or of a copy, and it pays only names of a domain that Carla has given it together with the ID of the log. The domain says which registrar Carla means, because another one can have sold a `bakery` too.
- **`--light` asks only the last question.** Then Carla trusts the owner of the domain. Every wallet that knows only BIP 353 does the same.

| Somebody tries this | What stops it |
| --- | --- |
| The registrar shows an own invoice | Check 6: the key of the output does not stand behind the signature |
| The registrar shows the former owner after a sale | Check 5: the output of the former owner is spent |
| The registrar leaves out a line of the log | Its last coin is spent, so the answer of the log is unknown |
| Somebody invents a move of the token | Check 5: each move needs a Bitcoin transaction with enough confirmations, and RGB has to accept it |
| The owner of the domain puts an own invoice into the DNS | The wallet pays only the signed invoice. If it asks the DNS, the comparison stops the payment |

Two things remain possible. The registrar can show an older invoice of the same owner that is still good. And nobody is paid if nobody gives good proofs: neither the registrar nor a copy. For a payer who asks the DNS, the owner of the domain can stop a payment too, but cannot lead it to somebody else.

## 4. Carla pays Anna

The same command goes on.

```mermaid
sequenceDiagram
    participant C as Carla's wallet<br/>(rgb-names)
    participant P as RGB proxy
    participant A as Anna's wallet<br/>(rgb-names)
    participant B as Bitcoin

    Note over C,B: Start: the invoice is Anna's. Carla has the money
    C->>C: build the transfer, sign it,<br/>send nothing yet
    C->>P: ack.prepare<br/>consignment.post {transfer file}
    A->>P: consignment.get
    P-->>A: the transfer file
    A->>A: RGB validates the transfer

    alt Anna's wallet accepts it within one hour
        A->>P: ack.post: accepted
        C->>P: ack.get
        P-->>C: accepted
        C->>B: send the transaction
        Note over C,B: End: Anna has the money, and the name is still Anna's
    else no answer, or a no
        C->>C: end the payment
        Note over C,B: End: nothing was sent, Carla has the money
    end
```

- **Both wallets have to run**, but not at the same moment. The mailbox keeps the file.

## 5. Anna renews the name

Anna types `rgb-names wallet renew bakery` with the term, the currency and the highest price. This time Anna's wallet writes the next line of the log itself, and the money for it stands in the same Bitcoin transaction.

```mermaid
sequenceDiagram
    participant A as Anna's wallet<br/>(rgb-names)
    participant R as Registrar<br/>(rgb-names-registrar)
    participant S as Signers<br/>(rgb-names-registrar)
    participant B as Bitcoin

    Note over A,B: Start: Anna owns "bakery", and its term ends soon
    A->>R: GET /v1/logs/{id}
    R-->>A: the log
    A->>A: the name still belongs<br/>to this token, else STOP
    A->>R: POST /v1/price {name, term, renewal, append}
    R-->>A: the price and the lowest fee rate,<br/>or no with a reason
    A->>R: POST /v1/order {name, term, currency, token, refund}
    R-->>A: signed offer: new end, price, where to pay, last blocks
    A->>A: check the offer, else STOP

    Note over A,B: One transaction for the line and the money
    A->>A: build the next line of the log:<br/>"bakery has this token until a later block".<br/>Put the money into its transaction.<br/>Sign only for the money
    A->>R: POST /v1/payment<br/>{offer, transaction, line, transfer file}
    R->>R: check the line and the money
    R-->>A: yes, or no with a reason

    alt the log signs
        R->>S: POST /v1/sign<br/>{log with the new line}
        S-->>R: signatures,<br/>2 of 3 keys
        R->>R: show the new line to everybody<br/>in GET /v1/logs/{id}
        R->>B: sendrawtransaction:<br/>the fingerprint of the line, and the money
        Note over A,B: End: the same owner, a later end. The registrar has the money
    else the log does not sign in time
        A->>B: after the last block: sendrawtransaction,<br/>which takes the money back
        Note over A,B: End: the old end, and Anna has the money
    end
```

- **The line and the money come together, or both stay away.** Bitcoin takes the transaction as a whole or not at all. So the registrar cannot take the money and forget the line.
- **With a copy the registrar cannot make a paid line disappear.** Anna's wallet has the whole line. If the registrar does not show it, the wallet sends it to each copy that it knows, and a copy shows it to everybody. Anna can also name a copy later.
- **Only one line can be the next one.** If another line comes first, Anna's transaction is worth nothing, and no money has moved. The wallet then builds it again behind the newest line. If the registrar has already said yes, Anna orders the renewal once more.
- **One gap stays.** With its offline keys the registrar can end the log and leave out the newest line. If this is Anna's line, the money is paid and the line does not count. Everybody sees it, and the signed offer proves that the registrar owes the money. As soon as the next line is behind Anna's line and has enough confirmations, this is over.
- **The log shows Anna's outputs.** The transaction is a part of the log, so everybody can see for ever which outputs paid for the renewal.
- **`--pay-first` pays in a transaction of its own**, before the line. The log then does not show the payment, but Anna trusts the registrar for some blocks.
- **An early renewal loses nothing.** The new blocks come behind the old end.
- **Everybody can pay for it.** The name stays with its token.

## 6. Anna sells the name to Ben

Anna types `rgb-names wallet name offer bakery`, Ben `rgb-names wallet name buy`, and Anna `rgb-names wallet name sign`. Nobody asks the registrar for a yes. It only shows the log, and every copy can do this too. At the end Ben types `rgb-names wallet record publish bakery`, as Anna did in diagram 2.

```mermaid
sequenceDiagram
    participant A as Anna's wallet<br/>(rgb-names)
    participant W as Ben's wallet<br/>(rgb-names)
    participant R as Registrar<br/>(or a copy)
    participant B as Bitcoin

    Note over A,B: Start: Anna owns "bakery". Ben wants it and has the money
    A->>W: first file, for example by mail:<br/>name, price, where to pay, last block,<br/>output and history of the token
    W->>R: GET /v1/root<br/>GET /v1/logs/{id}
    R-->>W: the log, as an<br/>RGB consignment
    W->>B: getblockheader, gettxout: the output with the token
    B-->>W: unspent
    W->>W: checks 1 to 5 of diagram 3,<br/>right currency and price, else STOP
    W->>W: build one transaction:<br/>token to Ben, money to Anna.<br/>Sign only for the money
    W->>A: second file: this transaction

    alt Anna signs
        A->>A: check the price,<br/>sign for the token
        A->>B: sendrawtransaction
        Note over A,B: End: Ben owns "bakery", Anna has the money.<br/>The log is the same as before
        W->>R: POST /v1/names/bakery<br/>{history, Ben's invoice}
    else Anna never signs
        W->>B: after the last block: sendrawtransaction,<br/>which takes the money back
        Note over A,B: End: Anna still owns "bakery", Ben has the money
    end
```

- **The two files are safe to send.** Without Anna's signature nothing moves.
- **Anna's invoice no longer counts** as soon as the token has moved.

## 7. The registrar stops, and the name goes on

Dana starts `rgb-names nameserver run` with the ID of the log and an own Bitcoin node. Ben types `rgb-names wallet nameservers add` with Dana's address.

```mermaid
sequenceDiagram
    participant W as Ben's wallet<br/>(rgb-names)
    participant D as Dana's copy<br/>(rgb-names nameserver)
    participant B as Bitcoin
    participant C as Carla's wallet<br/>(rgb-names)

    Note over W,C: Start: Ben owns "bakery". The registrar has gone, and nobody shows the log.<br/>Ben's wallet still has it. Dana's copy is empty

    Note over W,B: The wallet brings the log
    W->>D: GET /v1/root
    D-->>W: no log yet
    W->>D: POST /v1/logs/{id}<br/>{all lines, as an RGB consignment}
    D->>B: getblockheader: the blocks with its lines
    B-->>D: they are in the chain
    D->>D: RGB accepts each line?<br/>else stop at this one
    D-->>W: so many lines are new

    Note over W,B: Then its invoice, as in diagram 2
    W->>D: POST /v1/names/bakery<br/>{history of the token, signed invoice}
    D->>B: gettxout: the output with the token
    B-->>D: unspent
    D->>D: the six checks of diagram 3,<br/>else 422 with the failed check

    Note over D,C: Carla's wallet asks Dana in the place of the registrar
    C->>D: GET /v1/root<br/>GET /v1/logs/{id}<br/>GET /v1/names/bakery
    D-->>C: the log, the history of the token,<br/>the signed invoice
    C->>B: getblockheader, gettxout
    B-->>C: the blocks are in the chain, the outputs unspent
    C->>C: the six checks of diagram 3,<br/>else STOP
    Note over W,C: End: Carla can pay "bakery" again, as in diagram 4
```

- **Nobody has to prepare anything.** The wallet of each owner keeps the log as it last read it, and gives every copy that it knows the lines that this one lacks. So two wallets complete each other.
- **Nobody has to trust Dana, and Dana trusts nobody.** The copy checks what the wallets bring, and Carla's wallet checks what the copy shows.
- **If the newest line is missing, this shows.** The last coin of the log is spent then, and the last name that the copy shows has to wait too. It goes on when a wallet brings the missing line. All names before it work.
- **Carla has to know Dana's address.** The DNS keeps the address of the registrar. So Carla names the copy with `--nameserver` and leaves `--server` out, or adds it to the wallet as Ben did.
- **Nobody can write a new line.** The keys of the log belong to the registrar. So there is no sale and no renewal any more, and each name goes on until its paid term ends.

## What to remember

| Question | Answer |
| --- | --- |
| Who decides who owns `bakery`? | Bitcoin: the log names the token, and one unspent output holds it |
| Can somebody pay and get no name? | Not in the diagrams 1 and 6, where the name and the money move in one transaction. In diagram 5 the new line and the money do so too, but one gap stays. With `--pay-first` the registrar can break its word |
| Can the registrar take a name back? | No. It can refuse a sale or a renewal, and it sets its prices |
| Can the registrar cheat a payer? | Not with the full check. It can be silent, or show an older invoice of the same owner that is still good |
| Why is the DNS not enough? | It is enough to pay (`--light`). But then the payer trusts the owner of the domain. The proof is the log, and it is too large for the DNS: it grows by about 1.25 kB with each sale, and one DNS answer holds at most 64 kB. So the DNS only says where the log is |
| What does the owner of the domain decide? | With the full check this owner can stop a payment, but not lead it to somebody else. With `--light` a payer trusts this owner for the whole answer |
| What if the registrar stops? | The name still belongs to its owner on Bitcoin. But nobody can check it, and with the full check nobody pays it, until somebody shows the log again. For this somebody starts a copy, and the wallets fill it (diagram 7). Then the diagrams 2, 3, 4 and 6 work with the copy until the paid term ends, but without the DNS, which keeps the old address and the last invoice |
