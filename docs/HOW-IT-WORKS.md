# How it works

The way of one name in six diagrams: Anna buys `bakery`, says where to pay, gets a payment from Carla, renews the name and sells it to Ben.

Each arrow between two programs is a real message. An arrow back to the same program is something that it does itself.

The diagrams show every step that decides about the name or the money. They leave out calls that only repeat something or look something up:

- the same question to a second nameserver,
- what a program asks its own Bitcoin node on the way, for example for the newest block,
- the question of a wallet for its own coins,
- the same question once more, until the answer is there.

[`spec/messages.md`](../spec/messages.md) has the exact form of each message, [`REGISTRAR-LOG.md`](REGISTRAR-LOG.md) the reasons behind the design, and [`GUIDE.md`](GUIDE.md) the commands.

## Who is who

**At the start nobody owns `bakery`.**

| Person | Part in the story | Owns the name |
| --- | --- | --- |
| **Anna** | Has a bakery and buys the name for it | From the end of diagram 1 to the end of diagram 6 |
| **Carla** | Buys bread and pays `bakery@names.example` | Never |
| **Ben** | Buys the name from Anna | From the end of diagram 6 |

| In the diagrams | Program | What it does |
| --- | --- | --- |
| **Wallet** of Anna, Ben or Carla | `rgb-names`, the same program for all three | Buys, holds, renews and sells names, and pays them |
| **Registrar** | `rgb-names-registrar serve` | Sells names and writes the log |
| **Signers** | `rgb-names-registrar signer`, on two computers | Each holds one key of the log and checks a line before it signs |
| **Nameservers** | `rgb-names nameserver run`, at least two | Show everybody the log and the signed invoices |
| **names.example** | An ordinary DNS server and web server | Gives the invoice of a name to every wallet that knows BIP 353 |
| **RGB proxy** | The mailbox of RGB wallets | Passes on transfer files |
| **Bitcoin** | The network. Each program asks the node that its user trusts | Decides what counts |

**A name has two parts.** The **log** says which token has the name, and until which block. The **token** says who the owner is: whoever holds the Bitcoin output with this token. Both are RGB contracts. The lines of the log stand in a file, and Bitcoin holds a fingerprint of each one.

**The calls only carry files and orders.** A wallet believes no server. It gets the log and the history of the token as RGB consignments, and validates them itself with its Bitcoin node. Only the price is up to the registrar, and a signed offer fixes it before anybody pays.

## 1. Anna buys the name

Anna types `rgb-names wallet buy bakery` with the term, the currency and the highest price. `rgb-names wallet run` does the rest.

```mermaid
sequenceDiagram
    participant A as Anna's wallet<br/>(rgb-names)
    participant N as Nameservers<br/>(rgb-names)
    participant R as Registrar<br/>(rgb-names-registrar)
    participant S as Signers<br/>(rgb-names-registrar)
    participant B as Bitcoin

    Note over A,B: Start: nobody owns "bakery". Anna has the money

    Note over A,B: Is the name free?
    A->>N: GET /v1/root<br/>GET /v1/logs/{id}
    N-->>A: the log, as an<br/>RGB consignment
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

    Note over N,B: First the name: the registrar writes the line
    R->>S: POST /v1/sign<br/>{log with the new line}
    S->>S: read the log, build the same<br/>transaction, else REFUSE
    S-->>R: signatures,<br/>2 of 3 keys
    R->>N: POST /v1/logs/{id}<br/>{the new line}
    R->>B: sendrawtransaction: the fingerprint of<br/>"bakery has this token until block …"
    Note over N,B: The next line, or an empty one, makes this line final

    Note over A,B: Then the exchange: one transaction for the name and the money
    A->>N: GET /v1/logs/{id}
    N-->>A: the line is final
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
- **The wallet has to run until the end.** Only a running wallet can take the money back.
- **Anna does not pay?** Then the registrar keeps the name and sells it to the next one who asks.
- **`--pay-first` turns the order around.** The wallet makes the token itself and pays before the line is written. Then Anna trusts the registrar for some blocks: if neither the line nor a refund comes, the signed offer proves it to everybody, but it does not bring the money back.

## 2. Anna says where to pay

Anna types `rgb-names wallet record publish bakery`.

```mermaid
sequenceDiagram
    participant A as Anna's wallet<br/>(rgb-names)
    participant N as Nameservers<br/>(rgb-names)
    participant B as Bitcoin
    participant D as names.example<br/>(DNS)

    Note over A,D: Start: Anna owns "bakery", and the name leads nowhere yet
    A->>A: make an RGB invoice,<br/>good for 14 days
    A->>A: sign it with the key of the<br/>output that holds the token
    A->>N: POST /v1/names/bakery<br/>{history of the token,<br/>signed invoice}
    N->>B: gettxout: the output<br/>with the token
    B-->>N: unspent
    N->>N: the six checks of diagram 3,<br/>else 422 with the failed check
    N-->>A: kept
    N->>D: UPDATE bakery.user._bitcoin-payment.names.example<br/>TXT "bitcoin:?rgb=…"
    D->>D: sign the answer<br/>with DNSSEC
    Note over A,D: End: whoever knows the name can find the invoice
```

- **A new invoice needs no Bitcoin transaction.** A running wallet makes one in time and sends only this invoice, with `PUT /v1/names/bakery/record`.
- **The registrar has no part in this.** It cannot change where a payment goes.

## 3. Carla checks the name

Carla types `rgb-names pay bakery@names.example` with the asset and the amount. Before anything is paid, the wallet checks who gets the money.

```mermaid
sequenceDiagram
    participant C as Carla's wallet<br/>(rgb-names)
    participant N as Nameservers<br/>(rgb-names)
    participant B as Bitcoin
    participant D as names.example<br/>(DNS and web)

    Note over C,D: Start: Carla knows the name. The wallet knows the ID of the log (root ID) and its domain,<br/>which came from the registrar and not from the DNS

    opt the wallet knows no nameserver
        C->>D: GET /.well-known/rgb-names.json
        D-->>C: the address of a nameserver
    end

    Note over C,D: What does the log say?
    C->>N: GET /v1/root<br/>GET /v1/logs/{id}
    N-->>C: the log, as an<br/>RGB consignment
    C->>B: getblockheader: the blocks with its lines
    B-->>C: they are in the chain
    C->>C: 1 Root: it is the log with this ID<br/>2 Label: the name has a correct form<br/>3 Log: RGB accepts every line<br/>4 Held: "bakery" has a token,<br/>and the term runs

    Note over C,D: Who holds the token, and what did this owner sign?
    C->>N: GET /v1/names/bakery
    N-->>C: history of the token,<br/>signed invoice
    C->>B: gettxout: the output with the token
    B-->>C: unspent
    C->>C: 5 Token: its history starts in the log<br/>and ends at this unspent output<br/>6 Record: the key of this output<br/>has signed the invoice

    opt Carla names a DNS server (--server)
        C->>D: TXT bakery.user._bitcoin-payment.names.example?
        D-->>C: "bitcoin:?rgb=…" with DNSSEC
        C->>C: compare two texts: the signed invoice<br/>and the invoice from the DNS.<br/>Not the same: STOP
    end

    Note over C,D: End: all good, go on with diagram 4. If one check fails, nobody is paid
```

- **The checks form a chain.** The log names a token (4). The history of this token ends at one Bitcoin output (5). The key of this output has signed the invoice (6). So the invoice comes from the owner, no matter who has delivered it.
- **This needs no DNS.** If Carla names a DNS server too, the wallet also compares two texts, letter by letter. Both are an invoice of the form `bitcoin:?rgb=…`. One is the invoice that Anna has signed (6), the other one stands in the DNS for wallets that know only BIP 353. A nameserver has copied it there (diagram 2), so they have to be the same. If they differ, the wallet pays neither of the two. The DNS can be up to five minutes behind, somebody can have changed it, or the domain belongs to another registrar than the one that the wallet knows.
- **The domain says which registrar Carla means**, because another registrar can have sold a `bakery` too. So without a DNS server the wallet pays only names of a domain that Carla has given it together with the ID of the log.
- **From the domain the wallet takes only an address.** The ID of the log has to come from somewhere else, because the owner of the domain could name another log.
- **`--light` leaves out all but the question to the DNS.** Then Carla trusts the owner of the domain. Every wallet that knows only BIP 353 does the same.

| Somebody tries this | What stops it |
| --- | --- |
| A nameserver shows an own invoice | Check 6: the signature is not from the key of the output |
| A nameserver shows the former owner after a sale | Check 5: the output of the former owner is spent |
| A nameserver invents a move of the token | Check 5: each move needs a Bitcoin transaction with enough confirmations, and RGB has to accept it |
| The owner of the domain puts an own invoice into the DNS | The wallet pays only the signed invoice. If it asks the DNS, the comparison stops the payment |

Two things remain possible. A nameserver can show an older invoice of the same owner that is still good. And nobody is paid if no nameserver gives good proofs. For a payer who asks the DNS, the owner of the domain can stop a payment too, but cannot lead it to somebody else.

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
    participant N as Nameservers<br/>(rgb-names)
    participant R as Registrar<br/>(rgb-names-registrar)
    participant S as Signers<br/>(rgb-names-registrar)
    participant B as Bitcoin

    Note over A,B: Start: Anna owns "bakery", and its term ends soon
    A->>N: GET /v1/logs/{id}
    N-->>A: the log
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
        R->>N: POST /v1/logs/{id}<br/>{the new line}
        R->>B: sendrawtransaction:<br/>the fingerprint of the line, and the money
        Note over A,B: End: the same owner, a later end. The registrar has the money
    else the log does not sign in time
        A->>B: after the last block: sendrawtransaction,<br/>which takes the money back
        Note over A,B: End: the old end, and Anna has the money
    end
```

- **The line and the money come together, or both stay away.** Bitcoin takes the transaction as a whole or not at all. So the registrar cannot take the money and forget the line.
- **The registrar cannot hide a paid line.** Anna's wallet has the whole line. If no nameserver shows it, the wallet gives it to them itself.
- **Only one line can be the next one.** If another line comes first, Anna's transaction is worth nothing, and no money has moved. The wallet then builds it again behind the newest line. If the registrar has already said yes, Anna orders the renewal once more.
- **One gap stays.** With its offline keys the registrar can end the log and leave out the newest line. If this is Anna's line, the money is paid and the line does not count. Everybody sees it, and the signed offer proves that the registrar owes the money. As soon as the next line is behind Anna's line and has enough confirmations, this is over.
- **The log shows Anna's outputs.** The transaction is a part of the log, so everybody can see for ever which outputs paid for the renewal.
- **`--pay-first` pays in a transaction of its own**, before the line. The log then does not show the payment, but Anna trusts the registrar for some blocks.
- **An early renewal loses nothing.** The new blocks come behind the old end.
- **Everybody can pay for it.** The name stays with its token.

## 6. Anna sells the name to Ben

Anna types `rgb-names wallet name offer bakery`, Ben `rgb-names wallet name buy`, and Anna `rgb-names wallet name sign`. The registrar has no part in this.

```mermaid
sequenceDiagram
    participant A as Anna's wallet<br/>(rgb-names)
    participant W as Ben's wallet<br/>(rgb-names)
    participant N as Nameservers<br/>(rgb-names)
    participant B as Bitcoin

    Note over A,B: Start: Anna owns "bakery". Ben wants it and has the money
    A->>W: first file, for example by mail:<br/>name, price, where to pay, last block,<br/>output and history of the token
    W->>N: GET /v1/root<br/>GET /v1/logs/{id}
    N-->>W: the log, as an<br/>RGB consignment
    W->>B: getblockheader, gettxout: the output with the token
    B-->>W: unspent
    W->>W: checks 1 to 5 of diagram 3,<br/>right currency and price, else STOP
    W->>W: build one transaction:<br/>token to Ben, money to Anna.<br/>Sign only for the money
    W->>A: second file: this transaction

    alt Anna signs
        A->>A: check the price,<br/>sign for the token
        A->>B: sendrawtransaction
        Note over A,B: End: Ben owns "bakery", Anna has the money.<br/>The log is the same as before
        W->>N: POST /v1/names/bakery<br/>{history, Ben's invoice}
    else Anna never signs
        W->>B: after the last block: sendrawtransaction,<br/>which takes the money back
        Note over A,B: End: Anna still owns "bakery", Ben has the money
    end
```

- **The two files are safe to send.** Without Anna's signature nothing moves.
- **Anna's invoice no longer counts** as soon as the token has moved.

## What to remember

| Question | Answer |
| --- | --- |
| Who decides who owns `bakery`? | Bitcoin: the log names the token, and one unspent output holds it |
| Can somebody pay and get no name? | Not in the diagrams 1 and 6, where the name and the money move in one transaction. In diagram 5 the new line and the money do so too, but one gap stays. With `--pay-first` the registrar can break its word |
| Can the registrar take a name back? | No. It can refuse a sale or a renewal, and it sets its prices |
| Can a nameserver cheat a payer? | Not with the full check. It can be silent, or show an older invoice of the same owner that is still good |
| What does the owner of the domain decide? | Nothing, if the wallet knows a nameserver and asks no DNS. With `--server` this owner can stop a payment, but not lead it to somebody else. With `--light` a payer trusts this owner for the whole answer |
| What if the registrar stops? | The diagrams 2, 3, 4 and 6 work without it, until the paid term ends |
