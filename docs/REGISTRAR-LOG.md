# Names from a registrar with a public log

A registrar sells and renews readable names such as `alice`. Each sale and each renewal is a line in a public log. The log is an RGB contract: its lines stand in a file that everybody can copy and read, and Bitcoin holds only a fingerprint of each addition. So nobody can change the file afterwards. Whoever has the ID of the log and an own Bitcoin node can check who holds a name and until when, and has to trust nobody for it. The log itself comes from the registrar, or from a copy that somebody else runs.

This document describes the design. [`HOW-IT-WORKS.md`](HOW-IT-WORKS.md) shows the way of a name in seven diagrams. The exact rules stand in [`spec/registrar-v1/RULES.md`](../spec/registrar-v1/RULES.md), the messages between the programs in [`spec/messages.md`](../spec/messages.md), and the commands in [`GUIDE.md`](GUIDE.md).

The words come from DNS, and [`DETAILS.md`](../DETAILS.md) compares each role with its role in normal DNS.

## 1. The parts

| Part | What it does | What it trusts |
| --- | --- | --- |
| **Log** | An RGB contract with one line for each sale and each renewal. Its contract ID is the root | Bitcoin and RGB |
| **Registrar** | Gives prices and signed offers, writes the log, takes payments. It is also the nameserver: it shows the log and the records to everybody, and writes the invoices into the DNS | Its own Bitcoin Core node and its own Electrum server |
| **Two signers** | Each holds one key and checks each append before it signs | A Bitcoin Core node of their own |
| **Offline keys** | Repair the log on a bad day. They stay away from the network | A person who reads what they sign |
| **Wallet** | Orders a name, pays, holds the token of the name, signs its record | Its own node, or an Electrum server that the user chose |
| **Copy** | One more nameserver, which everybody can run. Nobody needs it as long as the registrar answers. It keeps the same log and the same records | Its own Bitcoin Core node. Nobody has to trust it |
| **Payer** | Knows a name and pays it | The DNS in the light mode, only Bitcoin in the full mode |

A **name token** is a UDA: an RGB asset that exists once. Whoever controls the output that holds the token holds the name.

A **record** is a text with the invoice of a name, signed by the owner. A nameserver shows the whole record, and the DNS holds only the invoice.

## 2. The log

The log is one RGB contract. It holds two rights, each on an own Bitcoin output:

- **The append right** stands on the log coin. An append spends the log coin, adds one line and puts the right on the next log coin. So the appends form one chain, and there is only one next line.
- **The link right** stands on the link coin. It can end the log and name a next one, for a repair.

The next log holds the ID of the log before it. So nobody can show it as a root, where sold names would look free, and only a link of the log before it leads to it.

Other RGB programs can check a log too. The file [`AuditLog.rgba`](../spec/registrar-v1/AuditLog.rgba) holds the type of the contract. Such a program shows when the log began and its lines in their order. It does not know what a line means, and it does not notice when the newest lines are missing.

RGB makes sure that a right is spent once and that nobody changes a line. The rules of the root say what a line means:

| Line | What it says |
| --- | --- |
| Sale | This name belongs to the token with this first coin, until this block |
| Renewal | The name of this token lasts until this later block |
| Key | From here on this key signs the offers |
| Settings | From here on this maximum term, this grace period and these terms hold |
| Zone | The names below this name stand in another log. No program writes this line |

The names stand in the file of the log as readable text. The Bitcoin transaction of an append has about 214 vB, holds only the fingerprint, and the log coin pays for it.

**Working and final.** A line works as soon as its append has enough confirmations. It is final when the next append has them too, because a repair can drop only the newest append. An append can come without a line, only to make the one before it final.

**How many confirmations are enough** is a choice of each reader. The programs take 6 if nobody says otherwise, and on regtest the smallest number of the root. The root names the smallest number that counts, and everybody reads the same log: who waits longer only sees a line later.

## 3. A sale

At the start nobody owns the name `bakery`, and Anna wants to have it. A wallet can buy in two ways.

### The name first, then one exchange

This is the way that a wallet takes on its own.

1. Anna's wallet reads the log. The name is free.
2. It asks the registrar for the price. The registrar can refuse. Anna sees the price first and sets the highest amount that the wallet pays.
3. It sends an order. The registrar makes the token of the name in its own wallet, and answers with a **signed offer**: root, name, token, end, amount, where to pay, the last block for the line in the log and the last block for the payment.
4. The wallet compares the offer with the order and with the log. The offer key has to be the newest one of the log.
5. **The registrar writes the line.** It still holds the token itself. An append without a line follows, if no other sale does, and makes the line final.
6. When the line is final for Anna's wallet, the wallet builds **one transaction**: the token goes from the registrar to Anna, and the money goes from Anna to the registrar. The wallet signs for the money, and hands the transaction to the registrar.
7. The registrar checks the money, signs for the token and sends the transaction.

Before step 7 nothing has moved. In step 7 the name and the money move together, or both stay where they are. So neither side has to trust the other one.

**If the registrar does not sign,** the money has not moved, but the registrar still has a payment with Anna's signature. It could add its own much later, when most of the term is over. So the wallet does not only wait. After its last block it spends a coin of this payment itself, and then the old payment is worth nothing. This costs one more fee, and the wallet has to run for it. If the registrar was faster, Anna has the name. For the same reason the wallet pays only while at least half of the term is left.

If Anna does not pay in time, the registrar keeps the name and sells it to the next one who asks. A line in the log costs the registrar a fee, and an unpaid name is not free for its term. So the registrar limits how many orders can wait, and how long the term of such an order can be.

### Paying first

A registrar can also sell without an exchange, for example for a longer term. The wallet asks for it with `--pay-first`.

1. Anna's wallet makes the token itself, with the ordinary issue call of its RGB library. The registrar gets only the three values that make the token: first coin, time and random number. The signed offer also names where a refund goes.
2. The wallet pays, in an RGB asset or in bitcoin, and hands the payment to nobody but the registrar. The registrar checks it and says yes or no. After a no the money is free again. After a yes both sides send the transaction.
3. When the payment has the confirmations that the registrar wants, and the first coin of the token too, the registrar writes the line. Everybody can read the append at its nameserver, and the buyer gets it, before Bitcoin sees it.
4. The wallet compares the line with the offer, and shows the name as working and later as final.

Here Anna trusts the registrar for a few blocks. The signed offer is the proof: `rgb-names wallet payment proof` writes a file with it, and with this file every person can check who promised what, that the payment arrived, and if the line is missing. In return the seed of the wallet alone brings the name back, as long as its token never moved. After an exchange a restore also needs a backup file.

**Money back.** The registrar sends a payment back if it comes too late, if it comes after a no, if the first coin of the token was spent, or if the line did not begin in time. A refund goes only to the address that the signed offer names. A refund in an asset returns all units. A refund in bitcoin returns the amount less the fee, and it spends the payment itself, so no payment goes back twice.

## 4. A renewal

A renewal needs no new token. The order names the token of the name, and the new end counts from the old one. Everybody can pay for the renewal of a name. The wallet of the holder does nothing, its token does not move, and its record stays valid.

The line and the money stand in **one transaction**, and this transaction is the next append of the log:

1. The wallet gets a price and a signed offer, as for a sale. With the price comes the lowest fee rate for the append. If the user set no rate, the wallet follows it up to 10 satoshis for a virtual byte, or up to twice the estimate of its own server. The offer also names where a refund goes.
2. The wallet takes its checked copy of the log and builds the next append itself: the line with the new end, the payment to the registrar, and its own change. It pays the whole fee and signs its own inputs. Each of its coins is a plain Taproot coin without a script, and the wallet shows this with the keys. The input with the log coin has no signature yet, so nobody can send the transaction.
3. The registrar checks the line and the money, and answers yes or no. After a no nothing has moved.
4. After a yes two daily keys sign the log coin. The registrar shows the append to everybody, and then sends it.

**If another append takes the log coin first,** the transaction of the wallet is worth nothing, and nothing was paid. Before the yes the wallet builds it again for the same offer, behind the newest append. After the yes this offer is over, and the payer orders again. If the chain changes and the append gets a block all the same, the renewal counts.

**Such an append does not stop the log.** If the payer has spent a coin elsewhere, or if a server has not answered for two blocks, the next line takes its place. While another line waits, the registrar takes no append of a payer.

**If the registrar does not sign,** the wallet spends a coin of the payment itself after the last block, as after an exchange. The wallet has to run for this.

**If the registrar shows the line to nobody,** the wallet hands it to each nameserver that it knows. It has the whole append, and a copy takes it from everybody. A wallet that knows only the registrar needs the address of a copy for this.

**One gap stays.** As long as this append is the newest one, the registrar can end the log with a link that drops it (section 10), and keep the money. Everybody sees such a link, and the signed offer proves the debt. When the next append has enough confirmations, the line is final, and nobody can drop it any more.

**A link waits for the payer.** As long as an append with a payment has no block, its payer can end a link: with another transaction for the same coins, or with the append itself, if it gave way before. So the program makes no link until a block ends this. It does not wait if a thief has spent the log coin, or if a person says `--at-once`.

The transaction is a part of the log. So everybody can see for ever which outputs paid for a renewal. With `--pay-first` the payment is a transaction of its own and comes before the line, as for a sale.

Behind the end of its term a name no longer resolves. During the grace period nobody else gets it, and a renewal brings it back. After the grace period the name is free, and the registrar can sell it again.

The wallet pays for a renewal only if its copy of the log is the newest one, if the name still belongs to the token that the user means, and if the line can still come before the last grace block.

**A promise to renew.** The offer of a sale can promise the next renewal: the same term once more, for at most the price of the sale. The registrar signs it with the offer, and the wallet uses it when Anna renews. A promise forces nobody. But everybody who has the offer can ask the registrar for the renewal and compare the answer with the promise.

## 5. The name gets another owner

Ben wants to have the name `bakery`, and Anna agrees. The registrar has no part in this, and the log does not change: the name belongs to whoever holds its token.

1. Anna's wallet writes a small file: the name, the output with the token, the price, where to pay and the last block.
2. Ben's wallet finds the name in the log, checks the history of the token, and shows how long the term still runs. It builds one transaction that moves the token to Ben and the price to Anna, signs for the money, and writes it into a second file.
3. Anna's wallet checks that the price is right, signs last and sends the transaction.

As in a sale of the registrar, the name and the money move together or not at all. The two files can travel by mail or by messenger, because nobody can take anything with them. Four things are good to know:

- Anna can let the time pass and not sign. After the last block, and after 144 blocks at the latest, Ben's wallet takes the money back with a transaction of its own. Anna's signature then comes too late. The wallet has to run for this, and it pays the fee.
- Ben tells the wallet the currency and the highest price. The file alone could ask for the same number of something else.
- Ben chooses the fee. If it is too low, the transaction waits, and neither of the two can raise it alone.
- Anna can also give the name away without a price. Then an invoice of Ben's wallet is enough.

After the move Ben signs a record of the own wallet. The one of Anna no longer counts.

## 6. What a payer checks

Carla knows the name `bakery` and wants to pay it.

In the **light mode** Carla's program asks the DNS and checks DNSSEC. It trusts the owner of the domain.

In the **full mode** it has the root ID in a local file and trusts neither the domain nor the registrar. It gets the log from the registrar or from a copy. The DNS says where: one TXT record at `_rgb-names` below the domain holds the address. Then the program runs six checks:

1. **Root.** The copy belongs to the root that the payer knows.
2. **Label.** The name follows the rules for names.
3. **Log.** RGB accepts the log, and block proofs show that its appends stand in the chain.
4. **Held.** The log gives the name to a token, and its term runs.
5. **Token.** The history of the token leads to an unspent output with enough confirmations.
6. **Record.** The owner of this output signed the invoice, and it is valid now.

Nobody has to trust the address from the DNS, because a log with another root ID fails the first check. The root ID itself never comes from the DNS. The program also compares the invoice in the DNS with the signed one, and pays neither if they differ.

A program that already has an address needs no DNS for all this. Without a DNS server only Carla can say that the domain belongs to this root, because another registrar can have sold a `bakery` too. So the wallet keeps the domain beside the root ID.

A copy of the log can come from anybody. It can be too short, and then the program has to notice it. So it asks Bitcoin if the last log coin of the copy is still unspent when the answer depends on it. If a check cannot be made, the answer is "unknown" or "not proven", and nobody is paid.

## 7. What the registrar can and cannot do

| The registrar can | The registrar cannot |
| --- | --- |
| Refuse a sale or a renewal | Take a name back or give it to somebody else before its term and its grace period are over |
| Set its prices | Shorten a term that is final |
| Take a payment that comes first and write no line. The signed offer then proves it | Take the money of an exchange without giving the name |
| Break a promise to renew. Everybody with the signed offer can show it | Sell a name twice without everybody seeing that only the first line counts |
| Change the maximum term and the grace period for later sales, inside the limits of the root | Change the rules, the limits or the smallest number of confirmations |
| Fill the log with so many lines that later ones cannot be shown | Make a line count that nobody sees |
| Stop for good | End a name with it. Every name goes on until its end |
| Drop its newest append with a link, also one that holds the payment of a renewal. Everybody sees it | Drop an older one |

If the registrar stops, no name gets a new term. Until its end each name still belongs to its owner. It can be paid and moved to another wallet as long as somebody shows a copy of the log. Nobody has to make this copy in time, because the wallets of the owners bring the log to a new one, each as far as it has read it. If no wallet has read the newest lines, the names in them and the last name before them stay without an answer. The DNS of the registrar's domain stays as it was, so there an old invoice can stand until it ends. After the end of the name a payer gets the answer "ended" or "not proven".

## 8. Who shows the log

The program of the registrar is a nameserver too. It keeps the logs, the histories of moved tokens and the signed records of the holders. It answers questions over HTTP and puts the invoice of each valid name into the DNS, signed with DNSSEC, together with its own address.

**Why the DNS alone is not enough.** The DNS holds the invoice and the address, and this is enough for a payer who trusts the domain. The proof does not fit into it: the log grows by about 1.25 kB with each sale, and one DNS answer holds at most 64 kB. A DNS server also checks nothing. So a program has to check what the owners send, and has to show the log.

**One nameserver is enough.** The registrar sends no append before a nameserver shows it, and its own one counts. A nameserver can be silent or leave something out, but it can prove nothing false. If a line is missing, the last log coin of this copy is spent. A wallet asks its source of Bitcoin data for this coin before it pays, and pays nothing on an old log.

**Everybody can run a copy,** with the program `rgb-names nameserver`. It helps on the day when the registrar is silent, refuses the record of an owner or has gone.

- It gets the log and the records from the registrar or from another copy. Everybody can also send an append or a record to it. It takes only what its own Bitcoin Core node and the rules accept.
- The registrar can name copies in its settings. Each one gets every new line, and later what it missed while it was off. The program asks each one again once an hour, so one that has lost its data gets everything again. None of them holds up a sale, because the registrar shows the log itself.
- A wallet can use several nameservers. It reads the log from all of them, takes the one with the most appends in the chain, and sends its records to each one.
- **The wallets can bring the log back.** The wallet of each owner keeps the log as it last read it. Whenever it works, it compares the nameservers of its settings with this copy, once for each new block, and gives each one the lines with the confirmation depth that it lacks. So a copy can start empty, also after the registrar has gone: it gets the log from the first wallet that names it, and a newer line from the next one.
- One nameserver serves one log under one domain. For the names of a second registrar it runs a second time.

## 9. The keys and the money of the registrar

There are three **daily keys** and three **offline keys**. An append needs two signatures of the daily keys. A link needs two of the offline keys. Both kinds are plain Taproot scripts on the log coin and the link coin.

- **The two signers run on two computers.** A signer gets the complete log with the new append, reads it like a payer, builds the transaction again and signs only if both are the same. It signs one append for each log coin, and the same one again with a higher fee. The payer of a renewal builds the append with the payment, so there a signer checks the line, the log coin and the next one, and leaves the other outputs to the payer and the registrar. Such an append gives way to another one on the same log coin, because its line and its payment end together. For a key line or a settings line a person has to leave a permission on its computer.
- **One stolen daily key does nothing.** A thief needs two.
- **The log coin pays the fees** of the appends. A person can name another payment to the log address, and the next append takes it in.
- **The link coin holds at least as much as the log coin.** So a repair can always pay a higher fee than a thief who burns the log coin.
- **A copy on a second disk.** The seed of a wallet does not bring back RGB units, and not the unsold names. So the registrar keeps a copy of its wallet, its offers and the state of its sales on another disk, and brings it up to date before it sends a payment. The settings, the keys, the seed and the password of this copy are not in it.

## 10. Bad days

| What happens | What it means | What the registrar does |
| --- | --- | --- |
| One signer is off | No new line, all names work | Goes on with the same append when the signer is back |
| Two daily keys are lost | No new line, all names work | Two offline keys link to a next log with new daily keys |
| Two daily keys are stolen | The thief can write lines for names that nobody has, name a false offer key, or spend the log coin on something else. With two unreadable appends in a row the log has ended for good, and paid terms still last until their end | The program raises an alarm and writes nothing more. The offline keys link to a next log, before the second unreadable append has a block |
| An append that nobody can read | The list stops before it | The link drops it. The registrar writes the lost line again in the next log |
| The offer key is stolen | False offers. No name changes | A key line names a new key. Wallets that read it refuse the old one |
| Two offline keys are stolen | The thief can end the log with a link to a log of its own | Nothing helps here. Names whose line is final keep their token and their end |
| The link coin is lost | The log goes on | Nothing can repair the log any more |
| The token of a name is lost | The name does not resolve until its term and its grace period are over | The registrar cannot undo it, and sells the name again afterwards |
| A block disappears in a reorganization | The newest lines wait again | The program sends its appends again |
| The program ends in the middle of a sale | Nothing is lost | It goes on at the step where it stopped, and never pays or writes twice |

A next log keeps the root ID, the names, and the limits of the root. Its daily keys are new.

## 11. Free names

A free name is a public key, written as text. It needs no registrar, no payment, no end and no token. Its records follow the same rules, and one domain can serve both kinds. The rules stand in [`spec/free-v1/RULES.md`](../spec/free-v1/RULES.md).

## 12. A real root

A root fixes these values for ever: the rule set, the smallest number of confirmations, the range of the length of a name, the limits of the maximum term and of the grace period, and the first offer key. [`spec/recommended.json`](../spec/recommended.json) holds recommended numbers.

1. Make three daily keys, three offline keys and an offer key with `rgb-names-registrar key --new`, each on a computer of its own.
2. Print both addresses with `rgb-names-registrar addresses` and compare them on a second computer.
3. Send one payment with two outputs: one to the log address, one to the link address with at least as much.
4. Wait for 6 confirmations and run `rgb-names-registrar new-log`. It prints the root ID. The same input gives the same ID on every computer.
5. Start the program of the registrar, which shows the log. Publish the root ID together with the domain in several places. Payers in the full mode need nothing else. Better is also a copy of the log that somebody else runs.
6. Prepare the next log in the same way, with new daily keys and `--after` with the ID of the present log, and keep it ready. A repair cannot wait for it. It fits only behind this log, so prepare another one after each link.

## 13. Limits

- The software runs on Bitcoin regtest only. It has no external audit.
- The payer of a renewal can spend a coin of it elsewhere until its append has a block. Then the appends behind it leave the network too, and the registrar writes their lines again. The payer can also send own transactions behind its append, and pays a fee for each. If they fill the places that a Bitcoin node gives to such a chain, the next line waits for the next block. No other payment is lost by this.
- The registrar can drop the line of a renewal with a link until this line is final. A sale and a renewal with `--pay-first` are paid before the line stands in the log.
- A name that has moved once, also in an exchange, comes back only with a backup file and not with the seed alone.
- An Electrum server that the user trusts can hide a spent coin or the newest blocks. An own node cannot be fooled in this way.
- The registrar writes one line in each append. Readers accept many.
- A reader looks at 100 waiting appends at most.
- A log should not grow without end. A sale takes about 1.25 kB in its file, a new reader loads all of them, and one file has room for about 48,000. The registrar links to a next log in time, for example after 40,000 appends. An Electrum server also needs longer for the last log coin with every append: electrs 0.12 takes some seconds after 10,000 of them, and an older version takes minutes.
- A name has no names below it. The rules know a line that names a log for them, and no program writes or follows it.
