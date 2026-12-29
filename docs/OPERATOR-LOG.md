# Names from a registrar with a public log

A registrar sells and renews readable names such as `alice`. Each sale and each renewal is a line in a public log on Bitcoin that nobody can change afterwards. Whoever has the ID of the log can check who holds a name and until when, without the registrar.

This document describes the design. The exact rules stand in [`spec/operator-v1/RULES.md`](../spec/operator-v1/RULES.md), the messages between the programs in [`spec/messages.md`](../spec/messages.md), and the commands in [`GUIDE.md`](GUIDE.md).

The words come from DNS, and [`DETAILS.md`](../DETAILS.md) compares each role with its role in normal DNS. The programs, the rules and the guide say `operator` for the registrar and `publisher` for the nameserver.

## 1. The parts

| Part | What it does | What it trusts |
| --- | --- | --- |
| **Log** | An RGB contract with one line for each sale and each renewal. Its contract ID is the root | Bitcoin and RGB |
| **Registrar** | Gives prices and signed offers, takes payments, writes the log | Its own Bitcoin Core node |
| **Two signers** | Each holds one key and checks each append before it signs | A Bitcoin Core node of their own |
| **Offline keys** | Repair the log on a bad day. They stay away from the network | A person who reads what they sign |
| **Wallet** | Makes the name token, pays, holds the token, signs the record of the name | Its own node, or an Electrum server that the user chose |
| **Nameserver** | Keeps copies of the log and of the records, and serves payment instructions over DNS | Nobody has to trust it |
| **Payer** | Knows a name and pays it | The DNS in the light mode, only Bitcoin in the full mode |

A **name token** is a UDA: an RGB asset that exists once. Whoever controls the output that holds the token holds the name.

## 2. The log

The log is one RGB contract. It holds two rights, each on an own Bitcoin output:

- **The append right** stands on the log coin. An append spends the log coin, adds one line and puts the right on the next log coin. So the appends form one chain, and there is only one next line.
- **The link right** stands on the link coin. It can end the log and name a next one, for a repair.

RGB makes sure that a right is spent once and that nobody changes a line. The rules of the root say what a line means:

| Line | What it says |
| --- | --- |
| Sale | This name belongs to the token with this first coin, until this block |
| Renewal | The name of this token lasts until this later block |
| Key | From here on this key signs the offers |
| Settings | From here on this maximum term, this grace period and these terms hold |

The names stand in the log as readable text. An append costs about 214 vB, and the log coin pays for it.

**Working and final.** A line works as soon as its append has the confirmation depth of the root. It is final when the next append has it too, because a repair can drop only the newest append.

## 3. A sale

1. The wallet reads the log. The name is free.
2. It asks the registrar for the price. The registrar can refuse. The person sees the price first and sets the highest amount that the wallet pays.
3. **The wallet makes the token itself,** with the ordinary issue call of its RGB library. The registrar gets only the three values that make the token: first coin, time and random number.
4. It sends an order. The registrar answers with a **signed offer**: root, name, token, end, amount, where to pay, where a refund goes, the last block for the payment and the last block for the line in the log.
5. The wallet compares the offer with its order and with the log. The offer key has to be the newest one of the log.
6. It makes the payment, in an RGB asset or in bitcoin, and sends it to nobody but the registrar. Both are ordinary payments on Bitcoin.
7. The registrar checks the payment and says yes or no. After a no all money of the wallet is free again. After a yes both sides send the transaction.
8. When the payment has the confirmations that the registrar wants, and the first coin of the token too, the registrar writes the line. Two nameservers and the buyer have the append before Bitcoin sees it.
9. The wallet compares the line with the offer, and shows the name as working and later as final.

The buyer pays first and gets the line afterwards. So the buyer trusts the registrar for a few blocks. The signed offer is the proof: `rgb-names wallet payment proof` writes a file with it, and with this file every person can check who promised what, that the payment arrived, and if the line is missing.

**Money back.** The registrar sends a payment back if it comes too late, if it comes after a no, if the first coin of the token was spent, or if the line did not begin in time. A refund goes only to the address that the signed offer names. A refund in an asset returns all units. A refund in bitcoin returns the amount less the fee, and it spends the payment itself, so no payment goes back twice.

## 4. A renewal

A renewal is a sale without a new token. The order names the token of the name, and the new end counts from the old one. Everybody can pay for the renewal of a name. The wallet of the holder does nothing, its token does not move, and its record stays valid.

Behind the end of its term a name no longer resolves. During the grace period nobody else gets it, and a renewal brings it back. After the grace period the name is free, and the registrar can sell it again.

The wallet pays for a renewal only if its copy of the log is the newest one, if the name still belongs to the token that the user means, and if the line can still come before the last grace block.

## 5. What a payer checks

In the **light mode** a payer asks the DNS and checks DNSSEC. It trusts the owner of the domain.

In the **full mode** a payer has the root ID in a local file and trusts neither the domain nor a nameserver nor the registrar. It gets the log from a nameserver or a mirror and runs six checks:

1. **Root.** The copy belongs to the root that the payer knows.
2. **Label.** The name follows the rules for names.
3. **Log.** RGB accepts the log, and block proofs show that its appends stand in the chain.
4. **Held.** The log gives the name to a token, and its term runs.
5. **Token.** The history of the token leads to an unspent output with the confirmation depth.
6. **Record.** The owner of this output signed the payment instructions, and they are valid now.

A copy of the log can come from anybody. It can be too short, and then the payer has to notice it. So the payer asks Bitcoin if the last log coin of the copy is still unspent when the answer depends on it. If a check cannot be made, the answer is "unknown" or "not proven", and nobody is paid.

## 6. What the registrar can and cannot do

| The registrar can | The registrar cannot |
| --- | --- |
| Refuse a sale or a renewal | Take a name back or give it to somebody else before its term and its grace period are over |
| Set its prices | Shorten a term that is final |
| Take a payment and write no line. The signed offer then proves it | Sell a name twice without everybody seeing that only the first line counts |
| Change the maximum term and the grace period for later sales, inside the limits of the root | Change the rules, the limits or the confirmation depth |
| Fill the log with so many lines that later ones cannot be shown | Make a line count that nobody sees |
| Stop for good | End a name with it. Every name goes on until its end |

If the registrar stops, no name gets a new term. Until its end each name still resolves, can be paid, and can be moved to another wallet. After its end a payer gets the answer "ended" or "not proven".

## 7. Nameservers

A nameserver keeps the logs, the histories of moved tokens and the signed records of the holders. It answers questions over HTTP and puts the payment instructions of each valid name into the DNS, signed with DNSSEC.

- Everybody can run a nameserver, and everybody can send an append or a record to it. It takes only what its own Bitcoin Core node and the rules accept.
- A nameserver that was away gets what it missed from a mirror.
- A nameserver can be silent or leave something out. It can prove nothing false. So a wallet asks at least two nameservers before it pays a registrar.

## 8. The keys and the money of the registrar

There are three **daily keys** and three **offline keys**. An append needs two signatures of the daily keys. A link needs two of the offline keys. Both kinds are plain Taproot scripts on the log coin and the link coin.

- **The two signers run on two computers.** A signer gets the complete log with the new append, reads it like a payer, builds the transaction again and signs only if both are the same. It signs one append for each log coin, and the same one again with a higher fee. For a key line or a settings line a person has to leave a permission on its computer.
- **One stolen daily key does nothing.** A thief needs two.
- **The log coin pays the fees** of the appends. A person can name another payment to the log address, and the next append takes it in.
- **The link coin holds at least as much as the log coin.** So a repair can always pay a higher fee than a thief who burns the log coin.
- **A copy on a second disk.** The seed of a wallet does not bring back RGB units. So the registrar writes a copy of its folder to another disk before it sends a payment.

## 9. Bad days

| What happens | What it means | What the registrar does |
| --- | --- | --- |
| One signer is off | No new line, all names work | Goes on with the same append when the signer is back |
| Two daily keys are lost | No new line, all names work | Two offline keys link to a next log with new daily keys |
| Two daily keys are stolen | The thief can write lines for free names, name a false offer key, or spend the log coin on something else. With two unreadable appends in a row the log has ended for good, and paid terms still last until their end | The program raises an alarm and writes nothing more. The offline keys link to a next log, before the second unreadable append has a block |
| An append that nobody can read | The list stops before it | The link drops it. The registrar writes the lost line again in the next log |
| The offer key is stolen | False offers. No name changes | A key line names a new key. Wallets that read it refuse the old one |
| Two offline keys are stolen | The thief can end the log with a link to a log of its own | Nothing helps here. Names whose line is final keep their token and their end |
| The link coin is lost | The log goes on | Nothing can repair the log any more |
| The token of a name is lost | The name does not resolve until its term and its grace period are over | The registrar cannot undo it, and sells the name again afterwards |
| A block disappears in a reorganization | The newest lines wait again | The program sends its appends again |
| The program ends in the middle of a sale | Nothing is lost | It goes on at the step where it stopped, and never pays or writes twice |

A next log keeps the root ID, the names, and the limits of the root. Its daily keys are new.

## 10. Free names

A free name is a public key, written as text. It needs no registrar, no payment, no end and no token. Its records follow the same rules, and one domain can serve both kinds. The rules stand in [`spec/free-v1/RULES.md`](../spec/free-v1/RULES.md).

## 11. A real root

A root fixes these values for ever: the rule set, the confirmation depth, the range of the length of a name, the limits of the maximum term and of the grace period, and the first offer key. [`spec/recommended.json`](../spec/recommended.json) holds recommended numbers.

1. Make three daily keys, three offline keys and an offer key with `rgb-names-operator key --new`, each on a computer of its own.
2. Print both addresses with `rgb-names-operator addresses` and compare them on a second computer.
3. Send one payment with two outputs: one to the log address, one to the link address with at least as much.
4. Wait for the confirmation depth and run `rgb-names-operator new-log`. It prints the root ID. The same input gives the same ID on every computer.
5. Copy the file of the log to two nameservers, and publish the root ID in several places. Payers in the full mode need nothing else.
6. Prepare the next log in the same way, with new daily keys, and keep it ready. A repair cannot wait for it.

## 12. Limits

- The software runs on Bitcoin regtest only. It has no external audit.
- The buyer pays before the line stands in the log.
- An Electrum server that the user trusts can hide a spent coin or the newest blocks. An own node cannot be fooled in this way.
- The registrar writes one line in each append. Readers accept many.
- A reader looks at 100 waiting appends at most, and a log should not grow without end: an Electrum server needs longer for the last log coin with every append. The registrar links to a next log in time, for example after 5,000 appends.
- A name has no names below it.
