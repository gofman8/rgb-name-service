//! The proof of a payment for a third person, who has no wallet: the signed offer, the payment and the log show who
//! promised what, that it is paid, and if the promised entry stands in the log. With it everybody can ask the registrar
//! for a renewal that it promised.
use std::fs;

use bitcoin::address::NetworkUnchecked;
use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::{Address, Transaction, TxOut, Txid};
use rgb_names::audit_log::{Log, OfferKey, State, Tx};
use rgb_names::offer::{Currency, Offer, OfferError, SignedOffer};
use rgb_names_chain::chain::{Chain, ChainAt};
use rgb_names_chain::proof::BlockProof;
use rgb_names_chain::{Source, SourceError, at_newest_block};
use rgb_names_verify::log_files::{LogFiles, OtherForm};
use rgb_names_verify::logs::{Known, Names, Place, Reached, ReadError, read};
use rgbstd::indexers::{AnyResolver, ResolveSpvProof};
use serde::{Deserialize, Serialize};

use crate::buy::transfer_file;
use crate::error::WalletError;
use crate::offer::Promised;
use crate::order::{Answer, Offered, Order, PaidFrom};
use crate::rgb::check::{SaleInvoice, TransferCheck};
use crate::store::read_file;
use crate::wallet::Wallet;

/// The confirmations that a payment needs before it proves something.
pub const CONFIRMATIONS: u8 = 3;
/// The most bytes of the file with a proof.
pub const MAX_FILE: u64 = 16 << 20;

/// The file that the payer gives to the third person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentProof {
    /// The signed text of the registrar.
    pub offer: String,
    pub payment: Paid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Paid {
    /// The transfer file of a payment in an asset, in Base64.
    Consignment(String),
    /// A payment in bitcoin with its block proof.
    Bitcoin(OtherForm),
    /// The transaction with the token of the registrar and the payment, with its block proof. The registrar signs it only
    /// for its price.
    Exchange(OtherForm),
}

/// What a good proof shows at one newest block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proved {
    pub offer: Offer,
    pub key: OfferKey,
    /// The height from which the log has another offer key.
    pub key_until: Option<u32>,
    pub txid: Txid,
    /// The block of the payment.
    pub height: u32,
    pub confirmations: u32,
    pub promise: Promise,
    pub renewal: Option<Renewal>,
}

/// The promise to renew at the newest block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Renewal {
    pub promised: Promised,
    /// The first newest block at which the rules of the log allow the renewal, or None if the promise does not count any
    /// more.
    pub from: Option<u32>,
    pub tip: u32,
}

/// The entry that the offer promises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Promise {
    /// This append has it, and the append is not later than the offer says.
    Kept(Txid),
    /// This append has it, but it came later than the offer says.
    Late(Txid),
    /// An append with it waits for the confirmation depth.
    Waiting,
    /// The last append block is still to come.
    Open,
    /// The last append block has passed.
    Missing,
    /// The copy of the log can be an old one, and it does not go on behind the last append block.
    NotProven,
}

/// Why a proof shows nothing.
#[derive(Debug, thiserror::Error)]
pub enum ProofFault {
    #[error("the file has a wrong form")]
    Form,
    #[error("the offer: {0}")]
    Offer(#[from] OfferError),
    #[error("the offer is for another root")]
    Root,
    #[error("no offer key that the log ever had signed the offer")]
    Key,
    #[error("the offer is for another kind of payment")]
    Currency,
    #[error("the transfer file: {0}")]
    Transfer(#[from] rgb_lib::Error),
    #[error("no transaction of the file pays {0} to the address or the invoice of the offer")]
    NotPaid(u64),
    #[error("the transaction of the file does not spend the first coin of the token that the log gives the name to")]
    NotTaken,
    #[error("the payment {0} has no block proof")]
    NoBlock(Txid),
    #[error("the payment {txid} has {found} confirmations, and a proof needs {CONFIRMATIONS}")]
    Young { txid: Txid, found: u32 },
    #[error("the transaction {0} in the history of the units has fewer than {CONFIRMATIONS} confirmations")]
    YoungHistory(String),
    #[error("{0}")]
    Log(#[from] ReadError),
    #[error("{0}")]
    Source(#[from] SourceError),
}

/// The own sources of the third person.
pub struct PaymentCheck<'a> {
    pub source: &'a dyn Source,
    pub logs: &'a LogFiles,
    /// For the history of an asset.
    pub transfers: TransferCheck,
}

impl Wallet {
    /// The proof of an accepted payment for a name: of the order with this number, or of the last one.
    pub fn payment_proof(&self, name: &str, number: Option<u32>) -> Result<PaymentProof, WalletError> {
        let is_wanted = |number_of: &u32, order: &Order| {
            order.name == name && order.answer == Some(Answer::Yes) && number.is_none_or(|number| number == *number_of)
        };
        let found = self.orders.iter().rfind(|(number, order)| is_wanted(number, order));
        let (number, order) = found.ok_or(WalletError::NotPaid)?;
        let (Some(Offered(signed)), Some(payment)) = (&order.offer, &order.payment) else {
            return Err(WalletError::NotPaid);
        };
        let paid = match payment.paid_from {
            PaidFrom::Exchange(_) => Paid::Exchange(self.with_block(&payment.transaction)?),
            PaidFrom::Transfer(_) | PaidFrom::Append { batch: Some(_), .. } => {
                Paid::Consignment(STANDARD.encode(read_file(&transfer_file(&self.folder, *number, name))?))
            }
            PaidFrom::Bitcoin(_) | PaidFrom::Append { batch: None, .. } => {
                Paid::Bitcoin(self.with_block(&payment.transaction)?)
            }
        };
        Ok(PaymentProof { offer: signed.write(), payment: paid })
    }

    fn with_block(&self, tx: &Transaction) -> Result<OtherForm, WalletError> {
        let (txid, server) = (tx.compute_txid(), format!("tcp://{}", self.settings.electrum));
        let server = AnyResolver::electrum_blocking(&server, None).map_err(|_| SourceError::NoAnswer)?;
        let proof = server.resolve_spv_proof(txid).map_err(|_| WalletError::NoBlock(txid))?;
        Ok(OtherForm::from(&Tx::new(tx.clone(), Some(proof))))
    }
}

impl PaymentProof {
    /// Checks the proof with the sources of the third person. `now` is the clock in Unix seconds.
    pub fn check(&self, by: &PaymentCheck, now: u64) -> Result<Proved, ProofFault> {
        let signed = SignedOffer::parse(&self.offer)?;
        let offer = signed.offer();
        if offer.root != by.logs.root().to_byte_array() {
            return Err(ProofFault::Root);
        }
        at_newest_block(by.source, now, |chain| {
            if let Some(fault) = chain.fault() {
                return Err(fault.clone().into());
            }
            let names = names(by.logs, chain)?;
            let signer = names.keys.iter().rposition(|offer_key| signed.verify(&offer_key.key).is_ok());
            let signer = signer.ok_or(ProofFault::Key)?;
            let (payment, height) = self.payment.check(offer, by, &names, chain)?;
            let txid = payment.id();
            let confirmations = (chain.tip() + 1).saturating_sub(height);
            if confirmations < CONFIRMATIONS.into() {
                return Err(ProofFault::Young { txid, found: confirmations });
            }
            Ok(Proved {
                offer: offer.clone(),
                key: names.keys[signer],
                key_until: names.keys.get(signer + 1).map(|next| next.from),
                txid,
                height,
                confirmations,
                promise: promise(offer, &payment, by.logs, &names, chain)?,
                renewal: Promised::of(offer).map(|promised| Renewal {
                    promised,
                    from: promised.from(offer, &names),
                    tip: names.tip,
                }),
            })
        })
    }
}

impl Paid {
    /// The transaction that pays the offer and its block.
    fn check(&self, offer: &Offer, by: &PaymentCheck, names: &Names, chain: &ChainAt) -> Result<(Tx, u32), ProofFault> {
        let block_of = |tx: Tx| {
            let proof = tx.proof.as_ref().map(BlockProof::from).ok_or(ProofFault::NoBlock(tx.id()))?;
            proof.confirmations(tx.tx(), chain)?;
            let height = proof.height;
            Ok((tx, height))
        };
        let address = || {
            let address: Address<NetworkUnchecked> = offer.pay_to.parse().map_err(|_| ProofFault::Form)?;
            let address = address.require_network(by.source.network()).map_err(|_| ProofFault::Form)?;
            Ok::<_, ProofFault>(address.script_pubkey())
        };
        let invoice = || SaleInvoice::parse(&offer.pay_to)?.script.ok_or(ProofFault::NotPaid(offer.amount));
        match (self, &offer.currency) {
            (Paid::Exchange(form), currency) if offer.is_exchange() => {
                let tx = form.read().ok_or(ProofFault::Form)?;
                let label = offer.label.as_bytes();
                let held = names.later.names.get(label).ok_or(ProofFault::NotTaken)?;
                let token = names.token(label, held).ok().filter(|id| id.to_byte_array() == offer.token);
                let mut inputs = tx.tx().input.iter();
                if token.is_none() || !inputs.any(|input| input.previous_output == held.first.first_coin) {
                    return Err(ProofFault::NotTaken);
                }
                let (script, least) = match currency {
                    Currency::Bitcoin => (address()?, offer.amount),
                    Currency::Asset(_) => (invoice()?, 0),
                };
                // the output has the satoshis of the first coin too
                let pays = |output: &TxOut| output.script_pubkey == script && output.value.to_sat() >= least;
                if !tx.tx().output.iter().any(pays) {
                    return Err(ProofFault::NotPaid(offer.amount));
                }
                block_of(tx)
            }
            (Paid::Bitcoin(form), Currency::Bitcoin) => {
                let (tx, script) = (form.read().ok_or(ProofFault::Form)?, address()?);
                let pays = |output: &TxOut| output.script_pubkey == script && output.value.to_sat() == offer.amount;
                if !tx.tx().output.iter().any(pays) {
                    return Err(ProofFault::NotPaid(offer.amount));
                }
                block_of(tx)
            }
            (Paid::Consignment(text), Currency::Asset(contract)) => {
                let file = tempfile::NamedTempFile::new().map_err(|_| ProofFault::Form)?;
                let bytes = STANDARD.decode(text).map_err(|_| ProofFault::Form)?;
                fs::write(file.path(), bytes).map_err(|_| ProofFault::Form)?;
                let (paid, young) = by.transfers.payment(file.path(), contract, &invoice()?, offer.amount)?;
                let paid = Tx::new(paid.ok_or(ProofFault::NotPaid(offer.amount))?, None);
                let txid = paid.id();
                let height = by.source.height(&txid, chain.newest())?.ok_or(ProofFault::Young { txid, found: 0 })?;
                let height = u32::try_from(height).map_err(|_| ProofFault::Form)?;
                match young.into_iter().find(|young| *young != txid.to_string()) {
                    Some(young) => Err(ProofFault::YoungHistory(young)),
                    None => Ok((paid, height)),
                }
            }
            _ => Err(ProofFault::Currency),
        }
    }
}

fn names(logs: &LogFiles, chain: &impl Chain) -> Result<Names, ReadError> {
    read(logs.network(), logs.root(), logs.rule_set(), logs.copy(), None, &Known::default(), chain)
}

/// If the payment of an offer is itself an append of the log.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Inside {
    No,
    /// It spends a log coin, which nobody can without the registrar. So its append is the only one of the offer.
    Yes,
    /// It pays the log address, and the copy does not have the coin that it spends. Everybody can make such a payment.
    Unclear,
}

impl Inside {
    fn of(payment: &Tx, logs: &LogFiles) -> Self {
        let logs: Vec<_> = logs.chain().into_iter().filter_map(|id| logs.log(id)).collect();
        let coins = |log: &&Log| (0..=log.appends().len()).filter_map(|count| log.last(count).1).collect::<Vec<_>>();
        if logs.iter().flat_map(coins).any(|coin| payment.spends(coin)) {
            Inside::Yes
        } else if logs.iter().any(|log| payment.pays(log.address())) {
            Inside::Unclear
        } else {
            Inside::No
        }
    }
}

/// Looks for the first append behind which the name has the token of the offer until its end or longer. The name can have
/// another token since then. If the payment is an append, no other append is the one of the offer: another payer can have
/// renewed the name to the same end.
fn promise(
    offer: &Offer,
    payment: &Tx,
    logs: &LogFiles,
    names: &Names,
    chain: &ChainAt,
) -> Result<Promise, ProofFault> {
    let (label, inside) = (offer.label.as_bytes(), Inside::of(payment, logs));
    let is_right = |state: &State, append: Txid| {
        let held = state.names.get(label).filter(|held| held.end >= offer.end);
        // only an append that changed the name can be the first one
        let new = held.filter(|held| held.append + 1 == state.appends);
        let is_own = inside != Inside::Yes || append == payment.id();
        is_own && new.and_then(|held| names.token(label, held).ok()).is_some_and(|id| id.to_byte_array() == offer.token)
    };
    let found = names.first_append(logs.copy(), chain, is_right)?;
    Ok(match found {
        Some(Reached { is: Place::Later, .. }) => Promise::Waiting,
        Some(Reached { is: Place::Undecided, .. }) => Promise::NotProven,
        None if chain.tip() <= offer.append_until => Promise::Open,
        _ if inside == Inside::Unclear => Promise::NotProven,
        Some(found) if found.height <= offer.append_until => Promise::Kept(found.append),
        Some(found) => Promise::Late(found.append),
        // nobody can add an entry in time behind a later append. The last append of a copy is not in `now` if its log coin
        // is spent, because the copy does not show if a link dropped it
        None if names.now.height > offer.append_until || names.coin.is_some() => Promise::Missing,
        None => Promise::NotProven,
    })
}

#[cfg(test)]
mod tests {
    use bitcoin::address::NetworkUnchecked;
    use bitcoin::hex::DisplayHex;
    use bitcoin::{Address, Amount, ScriptBuf, TxIn, absolute, transaction};
    use rgb_names::audit_log::{FirstCoin, Line};
    use rgb_names::token::sold_token_id;
    use rgb_names_check::{equal, holds};
    use rgb_names_testkit::registrar::{Takes, key_pair};
    use rgb_names_testkit::{
        Form, NETWORK, OFFER_KEY, Registrar, TestSource, entry, first_coin, regtest_rules, renewal, sale,
    };
    use rgbstd::containers::WitnessBundle;

    use super::*;

    const START: u32 = 1_000;
    const UNTIL: u32 = START + 12;
    const END: u32 = START + 20;
    const NOW: u64 = 1_800_000_000;

    fn registrar() -> Registrar {
        Registrar::new(regtest_rules(2), START)
    }

    /// What a copy of the log shows at a height of the chain about an offer for alice.
    fn look(registrar: &mut Registrar, copy: &LogFiles, height: u32) -> Promise {
        let outside = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        look_at(registrar, copy, height, &Tx::new(outside, None))
    }

    fn look_at(registrar: &mut Registrar, copy: &LogFiles, height: u32, payment: &Tx) -> Promise {
        registrar.chain.mine_to(height);
        let root = registrar.root().to_byte_array();
        let offer = Offer {
            root,
            label: "alice".into(),
            token: sold_token_id(&root, NETWORK, "alice", &first_coin(1)).unwrap(),
            end: END,
            currency: Currency::Bitcoin,
            amount: 1,
            pay_to: "address".into(),
            refund: Some("address".into()),
            pay_until: START + 6,
            append_until: UNTIL,
            promise: None,
        };
        let source = TestSource::new(&registrar.chain);
        at_newest_block(&source, NOW, |chain| promise(&offer, payment, copy, &names(copy, chain)?, chain)).unwrap()
    }

    fn look_now(registrar: &mut Registrar, height: u32) -> Promise {
        registrar.chain.mine_to(height);
        let copy = registrar.log_files();
        look(registrar, &copy, height)
    }

    #[test]
    fn an_entry_in_time_counts_also_after_the_name_has_another_token() {
        let mut registrar = registrar();
        let append = registrar.append_at(UNTIL, &[entry(&[sale("alice", 1, END)])]);
        assert_eq!(look_now(&mut registrar, UNTIL), Promise::Waiting);
        assert_eq!(look_now(&mut registrar, UNTIL + 1), Promise::Kept(append));
        let last = registrar.names().later.names[&b"alice"[..]].last as u32;
        registrar.append_at(last, &[entry(&[sale("alice", 2, last + 20)])]);
        assert_eq!(look_now(&mut registrar, last + 1), Promise::Kept(append));
    }

    #[test]
    fn an_entry_that_is_late_or_wrong_does_not_keep_the_promise() {
        let mut late = registrar();
        let append = late.append_at(UNTIL + 1, &[entry(&[sale("alice", 1, END)])]);
        assert_eq!(look_now(&mut late, UNTIL + 2), Promise::Late(append));
        for line in [sale("alice", 2, END), sale("alice", 1, END - 1), Line::Key([1; 32])] {
            let mut registrar = registrar();
            registrar.append(&[entry(&[line])]);
            assert_eq!(look_now(&mut registrar, UNTIL), Promise::Open);
            assert_eq!(look_now(&mut registrar, UNTIL + 1), Promise::Missing);
        }
    }

    fn low(height: u32) -> Form {
        Form { lock: Some(absolute::LockTime::from_height(height).unwrap()), ..Form::default() }
    }

    /// An append on the last log coin that nobody sends. Everybody can add it to a copy, because RGB needs no signature.
    fn false_append(registrar: &Registrar, line: Line, lock: u32) -> WitnessBundle {
        let mut liar = registrar.clone();
        liar.write(&[entry(&[line])], &low(lock));
        liar.log().bundles.last().unwrap().clone()
    }

    fn wrong_payment(registrar: &mut Registrar) {
        let wrong = registrar.pay(&[registrar.log().log_coin], &ScriptBuf::new());
        registrar.mine(&wrong);
    }

    #[test]
    fn a_late_entry_stays_late() {
        // the next log has the same line in an append with a low lock time, and the link can stand in front in the file
        for (is_followed, link_in_front) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut registrar = registrar();
            registrar.append(&[entry(&[sale("bob", 2, END)])]);
            let late = registrar.append_at(UNTIL + 1, &[entry(&[sale("alice", 1, END)])]);
            wrong_payment(&mut registrar);
            let before = is_followed.then(|| registrar.root());
            let next = registrar.new_log_behind(before, &{ registrar.rules });
            let tx = registrar.write_link(next, Takes::Nothing, &Form::default());
            registrar.mine(&tx);
            if link_in_front {
                registrar.logs[0].bundles.swap(1, 2);
            }
            let tx = registrar.write(&[entry(&[sale("alice", 1, END)])], &low(1));
            registrar.mine(&tx);
            let height = registrar.chain.height() + 2;
            let fact = format!("a reader follows the link: {is_followed}, the link stands in front: {link_in_front}");
            equal("REQ-105", "late-entry-stays-late", look_now(&mut registrar, height), Promise::Late(late), fact);
        }
        // an append before the entry is late, and the append of the entry has a low lock time
        let mut registrar = registrar();
        registrar.append_at(UNTIL + 1, &[entry(&[sale("bob", 2, END)])]);
        let tx = registrar.write(&[entry(&[sale("alice", 1, END)])], &low(START + 1));
        registrar.mine(&tx);
        let (height, late) = (registrar.chain.height() + 2, Promise::Late(tx.compute_txid()));
        equal("REQ-105", "late-entry-stays-late", look_now(&mut registrar, height), late, "behind a late append");
        // the copy has a false append with the entry and a low lock time
        let mut registrar = self::registrar();
        registrar.append(&[entry(&[sale("bob", 2, END)])]);
        let lie = false_append(&registrar, sale("alice", 1, END), START + 1);
        registrar.link(Takes::Coin);
        let late = registrar.append_at(UNTIL + 1, &[entry(&[sale("alice", 1, END)])]);
        registrar.logs[0].bundles.insert(1, lie);
        let found = look_now(&mut registrar, UNTIL + 3);
        equal("REQ-105", "late-entry-stays-late", found, Promise::Late(late), "a false append with the entry");
    }

    #[test]
    fn a_false_append_does_not_change_the_promise() {
        for (place, is_sold_again) in [(1, false), (2, false), (1, true), (2, true)] {
            let mut registrar = registrar();
            registrar.append(&[entry(&[sale("bob", 2, END)])]);
            let lie = false_append(&registrar, sale("dora", 5, END), UNTIL + 5);
            wrong_payment(&mut registrar);
            registrar.link(Takes::Nothing);
            let good = registrar.append(&[entry(&[sale("alice", 1, END)])]);
            registrar.logs[0].bundles.insert(place, lie);
            let mut height = UNTIL + 2;
            if is_sold_again {
                height = registrar.names().later.names[&b"alice"[..]].last as u32 + 1;
                registrar.append_at(height, &[entry(&[sale("alice", 2, height + 20)])]);
                height += 2;
            }
            let fact = format!("a false append at the place {place} of the file, sold again later: {is_sold_again}");
            equal(
                "REQ-105",
                "entry-in-time-stays-in-time",
                look_now(&mut registrar, height),
                Promise::Kept(good),
                fact,
            );
        }
        // a link drops the entry, and a false append stands between both
        let mut registrar = registrar();
        registrar.append(&[entry(&[sale("alice", 1, END)])]);
        let lie = false_append(&registrar, sale("dora", 5, END), UNTIL + 5);
        registrar.link(Takes::Coin);
        registrar.append_at(UNTIL + 1, &[entry(&[sale("bob", 2, END + 20)])]);
        registrar.logs[0].bundles.insert(1, lie);
        let found = look_now(&mut registrar, UNTIL + 3);
        equal("REQ-105", "dropped-entry-is-missing", found, Promise::Missing, "a false append in front of the link");
    }

    /// The list counts, and a late append that a link dropped does not stand in it.
    #[test]
    fn a_dropped_late_append_does_not_make_an_entry_late() {
        let mut registrar = registrar();
        registrar.append(&[entry(&[sale("bob", 2, END)])]);
        registrar.append_at(UNTIL + 1, &[entry(&[sale("carol", 3, END)])]);
        registrar.link(Takes::Coin);
        let tx = registrar.write(&[entry(&[sale("alice", 1, END)])], &low(START + 3));
        registrar.mine(&tx);
        let height = registrar.chain.height() + 2;
        assert_eq!(look_now(&mut registrar, height), Promise::Kept(tx.compute_txid()));
    }

    #[test]
    fn a_link_can_drop_the_entry() {
        let after = |takes| {
            let mut registrar = registrar();
            let append = registrar.append(&[entry(&[sale("alice", 1, END)])]);
            registrar.link(takes);
            registrar.append_at(UNTIL + 1, &[entry(&[sale("bob", 2, END + 20)])]);
            (look_now(&mut registrar, UNTIL + 2), append)
        };
        let (kept, append) = after(Takes::Right);
        assert_eq!(kept, Promise::Kept(append));
        assert_eq!(after(Takes::Coin).0, Promise::Missing);
    }

    /// Another payer can renew the name to the same end, and a renewal can have its payment in its own append.
    #[test]
    fn only_the_append_with_the_payment_counts() {
        let case = |found, expected, fact| {
            equal("REQ-105", "renewal-of-another-payer-does-not-count", found, expected, fact);
        };
        let renewed = |height, takes: Option<Takes>| {
            let mut registrar = registrar();
            let line = [entry(&[renewal(registrar.root(), "alice", 1, END)])];
            registrar.append(&[entry(&[sale("alice", 1, END - 5)])]);
            let own = registrar.append_at(height, &line);
            takes.map(|takes| registrar.link(takes));
            let other = registrar.append(&line);
            let payment = registrar.transactions().into_iter().find(|tx| tx.id() == own).unwrap();
            (registrar, payment, other)
        };
        for (takes, fact) in [(None, "no link"), (Some(Takes::Right), "a link keeps the append")] {
            let (mut registrar, payment, _) = renewed(UNTIL, takes);
            let copy = registrar.log_files();
            let kept = Promise::Kept(payment.id());
            case(look_at(&mut registrar, &copy, UNTIL + 4, &payment), kept, fact);
            let (mut registrar, payment, _) = renewed(UNTIL + 1, takes);
            let copy = registrar.log_files();
            let late = Promise::Late(payment.id());
            case(look_at(&mut registrar, &copy, UNTIL + 5, &payment), late, fact);
        }
        // a link drops the append with the payment
        let (mut registrar, payment, other) = renewed(START + 5, Some(Takes::Coin));
        let copy = registrar.log_files();
        case(look_at(&mut registrar, &copy, UNTIL, &payment), Promise::Open, "a link drops the append, before the end");
        case(look_at(&mut registrar, &copy, UNTIL + 1, &payment), Promise::Missing, "a link drops the append");
        // a payment outside of the log is good for every append with the line
        assert_eq!(look(&mut registrar, &copy, UNTIL + 1), Promise::Kept(other));
    }

    /// Everybody can pay the log address, so this alone shows no broken promise.
    #[test]
    fn a_payment_to_the_log_address_accuses_nobody() {
        let mut registrar = registrar();
        let address = registrar.log().address();
        let coin = registrar.coin(ScriptBuf::new());
        let payment = Tx::new(registrar.pay(&[coin], &address), None);
        registrar.append(&[entry(&[sale("alice", 1, END)])]);
        let copy = registrar.log_files();
        let found = look_at(&mut registrar, &copy, UNTIL + 1, &payment);
        equal("REQ-105", "payment-to-the-log-address-accuses-nobody", found, Promise::NotProven, "an entry in time");
    }

    #[test]
    fn only_a_log_that_goes_on_or_is_the_newest_one_shows_a_missing_entry() {
        let mut registrar = registrar();
        let copy = registrar.log_files();
        registrar.append_at(UNTIL, &[entry(&[sale("bob", 2, END)])]);
        assert_eq!(look(&mut registrar, &copy, UNTIL + 1), Promise::NotProven);
        assert_eq!(look_now(&mut registrar, UNTIL + 1), Promise::Missing);
        registrar.append(&[entry(&[sale("carol", 3, END)])]);
        assert_eq!(look_now(&mut registrar, UNTIL + 3), Promise::Missing);
        let ends_with_carol = registrar.log_files();
        registrar.append(&[entry(&[sale("dora", 4, END)])]);
        let ends_with_dora = registrar.log_files();
        registrar.append(&[entry(&[sale("erik", 5, END)])]);
        // a link can have dropped the only append behind the last append block
        assert_eq!(look(&mut registrar, &ends_with_carol, UNTIL + 6), Promise::NotProven);
        assert_eq!(look(&mut registrar, &ends_with_dora, UNTIL + 6), Promise::Missing);
    }

    #[test]
    fn a_copy_that_lacks_something_shows_no_missing_entry() {
        let case =
            |found, expected, fact| equal("REQ-105", "copy-with-a-gap-shows-no-missing-entry", found, expected, fact);
        // the name was sold again, and the copy has this append without its block proof
        let mut registrar = registrar();
        registrar.append(&[entry(&[sale("bob", 9, END)])]);
        let good = registrar.append(&[entry(&[sale("alice", 1, END)])]);
        let last = registrar.names().later.names[&b"alice"[..]].last as u32;
        registrar.append_at(last + 1, &[entry(&[sale("alice", 2, last + 20)])]);
        let whole = registrar.log_files();
        let mut copy = whole.clone();
        copy.prove(registrar.root(), 2, None);
        case(
            look(&mut registrar, &copy, last + 4),
            Promise::Waiting,
            "sold again, and the copy lacks this block proof",
        );
        (0..3).for_each(|at| copy.prove(registrar.root(), at, None));
        case(look(&mut registrar, &copy, last + 4), Promise::Waiting, "sold again, and the copy has no block proof");
        assert_eq!(look(&mut registrar, &whole, last + 4), Promise::Kept(good));

        // a late entry is the last append of the copy, and the append before it can be late too
        for height in [UNTIL, UNTIL + 1] {
            let mut registrar = self::registrar();
            registrar.append_at(height, &[entry(&[sale("bob", 9, END)])]);
            let late = registrar.append_at(UNTIL + 2, &[entry(&[sale("alice", 1, END)])]);
            let copy = registrar.log_files();
            assert_eq!(look(&mut registrar, &copy, UNTIL + 4), Promise::Late(late));
            wrong_payment(&mut registrar);
            case(look(&mut registrar, &copy, UNTIL + 7), Promise::NotProven, "a late entry, and the copy ends with it");
            case(
                look_now(&mut registrar, UNTIL + 7),
                Promise::NotProven,
                "a late entry, and a wrong payment behind it",
            );
            registrar.link(Takes::Nothing);
            assert_eq!(look_now(&mut registrar, UNTIL + 10), Promise::Late(late));
        }

        // a link dropped the late append with which the copy ends, and the entry behind the link counts
        let mut registrar = self::registrar();
        registrar.append(&[entry(&[sale("bob", 2, END)])]);
        registrar.append_at(UNTIL + 1, &[entry(&[sale("carol", 3, END)])]);
        let copy = registrar.log_files();
        registrar.link(Takes::Coin);
        let tx = registrar.write(&[entry(&[sale("alice", 1, END)])], &low(START + 3));
        registrar.mine(&tx);
        let height = registrar.chain.height() + 2;
        assert_eq!(look_now(&mut registrar, height), Promise::Kept(tx.compute_txid()));
        case(look(&mut registrar, &copy, height), Promise::NotProven, "a link dropped the last append of the copy");
    }

    /// The transaction of an exchange spends the first coin of the token. Only its output shows that it pays the price.
    #[test]
    fn an_exchange_without_the_price_proves_nothing() {
        const PRICE: u64 = 900_000;
        let address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let to = address.parse::<Address<NetworkUnchecked>>().unwrap().assume_checked().script_pubkey();
        let elsewhere = ScriptBuf::from_bytes([&[0x51, 0x20][..], &[8; 32]].concat());
        let look = |satoshis, script_pubkey: &ScriptBuf| {
            let mut registrar = registrar();
            let first_coin = registrar.chain.coin(TxOut { value: Amount::from_sat(1_000), script_pubkey: to.clone() });
            let first = FirstCoin { first_coin, time: NOW as i64, random_number: 1 };
            registrar.append(&[entry(&[Line::Sale { label: "alice".into(), first, end: END }])]);
            registrar.append(&[entry(&[sale("bob", 3, END)])]);
            let root = registrar.root().to_byte_array();
            let offer = Offer {
                root,
                label: "alice".into(),
                token: sold_token_id(&root, NETWORK, "alice", &first).unwrap(),
                end: END,
                currency: Currency::Bitcoin,
                amount: PRICE,
                pay_to: address.into(),
                refund: None,
                pay_until: UNTIL + 1,
                append_until: UNTIL,
                promise: None,
            };
            let input = TxIn { previous_output: first_coin, ..Default::default() };
            let output = TxOut { value: Amount::from_sat(satoshis), script_pubkey: script_pubkey.clone() };
            let (version, lock_time) = (transaction::Version::TWO, absolute::LockTime::ZERO);
            let tx = Transaction { version, lock_time, input: vec![input], output: vec![output] };
            registrar.chain.mine_these(std::slice::from_ref(&tx)).unwrap();
            registrar.chain.mine_to(UNTIL + 2);
            let block = registrar.chain.proof(&tx.compute_txid());
            let proof = PaymentProof {
                offer: offer.sign(&key_pair(OFFER_KEY)).unwrap().write(),
                payment: Paid::Exchange(OtherForm::from(&Tx::new(tx, block))),
            };
            let (source, logs) = (TestSource::new(&registrar.chain), registrar.log_files());
            let (network, electrum) = (rgb_lib::BitcoinNetwork::Regtest, "127.0.0.1:1".into());
            let transfers = TransferCheck { network, electrum, chains: [].into(), confirmations: 1 };
            proof.check(&PaymentCheck { source: &source, logs: &logs, transfers }, NOW).map(|proved| proved.promise)
        };
        let good = look(PRICE, &to);
        let wrong = [look(PRICE - 1, &to), look(PRICE, &elsewhere)];
        let is_refused = |found: &Result<_, ProofFault>| matches!(found, Err(ProofFault::NotPaid(PRICE)));
        let is_good = matches!(good, Ok(Promise::Kept(_))) && wrong.iter().all(is_refused);
        holds("REQ-139", "exchange-without-the-price-refused", is_good, format!("{good:?}; {wrong:?}"));
    }

    #[test]
    fn the_file_has_one_form() {
        let form = OtherForm { tx: [1; 4].to_lower_hex_string(), proof: None };
        for payment in [Paid::Consignment("AAAA".into()), Paid::Bitcoin(form)] {
            let proof = PaymentProof { offer: "text".into(), payment };
            let json = serde_json::to_string(&proof).unwrap();
            assert_eq!(serde_json::from_str::<PaymentProof>(&json).unwrap(), proof);
            let more = json.replacen('{', r#"{"more":1,"#, 1);
            assert!(serde_json::from_str::<PaymentProof>(&more).is_err());
        }
    }
}
