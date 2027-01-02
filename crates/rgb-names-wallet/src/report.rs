//! What one call of the wallet did and what it waits for, in plain words.
use std::fmt;

use bitcoin::{OutPoint, Txid};
use rgb_lib::TransferStatus;
use rgb_names::clock::UnixTime;
use rgb_names::select::NoNumber;
use rgb_names_verify::logs::Says;

use crate::error::{WalletError, list};
use crate::nameserver::NameserverError;
use crate::offer::{OfferFault, Promised};
use crate::order::{Entry, LineOf};
use crate::rgb::check::asset_id;
use crate::service::{NoAnswer, Reason};

/// One line about one name, or about the whole wallet if it has no label.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub label: Option<String>,
    pub news: News,
}

#[derive(Clone, Debug, PartialEq)]
pub enum News {
    Did(Deed),
    Waits(Wait),
    /// The work ended without the wish of the user.
    Ended(End),
    /// The registrar does not keep a promise to renew the name, and does this instead.
    Broken(Promised, String),
    /// The step failed. The next call tries it again.
    Failed(WalletError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Deed {
    /// The token of a name of the seed is in the wallet again.
    Import { asset_id: String, end: u32 },
    /// The wallet made a token for a name that it orders.
    Token { asset_id: String },
    /// The wallet keeps a signed offer. A renewal in its append pays at least this fee rate, in satoshis for a virtual byte.
    Offer { amount: u64, currency: String, end: u32, pay_until: u32, fee_rate: Option<u64> },
    /// The registrar took the payment.
    Accepted(Txid),
    /// The registrar refused the payment, so its money is free again.
    Refused { txid: Txid, why: Reason },
    /// The registrar gave no clear answer in time, so the money of the payment is free again.
    Silence { txid: Txid, until: u32 },
    /// Another line took the log coin of a payment inside an append.
    Moved(Txid),
    /// The log does not have a payment inside an append, and the wallet does not wait for it any more.
    Over { txid: Txid, why: String },
    /// The entry has the confirmation depth.
    Works { asset_id: String, end: u32 },
    /// The next append has the entry too.
    Final { end: u32 },
    /// The registrar paid this amount back. The rest of the payment is missing.
    Refunded { txid: Txid, amount: u64, missing: u64 },
    /// The wallet has a free coloured output for the next transfer.
    Spare { fee: Option<u64> },
    /// The transaction that took a payment back is confirmed.
    Back(Txid),
    /// A payment without the input that is gone.
    Rebuilt { txid: Txid, before: Txid, fee: u64 },
    /// The transfer of an asset has a new status.
    Transfer(Move),
    /// The token of a bought name arrived, and the state of the name is good.
    Bought { asset_id: String, end: u32 },
    /// The token of the name is on an output of another wallet.
    Sold { txid: String },
    /// At least one nameserver keeps the new record.
    Published { seq: u64, expires: u64 },
    /// At least one nameserver keeps a record that ends all earlier ones.
    Withdrawn { seq: u64 },
    /// A nameserver got the part of the log that it lacked, or the beginning of it.
    Filled { address: String, count: usize },
}

/// A transfer of an asset between this wallet and another one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    pub incoming: bool,
    /// None before the transaction is known.
    pub txid: Option<String>,
    pub status: TransferStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wait {
    /// The answer of the log about the name.
    Log(Says),
    /// No nameserver gave the log.
    NoLog(String),
    /// The payment has no confirmation.
    Payment(Txid),
    /// The transaction that takes a payment back has no confirmation yet.
    Back(Txid),
    /// The registrar program gave no clear answer.
    Registrar(NoAnswer),
    /// The same order can be good later.
    Later(Reason),
    /// The answer to a payment is not clear. At this height it counts as a no.
    Answer {
        until: u32,
        why: NoAnswer,
    },
    /// No append has the entry yet.
    Entry {
        until: u32,
    },
    /// The append with the entry waits for the confirmation depth.
    Append(Txid),
    /// The entry of an exchange is not final yet. The wallet pays when it is, before this block.
    Written {
        until: u32,
    },
    /// The money of a payment moved a short time ago. The wallet hands the same payment in again up to this block.
    Young {
        until: u32,
    },
    /// Another line took the log coin of a payment inside an append, and no nameserver shows it yet.
    NextCoin {
        until: u32,
    },
    /// The network has the append with the payment, and no nameserver shows it yet.
    Unshown(Txid),
    /// Another transaction spent the log coin or another coin of a payment inside an append.
    Overtaken(Txid),
    /// The wallet takes back a payment inside an append that the log does not have.
    TakesBack(Txid),
    /// The payment of an earlier order for the name can still count.
    Earlier(Txid),
    /// The transaction with the payment and the token does not have the confirmation depth yet.
    Exchange(Txid),
    /// The seller of a name has not signed the payment yet.
    Seller {
        until: u32,
    },
    /// The wallet takes back a payment that the seller did not sign.
    Unsigned(Txid),
    /// A confirmed transaction has spent a coin of the payment.
    Outspent(Txid),
    /// The name works until this height, and its sale is final with the next append.
    NextAppend {
        end: u32,
    },
    /// The last append block has passed without the entry and without a refund.
    Broken {
        until: u32,
    },
    /// The log does not have what the offer promises.
    WrongEntry(Entry),
    /// The registrar shows an append without the line of the offer.
    WrongAppend {
        txid: Txid,
        line: LineOf,
    },
    /// Somebody can still send the refused payment.
    Refused(Txid),
    /// Somebody sent the refused payment, and the registrar has not paid it back. Without a height it has no block yet.
    SentAnyway {
        txid: Txid,
        height: Option<u32>,
    },
    /// The refund does not have the confirmation depth yet.
    Refund(Txid),
    /// The registrar paid fewer units back than it got.
    SmallRefund {
        txid: Txid,
        amount: u64,
        wanted: u64,
    },
    /// The confirmation depth is reached at this chain tip.
    Depth {
        at: u64,
    },
    FeeRate,
    /// The bitcoin is missing for the free coloured output of the next transfer.
    SpareMoney {
        needed: u64,
        available: u64,
    },
    /// The Electrum server does not show the output with the token yet.
    TokenOutput,
    /// Each output can hold an asset that the wallet does not know.
    UnknownOutputs(Vec<OutPoint>),
    Transfer(Move),
    /// The accepted transaction with the token is not in the mempool any more.
    LateToken(String),
    /// The log gives the name to this token of another wallet, so the wallet signs no record.
    Holder(String),
    /// The user has to accept the number of the next text.
    Jump {
        seq: u64,
    },
    /// The wallet goes on when the nameserver answers and keeps the texts.
    Nameserver {
        address: String,
        why: NameserverError,
    },
    /// These nameservers do not keep the last texts yet.
    Nameservers(Vec<String>),
    /// The nameservers of other names took the time for all nameservers.
    Round,
    /// The nameserver may lack a part of the log.
    Lacks {
        address: String,
        why: String,
    },
    /// Every nameserver keeps the record. A payment to its invoice can come at any time.
    Record {
        seq: u64,
        expires: u64,
    },
}

impl News {
    /// True if an asset came or left, so that an older backup file is not good any more.
    pub fn moves_asset(&self) -> bool {
        matches!(
            self,
            News::Did(
                Deed::Import { .. }
                    | Deed::Transfer(_)
                    | Deed::Bought { .. }
                    | Deed::Sold { .. }
                    | Deed::Accepted(_)
                    | Deed::Refunded { .. }
            )
        )
    }

    /// What can take the work further.
    pub fn pause(&self) -> Pause {
        match self {
            News::Waits(Wait::FeeRate | Wait::TokenOutput | Wait::Answer { .. }) => Pause::None,
            News::Waits(
                Wait::Nameserver { .. }
                | Wait::Nameservers(_)
                | Wait::Round
                | Wait::Record { .. }
                | Wait::NoLog(_)
                | Wait::Registrar(_)
                | Wait::Later(_)
                | Wait::Entry { .. }
                | Wait::Written { .. }
                | Wait::NextCoin { .. }
                | Wait::Unshown(_)
                | Wait::Seller { .. }
                | Wait::Broken { .. }
                | Wait::WrongAppend { .. }
                | Wait::WrongEntry(_)
                | Wait::SentAnyway { .. }
                | Wait::SmallRefund { .. },
            ) => Pause::Minute,
            News::Waits(Wait::Transfer(transfer)) if transfer.status != TransferStatus::WaitingConfirmations => {
                Pause::None
            }
            News::Waits(_) | News::Ended(_) | News::Broken(..) => Pause::Block,
            News::Did(_) | News::Failed(_) => Pause::None,
        }
    }
}

/// How long a running wallet can wait before it advances its work again. The shortest one is the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pause {
    /// Something can happen at any time.
    None,
    /// A payment to a published invoice or the answer of a nameserver can come at any time, but nobody waits for it.
    Minute,
    /// Only a new block takes the work further.
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The log does not say that the name is free, so the wallet pays nothing.
    Taken(Says),
    /// The name has another token or its last grace block has passed, so the wallet pays no renewal.
    NotRenewable(Says),
    /// The registrar refuses the order.
    Registrar(Reason),
    /// The registrar does not take this currency.
    NoCurrency(String),
    /// The price is above the limit of the user.
    Price {
        price: u64,
        most: u64,
    },
    /// The registrar wants this fee rate or a higher one for the renewal. The user set a lower one, or no estimate can
    /// be so high.
    FeeRate(u64),
    Offer(OfferFault),
    /// The registrar named the invoice of an earlier offer again.
    UsedInvoice,
    /// The refused payment can never confirm.
    Free(Txid),
    /// The bitcoin that the transaction spends does not exist any more.
    Gone(Txid),
    /// The source does not show the bitcoin that the transaction spends, which proves nothing.
    Unseen(Txid),
    /// The payment confirmed, and not the transaction that takes it back.
    Paid(Txid),
    /// Another transaction spent the bitcoin of a payment from the backup file.
    OldPayment(Txid),
    /// The user gave the order up.
    GivenUp,
    /// The payment of an earlier order for the name counts after all.
    Earlier(Txid),
    /// The lost wallet may have carried out the order of the backup file.
    OldOrder,
    /// Nobody paid the invoice for the token in time.
    NoToken,
    /// Another transaction spent the token before the one that the wallet accepted.
    Outspent(String),
    /// Another transaction spent a coin of the payment for a name, so its seller gets nothing.
    Unsigned(Txid),
    /// Nobody paid the price for the name in time.
    NoBuyer,
    /// Another transaction spent a coin of the signed payment for the name, so the name stays here.
    Unsold(Txid),
    /// The wallet refused what came to the invoice for the token.
    Refused {
        /// The contract of the refused consignment, if it is another one.
        found: Option<String>,
        expected: String,
    },
    /// The token arrived, but the log does not give it the name any more.
    BoughtLate(Says),
    /// The token arrived, but the log gives the name to this one.
    NewToken(String),
    /// Nobody paid the invoice for the token before the log gave the name to this one.
    OldInvoice(String),
    /// The token arrived with a history that a verifier refuses.
    NoProof(String),
    Number(NoNumber),
    /// No nameserver has a record that a withdrawal could end.
    NoRecord,
    /// The backup file holds a published record.
    OldRecord,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}: {}", self.label.as_deref().unwrap_or("wallet"), self.news)
    }
}

impl fmt::Display for News {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            News::Did(deed) => write!(f, "{deed}"),
            // nothing is missing here
            News::Waits(wait @ Wait::Record { .. }) => write!(f, "published: {wait}"),
            News::Waits(wait) => write!(f, "waits: {wait}"),
            News::Ended(end) => write!(f, "ended: {end}"),
            News::Broken(promised, why) => {
                write!(f, "the registrar broke its promise of {promised}: {why}")
            }
            News::Failed(e) => write!(f, "tries again later: {e}"),
        }
    }
}

impl fmt::Display for Deed {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Deed::Import { asset_id, end } => {
                write!(f, "the wallet has the token {asset_id} of the name again, whose term ends at height {end}")
            }
            Deed::Token { asset_id } => write!(f, "made the token {asset_id} for the name"),
            Deed::Offer { amount, currency, end, pay_until, fee_rate } => {
                let unit = unit(currency);
                write!(f, "the registrar offers the name up to height {end} for {amount} {unit}")?;
                write!(f, ", to pay before block {pay_until}")?;
                fee_rate.iter().try_for_each(|least| write!(f, " with a fee rate of {least} sat/vB or more"))
            }
            Deed::Accepted(txid) => write!(f, "the registrar accepted the payment {txid}"),
            Deed::Refused { txid, why } => {
                write!(f, "the registrar refused the payment {txid}: {why}. The wallet can spend its money again")
            }
            Deed::Silence { txid, until } => write!(
                f,
                "no answer to the payment {txid} came before the last payment block {until}. The wallet can spend its \
                 money again"
            ),
            Deed::Moved(txid) => write!(
                f,
                "another line went into the log first, so the wallet builds the payment {txid} again on the next log coin"
            ),
            Deed::Over { txid, why } => write!(f, "the payment {txid} is over: {why}. The wallet takes its money back"),
            Deed::Works { asset_id, end } => {
                write!(f, "the name works until height {end}, and the wallet holds its token {asset_id}")
            }
            Deed::Final { end } => write!(f, "the term up to height {end} is final"),
            Deed::Refunded { txid, missing: 0, .. } => write!(f, "the registrar paid the money back with {txid}"),
            Deed::Refunded { txid, amount, missing } => {
                write!(
                    f,
                    "the registrar paid {amount} sat back with {txid}, and {missing} sat of the payment are missing"
                )
            }
            Deed::Spare { fee } => {
                f.write_str("created a free coloured output for the next transfer")?;
                fee.iter().try_for_each(|fee| write!(f, ", with a fee of {fee} sat"))
            }
            Deed::Back(txid) => write!(f, "the transaction {txid} brought the bitcoin of a payment back"),
            Deed::Rebuilt { txid, before, fee } => write!(
                f,
                "sent {txid} with a fee of {fee} sat in the place of {before}, which can never confirm: one of its \
                 inputs does not exist any more"
            ),
            Deed::Transfer(transfer) => write!(f, "{transfer}"),
            Deed::Bought { asset_id, end } => write!(
                f,
                "the wallet bought the name, which works until height {end}, and holds its token {asset_id}. The \
                 seed alone does not bring this name back: only a new backup file does"
            ),
            Deed::Sold { txid } => write!(f, "the name is sold: its token left the wallet with {txid}"),
            Deed::Published { seq, expires } => {
                write!(
                    f,
                    "published the record {seq}, which is valid before the Unix time {}",
                    UnixTime((*expires).into())
                )
            }
            Deed::Withdrawn { seq } => write!(f, "withdrew all records with the record {seq}"),
            Deed::Filled { address, count } => {
                let word = if *count == 1 { "transaction" } else { "transactions" };
                write!(f, "gave the nameserver {address} the part of the log that it lacked: {count} {word}")
            }
        }
    }
}

impl fmt::Display for Move {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(if self.incoming { "the incoming transfer" } else { "the outgoing transfer" })?;
        self.txid.iter().try_for_each(|txid| write!(f, " {txid}"))?;
        f.write_str(match self.status {
            TransferStatus::Settled => " is complete",
            TransferStatus::Failed if !self.incoming && self.txid.is_some() => {
                " ended, and this wallet knows of no acceptance. If the other wallet accepted it, that one can still send \
                 the transaction, until you move the asset with another one"
            }
            TransferStatus::Failed if self.txid.is_some() => {
                " did not reach the chain in time, and the wallet takes the asset if it still does"
            }
            TransferStatus::Failed => " failed",
            TransferStatus::WaitingConfirmations => " has no confirmation yet",
            TransferStatus::WaitingBroadcast => " is not sent to the chain yet",
            _ => " waits for the other wallet",
        })
    }
}

impl fmt::Display for Wait {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Wait::Log(says) => write!(f, "the log says {says} for this name"),
            Wait::NoLog(why) => f.write_str(why),
            Wait::Payment(txid) => write!(f, "the payment {txid} has no confirmation"),
            Wait::Back(txid) => write!(f, "the transaction {txid} that takes a payment back has no confirmation"),
            Wait::Registrar(why) => write!(f, "{why}"),
            Wait::Later(why) => write!(f, "the registrar does not sell the name now: {why}"),
            Wait::Answer { until, why } => {
                write!(f, "the payment has no clear answer, and at height {until} this counts as a no: {why}")
            }
            Wait::Entry { until } => write!(f, "the registrar has time up to block {until} to write the entry"),
            Wait::Append(txid) => write!(f, "the append {txid} has the entry and waits for the confirmation depth"),
            Wait::Written { until } => write!(
                f,
                "the log has the entry, and the wallet pays when it is final, which has to come before block {until}"
            ),
            Wait::Young { until } => write!(
                f,
                "the money of the payment moved a short time ago, and the registrar takes it when it has more \
                 confirmations, up to block {until}"
            ),
            Wait::NextCoin { until } => write!(
                f,
                "another line went into the log first. The wallet builds the payment again when a nameserver shows this \
                 line, or hands the same one in when the network loses it, up to block {until}"
            ),
            Wait::Unshown(txid) => write!(
                f,
                "the network has the append {txid} with the payment and the entry, and no nameserver shows it yet. The \
                 wallet gives it to them"
            ),
            Wait::Overtaken(txid) => write!(
                f,
                "another transaction spent a coin of the payment {txid}, so this payment does not count. The order ends \
                 when that transaction has the confirmation depth"
            ),
            Wait::TakesBack(txid) => write!(
                f,
                "the log does not have the payment {txid}, so the wallet takes its money back. Until this has a block the \
                 registrar can still use it, and then the renewal counts"
            ),
            Wait::Earlier(txid) => {
                write!(
                    f,
                    "an earlier payment {txid} for this name can still count, so the wallet waits until it cannot"
                )
            }
            Wait::Exchange(txid) => write!(
                f,
                "the transaction {txid} with the payment and the token does not have the confirmation depth yet"
            ),
            Wait::Seller { until } => write!(f, "the seller has time before block {until} to sign the payment"),
            Wait::Unsigned(txid) => write!(
                f,
                "the payment {txid} has no signature of the seller, so the wallet takes its money back. Until this has \
                 the confirmation depth the seller can still sign, and then the wallet gets the name"
            ),
            Wait::Outspent(txid) => write!(
                f,
                "another transaction has spent a coin of the payment {txid}. With its confirmation depth the payment is \
                 over, and the wallet has its money again"
            ),
            Wait::NextAppend { end } => {
                write!(f, "the name works until height {end}, and this is final with the next append")
            }
            Wait::Broken { until } => write!(
                f,
                "the registrar broke its promise: up to block {until} neither the entry nor a refund came. The wallet \
                 goes on asking"
            ),
            Wait::WrongEntry(entry) => match entry {
                Entry::OtherToken(token) => {
                    write!(
                        f,
                        "the registrar broke its promise: the log gives the name to the token {}",
                        asset_id(token)
                    )
                }
                Entry::EarlierEnd(end) => {
                    write!(f, "the registrar broke its promise: the log gives the name the earlier end {end}")
                }
                Entry::Dropped(txid) => {
                    write!(f, "the registrar broke its promise: a link dropped the append {txid} with the entry")
                }
                _ => f.write_str("the log does not have the entry"),
            },
            Wait::WrongAppend { txid, line } => {
                write!(f, "the registrar broke its promise: its append {txid} ")?;
                match line {
                    LineOf::OtherToken(token) => write!(f, "gives the name to the token {}", asset_id(token)),
                    LineOf::EarlierEnd(end) => write!(f, "gives the name the earlier end {end}"),
                    LineOf::Right | LineOf::None => f.write_str("has no entry for the name"),
                }
            }
            Wait::Refused(txid) => write!(
                f,
                "somebody can still send the refused payment {txid}, until another transaction spends one of its coins"
            ),
            Wait::SentAnyway { txid, height: None } => {
                write!(f, "somebody sent the refused payment {txid}, which has no confirmation yet")
            }
            Wait::SentAnyway { txid, height: Some(height) } => write!(
                f,
                "somebody sent the refused payment {txid}, which is in block {height}. The wallet asks the registrar for \
                 the refund"
            ),
            Wait::Refund(txid) => write!(f, "the refund {txid} does not have the confirmation depth yet"),
            Wait::SmallRefund { txid, amount, wanted } => write!(
                f,
                "the registrar broke its promise: its refund {txid} has the amount {amount}, and the payment had {wanted}"
            ),
            Wait::Depth { at } => write!(f, "the confirmation depth is reached at height {at}"),
            Wait::FeeRate => write!(f, "{}", WalletError::NoFeeRate),
            Wait::SpareMoney { needed, available } => write!(
                f,
                "a free coloured output for the next transfer takes {needed} sat, and {available} sat are confirmed \
                 and free"
            ),
            Wait::TokenOutput => f.write_str("the Electrum server does not show the output with the token yet"),
            Wait::UnknownOutputs(outputs) => write!(
                f,
                "each of these outputs can hold an asset that the wallet does not know: {}. No asset moves until you \
                 accept their loss. Only the newest backup file shows what they hold",
                list(outputs)
            ),
            Wait::Transfer(transfer) => write!(f, "{transfer}"),
            Wait::LateToken(txid) => write!(
                f,
                "the seller sent the token with {txid}, which is not in the mempool any more. The wallet takes the \
                 token if it still confirms, and you can already ask for a new invoice"
            ),
            Wait::Holder(token) => write!(f, "{}, so it signs no record", WalletError::OtherHolder(token.clone())),
            Wait::Jump { seq } => write!(
                f,
                "a nameserver has a text of this holder with a number far above the last one of this wallet, so the \
                 next number is {seq}: accept the jump if you signed that text with another copy of the wallet"
            ),
            Wait::Nameserver { address, why } => write!(f, "the nameserver {address}: {why}"),
            Wait::Nameservers(missing) => {
                write!(f, "the record is not at {} yet, and the wallet tries again in a minute", missing.join(", "))
            }
            Wait::Round => f.write_str("the nameservers were slow, so the wallet goes on with this record in a minute"),
            Wait::Lacks { address, why } => write!(
                f,
                "the nameserver {address} may lack a part of the log, and the wallet asks it again at the next block: {why}"
            ),
            Wait::Record { seq, expires } => {
                write!(f, "the record {seq} is valid before the Unix time {}", UnixTime((*expires).into()))
            }
        }
    }
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            End::Taken(says) => write!(f, "the log says {says} for this name, so the wallet pays nothing"),
            End::NotRenewable(says) => write!(
                f,
                "the log says {says} for this name and does not have it for the token of the order any more, so the \
                 wallet pays nothing"
            ),
            End::Registrar(why) => write!(f, "the registrar refuses the order: {why}"),
            End::NoCurrency(currency) => write!(f, "the registrar does not sell the name for {currency}"),
            End::Price { price, most } => write!(f, "the price is {price}, which is above your limit of {most}"),
            End::FeeRate(least) => {
                write!(f, "the registrar takes the renewal only at a fee rate of {least} sat/vB or more, so set it")
            }
            End::Offer(fault) => write!(f, "the wallet does not pay the offer: {fault}"),
            End::UsedInvoice => {
                f.write_str("the wallet does not pay the offer: its invoice stands in an earlier offer too")
            }
            End::Free(txid) => {
                write!(f, "another transaction spent a coin of the refused payment {txid}, which can never confirm now")
            }
            End::Gone(txid) => {
                write!(f, "the transaction {txid} can never confirm: its bitcoin is spent or does not exist any more")
            }
            End::Unseen(txid) => write!(
                f,
                "the source does not show the bitcoin that the transaction {txid} spends. This transaction can still \
                 confirm, so look for it with another source before you pay again"
            ),
            End::Paid(txid) => write!(f, "the payment {txid} confirmed before it could be taken back"),
            End::OldPayment(txid) => write!(
                f,
                "another transaction spent the bitcoin of the payment {txid} after the backup. It can be a later \
                 version of the same payment, so ask the recipient before you pay again"
            ),
            End::GivenUp => f.write_str("you gave the order up"),
            End::Earlier(txid) => write!(f, "the network has the payment {txid} of an earlier order for this name"),
            End::OldOrder => f.write_str(
                "the lost wallet may have paid this order after the backup: look at the state of the name before you \
                 order again",
            ),
            End::NoToken => f.write_str("the invoice for the token ended, and no token came"),
            End::Unsigned(txid) => write!(
                f,
                "another transaction spent a coin of the payment {txid}, so the wallet keeps its money and does not get \
                 the name"
            ),
            End::NoBuyer => f.write_str("nobody paid the price for the name in time, and the wallet still has it"),
            End::Unsold(txid) => write!(
                f,
                "the buyer spent a coin of the payment {txid} in another transaction, so the wallet still has the name"
            ),
            End::Outspent(txid) => {
                write!(f, "the seller spent the token in another transaction, so {txid} can never confirm")
            }
            End::Refused { found, expected } => {
                write!(f, "the wallet refused the transfer to the invoice for the token {expected}")?;
                found.iter().try_for_each(|found| write!(f, ": its consignment is for the contract {found}"))
            }
            End::NewToken(token) => {
                write!(f, "the token of the name arrived, but it is worthless: the log gives the name to {token}")
            }
            End::OldInvoice(token) => {
                write!(f, "the log gives the name to {token} now, so the invoice for the earlier token buys nothing")
            }
            End::BoughtLate(says) => {
                write!(f, "the token of the name arrived, but it is worthless: the log says {says} for this name")
            }
            End::NoProof(why) => {
                write!(f, "the token of the name arrived, but nobody accepts the proof of its holder: {why}")
            }
            End::Number(why) => write!(f, "{why}"),
            End::NoRecord => f.write_str("no nameserver has a record of this name"),
            End::OldRecord => f.write_str(
                "the backup file holds a published record: publish it again, and the wallet signs with a new record key",
            ),
        }
    }
}

/// The unit of an amount in this currency.
pub fn unit(currency: &str) -> &str {
    if currency == "bitcoin" { "sat" } else { "units of the asset" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shortest_pause_counts() {
        let record = News::Waits(Wait::Record { seq: 1, expires: 1 });
        let depth = News::Waits(Wait::Depth { at: 1 });
        let open = |status| News::Waits(Wait::Transfer(Move { incoming: true, txid: None, status }));
        let pause = |news: &[&News]| news.iter().map(|news| news.pause()).min();
        assert_eq!(pause(&[&depth, &open(TransferStatus::WaitingConfirmations)]), Some(Pause::Block));
        assert_eq!(pause(&[&depth, &record]), Some(Pause::Minute));
        assert_eq!(pause(&[&record, &open(TransferStatus::WaitingCounterparty), &depth]), Some(Pause::None));
        assert_eq!(pause(&[&record, &News::Did(Deed::Spare { fee: None })]), Some(Pause::None));
    }
}
