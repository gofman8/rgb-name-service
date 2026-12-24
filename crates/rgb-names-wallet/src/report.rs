//! What one call of the wallet did and what it waits for, in plain words.
use std::fmt;

use bitcoin::{OutPoint, Txid};
use rgb_lib::TransferStatus;
use rgb_names::clock::UnixTime;
use rgb_names::replay::{NameState, NoEffect};
use rgb_names::select::NoNumber;

use crate::decide::Reason;
use crate::error::{WalletError, list};
use crate::publisher::PublisherError;
use crate::rules::RenewalRefusal;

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
    /// The step failed. The next call tries it again.
    Failed(WalletError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Deed {
    Commit {
        txid: Txid,
        fee: u64,
    },
    Claim {
        txid: Txid,
        value: u64,
        fee: u64,
    },
    Cancel {
        txid: Txid,
        fee: u64,
        reason: Reason,
    },
    /// The token is in the wallet.
    Import {
        asset_id: String,
        expiry: u64,
    },
    /// The wallet has a free coloured output for the next transfer.
    Spare {
        fee: Option<u64>,
    },
    Renewal {
        txid: Txid,
        units: u64,
        value: u64,
        fee: u64,
    },
    Renewed {
        expiry: u64,
    },
    /// The transaction that took a payment back is confirmed.
    Back(Txid),
    /// A payment without the input that is gone.
    Rebuilt {
        txid: Txid,
        before: Txid,
        fee: u64,
    },
    /// The bitcoin of a commit from before the restore goes back to the wallet.
    Sweep {
        txid: Txid,
        value: u64,
        fee: u64,
    },
    /// The transfer of an asset has a new status.
    Transfer(Move),
    /// The token of a bought name arrived, and the state of the name is good.
    Bought {
        asset_id: String,
        expiry: u64,
    },
    /// The token of the name is on an output of another wallet.
    Sold {
        txid: String,
    },
    /// At least one publisher keeps the new record.
    Published {
        seq: u64,
        expires: u64,
    },
    /// At least one publisher keeps a record that ends all earlier ones.
    Withdrawn {
        seq: u64,
    },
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
    /// The commit has no confirmation.
    Commit(Txid),
    /// The claim can be sent at this chain tip.
    Age {
        from: u64,
    },
    State(NameState),
    Unknown(String),
    Claim(Txid),
    Cancel(Txid),
    /// The confirmation depth is reached at this chain tip.
    Depth {
        at: u64,
    },
    FeeRate,
    Money {
        needed: u64,
        available: u64,
    },
    /// The same for the free coloured output of the next transfer.
    SpareMoney {
        needed: u64,
        available: u64,
    },
    /// The Electrum server does not show the owner output yet.
    OwnerOutput,
    Renewal(Txid),
    /// Without a rate of the user the fee of the transaction does not follow the estimate, in sat/vB, any further.
    HighFee {
        txid: Txid,
        estimate: u64,
    },
    /// The source does not show the bitcoin that the commit spends.
    Unseen(Txid),
    /// The renewal can confirm too late.
    Confirmation {
        left: u64,
        last: u64,
    },
    /// The owner output lies behind unused scripts, and rgb-lib shows it after the next [`crate::Wallet::open`].
    Start,
    /// The transaction spends a commit from before the restore, so it can be a claim of this wallet.
    ClaimOnItsWay(Txid),
    /// Each output can hold an asset that the wallet does not know.
    UnknownOutputs(Vec<OutPoint>),
    Transfer(Move),
    /// The accepted transaction with the token is not in the mempool any more.
    LateToken(String),
    /// The chain does not show this wallet as the holder, so it signs no record.
    Holder(OutPoint),
    /// The user has to accept the number of the next text.
    Jump {
        seq: u64,
    },
    /// The wallet goes on when the publisher answers and keeps the texts.
    Publisher {
        address: String,
        why: PublisherError,
    },
    /// These publishers do not keep the last texts yet.
    Publishers(Vec<String>),
    /// The publishers of other names took the time for all publishers.
    Round,
    /// Every publisher keeps the record. A payment to its invoice can come at any time.
    Record {
        seq: u64,
        expires: u64,
    },
}

impl News {
    /// True if an asset came or left, so that an older backup file is not good any more.
    pub fn moves_asset(&self) -> bool {
        matches!(self, News::Did(Deed::Import { .. } | Deed::Transfer(_) | Deed::Bought { .. } | Deed::Sold { .. }))
    }

    /// What can take the work further.
    pub fn pause(&self) -> Pause {
        match self {
            News::Waits(Wait::Unknown(_) | Wait::FeeRate | Wait::OwnerOutput | Wait::Start) => Pause::None,
            News::Waits(Wait::Publisher { .. } | Wait::Publishers(_) | Wait::Round | Wait::Record { .. }) => {
                Pause::Minute
            }
            News::Waits(Wait::Transfer(transfer)) if transfer.status != TransferStatus::WaitingConfirmations => {
                Pause::None
            }
            News::Waits(_) | News::Ended(_) => Pause::Block,
            News::Did(_) | News::Failed(_) => Pause::None,
        }
    }
}

/// How long a running wallet can wait before it advances its work again. The shortest one is the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pause {
    /// Something can happen at any time.
    None,
    /// A payment to a published invoice or the answer of a publisher can come at any time, but nobody waits for it.
    Minute,
    /// Only a new block takes the work further.
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The name is held by another wallet.
    Held {
        expiry: u64,
    },
    /// Another claim took effect after the commit.
    Rival,
    /// Someone held the name since the order, so the premium starts again.
    Released,
    /// The claim confirmed without an effect.
    Claim(NoEffect),
    /// The claim took effect, but its term and the grace period are over.
    Over,
    /// The bitcoin of the commit does not exist any more.
    Commit(Txid),
    /// The bitcoin that the transaction spends does not exist any more.
    Gone(Txid),
    /// The source does not show the bitcoin that the transaction spends, which proves nothing.
    Unseen(Txid),
    /// The same for the commit of a registration that the user gave up.
    UnseenCommit(Txid),
    /// The payment confirmed, and not the transaction that takes it back.
    Paid(Txid),
    /// Another transaction spent the bitcoin of a payment from the backup file.
    OldPayment(Txid),
    /// The user gave the registration up.
    GivenUp,
    Renewal(RenewalRefusal),
    /// The renewal confirmed without an effect.
    RenewalLost(NoEffect),
    /// The lost wallet may have carried out the order of the backup file.
    OldOrder,
    /// The owner output of the last claim is spent or belongs to another wallet.
    Moved,
    /// Nobody paid the invoice for the token in time.
    NoToken,
    /// Another transaction spent the token before the one that the wallet accepted.
    Outspent(String),
    /// The wallet refused what came to the invoice for the token.
    Refused {
        /// The contract of the refused consignment, if it is another one.
        found: Option<String>,
        expected: String,
    },
    /// The token arrived, but the name has another holder or none.
    BoughtLate(NameState),
    /// The token arrived with a history that a verifier refuses.
    NoProof(String),
    Number(NoNumber),
    /// No publisher has a record that a withdrawal could end.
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
            News::Failed(e) => write!(f, "tries again later: {e}"),
        }
    }
}

impl fmt::Display for Deed {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Deed::Commit { txid, fee } => write!(f, "sent the commit {txid} with a fee of {fee} sat"),
            Deed::Claim { txid, value, fee } => {
                write!(f, "sent the claim {txid}, which pays {value} sat, with a fee of {fee} sat")
            }
            Deed::Cancel { txid, fee, reason } => {
                write!(f, "sent {txid} with a fee of {fee} sat, which takes the bitcoin of the commit back: {reason}")
            }
            Deed::Import { asset_id, expiry } => {
                write!(f, "the name is registered until height {expiry}, and the wallet holds its token {asset_id}")
            }
            Deed::Spare { fee } => {
                f.write_str("created a free coloured output for the next transfer")?;
                fee.iter().try_for_each(|fee| write!(f, ", with a fee of {fee} sat"))
            }
            Deed::Renewal { txid, units, value, fee } => {
                write!(
                    f,
                    "sent the renewal {txid}, which pays {value} sat for {units} term units, with a fee of {fee} sat"
                )
            }
            Deed::Renewed { expiry } => write!(f, "the renewal took effect: the name resolves until height {expiry}"),
            Deed::Back(txid) => write!(f, "the transaction {txid} brought the bitcoin of a payment back"),
            Deed::Rebuilt { txid, before, fee } => write!(
                f,
                "sent {txid} with a fee of {fee} sat in the place of {before}, which can never confirm: one of its \
                 inputs does not exist any more"
            ),
            Deed::Sweep { txid, value, fee } => write!(
                f,
                "sent {txid} with a fee of {fee} sat, which takes {value} sat of a commit from before the restore back"
            ),
            Deed::Transfer(transfer) => write!(f, "{transfer}"),
            Deed::Bought { asset_id, expiry } => write!(
                f,
                "the wallet bought the name, which resolves until height {expiry}, and holds its token {asset_id}. The \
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
            Wait::Commit(txid) => write!(f, "the commit {txid} has no confirmation"),
            Wait::Age { from } => write!(f, "the commit is too young, the claim follows at height {from}"),
            Wait::State(NameState::Free) => f.write_str("the name is free"),
            Wait::State(NameState::Pending) => f.write_str("the state of the name is pending"),
            Wait::State(NameState::Held) => f.write_str("the name is held"),
            Wait::State(NameState::Grace) => f.write_str("the name is in its grace period"),
            Wait::Unknown(why) => write!(f, "the state of the name is unknown: {why}"),
            Wait::Claim(txid) => write!(f, "the claim {txid} has no confirmation"),
            Wait::Cancel(txid) => write!(f, "the transaction {txid} has no confirmation"),
            Wait::Depth { at } => write!(f, "the confirmation depth is reached at height {at}"),
            Wait::FeeRate => write!(f, "{}", WalletError::NoFeeRate),
            Wait::Money { needed, available } => {
                write!(f, "{needed} sat are needed, and {available} sat are confirmed and free")
            }
            Wait::SpareMoney { needed, available } => write!(
                f,
                "a free coloured output for the next transfer takes {needed} sat, and {available} sat are confirmed \
                 and free"
            ),
            Wait::OwnerOutput => f.write_str("the Electrum server does not show the owner output yet"),
            Wait::Start => f.write_str("the next start of the wallet imports the token"),
            Wait::Renewal(txid) => write!(f, "the renewal {txid} has no confirmation"),
            Wait::HighFee { txid, estimate } => write!(
                f,
                "the transaction {txid} has no confirmation, and its fee does not follow the estimate of {estimate} \
                 sat/vB: repeat the call with a fee rate to raise it"
            ),
            Wait::Unseen(txid) => {
                write!(f, "the source does not show the bitcoin of the commit {txid}, which can still confirm")
            }
            Wait::Confirmation { left, last } => {
                write!(f, "only {left} blocks up to height {last} can confirm the renewal: confirm that it may be lost")
            }
            Wait::ClaimOnItsWay(txid) => {
                write!(f, "the transaction {txid} can be a claim from before the restore, so no asset moves")
            }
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
            Wait::Holder(claim) => write!(f, "{}, so it signs no record", WalletError::OtherHolder(*claim)),
            Wait::Jump { seq } => write!(
                f,
                "a publisher has a text of this holder with a number far above the last one of this wallet, so the \
                 next number is {seq}: accept the jump if you signed that text with another copy of the wallet"
            ),
            Wait::Publisher { address, why } => write!(f, "the publisher {address}: {why}"),
            Wait::Publishers(missing) => {
                write!(f, "the record is not at {} yet, and the wallet tries again in a minute", missing.join(", "))
            }
            Wait::Round => f.write_str("the publishers were slow, so the wallet goes on with this record in a minute"),
            Wait::Record { seq, expires } => {
                write!(f, "the record {seq} is valid before the Unix time {}", UnixTime((*expires).into()))
            }
        }
    }
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            End::Held { expiry } => write!(f, "another wallet holds the name until height {expiry}"),
            End::Rival => f.write_str("another claim took the name first, and the bitcoin of the commit is back"),
            End::Released => {
                f.write_str("the name was held and released since the order, so its premium is higher now")
            }
            End::Claim(why) => write!(f, "the claim has no effect: {why}"),
            End::Over => f.write_str("the claim took effect, but its term and the grace period are over"),
            End::Commit(txid) => {
                write!(f, "the commit {txid} can never confirm: its bitcoin is spent or does not exist any more")
            }
            End::Gone(txid) => {
                write!(f, "the transaction {txid} can never confirm: its bitcoin is spent or does not exist any more")
            }
            End::Unseen(txid) => write!(
                f,
                "the source does not show the bitcoin that the transaction {txid} spends. This transaction can still \
                 confirm, so look for it with another source before you pay again"
            ),
            End::UnseenCommit(txid) => write!(
                f,
                "the source does not show the bitcoin of the commit {txid}. If it still confirms, `find` with the name \
                 takes its bitcoin back"
            ),
            End::Paid(txid) => write!(f, "the payment {txid} confirmed before it could be taken back"),
            End::OldPayment(txid) => write!(
                f,
                "another transaction spent the bitcoin of the payment {txid} after the backup. It can be a later \
                 version of the same payment, so ask the recipient before you pay again"
            ),
            End::GivenUp => f.write_str("you gave the registration up"),
            End::Renewal(refusal) => write!(f, "{refusal}"),
            End::RenewalLost(why) => write!(f, "the renewal has no effect: {why}"),
            End::OldOrder => f.write_str(
                "the lost wallet may have carried out this order after the backup: look at the state of the name \
                 before you order again",
            ),
            End::Moved => f.write_str(
                "the token of the name was moved or belongs to another wallet: only a backup file can hold it",
            ),
            End::NoToken => f.write_str("the invoice for the token ended, and no token came"),
            End::Outspent(txid) => {
                write!(f, "the seller spent the token in another transaction, so {txid} can never confirm")
            }
            End::Refused { found, expected } => {
                write!(f, "the wallet refused the transfer to the invoice for the token {expected}")?;
                found.iter().try_for_each(|found| write!(f, ": its consignment is for the contract {found}"))
            }
            End::BoughtLate(NameState::Held) => {
                f.write_str("the token of the name arrived, but it is worthless: a later claim holds the name")
            }
            End::BoughtLate(state) => {
                write!(f, "the token of the name arrived, but it is worthless: {}", Wait::State(*state))
            }
            End::NoProof(why) => {
                write!(f, "the token of the name arrived, but nobody accepts the proof of its holder: {why}")
            }
            End::Number(why) => write!(f, "{why}"),
            End::NoRecord => f.write_str("no publisher has a record of this name"),
            End::OldRecord => f.write_str(
                "the backup file holds a published record: publish it again, and the wallet signs with a new record key",
            ),
        }
    }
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
