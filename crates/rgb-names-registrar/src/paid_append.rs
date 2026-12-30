//! The renewals of the seller whose append holds the payment. The payer builds it on the last log coin, and the signers of
//! the log sign last. So nobody pays without the line.
use std::sync::Arc;

use bitcoin::absolute::LockTime;
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{Amount, ScriptBuf, Transaction, XOnlyPublicKey};
use rgb_names::audit_log::Line;
use rgb_names::audit_log::writer::SEQUENCE;
use rgb_names_wallet::transactions::{fee_of_spent, is_signed};

use crate::desk::SellerError;
use crate::effect;
use crate::exchange::{SPENT, TOO_LARGE};
use crate::journal::{line_of, read_part};
use crate::keys::paid_size;
use crate::next::Next;
use crate::node::{self, LONG_LINE};
use crate::offers::{Answer, Deal, Entry, Payment};
use crate::sales::Status;
use crate::seller::{BEHIND, Outcome, Seller, Ways, later};
use crate::shop::{No, Refusal, no_line};
use crate::writer::{Writer, has_usual_size};

/// What the wallet waits for while the append of another line has not begun.
const OTHER_FIRST: &str = "another line goes first";
/// The answer of Bitcoin Core if only a signature is missing. It looks at the signatures last.
const UNSIGNED: &str = "mempool-script-verify-flag-failed";

/// What a payer hands in beside an append that holds its payment.
pub struct PaidAppend {
    /// The part of the log with it.
    pub part: Vec<u8>,
    /// The internal keys of the Taproot coins of the payer, in the order of the inputs.
    pub keys: Vec<XOnlyPublicKey>,
}

impl Ways {
    /// The least fee rate of an append with its payment: other lines can wait behind it, so it pays as much as they do.
    pub fn append_fee_rate(&self) -> u64 {
        self.fee_rate.max(self.lowest_fee_rate)
    }
}

impl Seller {
    /// Checks the append of a payer and keeps it for the writer. A bad one leaves nothing behind, because nobody can send
    /// it.
    pub(crate) fn pay_inside(
        &mut self,
        deal: &Deal,
        tx: &Transaction,
        file: Option<&[u8]>,
        append: &PaidAppend,
        writer: &mut Writer,
    ) -> Outcome<Arc<Deal>> {
        self.has_newest()?;
        self.check_inside(deal, tx, file, append)?;
        let part = &append.part[..];
        if !writer.takes(deal.id, &deal.line, part).map_err(|e| Refusal::Later(e.to_string()))? {
            return Err(No::Append.into());
        }
        self.keep_file(deal, file).map_err(later)?;
        let append = Some(BASE64_STANDARD.encode(part));
        let (txid, transaction) = (tx.compute_txid(), serialize_hex(tx));
        let payment = Some(Payment { txid, transaction, answer: Answer::Yes, append, is_taken: false });
        self.desk.write(Entry { payment, ..deal.entry.clone() }).map_err(later)
    }

    /// The checks of such an append, the cheap ones first. The writer checks what the rules of the log say.
    fn check_inside(&self, deal: &Deal, tx: &Transaction, file: Option<&[u8]>, append: &PaidAppend) -> Outcome<()> {
        let status = self.board.status();
        let names = self.check_line(deal, &status, 0)?;
        let (_, witness) = read_part(&append.part).filter(|(_, witness)| witness.tx == *tx).ok_or(No::Append)?;
        let line = line_of(&witness).filter(|line| matches!(line, Line::Renewal { .. }));
        let ([first, others @ ..], true) = (&tx.input[..], line.as_ref() == Some(&deal.line)) else {
            return Err(No::Append.into());
        };
        let LockTime::Blocks(lock) = tx.lock_time else { return Err(No::Append.into()) };
        let lock = lock.to_consensus_u32();
        if tx.version != Version::TWO || first.sequence != SEQUENCE {
            return Err(No::Append.into());
        }
        if status.is_busy || self.has_waiting_line(&status).map_err(later)? {
            return Err(Refusal::Later(OTHER_FIRST.into()));
        }
        if names.coin != Some(first.previous_output) {
            return Err(No::LogMoved.into());
        }
        if lock > names.tip {
            return Err(Refusal::Later(BEHIND.into()));
        }
        effect::check(names, &deal.line, lock).map_err(no_line)?;
        if !has_usual_size(&witness) {
            return Err(No::Transaction(TOO_LARGE.into()).into());
        }
        let is_exact = |sum: Amount| if deal.asset().is_some() { true } else { sum.to_sat() == deal.offer().amount };
        if !tx.output.iter().any(|output| output.script_pubkey == deal.script && is_exact(output.value)) {
            return Err(No::Amount.into());
        }
        let log_coin = node::coin(&self.desk.node, first.previous_output, true).map_err(|e| later(e.into()))?;
        let mut spent = vec![log_coin.ok_or(No::LogMoved)?.output];
        if tx.output.get(1) != spent.first() {
            return Err(No::Append.into());
        }
        for input in others {
            spent.push(self.coin_in_a_block(input.previous_output)?);
        }
        let own: Vec<_> = spent[1..].iter().map(|output| output.script_pubkey.clone()).collect();
        if self.desk.rgb.owns_any(&own).map_err(|e| later(e.into()))? || self.spends_a_paid_coin(tx, &status) {
            return Err(No::Coin.into());
        }
        // with a hidden script the payer could make the transaction much larger behind the signatures of the log
        let secp = Secp256k1::verification_only();
        let without_script = append.keys.iter().map(|key| ScriptBuf::new_p2tr(&secp, *key, None));
        if !own.into_iter().eq(without_script) {
            return Err(No::Transaction("an input can hide a script".into()).into());
        }
        let fee = fee_of_spent(tx, spent.iter()).ok_or(No::Amount)?;
        if fee < self.ways.append_fee_rate().saturating_mul(paid_size(tx)) {
            return Err(No::LowFee.into());
        }
        if !first.script_sig.is_empty() || !is_signed(tx, &spent, 1) {
            return Err(No::Transaction("an input has no good signature".into()).into());
        }
        let node = &self.desk.node;
        for input in others {
            // a payer that sends this coin elsewhere can keep the append out of a part of the network
            if node::coin(node, input.previous_output, true).map_err(|e| later(e.into()))?.is_none() {
                return Err(No::Transaction(SPENT.into()).into());
            }
        }
        match node::refusal(node, tx).map_err(|e| later(e.into()))? {
            Some(reason) if reason == LONG_LINE => return Err(Refusal::Later(reason)),
            Some(reason) if !reason.starts_with(UNSIGNED) => return Err(No::Transaction(reason).into()),
            _ => {}
        }
        // the history of another payment can have ended the receive
        if deal.asset().is_some() && !self.is_open(deal).map_err(later)? {
            return Err(No::NoOffer.into());
        }
        match (deal.asset(), file) {
            (Some(asset), Some(file)) => self.check_file(deal, &asset, tx, file),
            (Some(_), None) => Err(No::Consignment.into()),
            (None, _) => Ok(()),
        }
    }

    /// The writer can begin the append of another offer and has not done it yet. An accepted append goes before each other
    /// line, because only the present log coin fits to it. So a line waits for one of them at most.
    fn has_waiting_line(&self, status: &Status) -> Result<bool, SellerError> {
        for deal in self.desk.shelf.all() {
            if self.next(&deal, status)? == Next::Append {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The payment counts as soon as the append has a block, also if the append gave way before. Then the wallet takes the
    /// units. Before, another append can still take its place.
    pub(crate) fn follow_inside(&mut self, deal: &Arc<Deal>) -> Result<Option<String>, SellerError> {
        let Some(payment) = deal.entry.payment.as_ref().filter(|payment| self.has_block(&payment.txid)) else {
            return Ok(None);
        };
        let deal = &match payment.answer {
            Answer::No(_) => self.set_answer(deal, Answer::Yes)?,
            _ => deal.clone(),
        };
        let (Some(payment), Some(receive)) = (&deal.entry.payment, deal.entry.receive) else { return Ok(None) };
        if payment.is_taken {
            return Ok(None);
        }
        if !self.take(deal, receive)?.is_some_and(|taken| taken.units == deal.offer().amount) {
            return Err(SellerError::NextBlock("the wallet did not take the units of the payment".into()));
        }
        // the program can have ended behind an earlier taking, so each one gets its backup here
        self.desk.backup()?;
        let payment = Some(Payment { is_taken: true, ..payment.clone() });
        self.desk.write(Entry { payment, ..deal.entry.clone() })?;
        Ok(Some("the wallet has the units of the payment".into()))
    }
}
