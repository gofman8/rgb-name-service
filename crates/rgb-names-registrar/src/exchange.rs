//! The exchanges of the seller. The registrar makes the token and writes its line first. Then a buyer builds the
//! transaction that moves the token and the payment, and the registrar signs last. So nothing ever goes back.
use std::net::IpAddr;
use std::sync::Arc;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Transaction, TxOut};
use rgb_lib::Error as RgbError;
use rgb_names::audit_log::{FirstCoin, Id};
use rgb_names::token;
use rgb_names_wallet::WalletError;
use rgb_names_wallet::rgb::check::asset_id;
use rgb_names_wallet::transactions::gives;

use crate::desk::SellerError;
use crate::node::{self, Judgement};
use crate::offers::{Answer, Deal, Entry, Payment};
use crate::sales::Status;
use crate::seller::{Outcome, Seller, later, stands};
use crate::shop::{Exchanges, No, Refusal};

impl Seller {
    /// Ok if one more exchange can wait for its payment, and one more of this client.
    pub(crate) fn has_room(&mut self, limits: &Exchanges, client: IpAddr, status: &Status) -> Result<(), No> {
        let deals = self.desk.shelf.all();
        let open: Vec<_> = deals.iter().filter(|deal| self.facts(deal, status).is_open()).map(|deal| deal.id).collect();
        self.clients.retain(|id, _| open.contains(id));
        let own = self.clients.values().filter(|other| **other == client).count();
        let is_free = |count: usize, most: u32| u32::try_from(count).is_ok_and(|count| count < most);
        let has_room = is_free(open.len(), limits.open_orders) && is_free(own, limits.open_orders_per_client);
        if has_room { Ok(()) } else { Err(No::OpenOrders) }
    }

    /// The token of a name that the wallet holds and that never moved, or a new one.
    pub(crate) fn token_for(&mut self, name: &str) -> Result<(Id, FirstCoin), SellerError> {
        let (root, network) = (self.shop.root, self.ways.chain);
        if let Some(found) = self.desk.rgb.unused_token(&root, network, name)? {
            return Ok(found);
        }
        let details = token::details(&root, name);
        match self.desk.rgb.make_token(&details) {
            Err(RgbError::InsufficientAllocationSlots) => {
                self.keep_outputs()?;
                self.desk.rgb.make_token(&details)
            }
            made => made,
        }?;
        // the log names the token for years, so the copy has to have it before
        self.desk.backup()?;
        let found = self.desk.rgb.unused_token(&root, network, name)?;
        found.ok_or_else(|| SellerError::Other("the wallet does not show its new token".into()))
    }

    /// Checks the transaction of a buyer, signs it and sends it. A bad one leaves nothing behind, because nobody can send
    /// it.
    pub(crate) fn pay_exchange(&mut self, deal: &Deal, tx: &Transaction, file: Option<&[u8]>) -> Outcome<Arc<Deal>> {
        self.has_newest()?;
        let whole = self.sign_exchange(deal, tx, file)?;
        self.keep_file(deal, file).map_err(later)?;
        let answer = Answer::YesNotSent;
        let payment = Some(Payment { txid: whole.compute_txid(), transaction: serialize_hex(&whole), answer });
        let deal = self.desk.write(Entry { payment, ..deal.entry.clone() }).map_err(later)?;
        self.send(&deal).map_err(later)
    }

    /// The transaction with every signature, if it moves the token of the offer and pays the registrar in full.
    fn sign_exchange(&self, deal: &Deal, tx: &Transaction, file: Option<&[u8]>) -> Outcome<Transaction> {
        let status = self.board.status();
        let offer = deal.offer();
        let Some(names) = &status.names else { return Err(Refusal::Later("the log is not read yet".into())) };
        if names.tip >= offer.pay_until || deal.entry.goes_back.is_some() {
            return Err(No::Late.into());
        }
        if status.append(&deal.id).and_then(|begun| begun.block).is_none() {
            return Err(No::NotWritten.into());
        }
        if !stands(names, &deal.line) {
            return Err(No::Line.into());
        }
        let coin = deal.token_coin().ok_or(No::NoOffer)?;
        let mut spent = vec![];
        for input in &tx.input {
            let found = node::coin(&self.desk.node, input.previous_output, true).map_err(|e| later(e.into()))?;
            let found = found.ok_or_else(|| No::Transaction("an input is missing or spent".into()))?;
            spent.push(found.output);
        }
        let place = tx.input.iter().position(|input| input.previous_output == coin).ok_or(No::TokenCoin)?;
        let others = spent.iter().enumerate().filter(|(n, _)| *n != place);
        let others: Vec<_> = others.map(|(_, output): (usize, &TxOut)| output.script_pubkey.clone()).collect();
        if self.desk.rgb.owns_any(&others).map_err(|e| later(e.into()))? || self.spends_a_paid_coin(tx, &status) {
            return Err(No::Coin.into());
        }
        let amount = if deal.asset().is_some() { 0 } else { offer.amount };
        if !spent.get(place).is_some_and(|token| gives(tx, &deal.script, token, amount)) {
            return Err(No::Amount.into());
        }
        match (deal.asset(), file) {
            (Some(asset), Some(file)) => self.check_file(deal, &asset, tx, file)?,
            (Some(_), None) => return Err(No::Consignment.into()),
            (None, _) => {}
        }
        let whole = match self.desk.rgb.sign_exchange(tx, &spent) {
            Err(WalletError::Psbt) => return Err(No::Transaction("an input has no signature".into()).into()),
            whole => whole.map_err(|e| later(e.into()))?,
        };
        match node::judge(&self.desk.node, &whole).map_err(|e| later(e.into()))? {
            Judgement::Refused(reason) => Err(No::Transaction(reason).into()),
            Judgement::Good { fee, size } if fee < self.ways.lowest_fee_rate.saturating_mul(size) => {
                Err(No::LowFee.into())
            }
            Judgement::Good { .. } | Judgement::InChain => Ok(whole),
        }
    }

    /// The wallet gives the token of an accepted exchange away.
    pub(crate) fn give_token(&mut self, deal: &Deal, tx: &Transaction) -> Result<(), SellerError> {
        let confirmations = self.shop.confirmations;
        self.desk.rgb.save_exchange(tx, &asset_id(&deal.offer().token), confirmations)?;
        Ok(())
    }

    /// Sends the transaction of an exchange again that the network lost. If a coin of the buyer is spent elsewhere, the
    /// exchange has ended: the registrar still has the token.
    pub(crate) fn follow_exchange(&mut self, deal: &Arc<Deal>) -> Result<Option<String>, SellerError> {
        let Some(tx) = deal.payment().filter(|tx| !self.is_known(&tx.compute_txid())) else { return Ok(None) };
        match self.desk.send(&tx) {
            Ok(()) => return Ok(None),
            Err(SellerError::Node(rgb_names_chain::SourceError::Refused { .. })) => {}
            Err(e) => return Err(e),
        }
        let mut is_lost = false;
        for input in &tx.input {
            is_lost |= node::coin(&self.desk.node, input.previous_output, true)?.is_none();
        }
        if !is_lost || self.tip < deal.offer().pay_until {
            return Ok(None);
        }
        let why = "another transaction spends a coin of the buyer";
        self.desk.write(Entry { goes_back: Some(why.into()), ..deal.entry.clone() })?;
        Ok(Some(format!("the exchange has ended: {why}")))
    }

    /// Ok if the coin with the token is unspent.
    pub(crate) fn has_token_coin(&self, first: &FirstCoin) -> Outcome<()> {
        let coin = node::coin(&self.desk.node, first.first_coin, true).map_err(|e| later(e.into()))?;
        coin.map(|_| ()).ok_or_else(|| No::Taken.into())
    }
}
