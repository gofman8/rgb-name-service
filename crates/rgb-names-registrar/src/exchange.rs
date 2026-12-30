//! The exchanges of the seller. The registrar makes the token and writes its line first. Then a buyer builds the
//! transaction that moves the token and the payment, and the registrar signs last. So nothing ever goes back.
use std::net::IpAddr;
use std::sync::Arc;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::policy::MAX_STANDARD_TX_WEIGHT;
use bitcoin::{OutPoint, Transaction, TxOut, Txid};
use rgb_lib::Error as RgbError;
use rgb_names::audit_log::{FirstCoin, Id};
use rgb_names::token;
use rgb_names_chain::SourceError;
use rgb_names_wallet::WalletError;
use rgb_names_wallet::rgb::check::asset_id;
use rgb_names_wallet::transactions::gives;

use crate::desk::SellerError;
use crate::node::{self, Judgement};
use crate::offers::{Answer, Deal, Entry, Payment};
use crate::sales::Status;
use crate::seller::{Outcome, Seller, later, stands};
use crate::shop::{Exchanges, No, Refusal};

/// Why the registrar has a token back that it has signed away.
const SPENT_ELSEWHERE: &str = "another transaction spends a coin of the buyer";
/// The answer of Bitcoin Core for a transaction above [`MAX_STANDARD_TX_WEIGHT`].
pub(crate) const TOO_LARGE: &str = "tx-size";
/// The program finds no coin for an input.
pub(crate) const SPENT: &str = "an input is missing or spent";

impl Seller {
    /// Ok if one more exchange can wait for its payment, and one more of this client.
    pub(crate) fn has_room(&mut self, limits: &Exchanges, client: IpAddr, status: &Status) -> Result<(), No> {
        let deals = self.desk.shelf.all();
        let takes_place = |deal: &&Arc<Deal>| self.facts(deal, status).takes_place();
        let waiting: Vec<_> = deals.iter().filter(takes_place).map(|deal| deal.id).collect();
        self.clients.retain(|id, _| waiting.contains(id));
        let own = self.clients.values().filter(|other| **other == client).count();
        let is_free = |count: usize, most: u32| u32::try_from(count).is_ok_and(|count| count < most);
        let has_room = is_free(waiting.len(), limits.open_orders) && is_free(own, limits.open_orders_per_client);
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
        let (txid, transaction) = (whole.compute_txid(), serialize_hex(&whole));
        let payment = Some(Payment { txid, transaction, answer, append: None, is_taken: false });
        let deal = self.desk.write(Entry { payment, ..deal.entry.clone() }).map_err(later)?;
        self.send(&deal).map_err(later)
    }

    /// The transaction with every signature, if it moves the token of the offer and pays the registrar in full. The cheap
    /// checks come first, and the transfer file behind the judgement of the node.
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
        let place = tx.input.iter().position(|input| input.previous_output == coin).ok_or(No::TokenCoin)?;
        if !tx.output.iter().any(|output| output.script_pubkey == deal.script) {
            return Err(No::Amount.into());
        }
        if tx.weight().to_wu() > MAX_STANDARD_TX_WEIGHT.into() {
            return Err(No::Transaction(TOO_LARGE.into()).into());
        }
        let mut spent = vec![];
        for input in &tx.input {
            spent.push(self.coin_in_a_block(input.previous_output)?);
        }
        let others = spent.iter().enumerate().filter(|(n, _)| *n != place);
        let others: Vec<_> = others.map(|(_, output): (usize, &TxOut)| output.script_pubkey.clone()).collect();
        if self.desk.rgb.owns_any(&others).map_err(|e| later(e.into()))? || self.spends_a_paid_coin(tx, &status) {
            return Err(No::Coin.into());
        }
        let amount = if deal.asset().is_some() { 0 } else { offer.amount };
        if !spent.get(place).is_some_and(|token| gives(tx, &deal.script, token, amount)) {
            return Err(No::Amount.into());
        }
        if deal.asset().is_some() && file.is_none() {
            return Err(No::Consignment.into());
        }
        let whole = match self.desk.rgb.sign_exchange(tx, &spent) {
            Err(WalletError::Psbt) => return Err(No::Transaction("an input has no good signature".into()).into()),
            whole => whole.map_err(|e| later(e.into()))?,
        };
        match node::judge(&self.desk.node, &whole).map_err(|e| later(e.into()))? {
            Judgement::Refused(reason) => return Err(No::Transaction(reason).into()),
            Judgement::Good { fee, size } if fee < self.ways.lowest_fee_rate.saturating_mul(size) => {
                return Err(No::LowFee.into());
            }
            Judgement::Good { .. } | Judgement::InChain => {}
        }
        if let (Some(asset), Some(file)) = (deal.asset(), file) {
            self.check_file(deal, &asset, tx, file)?;
        }
        Ok(whole)
    }

    /// An output that a buyer spends. Its transaction has a block, so an exchange can only end with another block.
    pub(crate) fn coin_in_a_block(&self, coin: OutPoint) -> Outcome<TxOut> {
        let find = |waiting| node::coin(&self.desk.node, coin, waiting).map_err(|e| later(e.into()));
        match find(false)? {
            Some(found) => Ok(found.output),
            None if find(true)?.is_some() => Err(No::YoungHistory.into()),
            None => Err(No::Transaction(SPENT.into()).into()),
        }
    }

    /// The wallet has given the token to this transaction. From then on it sends the transaction by itself.
    pub(crate) fn has_given(&self, deal: &Deal, tx: Txid) -> Result<bool, SellerError> {
        let moves = self.desk.rgb.moves_of(&asset_id(&deal.offer().token))?;
        Ok(moves.iter().any(|moved| !moved.incoming && moved.txid == Some(tx.to_string())))
    }

    /// The wallet gives the token away, and the network gets the transaction. The answer stays a yes if the node refuses
    /// it now, because nobody can take the signature back.
    pub(crate) fn give_token(&mut self, deal: &Deal, tx: &Transaction) -> Result<Arc<Deal>, SellerError> {
        self.desk.rgb.save_exchange(tx, &asset_id(&deal.offer().token), self.shop.confirmations)?;
        self.desk.backup()?;
        self.send_exchange(tx)?;
        self.set_answer(deal, Answer::Yes)
    }

    /// False: the node does not take the transaction.
    fn send_exchange(&self, tx: &Transaction) -> Result<bool, SellerError> {
        if self.is_known(&tx.compute_txid()) {
            return Ok(true);
        }
        match self.desk.send(tx) {
            Err(SellerError::Node(SourceError::Refused { .. })) => Ok(false),
            sent => sent.map(|()| true),
        }
    }

    /// Sends the transaction of an exchange again that the network lost. The exchange has ended when a coin of the buyer
    /// is spent in a block with the confirmations of the settings: only then the signature is worth nothing, and the
    /// registrar still has the token.
    pub(crate) fn follow_exchange(&mut self, deal: &Arc<Deal>) -> Result<Option<String>, SellerError> {
        let Some(tx) = deal.payment() else { return Ok(None) };
        let mut is_spent = false;
        if !self.send_exchange(&tx)? {
            for input in &tx.input {
                is_spent |= node::is_spent(&self.desk.node, input.previous_output)?;
            }
        }
        if !is_spent {
            self.spent.remove(&deal.id);
            return Ok(None);
        }
        // blocks can have come behind the last look, also one with the exchange itself
        let seen = match self.spent.get(&deal.id) {
            // the other transaction has no other block as long as this one is in the chain
            Some(seen) if node::hash_at(&self.desk.node, seen.0)? == Some(seen.1) => *seen,
            _ => node::newest(&self.desk.node)?,
        };
        self.spent.insert(deal.id, seen);
        let is_deep = self.tip >= seen.0.saturating_add(self.shop.confirmations.into());
        if !is_deep || self.tip < deal.offer().pay_until {
            return Ok(None);
        }
        // with the entry the exchange is over, so the wallet and its copy have the token before
        self.desk.rgb.end_exchange(&tx.compute_txid())?;
        self.desk.backup()?;
        self.desk.write(Entry { goes_back: Some(SPENT_ELSEWHERE.into()), ..deal.entry.clone() })?;
        Ok(Some(format!("the exchange has ended: {SPENT_ELSEWHERE}")))
    }

    /// Ok if the coin with the token is unspent.
    pub(crate) fn has_token_coin(&self, first: &FirstCoin) -> Outcome<()> {
        let coin = node::coin(&self.desk.node, first.first_coin, true).map_err(|e| later(e.into()))?;
        coin.map(|_| ()).ok_or_else(|| No::Taken.into())
    }
}
