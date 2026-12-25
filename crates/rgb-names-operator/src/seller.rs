//! Makes the offers, checks the payments, and gives money back. One thread owns it, with the wallet and the files.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, PoisonError, RwLock};

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{BlockHash, Network, OutPoint, Transaction, Txid};
use rgb_lib::wallet::Invoice;
use rgb_lib::{Error as RgbError, TransferStatus};
use rgb_names::audit_log::{Id, Line};
use rgb_names::clock::now;
use rgb_names::offer::{Currency, Offer};
use rgb_names_chain::{Electrum, Limits, SourceError};
use rgb_names_verify::logs::Names;
use rgb_names_wallet::WalletError;
use rgb_names_wallet::rgb::check::{CheckedTransfer, SaleInvoice, TransferCheck, asset_id, transactions_in};
use rgb_names_wallet::rgb::sale::{PaymentOrder, Received, transaction_of};

use crate::desk::{Desk, SellerError};
use crate::keys::OwnKey;
use crate::next::{Facts, FirstCoinState, Next, Said};
use crate::node::{self, Judgement};
use crate::offers::{Answer, AppendForm, Deal, Entry, OrderForm, Payment, Refund, script_of};
use crate::sales::{Append, Board, LogState, Paid, Sales, SalesError, Status};
use crate::shop::{Held, Kind, No, Refusal, Shop, no_line};

/// A refund invoice stays valid for at least so many seconds behind the order.
const REFUND_TIME: u64 = 30 * 24 * 60 * 60;
/// The free outputs that the wallet keeps for refunds in an asset.
const OUTPUTS: u8 = 5;
/// The satoshis of such an output: a base, a part for the fee rate, and the least value.
const OUTPUT_BASE: u64 = 1_000;
const OUTPUT_SIZE: u64 = 300;
const LEAST_OUTPUT: u64 = 3_000;

pub const BEHIND: &str = "the Electrum server does not have the newest block of the node";

/// The answer of the seller, or the reason why it has none.
pub type Outcome<T> = Result<T, Refusal>;

/// A block that holds a transaction.
type Place = (u32, BlockHash);

/// The settings of a seller beside the shop.
pub struct Ways {
    pub network: Network,
    /// `host:port` of the Electrum server of the wallet.
    pub electrum: String,
    /// The fee rate of the refunds.
    pub fee_rate: u64,
    /// The least fee rate of a payment.
    pub lowest_fee_rate: u64,
}

pub struct Seller {
    shop: Arc<Shop>,
    ways: Ways,
    key: OwnKey,
    check: TransferCheck,
    pub(crate) desk: Desk,
    board: Board,
    /// The names that accepted payments hold, for every thread.
    held: Arc<RwLock<Arc<Held>>>,
    /// The newest block that the seller has looked at.
    tip: u32,
    pub(crate) seen: Option<BlockHash>,
    /// The blocks of payments and refunds, by their transactions.
    places: HashMap<Txid, Place>,
    /// The offers whose refund can only go on with a new block or a new transfer file.
    resting: HashSet<Id>,
}

/// Notes an error, and the wallet asks again.
fn later(e: SellerError) -> Refusal {
    Refusal::Later(e.to_string())
}

/// True if the transfer file is wrong and not a server silent.
fn is_wrong_file(e: &RgbError) -> bool {
    matches!(
        e,
        RgbError::InvalidConsignment
            | RgbError::AssetIdMismatch { .. }
            | RgbError::ConsignmentValidationFailed { .. }
            | RgbError::ConsignmentRejected { .. }
            | RgbError::OffchainTxidNotFound { .. }
            | RgbError::UnknownRgbSchema { .. }
            | RgbError::UnsupportedSchema { .. }
    )
}

impl Seller {
    pub fn new(shop: Arc<Shop>, ways: Ways, key: OwnKey, check: TransferCheck, desk: Desk, board: Board) -> Self {
        let (held, places, resting) = Default::default();
        Seller { shop, ways, key, check, desk, board, held, tip: 0, seen: None, places, resting }
    }

    pub fn held(&self) -> Arc<RwLock<Arc<Held>>> {
        self.held.clone()
    }

    fn holds(&self) -> Arc<Held> {
        self.held.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Looks where the payments and the refunds stand at this newest block. False: the Electrum server does not have the
    /// block yet, and the call comes again.
    pub fn see(&mut self, (tip, hash): Place) -> Result<bool, SellerError> {
        let found = Electrum::block_of(&self.ways.electrum, tip.into(), &Limits::default());
        let (_, there) = found.map_err(SellerError::Electrum)?;
        if there != Some(hash) {
            return Ok(false);
        }
        if self.shop.prices.values().any(|(currency, _)| matches!(currency, Currency::Asset(_))) {
            self.desk.follow()?;
        }
        self.tip = tip;
        for deal in self.desk.shelf.all() {
            if self.is_done(&deal) {
                continue;
            }
            let (payment, refund) = (deal.entry.payment.as_ref(), deal.entry.refund.as_ref());
            for tx in payment.map(|payment| payment.txid).into_iter().chain(refund.map(|refund| refund.txid)) {
                self.find(tx)?;
            }
        }
        self.seen = Some(hash);
        self.resting.clear();
        Ok(true)
    }

    /// Without the newest block of the node, the seller knows too little about its payments for a new answer.
    fn has_newest(&self) -> Outcome<()> {
        let newest = node::newest(&self.desk.node).map_err(|e| later(e.into()))?;
        if self.seen == Some(newest.1) { Ok(()) } else { Err(Refusal::Later(BEHIND.into())) }
    }

    /// Nothing happens to the offer any more: its append or its refund stands deep in the chain. An append whose line
    /// does not count gets a refund too.
    fn is_done(&self, deal: &Deal) -> bool {
        let is_deep = |height: u32| self.tip >= height.saturating_add(u32::from(self.shop.confirmations));
        let block = match (&deal.entry.refund, &deal.entry.goes_back) {
            (Some(refund), _) => self.place(&refund.txid),
            (None, Some(_)) => None,
            (None, None) => self.board.status().append(&deal.id).and_then(|begun| begun.block),
        };
        block.is_some_and(is_deep)
    }

    /// Finds the block of a transaction: the Electrum server names a height, and the own node has to have it there.
    fn find(&mut self, tx: Txid) -> Result<(), SellerError> {
        if let Some((height, hash)) = self.places.get(&tx)
            && node::hash_at(&self.desk.node, *height)? == Some(*hash)
        {
            return Ok(());
        }
        self.places.remove(&tx);
        if let Some(height) = self.desk.rgb.height_of(tx)?
            && height <= self.tip
            && let Some(hash) = node::block_with(&self.desk.node, height, tx)?
        {
            self.places.insert(tx, (height, hash));
        }
        Ok(())
    }

    fn place(&self, tx: &Txid) -> Option<u32> {
        self.places.get(tx).map(|(height, _)| *height)
    }

    /// What is known about an offer. The first coin counts as good until [`Seller::next`] asks for it.
    fn facts(&self, deal: &Deal, status: &Status) -> Facts {
        let payment = deal.entry.payment.as_ref();
        let said = payment.map_or(Said::Nothing, |payment| match payment.answer {
            Answer::YesNotSent => Said::YesOnDisk,
            Answer::Yes => Said::Yes,
            Answer::No(_) => Said::No,
        });
        Facts {
            tip: self.tip,
            confirmations: self.shop.confirmations.into(),
            pay_until: deal.offer().pay_until,
            append_until: deal.offer().append_until,
            said,
            paid_at: payment.and_then(|payment| self.place(&payment.txid)),
            first_coin: FirstCoinState::Good,
            has_append: status.state == LogState::Unknown || status.append(&deal.id).is_some(),
            goes_back: deal.entry.goes_back.is_some(),
        }
    }

    fn next(&self, deal: &Deal, status: &Status) -> Result<Next, SellerError> {
        let mut facts = self.facts(deal, status);
        if facts.next() == Next::Append
            && let Line::Sale { first, .. } = &deal.line
        {
            facts.first_coin = self.first_coin(first.first_coin)?;
        }
        Ok(facts.next())
    }

    fn first_coin(&self, coin: OutPoint) -> Result<FirstCoinState, SellerError> {
        let needed = u32::from(self.shop.confirmations);
        Ok(match node::coin(&self.desk.node, coin, true)? {
            Some(found) if found.confirmations >= needed => FirstCoinState::Good,
            Some(_) => FirstCoinState::Young,
            // without the waiting transactions the coin is still there
            None if node::coin(&self.desk.node, coin, false)?.is_some() => FirstCoinState::Young,
            None => FirstCoinState::Spent,
        })
    }

    /// Tells every thread what the accepted payments hold.
    pub fn publish(&mut self) {
        let status = self.board.status();
        let mut held = Held::default();
        for deal in self.desk.shelf.all() {
            if !self.facts(&deal, &status).holds_name() {
                continue;
            }
            held.waiting += u64::from(status.append(&deal.id).is_none());
            if !status.names.as_ref().is_some_and(|names| stands(names, &deal.line)) {
                held.names.insert(deal.offer().label.clone());
            }
        }
        *self.held.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(held);
    }

    /// The offer for an order: the one that the same order has, or a new one. Gives the signed text.
    pub fn order(&mut self, order: &OrderForm) -> Outcome<String> {
        let Some((wish, currency)) = order.read() else {
            return Err(Refusal::Later("the order has a wrong form".into()));
        };
        let status = self.board.status();
        if let Some(deal) = self.same(order, &status) {
            return Ok(deal.signed.write());
        }
        let plan = self.shop.plan(&wish, &status, &self.holds())?;
        let amount = self.shop.amount(&currency, wish.term).ok_or(No::Currency)?;
        if !self.is_refund(&currency, &order.refund) {
            return Err(No::Refund.into());
        }
        if let Kind::Sale(Some(first)) = wish.kind {
            let coin = node::coin(&self.desk.node, first.first_coin, true).map_err(|e| later(e.into()))?;
            coin.ok_or(No::FirstCoin)?;
        }
        if status.names.as_ref().map(|names| names.key) != Some(self.key.public().serialize()) {
            return Err(Refusal::Later("the log names another offer key than the file of this program".into()));
        }
        let (pay_to, receive) = self.receiver(&currency, amount).map_err(later)?;
        let offer = Offer {
            root: wish.root,
            label: wish.label,
            token: plan.token,
            end: plan.end,
            currency,
            amount,
            pay_to,
            refund: order.refund.clone(),
            pay_until: plan.pay_until,
            append_until: plan.append_until,
        };
        let signed = self.key.sign_offer(offer).map_err(|e| Refusal::Later(e.to_string()))?;
        let number = self.desk.shelf.all().last().map_or(1, |last| last.entry.number + 1);
        let offer = signed.write().lines().map(str::to_owned).collect();
        let (payment, append, goes_back, refund) = Default::default();
        let entry = Entry { number, order: order.clone(), offer, receive, payment, append, goes_back, refund };
        self.desk.write("a new offer", entry).map_err(later)?;
        Ok(signed.write())
    }

    /// The offer of the same order, if it has not ended and the offer key of the program signed it.
    fn same(&self, order: &OrderForm, status: &Status) -> Option<Arc<Deal>> {
        let tip = status.names.as_ref()?.tip;
        let key = self.key.public().serialize();
        let has_block = |tx: &Txid| self.place(tx).is_some();
        let is_open = |deal: &Deal| {
            let facts = self.facts(deal, status);
            let has_append = status.append(&deal.id).is_some_and(|begun| begun.block.is_some());
            let has_refund = deal.entry.refund.as_ref().is_some_and(|refund| has_block(&refund.txid));
            let waits = facts.holds_name() || facts.goes_back;
            !has_append && !has_refund && (tip < facts.pay_until || waits)
        };
        let all = self.desk.shelf.all().into_iter().rev();
        all.filter(|deal| deal.entry.order == *order).find(|deal| is_open(deal) && deal.signed.verify(&key).is_ok())
    }

    /// True if a refund in this currency can go there.
    fn is_refund(&self, currency: &Currency, receiver: &str) -> bool {
        let is_text = receiver.bytes().all(|byte| byte.is_ascii_graphic());
        let is_for = match currency {
            Currency::Bitcoin => script_of(currency, receiver, self.ways.network).is_some(),
            Currency::Asset(id) => {
                let end =
                    Invoice::new(receiver.to_owned()).ok().and_then(|data| data.invoice_data().expiration_timestamp);
                SaleInvoice::parse(receiver).is_ok_and(|invoice| invoice.is_for(id, self.ways.network))
                    && end.is_some_and(|end| end >= now().saturating_add(REFUND_TIME))
            }
        };
        is_text && is_for
    }

    /// A new address or invoice that stands in no offer. A wallet from an older backup can give one again.
    fn receiver(&mut self, currency: &Currency, amount: u64) -> Result<(String, Option<i32>), SellerError> {
        let used: BTreeSet<_> = self.desk.shelf.all().iter().map(|deal| deal.script.clone()).collect();
        loop {
            let (receiver, receive) = match currency {
                Currency::Bitcoin => (self.desk.address()?, None),
                Currency::Asset(id) => {
                    let (invoice, receive) = self.desk.invoice(&asset_id(id), amount, self.shop.confirmations)?;
                    (invoice, Some(receive))
                }
            };
            let script = script_of(currency, &receiver, self.ways.network)
                .ok_or_else(|| SellerError::Other("the wallet gives an unknown address".into()))?;
            if !used.contains(&script) {
                return Ok((receiver, receive));
            }
        }
    }

    /// Checks the payment of an offer and keeps the answer. The answer itself follows from the offer that this gives.
    pub fn pay(&mut self, id: &Id, tx: &Transaction, file: Option<&[u8]>) -> Outcome<Arc<Deal>> {
        let deal = self.desk.shelf.get(id).ok_or(No::NoOffer)?;
        let txid = tx.compute_txid();
        if let Some(payment) = &deal.entry.payment {
            if payment.txid != txid {
                return Err(No::Paid.into());
            }
            return match payment.answer {
                Answer::YesNotSent => self.has_newest().and_then(|()| self.send(&deal).map_err(later)),
                Answer::Yes => Ok(deal),
                Answer::No(_) => {
                    self.keep_file(&deal, file).map_err(later)?;
                    Ok(deal)
                }
            };
        }
        self.has_newest()?;
        // the change of the wallet can stand at the address of an offer
        if deal.satoshis(tx) > 0 && self.made(txid).map_err(later)? {
            return Err(No::Coin.into());
        }
        let checked = self.check(&deal, tx, file);
        let answer = match checked {
            Ok(()) => Answer::YesNotSent,
            Err(Refusal::No(no)) if deal.satoshis(tx) > 0 => Answer::No(no.to_string()),
            // without an output for the operator there is nothing to remember
            Err(why) => return Err(why),
        };
        // the block of a late payment can stand in the chain already
        let is_yes = answer == Answer::YesNotSent;
        self.keep_file(&deal, file).map_err(later)?;
        let payment = Some(Payment { txid, transaction: serialize_hex(tx), answer });
        let entry = Entry { payment, ..deal.entry.clone() };
        let deal = self.desk.write("the answer to a payment", entry).map_err(later)?;
        self.find(txid).map_err(later)?;
        if is_yes { self.send(&deal).map_err(later) } else { Ok(deal) }
    }

    /// Keeps the transfer file of a payment in an asset. The last one counts, as long as no refund has begun.
    fn keep_file(&mut self, deal: &Deal, file: Option<&[u8]>) -> Result<(), SellerError> {
        let (Some(file), Some(_), None) = (file, deal.asset(), &deal.entry.refund) else { return Ok(()) };
        if self.desk.shelf.transfer(&deal.id).is_ok_and(|kept| kept == file) {
            return Ok(());
        }
        self.resting.remove(&deal.id);
        self.desk.write_transfer(&deal.id, file)
    }

    /// The checks of a payment, the cheap ones first.
    fn check(&self, deal: &Deal, tx: &Transaction, file: Option<&[u8]>) -> Outcome<()> {
        let status = self.board.status();
        let (offer, held) = (deal.offer(), self.holds());
        let Some(names) = &status.names else { return Err(Refusal::Later("the log is not read yet".into())) };
        if names.tip >= offer.pay_until {
            return Err(No::Late.into());
        }
        self.shop.writes(&status, &held)?;
        if held.names.contains(&offer.label) {
            return Err(No::Taken.into());
        }
        if let Some(Err(why)) = status.check(&deal.line) {
            return Err(no_line(why).into());
        }
        // another renewal can have taken a part of the blocks that this one sells
        if let Line::Renewal { label, end, .. } = &deal.line
            && let Some(held) = names.later.names.get(label)
            && held.end.saturating_add(deal.entry.order.term) != *end
        {
            return Err(No::Line.into());
        }
        let is_exact = |sum: u64| if deal.asset().is_some() { sum > 0 } else { sum == offer.amount };
        let mut own = tx.output.iter().filter(|output| output.script_pubkey == deal.script);
        if !own.any(|output| is_exact(output.value.to_sat())) {
            return Err(No::Amount.into());
        }
        if self.spends_a_paid_coin(tx, &status) {
            return Err(No::Coin.into());
        }
        match node::judge(&self.desk.node, tx).map_err(|e| later(e.into()))? {
            Judgement::Refused(reason) => return Err(No::Transaction(reason).into()),
            Judgement::Good { fee, size } if fee < self.ways.lowest_fee_rate.saturating_mul(size) => {
                return Err(No::LowFee.into());
            }
            Judgement::Good { .. } | Judgement::InChain => {}
        }
        match (deal.asset(), file) {
            (Some(asset), Some(file)) => self.check_file(deal, &asset, tx, file),
            (Some(_), None) => Err(No::Consignment.into()),
            (None, _) => Ok(()),
        }
    }

    fn spends_a_paid_coin(&self, tx: &Transaction, status: &Status) -> bool {
        let coins: BTreeSet<_> = tx.input.iter().map(|input| input.previous_output).collect();
        let is_accepted = |deal: &Arc<Deal>| self.facts(deal, status).holds_name();
        let payments = self.desk.shelf.all().into_iter().filter(is_accepted).filter_map(|deal| deal.payment());
        payments.into_iter().any(|other| other.input.iter().any(|input| coins.contains(&input.previous_output)))
    }

    /// Checks the units of a payment in an asset.
    fn check_file(&self, deal: &Deal, asset: &Id, tx: &Transaction, file: &[u8]) -> Outcome<()> {
        if !self.has_receive(deal).map_err(later)? {
            return Err(No::NoOffer.into());
        }
        match self.read_file(deal, asset, tx, file).map_err(later)? {
            None => Err(No::Consignment.into()),
            Some(found) if !found.young.is_empty() => Err(No::YoungHistory.into()),
            Some(found) if found.units != deal.offer().amount => Err(No::Amount.into()),
            Some(_) => Ok(()),
        }
    }

    /// Reads the transfer file of a payment. None: it is not valid, or the payment also goes to another offer.
    fn read_file(
        &self,
        deal: &Deal,
        asset: &Id,
        tx: &Transaction,
        file: &[u8],
    ) -> Result<Option<CheckedTransfer>, SellerError> {
        let io = |e: std::io::Error| SellerError::Other(e.to_string());
        let kept = tempfile::NamedTempFile::new().map_err(io)?;
        std::fs::write(kept.path(), file).map_err(io)?;
        match self.check.read(kept.path(), asset, tx, &deal.script) {
            Err(e) if is_wrong_file(&e) => Ok(None),
            Err(e) => Err(e.into()),
            Ok(found) => Ok((!self.pays_another(deal, tx)?).then_some(found)),
        }
    }

    /// The payment also goes to another offer whose receive is still open, and that offer has another payment.
    fn pays_another(&self, deal: &Deal, tx: &Transaction) -> Result<bool, SellerError> {
        let txid = Some(tx.compute_txid());
        for other in self.also_paid(deal, std::slice::from_ref(tx))? {
            if other.entry.payment.as_ref().map(|payment| payment.txid) != txid {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The other offers that these transactions pay and whose receive is still open.
    fn also_paid(&self, deal: &Deal, txs: &[Transaction]) -> Result<Vec<Arc<Deal>>, SellerError> {
        let scripts: BTreeSet<_> = txs.iter().flat_map(|tx| &tx.output).map(|output| &output.script_pubkey).collect();
        let mut found = vec![];
        for other in self.desk.shelf.all() {
            if other.id != deal.id
                && scripts.contains(&other.script)
                && let Some(receive) = other.entry.receive
                && self.desk.rgb.status(receive)? == Some(TransferStatus::WaitingCounterparty)
            {
                found.push(other);
            }
        }
        Ok(found)
    }

    /// Transfer files with their receives that the wallet has to take before this one. It ends each other open receive that
    /// the history of a file pays, so a payment that can still go back comes first, and one with a shorter history before
    /// a longer one. An offer without a good payment in a block loses its receive.
    fn earlier(&self, deal: &Deal, file: &[u8]) -> Result<Vec<(Vec<u8>, i32)>, SellerError> {
        let mut found = vec![];
        for other in self.also_paid(deal, &transactions_in(file)?)? {
            let (Some(receive), Some(asset), Some(tx)) = (other.entry.receive, other.asset(), other.payment()) else {
                continue;
            };
            let Ok(kept) = self.desk.shelf.transfer(&other.id) else { continue };
            let has_block = self.place(&tx.compute_txid()).is_some();
            if has_block && self.read_file(&other, &asset, &tx, &kept)?.is_some_and(|found| found.units > 0) {
                found.push((transactions_in(&kept)?.len(), kept, receive));
            }
        }
        found.sort_by_key(|(length, ..)| *length);
        Ok(found.into_iter().map(|(_, kept, receive)| (kept, receive)).collect())
    }

    /// The wallet knows the transaction as its own. It never pays for an offer.
    fn made(&mut self, tx: Txid) -> Result<bool, SellerError> {
        Ok(self.refunds().contains(&tx) || self.desk.rgb.made(tx)?)
    }

    /// The refunds that stand on the disk.
    fn refunds(&self) -> BTreeSet<Txid> {
        self.desk.shelf.all().iter().filter_map(|deal| Some(deal.entry.refund.as_ref()?.txid)).collect()
    }

    /// The payment in its block spends an output of the wallet, which a wallet from an older backup does not know.
    fn is_own(&self, payment: Txid) -> Result<bool, SellerError> {
        let place =
            self.places.get(&payment).ok_or_else(|| SellerError::NextBlock("the payment has no block".into()))?;
        let spent = node::spent_scripts(&self.desk.node, payment, place.1)?;
        let spent =
            spent.ok_or_else(|| SellerError::NextBlock("the node does not show what the payment spends".into()))?;
        Ok(self.desk.rgb.owns_any(&spent)?)
    }

    /// True if the wallet has the receive of the offer. A wallet from an older backup can lack it, or use its number for
    /// a later offer.
    fn has_receive(&self, deal: &Deal) -> Result<bool, SellerError> {
        let Some(receive) = deal.entry.receive else { return Ok(false) };
        let is_later =
            |other: &Arc<Deal>| other.entry.receive == Some(receive) && other.entry.number > deal.entry.number;
        Ok(!self.desk.shelf.all().iter().any(is_later) && self.desk.rgb.status(receive)?.is_some())
    }

    /// The node has the payment in a block or in its mempool.
    fn is_sent(&self, deal: &Deal) -> Result<bool, SellerError> {
        let Some(coin) = deal.paid_coins().into_iter().next() else { return Ok(false) };
        Ok(node::coin(&self.desk.node, coin.outpoint, true)?.is_some())
    }

    /// Goes on behind a yes on the disk: the wallet takes the payment, the copy gets the wallet, and the network gets the
    /// payment. The yes counts only then.
    fn send(&mut self, deal: &Arc<Deal>) -> Result<Arc<Deal>, SellerError> {
        let damaged = || SellerError::Other("the entry has no readable payment".into());
        let (tx, offer) = (deal.payment().ok_or_else(damaged)?, deal.offer());
        if !self.is_sent(deal)? && node::newest(&self.desk.node)?.0 >= offer.pay_until {
            return self.set_answer(deal, Answer::No(No::Late.to_string()));
        }
        if let Some(receive) = deal.entry.receive
            && !self.take(deal, receive)?.is_some_and(|taken| taken.units == offer.amount)
        {
            return self.set_answer(deal, Answer::No(No::Consignment.to_string()));
        }
        self.desk.backup()?;
        if !self.is_sent(deal)? {
            match self.desk.send(&tx) {
                Err(SellerError::Node(SourceError::Refused { message, .. })) => {
                    return self.set_answer(deal, Answer::No(No::Transaction(message).to_string()));
                }
                sent => sent?,
            }
        }
        self.set_answer(deal, Answer::Yes)
    }

    /// The wallet gets the transfer file of a payment, if its receive still waits for one. None: the receive has refused
    /// it, or has taken another payment.
    fn take(&mut self, deal: &Deal, receive: i32) -> Result<Option<Received>, SellerError> {
        let waits =
            |found: &Option<Received>| found.is_some_and(|found| found.status == TransferStatus::WaitingCounterparty);
        let mut found = self.desk.rgb.receive_of(receive)?;
        if waits(&found) {
            let file = self.desk.shelf.transfer(&deal.id)?;
            for (kept, receive) in self.earlier(deal, &file)? {
                // the file before this one can be the file of this receive too
                if waits(&self.desk.rgb.receive_of(receive)?) {
                    self.desk.take(&kept, receive)?;
                }
            }
            self.desk.take(&file, receive)?;
            found = self.desk.rgb.receive_of(receive)?;
        }
        if waits(&found) {
            return Err(SellerError::Other("the wallet has not looked at the payment yet".into()));
        }
        let payment = deal.entry.payment.as_ref().map(|payment| payment.txid);
        Ok(found.filter(|found| found.is_taken() && found.txid == payment))
    }

    fn set_answer(&mut self, deal: &Deal, answer: Answer) -> Result<Arc<Deal>, SellerError> {
        let mut entry = deal.entry.clone();
        if let Some(payment) = &mut entry.payment {
            payment.answer = answer;
        }
        self.desk.write("the answer to a sent payment", entry)
    }

    /// Does the next thing for each offer that the seller can do alone. Gives a line for the person about each, and an
    /// error if it has to come again.
    pub fn turn(&mut self) -> Vec<Result<String, String>> {
        let (status, mut lines) = (self.board.status(), vec![]);
        for deal in self.desk.shelf.all() {
            if self.desk.is_stopped() || self.is_done(&deal) || self.resting.contains(&deal.id) {
                continue;
            }
            let name = format!("{} ({})", deal.offer().label, deal.id.as_hex());
            let done = self.next(&deal, &status).and_then(|next| match next {
                Next::Wait | Next::Append => self.send_again(&deal).map(|()| None),
                Next::Send => self.send(&deal).map(|deal| match &deal.entry.payment {
                    Some(Payment { answer: Answer::No(why), .. }) => Some(format!("the payment gets a no: {why}")),
                    _ => Some("the payment is in the network".into()),
                }),
                Next::GiveBack(why) => {
                    let done = self.give_back_now(&deal, &why.to_string());
                    if matches!(done, Ok(None) | Err(SellerError::NextBlock(_))) {
                        self.resting.insert(deal.id);
                    }
                    done
                }
            });
            match done {
                Ok(None) => {}
                Ok(Some(line)) | Err(SellerError::NextBlock(line)) => lines.push(Ok(format!("{name}: {line}"))),
                Err(e) => lines.push(Err(format!("{name}: {e}"))),
            }
        }
        lines
    }

    /// Sends an accepted payment in time again that the network lost.
    fn send_again(&mut self, deal: &Deal) -> Result<(), SellerError> {
        let Some(payment) = &deal.entry.payment else { return Ok(()) };
        let is_open = payment.answer == Answer::Yes && self.tip < deal.offer().pay_until;
        let Some(tx) = deal.payment().filter(|_| is_open && !self.is_known(&payment.txid)) else { return Ok(()) };
        match self.desk.send(&tx) {
            // another transaction spends its coins
            Err(SellerError::Node(SourceError::Refused { .. })) => Ok(()),
            sent => sent,
        }
    }

    /// A block has the transaction, or it waits for one.
    fn is_known(&self, tx: &Txid) -> bool {
        self.place(tx).is_some() || matches!(node::entry(&self.desk.node, *tx), Ok(Some(_)))
    }

    /// Gives a payment back, one step after the other. None: there is nothing new to tell.
    fn give_back_now(&mut self, deal: &Arc<Deal>, why: &str) -> Result<Option<String>, SellerError> {
        let known = deal.entry.refund.clone();
        if known.as_ref().is_some_and(|refund| refund.is_sent && self.is_known(&refund.txid)) {
            return Ok(None);
        }
        if known.is_none()
            && let Some(payment) = &deal.entry.payment
            && self.is_own(payment.txid)?
        {
            let entry = Entry { payment: None, goes_back: None, ..deal.entry.clone() };
            self.desk.write("a transaction of the wallet is no payment", entry)?;
            return Ok(Some(format!("{} is a transaction of the wallet itself, so nothing goes back", payment.txid)));
        }
        let mut deal = deal.clone();
        let is_new = deal.entry.goes_back.is_none();
        if is_new {
            let entry = Entry { goes_back: Some(why.into()), ..deal.entry.clone() };
            deal = self.desk.write("the decision for a refund", entry)?;
        }
        let refund = match known {
            Some(refund) if deal.asset().is_some() || self.is_known(&refund.txid) => refund,
            // all refunds of a payment in bitcoin spend the same output, so a new one can follow one that the node refuses
            Some(refund) if self.refusal(&refund)?.is_none() => refund,
            known => {
                let signed = match deal.asset() {
                    Some(asset) => Some(self.begin_asset(&deal, &asset)?),
                    None => self.begin_bitcoin(&deal)?,
                };
                let Some(signed) = signed else {
                    let is_told = !is_new && known.is_none();
                    let line = "the payment is too small for a refund";
                    return if is_told { Ok(None) } else { Err(SellerError::NextBlock(line.into())) };
                };
                let refund = Refund { txid: transaction_of(&signed)?.compute_txid(), signed, is_sent: false };
                match known.filter(|known| known.txid == refund.txid) {
                    Some(known) => known,
                    None => {
                        let entry = Entry { refund: Some(refund.clone()), ..deal.entry.clone() };
                        deal = self.desk.write("a signed refund", entry)?;
                        refund
                    }
                }
            }
        };
        match deal.asset().filter(|_| !refund.is_sent) {
            Some(asset) => self.send_units(&deal, &asset, &refund)?,
            // a stop came behind the sending
            None if self.is_known(&refund.txid) => {}
            None => {
                if let Some(reason) = self.refusal(&refund)? {
                    let line = format!("the node refuses the refund {}: {reason}", refund.txid);
                    return Err(SellerError::NextBlock(line));
                }
                self.desk.end_bitcoin(&transaction_of(&refund.signed)?)?;
            }
        }
        if refund.is_sent {
            return Ok(None);
        }
        let entry = Entry { refund: Some(Refund { is_sent: true, ..refund.clone() }), ..deal.entry.clone() };
        self.desk.write("a sent refund", entry)?;
        let why = deal.entry.goes_back.clone().unwrap_or_default();
        Ok(Some(format!("the payment goes back with {}: {why}", refund.txid)))
    }

    /// Why the node would not take a refund.
    fn refusal(&self, refund: &Refund) -> Result<Option<String>, SellerError> {
        Ok(node::refusal(&self.desk.node, &transaction_of(&refund.signed)?)?)
    }

    /// Signs the refund of a payment in bitcoin. It spends the payment itself, so nothing else can take its coin away, and
    /// two of them can never both have a block. None: the payment is too small.
    fn begin_bitcoin(&mut self, deal: &Deal) -> Result<Option<String>, SellerError> {
        let to = script_of(&Currency::Bitcoin, &deal.offer().refund, self.ways.network)
            .ok_or_else(|| SellerError::Other("the offer has no readable refund address".into()))?;
        // a wallet from an older backup gives its later addresses out again
        for _ in self.desk.shelf.all() {
            if self.desk.rgb.owns_any(std::slice::from_ref(&deal.script))? {
                break;
            }
            self.desk.address()?;
        }
        self.desk.begin_bitcoin(&deal.paid_coins(), &to, self.ways.fee_rate)
    }

    /// Signs the refund of a payment in an asset with all its units, as soon as the wallet has them.
    fn begin_asset(&mut self, deal: &Deal, asset: &Id) -> Result<String, SellerError> {
        let next_block = |line: &str| SellerError::NextBlock(line.into());
        let Some(receive) = deal.entry.receive.filter(|_| self.has_receive(deal).unwrap_or(false)) else {
            return Err(next_block("the wallet does not have the receive of the payment"));
        };
        if self.desk.rgb.status(receive)? == Some(TransferStatus::WaitingCounterparty) {
            // the receive takes only one file, and the buyer can still bring a better one
            let Ok(file) = self.desk.shelf.transfer(&deal.id) else {
                return Err(next_block("the payment has no transfer file"));
            };
            let tx = deal.payment().ok_or_else(|| SellerError::Other("the entry has no readable payment".into()))?;
            if !self.read_file(deal, asset, &tx, &file)?.is_some_and(|found| found.units > 0) {
                return Err(next_block(
                    "the transfer file does not give the units to this offer alone, in one allocation",
                ));
            }
        }
        let Some(mut taken) = self.take(deal, receive)? else {
            return Err(next_block("the wallet did not take the payment"));
        };
        if taken.status != TransferStatus::Settled {
            self.desk.follow()?;
            taken = self.desk.rgb.receive_of(receive)?.unwrap_or(taken);
        }
        if taken.status != TransferStatus::Settled {
            return Err(SellerError::Other(format!("the wallet does not have the units yet: {:?}", taken.status)));
        }
        if !self.has_firm_outputs()? {
            return Err(next_block("the refund waits, because an output of the wallet has no block yet"));
        }
        let to = SaleInvoice::parse(&deal.offer().refund)?.recipient_id;
        // a stop left this one behind
        if let Some(sent) = self.desk.rgb.payment_to(&to)?
            && sent.status == TransferStatus::Initiated
            && !sent.txid.is_some_and(|tx| self.refunds().contains(&tx))
        {
            self.desk.drop_asset(sent.batch)?;
        }
        let order = PaymentOrder {
            asset_id: &asset_id(asset),
            units: taken.units,
            invoice: &deal.offer().refund,
            confirmations: self.shop.confirmations,
            fee_rate: self.ways.fee_rate,
            at_once: true,
        };
        match self.desk.begin_asset(&order) {
            Err(SellerError::Wallet(WalletError::Rgb(RgbError::InsufficientAllocationSlots))) => {
                self.keep_outputs()?;
                self.desk.begin_asset(&order)
            }
            begun => begun,
        }
    }

    /// Nobody else can take away a free output of the wallet: each one has a block, or the wallet made it. A refund can
    /// spend one, and leave its change in units there.
    fn has_firm_outputs(&mut self) -> Result<bool, SellerError> {
        for coin in self.desk.rgb.free_outputs(true)? {
            let has_block = node::coin(&self.desk.node, coin, true)?.is_some_and(|coin| coin.confirmations > 0);
            if !has_block && !self.made(coin.txid)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Sends a refund in an asset for the first time, and keeps its transfer file for the buyer.
    fn send_units(&mut self, deal: &Deal, asset: &Id, refund: &Refund) -> Result<(), SellerError> {
        self.desk.backup()?;
        self.desk.end_asset(&refund.signed)?;
        let to = SaleInvoice::parse(&deal.offer().refund)?.recipient_id;
        let sent = self.desk.rgb.payment_to(&to)?.filter(|sent| sent.txid == Some(refund.txid));
        let sent = sent.ok_or_else(|| SellerError::Other("the wallet does not know the refund".into()))?;
        let files = self.desk.rgb.payment_files(&asset_id(asset), &sent)?;
        self.desk.write_refund(&deal.id, &files.consignment)
    }

    /// Keeps free outputs in the wallet for the refunds in an asset. Gives the number of new ones.
    pub fn keep_outputs(&mut self) -> Result<u8, SellerError> {
        let value = OUTPUT_BASE.saturating_add(OUTPUT_SIZE.saturating_mul(self.ways.fee_rate)).max(LEAST_OUTPUT);
        let (value, rate) = (u32::try_from(value).unwrap_or(u32::MAX), self.ways.fee_rate);
        // without a coin the wallet only says if it has enough
        match self.desk.rgb.create_outputs(&[], OUTPUTS, value, true, rate) {
            Err(RgbError::InsufficientBitcoins { .. }) => {}
            enough => return Ok(enough?),
        }
        let coins = self.free_coins()?;
        let count = self.desk.outputs(&coins, OUTPUTS, value, rate)?;
        // a lost wallet would not know its own change
        self.desk.backup()?;
        Ok(count)
    }

    /// The bitcoin of the wallet without the payments that can still go back.
    fn free_coins(&mut self) -> Result<Vec<OutPoint>, SellerError> {
        let deals = self.desk.shelf.all();
        let open: BTreeSet<_> = deals.iter().filter(|deal| !self.is_done(deal)).map(|deal| &deal.script).collect();
        let mut free = vec![];
        for coin in self.desk.rgb.all_coins()? {
            if !open.contains(&coin.output.script_pubkey) || self.made(coin.outpoint.txid)? {
                free.push(coin.outpoint);
            }
        }
        Ok(free)
    }
}

/// The list has this line, also in an append that waits.
fn stands(names: &Names, line: &Line) -> bool {
    let held = line.label().and_then(|label| Some((label, names.later.names.get(label)?)));
    held.is_some_and(|(label, held)| match line {
        Line::Sale { first, end, .. } => held.first == *first && held.end >= *end,
        Line::Renewal { token, end, .. } => {
            held.end >= *end && names.token(label, held).is_ok_and(|own| own.to_byte_array() == *token)
        }
        Line::Key(_) | Line::Settings { .. } => false,
    })
}

impl From<SellerError> for SalesError {
    fn from(e: SellerError) -> Self {
        SalesError(e.to_string())
    }
}

impl Sales for Seller {
    fn paid(&mut self, _names: &Names) -> Result<Vec<Paid>, SalesError> {
        let status = self.board.status();
        let mut paid = vec![];
        for deal in self.desk.shelf.all() {
            if self.is_done(&deal) || self.next(&deal, &status)? != Next::Append {
                continue;
            }
            // the block can have left the chain since the last look
            let place = deal.entry.payment.as_ref().and_then(|payment| self.places.get(&payment.txid));
            let Some((height, hash)) = place else { continue };
            if node::hash_at(&self.desk.node, *height).map_err(SellerError::from)? == Some(*hash) {
                paid.push(Paid { offer: deal.id, line: deal.line.clone(), append_until: deal.offer().append_until });
            }
        }
        Ok(paid)
    }

    fn answer(&mut self, offer: &Id, append: &Append) -> Result<(), SalesError> {
        let deal = self.deal(offer)?;
        let append = AppendForm { txid: append.txid, file: BASE64_STANDARD.encode(&append.file) };
        if deal.entry.append.as_ref() != Some(&append) {
            self.desk.write("the append for the buyer", Entry { append: Some(append), ..deal.entry.clone() })?;
        }
        Ok(())
    }

    fn give_back(&mut self, offer: &Id, reason: &str) -> Result<(), SalesError> {
        let deal = self.deal(offer)?;
        if deal.entry.goes_back.is_none() {
            let entry = Entry { goes_back: Some(reason.into()), ..deal.entry.clone() };
            self.desk.write("the decision for a refund", entry)?;
        }
        Ok(())
    }
}

impl Seller {
    fn deal(&self, offer: &Id) -> Result<Arc<Deal>, SalesError> {
        let found = self.desk.shelf.get(offer);
        found.ok_or_else(|| SalesError(format!("no file has the offer {}", offer.as_hex())))
    }
}
