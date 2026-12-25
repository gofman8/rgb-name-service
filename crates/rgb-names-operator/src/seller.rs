//! Makes the offers, checks the payments, and gives money back. One thread owns it, with the wallet and the files.
use std::collections::{BTreeSet, HashMap};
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
use rgb_names_wallet::rgb::check::{SaleInvoice, TransferCheck, asset_id};
use rgb_names_wallet::rgb::sale::{PaymentOrder, transaction_of};

use crate::desk::{Desk, SellerError};
use crate::fees::DUST;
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
/// The virtual size of a refund in bitcoin with some reserve, for the first look at its fee.
const REFUND_SIZE: u64 = 200;
/// The looks at the fee of a refund. The fee depends on the coins, and these depend on the amount.
const FEE_LOOKS: usize = 3;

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
    /// The blocks of payments and refunds, by their transactions.
    places: HashMap<Txid, Place>,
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
        let (held, places) = Default::default();
        Seller { shop, ways, key, check, desk, board, held, tip: 0, places }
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
        let (_, there) = Electrum::block_of(&self.ways.electrum, tip.into(), &Limits::default())?;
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
        Ok(true)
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
                Answer::YesNotSent => self.send(&deal).map_err(later),
                Answer::Yes => Ok(deal),
                Answer::No(_) => {
                    self.keep_file(&deal, file).map_err(later)?;
                    Ok(deal)
                }
            };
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
        let io = |e: std::io::Error| Refusal::Later(e.to_string());
        let kept = tempfile::NamedTempFile::new().map_err(io)?;
        std::fs::write(kept.path(), file).map_err(io)?;
        match self.check.read(kept.path(), asset, tx, &deal.script, false) {
            Err(e) if is_wrong_file(&e) => Err(No::Consignment.into()),
            Err(e) => Err(later(e.into())),
            Ok(found) if !found.young.is_empty() => Err(No::YoungHistory.into()),
            Ok(found) if found.units != deal.offer().amount => Err(No::Amount.into()),
            Ok(_) => Ok(()),
        }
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
        let Some(output) = deal.paid_output() else { return Ok(false) };
        Ok(node::coin(&self.desk.node, output, true)?.is_some())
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
            && self.desk.rgb.status(receive)? == Some(TransferStatus::WaitingCounterparty)
        {
            let file = self.desk.shelf.transfer(&deal.id)?;
            let state = self.desk.take(&file, receive)?;
            let is_taken = matches!(
                state,
                Some(TransferStatus::WaitingBroadcast | TransferStatus::WaitingConfirmations | TransferStatus::Settled)
            );
            if !is_taken {
                return Err(SellerError::Other(format!("the wallet does not take the payment: {state:?}")));
            }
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
            if self.desk.is_stopped() || self.is_done(&deal) {
                continue;
            }
            let name = format!("{} ({})", deal.offer().label, deal.id.as_hex());
            let done = self.next(&deal, &status).and_then(|next| match next {
                Next::Wait | Next::Append => self.send_again(&deal).map(|()| None),
                Next::Send => self.send(&deal).map(|_| Some("the payment is in the network".into())),
                Next::TurnToNo => {
                    let no = Answer::No(No::Late.to_string());
                    self.set_answer(&deal, no).map(|_| Some("the last payment block came before the payment".into()))
                }
                Next::GiveBack(why) => self.give_back_now(&deal, &why.to_string()),
            });
            match done {
                Ok(None) => {}
                Ok(Some(line)) => lines.push(Ok(format!("{name}: {line}"))),
                Err(e) => lines.push(Err(format!("{name}: {e}"))),
            }
        }
        lines
    }

    /// Sends an accepted payment in time or a refund again that the network lost.
    fn send_again(&mut self, deal: &Deal) -> Result<(), SellerError> {
        let Some(payment) = &deal.entry.payment else { return Ok(()) };
        let is_open = payment.answer == Answer::Yes && self.tip < deal.offer().pay_until;
        let refund = deal.entry.refund.as_ref().filter(|refund| refund.is_sent && self.place(&refund.txid).is_none());
        let tx = match refund {
            Some(refund) => Some(transaction_of(&refund.signed)?),
            None if is_open && self.place(&payment.txid).is_none() => deal.payment(),
            None => None,
        };
        let Some(tx) = tx.filter(|tx| !matches!(node::entry(&self.desk.node, tx.compute_txid()), Ok(Some(_)))) else {
            return Ok(());
        };
        match self.desk.send(&tx) {
            // another transaction spends its coins
            Err(SellerError::Node(SourceError::Refused { .. })) => Ok(()),
            sent => sent,
        }
    }

    /// Gives a payment back, one step after the other. None: the refund is sent, or it waits.
    fn give_back_now(&mut self, deal: &Arc<Deal>, why: &str) -> Result<Option<String>, SellerError> {
        let mut deal = deal.clone();
        if deal.entry.goes_back.is_none() {
            let entry = Entry { goes_back: Some(why.into()), ..deal.entry.clone() };
            deal = self.desk.write("the decision for a refund", entry)?;
        }
        let refund = match &deal.entry.refund {
            Some(refund) if refund.is_sent => return self.send_again(&deal).map(|()| None),
            Some(refund) => refund.clone(),
            None => {
                let signed = match deal.asset() {
                    Some(asset) => self.begin_asset(&deal, &asset)?,
                    None => self.begin_bitcoin(&deal)?,
                };
                let refund = Refund { txid: transaction_of(&signed)?.compute_txid(), signed, is_sent: false };
                let entry = Entry { refund: Some(refund.clone()), ..deal.entry.clone() };
                deal = self.desk.write("a signed refund", entry)?;
                refund
            }
        };
        self.desk.backup()?;
        match deal.asset() {
            Some(asset) => {
                self.desk.end_asset(&refund.signed)?;
                let to = SaleInvoice::parse(&deal.offer().refund)?.recipient_id;
                let sent = self.desk.rgb.payment_to(&to)?.filter(|sent| sent.txid == Some(refund.txid));
                let sent = sent.ok_or_else(|| SellerError::Other("the wallet does not know the refund".into()))?;
                let files = self.desk.rgb.payment_files(&asset_id(&asset), &sent)?;
                self.desk.write_refund(&deal.id, &files.consignment)?;
            }
            None => self.desk.end_bitcoin(&refund.signed)?,
        }
        let entry = Entry { refund: Some(Refund { is_sent: true, ..refund.clone() }), ..deal.entry.clone() };
        self.desk.write("a sent refund", entry)?;
        let why = deal.entry.goes_back.clone().unwrap_or_default();
        Ok(Some(format!("the payment goes back with {}: {why}", refund.txid)))
    }

    /// The refunds that stand on the disk.
    fn refunds(&self) -> BTreeSet<Txid> {
        self.desk.shelf.all().iter().filter_map(|deal| Some(deal.entry.refund.as_ref()?.txid)).collect()
    }

    /// Signs the refund of a payment in bitcoin: its amount less the fee.
    fn begin_bitcoin(&mut self, deal: &Deal) -> Result<String, SellerError> {
        // a stop left these behind
        let known = self.refunds();
        for tx in self.desk.rgb.open_bitcoin()?.into_iter().filter(|tx| !known.contains(tx)) {
            self.desk.drop_bitcoin(tx)?;
        }
        self.desk.rgb.sync_bitcoin()?;
        let (to, rate) = (&deal.offer().refund, self.ways.fee_rate);
        let paid = deal.payment().map_or(0, |tx| deal.satoshis(&tx));
        let rest = |fee: u64| {
            let rest = paid.checked_sub(fee).filter(|rest| *rest >= DUST);
            rest.ok_or_else(|| SellerError::Other(format!("the payment of {paid} sat is too small for a refund")))
        };
        let mut fee = rate.saturating_mul(REFUND_SIZE);
        for _ in 0..FEE_LOOKS {
            let needed = self.desk.rgb.bitcoin_fee(to, rest(fee)?, rate)?;
            if needed == fee {
                break;
            }
            fee = needed;
        }
        self.desk.begin_bitcoin(to, rest(fee)?, rate)
    }

    /// Signs the refund of a payment in an asset with all its units, as soon as the wallet has them.
    fn begin_asset(&mut self, deal: &Deal, asset: &Id) -> Result<String, SellerError> {
        let Some(receive) = deal.entry.receive.filter(|_| self.has_receive(deal).unwrap_or(false)) else {
            return Err(SellerError::Other("the wallet does not have the receive of the payment".into()));
        };
        if self.desk.rgb.status(receive)? == Some(TransferStatus::WaitingCounterparty) {
            let file = self.desk.shelf.transfer(&deal.id)?;
            self.desk.take(&file, receive)?;
            self.desk.follow()?;
        }
        let state = self.desk.rgb.status(receive)?;
        if state != Some(TransferStatus::Settled) {
            return Err(SellerError::Other(format!("the wallet does not have the units yet: {state:?}")));
        }
        let to = SaleInvoice::parse(&deal.offer().refund)?.recipient_id;
        // a stop left this one behind
        if let Some(sent) = self.desk.rgb.payment_to(&to)?
            && sent.status == TransferStatus::Initiated
            && !sent.txid.is_some_and(|tx| self.refunds().contains(&tx))
        {
            self.desk.drop_asset(sent.batch)?;
        }
        let tx = deal.payment().ok_or_else(|| SellerError::Other("the entry has no readable payment".into()))?;
        let units = self.check.read(&self.desk.shelf.transfer_path(&deal.id), asset, &tx, &deal.script, true)?.units;
        let order = PaymentOrder {
            asset_id: &asset_id(asset),
            units,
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

    /// Keeps free outputs in the wallet for the refunds in an asset.
    pub fn keep_outputs(&mut self) -> Result<u8, SellerError> {
        let value = OUTPUT_BASE.saturating_add(OUTPUT_SIZE.saturating_mul(self.ways.fee_rate)).max(LEAST_OUTPUT);
        self.desk.outputs(OUTPUTS, u32::try_from(value).unwrap_or(u32::MAX), self.ways.fee_rate)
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
