//! Two holders exchange a name for its price without the registrar, and one of them cheats. Real wallets do it on a
//! made-up chain.
mod common;

use std::path::Path;

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::{Transaction, TxIn, Txid};
use common::person::{COIN, Person, confirm, give_names, give_units, spent, step, transaction, units};
use common::stand::{Payer, address, script};
use common::{Lab, pays};
use rgb_lib::{ConsignmentExt, FileContent};
use rgb_names::clock::now;
use rgb_names::offer::Currency;
use rgb_names::root::ChainNet;
use rgb_names::token::{Sale, sold_token};
use rgb_names_chain::{Limits, SourceError};
use rgb_names_check::{equal, holds};
use rgb_names_wallet::rgb::Rgb;
use rgb_names_wallet::rgb::exchange::{ExchangeOrder, Price};
use rgb_names_wallet::rgb::sale::{PaymentOrder, transaction_of};
use rgb_names_wallet::transactions::Coin;
use rgb_names_wallet::{
    AskRequest, BuyRequest, Deed, End, Money, NamePayment, News, PaymentFile, SaleFault, SaleFile, Wait, Wallet,
    WalletError,
};
use rgbstd::ContractId;

/// The units of each buyer.
const STOCK: u64 = 500;
/// Two names of the seller.
const NAMES: [&str; 2] = ["alpha", "beta"];
/// The rest of the term of each name.
const TERM: u32 = 90;

/// Anna holds names, and the others have units of the asset of the payer.
struct World {
    lab: Lab,
    payer: Payer,
    anna: Person,
    firsts: Vec<Sale>,
    others: Vec<Person>,
}

impl World {
    fn new(names: &[&str], others: usize) -> Self {
        Self::with_amounts(names, others, &[STOCK])
    }

    /// Each buyer has these amounts of units on outputs of their own.
    fn with_amounts(names: &[&str], others: usize, amounts: &[u64]) -> Self {
        let mut lab = Lab::new(100, 2);
        let root = lab.log().id();
        let mut payer = Payer::new(&lab.core);
        let person = || Person::new(&lab.core, root, None, vec![]);
        let (anna, others) = (person(), (0..others).map(|_| person()).collect::<Vec<_>>());
        give_units(&lab.core, &mut payer, &others.iter().collect::<Vec<_>>(), amounts);
        let firsts = give_names(&mut lab, &anna, names, TERM);
        others.iter().for_each(|other| other.learn_log(&lab));
        World { lab, payer, anna, firsts, others }
    }

    fn units(&self) -> Currency {
        Currency::Asset(self.payer.asset().parse::<ContractId>().unwrap().to_byte_array())
    }

    /// The transaction waits for a block or has one.
    fn has(&self, txid: &Txid) -> bool {
        transaction(&self.lab.core, txid).is_some()
    }

    /// The transactions of three steps of each wallet get their confirmations. Gives the news of all steps.
    fn settle<const N: usize>(&self, mut wallets: [&mut Wallet; N]) -> [Vec<News>; N] {
        let mut news = wallets.each_mut().map(|wallet| step(wallet));
        for _ in 0..3 {
            confirm(&self.lab.core);
            wallets.iter_mut().zip(&mut news).for_each(|(wallet, news)| news.extend(step(wallet)));
        }
        news
    }

    /// The buyer pays bitcoin for the first name and units for the second one. The seller has signed nothing yet.
    fn paid(&self, seller: &mut Wallet, buyer: &mut Wallet) -> [PaymentFile; 2] {
        [(NAMES[0], Currency::Bitcoin, 90_000), (NAMES[1], self.units(), 80)].map(|(name, currency, price)| {
            let file = ask(seller, name, currency, price, 60);
            buy(buyer, &file, currency).unwrap().file
        })
    }

    /// The buyer has both names of [`World::paid`] and has paid for them, and both wallets are done.
    fn are_sold(&self, seller: &mut Wallet, buyer: &mut Wallet) -> bool {
        let is_sold = NAMES.iter().all(|name| holds_name(buyer, name) && !holds_name(seller, name));
        let is_paid = units(buyer) == (STOCK - 80, STOCK - 80);
        is_sold && is_paid && step(seller).is_empty() && step(buyer).is_empty()
    }

    /// Another transaction with the largest coin of the buyer in this payment. The wallet of the buyer is not open.
    fn spent_elsewhere(&self, buyer: &Person, payment: &PaymentFile) -> Transaction {
        let inputs = payment.transaction.input.iter().zip(spent(&self.lab.core, &payment.transaction));
        // the coin of the seller has no signature yet
        let own = inputs.filter(|(input, _)| !input.witness.is_empty());
        let (input, output) = own.max_by_key(|(_, output)| output.value).unwrap();
        let mut rgb = buyer.rgb();
        let back = pays(&script(&rgb.address().unwrap()), output.value.to_sat() - 5_000);
        let input = vec![TxIn { previous_output: input.previous_output, ..TxIn::default() }];
        let tx = Transaction { input, output: vec![back], ..payment.transaction.clone() };
        rgb.sign_exchange(&tx, &[output]).unwrap()
    }

    /// The seller signs the payment with the keys of the wallet, which does not know it.
    fn signed_late(&self, payment: &PaymentFile) -> Transaction {
        let tx = &payment.transaction;
        self.anna.rgb().sign_exchange(tx, &spent(&self.lab.core, tx)).unwrap()
    }
}

fn ask(wallet: &mut Wallet, name: &str, currency: Currency, amount: u64, blocks: u32) -> SaleFile {
    wallet.offer_name(name, &AskRequest { currency, amount, blocks }, now()).unwrap()
}

/// The buyer pays each price in this currency.
fn buy(wallet: &mut Wallet, file: &SaleFile, currency: Currency) -> Result<NamePayment, WalletError> {
    buy_at(2, wallet, file, currency)
}

fn buy_at(rate: u64, wallet: &mut Wallet, file: &SaleFile, currency: Currency) -> Result<NamePayment, WalletError> {
    wallet.buy_name(file, &BuyRequest { currency, at_most: u64::MAX, fee_rate: Some(rate) }, now())
}

fn holds_name(wallet: &mut Wallet, name: &str) -> bool {
    wallet.status(now()).unwrap().iter().any(|status| status.label == name && status.own.is_some())
}

/// A buyer whose program does what the wallet does not.
struct Cheat<'a> {
    person: &'a Person,
    rgb: Rgb,
    asset: String,
}

impl<'a> Cheat<'a> {
    fn new(world: &'a World, person: &'a Person) -> Self {
        Cheat { person, rgb: person.rgb(), asset: world.payer.asset() }
    }

    /// A usual transfer to an invoice. It gets its confirmations.
    fn pay(&mut self, world: &World, invoice: &str, units: u64) {
        let order =
            PaymentOrder { asset_id: &self.asset, units, invoice, confirmations: 1, fee_rate: 2, at_once: true };
        let signed = self.rgb.begin_payment(&order, now()).unwrap();
        self.rgb.end_payment(&signed).unwrap();
        confirm(&world.lab.core);
        self.rgb.refresh().unwrap();
    }

    /// The payment in units for the file, as the wallet builds it.
    fn exchange(&mut self, world: &World, file: &SaleFile, first: &Sale) -> PaymentFile {
        // the wallet ends a payment that it does not know in the same way
        for batch in self.rgb.open_exchanges().unwrap().into_keys() {
            self.rgb.end_unsent(batch).unwrap();
        }
        let token = sold_token(&file.root, ChainNet::BitcoinRegtest, &file.name, first).unwrap();
        let path = self.person.folder.path().join("token.rgb");
        let mut content = vec![];
        token.save(&mut content).unwrap();
        std::fs::write(&path, content).unwrap();
        if !self.rgb.knows(token.contract_id()).unwrap() {
            self.rgb.import_contract(&path).unwrap();
        }
        let (invoice, _) = self.rgb.any_invoice(1, now()).unwrap();
        let parent = transaction(&world.lab.core, &file.coin.txid).unwrap();
        let (coin, coins) = (Coin::of(&parent, file.coin.vout).unwrap(), self.rgb.coins().unwrap());
        let units = file.amount.parse().unwrap();
        let price = Price::Units { asset_id: &self.asset, units, invoice: &file.pay_to, back: &coins[0] };
        let token = token.contract_id().to_string();
        let order =
            ExchangeOrder { token: &token, coin: &coin, invoice: &invoice, price, confirmations: 1, fee_rate: 2 };
        let signed = self.rgb.begin_exchange(&order, now()).unwrap();
        self.rgb.end_payment(&signed).unwrap();
        let transaction = transaction_of(&signed).unwrap();
        let transfer = self.rgb.exchange_file(&self.asset, &transaction.compute_txid()).unwrap();
        let transfer = Some(BASE64_STANDARD.encode(transfer));
        PaymentFile { root: file.root, name: file.name.clone(), transaction, transfer }
    }
}

/// rgb-lib takes only the first transfer to an invoice, so the seller looks at it before the name leaves.
#[test]
fn another_transfer_to_the_invoice_keeps_the_name() {
    let world = World::new(&["alpha", "beta", "gamma"], 2);
    let (ben, carla, currency) = (&world.others[0], &world.others[1], world.units());
    let mut seller = world.anna.wallet();
    let [alpha, beta, gamma] =
        [("alpha", 100), ("beta", 100), ("gamma", 10)].map(|(name, price)| ask(&mut seller, name, currency, price, 60));

    let mut cheat = Cheat::new(&world, ben);
    cheat.pay(&world, &alpha.pay_to, 1);
    cheat.pay(&world, &beta.pay_to, 1);
    let payment = cheat.exchange(&world, &alpha, &world.firsts[0]);
    let refused = seller.sign_sale(&payment, now());
    let is_kept = !world.has(&payment.transaction.compute_txid()) && holds_name(&mut seller, "alpha");
    let is_refused = refused == Err(SaleFault::UsedInvoice.into());
    let fact = format!("{refused:?}, kept: {is_kept}, units: {:?}", units(&seller));
    holds("REQ-137", "invoice-with-another-transfer-keeps-the-name", is_refused && is_kept, fact);
    drop(cheat);

    // the transfer file of one sale has the transfer to the invoice of the other one in its history
    let mut cheat = Cheat::new(&world, ben);
    let sent = seller.sign_sale(&cheat.exchange(&world, &gamma, &world.firsts[2]), now());
    let [news] = world.settle([&mut seller]);
    let mut buyer = carla.wallet();
    let honest = buy(&mut buyer, &beta, currency).unwrap();
    let refused = seller.sign_sale(&honest.file, now());
    let is_kept = !world.has(&honest.file.transaction.compute_txid()) && holds_name(&mut seller, "beta");
    let is_refused = refused == Err(SaleFault::UsedInvoice.into());
    let fact = format!("gamma: {sent:?}, {news:?}; beta: {refused:?}, kept: {is_kept}, units: {:?}", units(&seller));
    holds("REQ-137", "invoice-of-another-sale-keeps-the-name", is_refused && is_kept, fact);

    // the honest buyer takes the money back and pays the next file
    assert_eq!(buyer.give_up("beta", now()), Ok(false));
    let [back] = world.settle([&mut buyer]);
    let beta = ask(&mut seller, "beta", currency, 100, 60);
    let before = units(&seller);
    let paid = buy(&mut buyer, &beta, currency).unwrap();
    let sold = seller.sign_sale(&paid.file, now());
    let news = world.settle([&mut seller, &mut buyer]);
    let is_paid = (units(&seller).0, units(&buyer)) == (before.0 + 100, (STOCK - 100, STOCK - 100));
    let is_moved = holds_name(&mut buyer, "beta") && !holds_name(&mut seller, "beta");
    let fact = format!("{back:?}; {sold:?}; {news:?}; seller {:?}, buyer {:?}", units(&seller), units(&buyer));
    holds("REQ-137", "new-file-sells-the-name", is_paid && is_moved, fact);
}

/// The money of a payment that the seller does not sign comes back without a call of the user.
#[test]
fn an_unsigned_payment_comes_back() {
    let world = World::new(&["alpha", "beta"], 1);
    let (mut seller, mut buyer) = (world.anna.wallet(), world.others[0].wallet());
    let core = &world.lab.core;
    let before = (buyer.balance().unwrap(), units(&buyer));
    let currencies = [("alpha", Currency::Bitcoin, 90_000), ("beta", world.units(), 80)];
    let mut open = vec![];
    for (name, currency, price) in currencies {
        let file = ask(&mut seller, name, currency, price, 5);
        open.push((file.clone(), buy(&mut buyer, &file, currency).unwrap()));
    }
    let waits = step(&mut buyer);
    let is_waiting = open.iter().all(|(file, _)| waits.contains(&News::Waits(Wait::Seller { until: file.until })));
    core.mine_to(open[1].0.until);
    let taken = step(&mut buyer);
    let sent = core.waiting();
    let fees: u64 = sent.iter().map(|tx| core.fee(&tx.compute_txid()).unwrap().0).sum();
    drop(seller);
    let mut is_back = is_waiting && sent.len() == 2;
    let mut late = vec![];
    for (_, paid) in &open {
        let txid = paid.file.transaction.compute_txid();
        is_back &= taken.contains(&News::Waits(Wait::Unsigned(txid)));
        late.push(core.send(&world.signed_late(&paid.file)));
    }
    is_back &= late.iter().all(Result::is_err);
    let [news] = world.settle([&mut buyer]);
    for (_, paid) in &open {
        is_back &= news.contains(&News::Ended(End::Unsigned(paid.file.transaction.compute_txid())));
    }
    is_back &= sent.iter().all(|tx| news.contains(&News::Did(Deed::Back(tx.compute_txid()))));
    let after = (buyer.balance().unwrap(), units(&buyer));
    is_back &= after.0.confirmed + fees == before.0.confirmed && after.1 == before.1;
    let fact = format!("{waits:?}; {taken:?}; {late:?}; {news:?}; {before:?}, fees {fees}, {after:?}");
    holds("REQ-138", "unsigned-payment-comes-back", is_back, fact);

    // both can try it again
    let mut seller = world.anna.wallet();
    for (name, currency, price) in currencies {
        let file = ask(&mut seller, name, currency, price, 20);
        let paid = buy(&mut buyer, &file, currency).unwrap();
        seller.sign_sale(&paid.file, now()).unwrap();
    }
    let news = world.settle([&mut seller, &mut buyer]);
    let is_moved = ["alpha", "beta"].map(|name| holds_name(&mut buyer, name) && !holds_name(&mut seller, name));
    assert_eq!((is_moved, units(&buyer)), ([true; 2], (STOCK - 80, STOCK - 80)), "{news:?}");
}

/// The seller signs in time, rgb-lib counts the payment, and then the network drops it. Gives the money before.
fn dropped(world: &World, buyer: &mut Wallet, currency: Currency, price: u64) -> (Money, (u64, u64)) {
    let core = &world.lab.core;
    let before = (buyer.balance().unwrap(), units(buyer));
    let file = ask(&mut world.anna.wallet(), "alpha", currency, price, 5);
    let paid = buy(buyer, &file, currency).unwrap();
    core.send(&world.signed_late(&paid.file)).unwrap();
    assert_ne!(buyer.balance().unwrap().coloured, before.0.coloured);
    core.forget();
    core.mine_to(paid.until);
    before
}

#[test]
fn a_dropped_payment_in_units_comes_back() {
    let world = World::new(&["alpha"], 1);
    let mut buyer = world.others[0].wallet();
    let before = dropped(&world, &mut buyer, world.units(), 80);
    let taken = step(&mut buyer);
    let fees: u64 = world.lab.core.waiting().iter().map(|tx| world.lab.core.fee(&tx.compute_txid()).unwrap().0).sum();
    let [news] = world.settle([&mut buyer]);
    let after = (buyer.balance().unwrap(), units(&buyer));
    let is_back = fees > 0 && after.0.confirmed + fees == before.0.confirmed && after.1 == before.1;
    let fact = format!("{taken:?}; {news:?}; {before:?}, fees {fees}, {after:?}");
    holds("REQ-138", "dropped-payment-in-units-comes-back", is_back, fact);
}

/// The wallet knows a payment in bitcoin with every signature, and sends it again.
#[test]
fn a_dropped_payment_in_bitcoin_gives_the_name() {
    let world = World::new(&["alpha"], 1);
    let mut buyer = world.others[0].wallet();
    dropped(&world, &mut buyer, Currency::Bitcoin, 90_000);
    let [news] = world.settle([&mut buyer]);
    let is_moved = holds_name(&mut buyer, "alpha") && buyer.state().sends.is_empty();
    holds("REQ-138", "dropped-payment-in-bitcoin-gives-the-name", is_moved, format!("{news:?}"));
}

/// The seller has signed, and then the buyer spends the money in another transaction. The name comes back only behind the
/// confirmation depth, counted in one chain.
#[test]
fn a_sale_ends_when_the_buyer_spends_the_money_elsewhere() {
    let world = World::new(&NAMES, 2);
    let (ben, carla, core) = (&world.others[0], &world.others[1], &world.lab.core);
    let mut seller = world.anna.wallet();
    let before = (seller.balance().unwrap(), units(&seller));
    let payments = world.paid(&mut seller, &mut ben.wallet());
    let others = payments.each_ref().map(|payment| {
        seller.sign_sale(payment, now()).unwrap();
        world.spent_elsewhere(ben, payment)
    });
    let height = core.mine_these(&others);
    let mut early = step(&mut seller);
    // the same transactions one block later in another chain
    core.replace(height, vec![vec![], others.to_vec()]);
    early.extend(step(&mut seller));
    let is_waiting = early.iter().all(|news| matches!(news, News::Waits(Wait::Exchange(_))));
    core.mine();
    let news = step(&mut seller);
    let is_over = |payment: &PaymentFile| news.contains(&News::Ended(End::Unsold(payment.transaction.compute_txid())));
    let is_here = payments.iter().all(is_over) && NAMES.iter().all(|name| holds_name(&mut seller, name));
    let after = (seller.balance().unwrap(), units(&seller));
    let fact = format!("{early:?}; {news:?}; before {before:?}, after {after:?}");
    holds("REQ-137", "money-spent-elsewhere-keeps-the-name", is_waiting && is_here && after == before, fact);

    // somebody else can buy the names
    let mut buyer = carla.wallet();
    for payment in world.paid(&mut seller, &mut buyer) {
        seller.sign_sale(&payment, now()).unwrap();
    }
    let news = world.settle([&mut seller, &mut buyer]);
    assert!(world.are_sold(&mut seller, &mut buyer), "{news:?}");
}

/// The sale has a block, and the buyer sees it. Then the block leaves the chain, and the seller has moved the tokens.
#[test]
fn a_purchase_ends_when_the_seller_moves_the_token() {
    let world = World::new(&NAMES, 1);
    let core = &world.lab.core;
    let (mut seller, mut buyer) = (world.anna.wallet(), world.others[0].wallet());
    let before = (buyer.balance().unwrap(), units(&buyer));
    let payments = world.paid(&mut seller, &mut buyer);
    payments.iter().for_each(|payment| _ = seller.sign_sale(payment, now()).unwrap());
    drop(seller);
    let height = core.mine();
    let mut early = step(&mut buyer);
    early.extend(step(&mut buyer));
    let paid = units(&buyer);
    let rgb = world.anna.rgb();
    let moved = payments.each_ref().map(|payment| {
        let first = payment.transaction.input.iter().position(|input| input.witness.is_empty()).unwrap();
        let token = payment.transaction.input[first].previous_output;
        let token = Coin::of(&transaction(core, &token.txid).unwrap(), token.vout).unwrap();
        let to = token.output.script_pubkey.clone();
        transaction_of(&rgb.send_on(&[token], &to, 2).unwrap().unwrap()).unwrap()
    });
    core.replace(height, vec![vec![], moved.to_vec()]);
    early.extend(step(&mut buyer));
    // the sale can still count, so it keeps its units
    let held = units(&buyer);
    let [news] = world.settle([&mut buyer]);
    let is_over =
        |payment: &PaymentFile| news.contains(&News::Ended(End::Unsigned(payment.transaction.compute_txid())));
    let after = (buyer.balance().unwrap(), units(&buyer));
    let is_back = held.1 == paid.1 && (after.0.confirmed, after.1) == (before.0.confirmed, before.1);
    let is_good = payments.iter().all(is_over) && is_back;
    let fact = format!("{early:?}, units {paid:?}, then {held:?}; {news:?}; before {before:?}, after {after:?}");
    holds("REQ-138", "payment-that-lost-its-block-comes-back", is_good, fact);
}

/// The block of the sale has left the chain, and rgb-lib has not looked at the chain again.
#[test]
fn an_ended_payment_gives_the_units_back_before_the_next_sync() {
    let world = World::new(&NAMES, 1);
    let (ben, core, asset) = (&world.others[0], &world.lab.core, world.payer.asset());
    let mut seller = world.anna.wallet();
    let [_, payment] = world.paid(&mut seller, &mut ben.wallet());
    seller.sign_sale(&payment, now()).unwrap();
    let height = core.mine();
    step(&mut ben.wallet());
    let mut rgb = ben.rgb();
    rgb.follow().unwrap();
    let paid = rgb.units(&asset).unwrap();
    core.replace(height, vec![vec![]]);
    rgb.end_exchange(&payment.transaction.compute_txid()).unwrap();
    let after = rgb.units(&asset).unwrap();
    let is_back = paid.0 < STOCK && after == (STOCK, STOCK);
    holds("REQ-138", "ended-payment-gives-the-units-back", is_back, format!("{paid:?}, then {after:?}"));
}

/// The other transaction of the buyer loses its block, and the sale gets one. So the seller needs the units too.
#[test]
fn a_sale_can_count_after_all() {
    let world = World::new(&NAMES, 1);
    let (ben, core) = (&world.others[0], &world.lab.core);
    let mut seller = world.anna.wallet();
    let payments = world.paid(&mut seller, &mut ben.wallet());
    let others = payments.each_ref().map(|payment| {
        seller.sign_sale(payment, now()).unwrap();
        world.spent_elsewhere(ben, payment)
    });
    let signed = core.waiting();
    let height = core.mine_these(&others);
    let early = step(&mut seller);
    core.replace(height, vec![signed]);
    let mut buyer = ben.wallet();
    let news = world.settle([&mut seller, &mut buyer]);
    let (is_sold, got) = (world.are_sold(&mut seller, &mut buyer), (seller.balance().unwrap(), units(&seller)));
    let fact = format!("{early:?}; {news:?}; the seller has {got:?}");
    holds("REQ-137", "sale-that-counts-after-all", is_sold && got.1 == (80, 80), fact);
}

/// The wallet of the seller stops each time at the moment when it sends a signature.
fn stopped(case: &str, is_lost: bool) {
    let world = World::new(&NAMES, 1);
    let mut buyer = world.others[0].wallet();
    let payments = world.paid(&mut world.anna.wallet(), &mut buyer);
    let (mut path, copies) = (world.anna.path(), tempfile::tempdir().unwrap());
    let open = |path: &Path| Wallet::open(path, Limits::default()).unwrap();
    let mut sent = vec![];
    for (name, payment) in NAMES.iter().zip(&payments) {
        let old = std::mem::replace(&mut path, copies.path().join(name));
        world.lab.core.copy_at("sendrawtransaction", &old, &path);
        sent.push(open(&old).sign_sale(payment, now()));
        if sent.iter().any(Result::is_err) {
            return holds("REQ-137", case, false, format!("{sent:?}"));
        }
    }
    if is_lost {
        world.lab.core.forget();
    }
    let mut seller = open(&path);
    let news = world.settle([&mut seller, &mut buyer]);
    let is_well = !news.iter().flatten().any(|news| matches!(news, News::Failed(_)));
    let is_sold = is_well && world.are_sold(&mut seller, &mut buyer);
    holds("REQ-137", case, is_sold, format!("sold: {is_sold}, units: {:?}; {news:?}", units(&seller)));
}

#[test]
fn a_seller_that_stops_goes_on() {
    stopped("stopped-seller-goes-on", false);
}

#[test]
fn a_seller_that_stops_sends_a_lost_sale_again() {
    stopped("stopped-seller-sends-again", true);
}

/// A payment in bitcoin counts again when the network takes it. The invoice for units belongs to the refused payment.
#[test]
fn a_refused_sale_keeps_the_name() {
    let world = World::new(&NAMES, 1);
    let core = &world.lab.core;
    let (mut seller, mut buyer) = (world.anna.wallet(), world.others[0].wallet());
    let before = (seller.balance().unwrap(), units(&seller));
    let payments = world.paid(&mut seller, &mut buyer);
    core.shut(true);
    // the first payment comes twice
    let refused = [0, 0, 1].map(|n: usize| seller.sign_sale(&payments[n], now()));
    let is_refused = |sent: &_| matches!(sent, Err(WalletError::Source(SourceError::Refused { .. })));
    let is_here = refused.iter().all(is_refused) && NAMES.iter().all(|name| holds_name(&mut seller, name));
    let after = (seller.balance().unwrap(), units(&seller));
    core.shut(false);
    let again = payments.each_ref().map(|payment| seller.sign_sale(payment, now()));
    let is_right = again[0].is_ok() && again[1] == Err(SaleFault::NoPrice.into());
    // the buyer takes the units back and pays the next file
    buyer.give_up(NAMES[1], now()).unwrap();
    let back = world.settle([&mut seller, &mut buyer]);
    let file = ask(&mut seller, NAMES[1], world.units(), 80, 60);
    let next = buy(&mut buyer, &file, world.units()).and_then(|paid| seller.sign_sale(&paid.file, now()));
    let news = world.settle([&mut seller, &mut buyer]);
    let is_sold = world.are_sold(&mut seller, &mut buyer);
    let fact = format!(
        "{refused:?}; before {before:?}, after {after:?}; again: {again:?}; {back:?}; {next:?}; {news:?}; sold: {is_sold}"
    );
    holds("REQ-137", "refused-sale-keeps-the-name", is_here && after == before && is_right && is_sold, fact);
}

/// Until the transaction that takes the money back has the confirmation depth, the seller can still sign. Then the buyer
/// has the name.
fn signed_late(case: &str, in_another_chain: bool) {
    let world = World::new(&["alpha", "beta"], 1);
    let (mut seller, mut buyer) = (world.anna.wallet(), world.others[0].wallet());
    let core = &world.lab.core;
    let mut open = vec![];
    for (name, currency, price) in [("alpha", Currency::Bitcoin, 90_000), ("beta", world.units(), 80)] {
        let file = ask(&mut seller, name, currency, price, 5);
        open.push(buy(&mut buyer, &file, currency).unwrap());
    }
    drop(seller);
    let before = buyer.balance().unwrap();
    core.mine_to(open[1].until);
    let taken = step(&mut buyer);
    assert_eq!(core.waiting().len(), 2, "{taken:?}");
    let late: Vec<_> = open.iter().map(|paid| world.signed_late(&paid.file)).collect();
    let mut news = vec![];
    if in_another_chain {
        let height = core.mine_these(&core.waiting());
        news = step(&mut buyer);
        core.replace(height, vec![late]);
    } else {
        core.mine_these(&late);
    }
    news.extend(step(&mut buyer));
    for _ in 0..3 {
        confirm(core);
        news.extend(step(&mut buyer));
    }
    let is_moved = ["alpha", "beta"].map(|name| holds_name(&mut buyer, name)) == [true; 2];
    let after = buyer.balance().unwrap();
    let is_paid = units(&buyer) == (STOCK - 80, STOCK - 80) && buyer.state().sends.is_empty();
    // the wallet forgets that it took the payments back
    let is_quiet = news.iter().all(|news| !matches!(news, News::Failed(_) | News::Ended(_)));
    let fact = format!("{before:?}, {after:?}, units {:?}; {taken:?}; {news:?}", units(&buyer));
    holds("REQ-138", case, is_moved && is_paid && is_quiet, fact);
}

#[test]
fn a_late_signature_still_gives_the_name() {
    signed_late("late-signature-gives-the-name", false);
}

#[test]
fn another_chain_still_gives_the_name() {
    signed_late("another-chain-gives-the-name", true);
}

#[test]
fn two_purchases_spend_other_coins() {
    let world = World::new(&["alpha", "beta"], 1);
    let (mut seller, mut buyer) = (world.anna.wallet(), world.others[0].wallet());
    let paid = ["alpha", "beta"].map(|name| {
        let file = ask(&mut seller, name, Currency::Bitcoin, 20_000, 20);
        buy(&mut buyer, &file, Currency::Bitcoin)
    });
    let [Ok(first), Ok(second)] = paid else {
        return holds("REQ-136", "two-purchases-spend-other-coins", false, format!("{paid:?}"));
    };
    let paid = [first, second];
    let inputs = |tx: &Transaction| tx.input.iter().map(|input| input.previous_output).collect::<Vec<_>>();
    let sent = buyer.send(&address(77), COIN, Some(3), now()).unwrap();
    let bought = paid.each_ref().map(|paid| inputs(&paid.file.transaction));
    let all: Vec<_> = bought.iter().flatten().chain(&inputs(&sent.tx)).copied().collect();
    let is_other = all.iter().collect::<std::collections::BTreeSet<_>>().len() == all.len();
    let signed = paid.each_ref().map(|paid| seller.sign_sale(&paid.file, now()).is_ok());
    let news = world.settle([&mut seller, &mut buyer]);
    let has = ["alpha", "beta"].map(|name| holds_name(&mut buyer, name));
    let is_good = is_other && signed == [true; 2] && has == [true; 2] && world.has(&sent.txid());
    let fact = format!("{bought:?} and {:?}; signed {signed:?}, bought {has:?}; {news:?}", inputs(&sent.tx));
    holds("REQ-136", "two-purchases-spend-other-coins", is_good, fact);
}

/// The program stops after rgb-lib has reserved the units and before the wallet has written the purchase.
#[test]
fn a_stopped_purchase_frees_its_units() {
    let world = World::new(&["alpha"], 1);
    let (ben, currency) = (&world.others[0], world.units());
    let mut seller = world.anna.wallet();
    let file = ask(&mut seller, "alpha", currency, STOCK, 60);
    Cheat::new(&world, ben).exchange(&world, &file, &world.firsts[0]);
    let mut buyer = ben.wallet();
    let stopped = units(&buyer);
    let news = step(&mut buyer);
    let freed = units(&buyer);
    drop(buyer);
    Cheat::new(&world, ben).exchange(&world, &file, &world.firsts[0]);
    let mut buyer = ben.wallet();
    let paid = buy(&mut buyer, &file, currency).map(|paid| paid.file.transaction.compute_txid());
    let fact = format!("{stopped:?}, after a step {freed:?}, {news:?}; a new purchase: {paid:?}");
    let is_free = stopped.1 == 0 && freed == (STOCK, STOCK) && paid.is_ok();
    holds("REQ-136", "stopped-purchase-frees-its-units", is_free, fact);
}

#[test]
fn a_false_signature_of_the_buyer_is_refused() {
    let world = World::new(&["alpha"], 1);
    let (mut seller, mut buyer) = (world.anna.wallet(), world.others[0].wallet());
    let file = ask(&mut seller, "alpha", Currency::Bitcoin, 20_000, 20);
    let good = buy(&mut buyer, &file, Currency::Bitcoin).unwrap().file;
    let mut wrong = good.clone();
    let place = wrong.transaction.input.iter().position(|input| !input.witness.is_empty()).unwrap();
    let mut signature = wrong.transaction.input[place].witness.to_vec();
    signature[0][5] ^= 1;
    wrong.transaction.input[place].witness = signature.into();
    let found = [&wrong, &good].map(|file| seller.sign_sale(file, now()).map(|sent| sent.txid));
    let expected = [Err(SaleFault::Signature.into()), Ok(good.transaction.compute_txid())];
    equal("REQ-137", "false-signature-of-the-buyer-refused", &found, &expected, format!("{found:?}"));
}

/// The wallet needs a coin for the transaction that takes the units back, so it says before the purchase what is
/// missing.
#[test]
fn a_purchase_needs_bitcoin_for_its_fee() {
    let world = World::new(&["alpha"], 1);
    let (mut seller, mut buyer) = (world.anna.wallet(), world.others[0].wallet());
    let all = buyer.balance().unwrap().confirmed;
    let file = ask(&mut seller, "alpha", Currency::Bitcoin, all, 60);
    let missing = buy(&mut buyer, &file, Currency::Bitcoin).map(|paid| paid.file.transaction.compute_txid());
    let says = format!("{all} sat do not pay the ");
    let is_told = missing.as_ref().is_err_and(|why| why.to_string().starts_with(&says));
    holds("REQ-136", "missing-fee-said-first", is_told, format!("{missing:?}"));

    let currency = world.units();
    let file = ask(&mut seller, "alpha", currency, STOCK, 60);
    // the fee of this rate needs more than each coin has
    let missing = buy_at(200, &mut buyer, &file, currency).map(|paid| paid.file.transaction.compute_txid());
    let left = units(&buyer);
    let paid = buy(&mut buyer, &file, currency).map(|paid| paid.file.transaction.compute_txid());
    let is_told = matches!(missing, Err(WalletError::BackCoin { needed, largest }) if needed > COIN && largest == COIN);
    let fact = format!("{missing:?}, then {left:?} units; at a lower rate {paid:?}");
    holds("REQ-136", "missing-bitcoin-coin-said-first", is_told && left == (STOCK, STOCK) && paid.is_ok(), fact);
}

/// The plain coins of the buyer pay the fee and the new outputs. So a purchase needs no other transaction before it,
/// and none of the free outputs for assets.
#[test]
fn a_purchase_needs_no_other_transaction() {
    let small = [STOCK / 5; 5];
    let world = World::with_amounts(&["alpha", "beta", "gamma"], 1, &small);
    let (core, in_units) = (&world.lab.core, world.units());
    let (mut seller, mut buyer) = (world.anna.wallet(), world.others[0].wallet());
    let mut found = vec![];
    for (name, currency, price) in [("alpha", Currency::Bitcoin, 20_000), ("beta", in_units, small[0])] {
        let file = ask(&mut seller, name, currency, price, 20);
        let paid = buy_at(20, &mut buyer, &file, currency).unwrap();
        found.push((paid.file.transaction.input.len(), core.waiting().len()));
        seller.sign_sale(&paid.file, now()).unwrap();
        world.settle([&mut seller, &mut buyer]);
        assert!(holds_name(&mut buyer, name), "{name}");
    }
    // the coin with the token, one plain coin, and one with units
    let expected = [(2, 0), (3, 0)];
    equal("REQ-136", "plain-coins-pay-the-fee", &found[..], &expected[..], format!("{found:?}"));

    // each small output with units costs more than its satoshis pay
    let file = ask(&mut seller, "gamma", in_units, 4 * small[0], 20);
    let paid = buy_at(50, &mut buyer, &file, in_units).map(|paid| paid.file);
    let more = core.waiting().len();
    core.mine();
    let signed = paid.as_ref().map(|paid| seller.sign_sale(paid, now()).map(|_| ()));
    let news = world.settle([&mut seller, &mut buyer]);
    let left = (units(&seller).0, units(&buyer).0);
    let is_good = more == 1 && signed == Ok(Ok(())) && holds_name(&mut buyer, "gamma") && left == (STOCK, 0);
    let fact = format!("{more} transaction for a new output, {signed:?}, {left:?}; {news:?}");
    holds("REQ-136", "price-on-many-small-outputs-paid", is_good, fact);
}
