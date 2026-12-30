//! A person who renews a name with a payment inside the append of the registrar, on a made-up chain.
use super::FEE;
use super::door::{Door, Pass};
use super::person::{Person, confirm, give_units, spent, step, units};
use super::stand::{CONFIRMATIONS, Payer, Paying, Stand, TERM, UNITS, address, wait};
use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Network, Transaction, TxOut, Txid};
use rgb_lib::BitcoinNetwork;
use rgb_names::audit_log::{Leaf, Line, file, read_entry};
use rgb_names::clock::now;
use rgb_names::offer::{Currency, Offer, SignedOffer};
use rgb_names::spec::RULE_SET;
use rgb_names_chain::{Core, Limits};
use rgb_names_testkit::{NETWORK, TestNameserver, entry, sale};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_wallet::payment_proof::{PaymentCheck, Proved};
use rgb_names_wallet::rgb::check::TransferCheck;
use rgb_names_wallet::{Deed, End, Kind, News, OrderRequest, Wait, Wallet, WalletError};
use rgbstd::ContractId;
use rgbstd::containers::WitnessBundle;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

pub const NAME: &str = "bakery";
/// The blocks of the name before its renewal.
pub const BLOCKS: u32 = 4 * TERM;
/// The fee rate of the wallet.
pub const RATE: u64 = 3;
/// The units of the wallet on each of its two outputs.
pub const STOCK: u64 = 50;
/// The blocks in which the registrar takes a payment and writes its line.
pub const PAY_BLOCKS: u32 = 20;
pub const APPEND_BLOCKS: u32 = 30;
/// The blocks after which the registrar gives up an append that a signer does not sign.
pub const TRIES: u32 = 2;
/// The coins of a payment in bitcoin for which the file of the log has room.
pub const MOST_COINS: u64 = 5;
/// The first bytes of the daily keys of the next log.
pub const NEXT: [u8; 3] = [7, 8, 9];
/// How long a check waits for the program of the registrar.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// What the wallet has, and until when the log gives it the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    /// All satoshis of the wallet.
    pub bitcoin: u64,
    /// The settled units, and those that the wallet can send.
    pub units: (u64, u64),
    pub end: u32,
}

/// A registrar that has sold the name, and a wallet that pays for more blocks.
pub struct Case {
    pub stand: Stand,
    /// It stands between the wallet and the program of the registrar.
    pub door: Door,
    /// They stand between this program and its signers.
    pub signers: Vec<Door>,
    pub served: [TestNameserver; 2],
    pub person: Person,
    /// None while it does not run.
    pub wallet: Option<Wallet>,
    pub currency: Currency,
    pub token: [u8; 32],
    /// Operations of the log that a block has and that the registrar hides.
    pub hidden: Vec<WitnessBundle>,
    /// The nameservers get nothing new.
    pub is_quiet: bool,
    /// The fee rate that the user sets. None: the wallet asks its server for an estimate.
    pub fee_rate: Option<u64>,
    /// The number of the other names that were sold.
    pub others: usize,
    /// All news of the wallet.
    pub news: Vec<News>,
}

/// Somebody pays for a name. The payment has its confirmations.
pub fn pay_sale(stand: &Stand, name: &str, blocks: u32) -> (SignedOffer, Paying) {
    let mut order = stand.sale(name, &address(1));
    order["term"] = blocks.into();
    let offer = stand.offer(&order);
    let paying = stand.bitcoin(&offer, offer.offer().amount);
    stand.pay(&offer, &paying);
    stand.confirm(&paying);
    (offer, paying)
}

/// The same, and the append with its line waits for a block.
pub fn sell(stand: &Stand, name: &str, blocks: u32) -> Offer {
    let (offer, paying) = pay_sale(stand, name, blocks);
    let append = stand.append(&offer, &paying);
    // the answer names it before the network has it
    wait("the append", || stand.core().fee(&append));
    offer.offer().clone()
}

pub fn sum(outputs: &[TxOut]) -> u64 {
    outputs.iter().map(|output| output.value.to_sat()).sum()
}

impl Case {
    pub fn new(in_units: bool) -> Self {
        Case::with(in_units, |_| {})
    }

    /// The same with more changes of the settings of the registrar.
    pub fn with(in_units: bool, more: impl FnOnce(&mut Value)) -> Self {
        let mut signers = vec![];
        let change = |settings: &mut Value| {
            for signer in settings["log"]["signers"].as_array_mut().unwrap() {
                let door = Door::new(signer.as_str().unwrap(), "/v1/sign");
                *signer = door.url.clone().into();
                signers.push(door);
            }
            let sales = &mut settings["sales"];
            (sales["payBlocks"], sales["appendBlocks"]) = (PAY_BLOCKS.into(), APPEND_BLOCKS.into());
            more(settings);
        };
        let (stand, payer) = if in_units {
            let (stand, payer) = Stand::with_asset_and(change);
            (stand, Some(payer))
        } else {
            let mut stand = Stand::new(change);
            stand.start();
            (stand, None)
        };
        let token = sell(&stand, NAME, BLOCKS).token;
        confirm(stand.core());
        Case::of(stand, signers, payer, token)
    }

    pub fn of(stand: Stand, signers: Vec<Door>, payer: Option<Payer>, token: [u8; 32]) -> Self {
        let root = stand.office.root();
        let served = [(); 2].map(|()| TestNameserver::new(LogFiles::new(NETWORK, RULE_SET, root, 1), 1_000));
        let door = Door::new(&stand.url(), "/v1/payment");
        let addresses = served.iter().map(|nameserver| nameserver.address.clone()).collect();
        let person = Person::new(stand.core(), root, Some(door.url.clone()), addresses);
        let mut currency = Currency::Bitcoin;
        if let Some(mut payer) = payer {
            currency = Currency::Asset(payer.asset().parse::<ContractId>().unwrap().to_byte_array());
            give_units(stand.core(), &mut payer, &[&person], &[STOCK; 2]);
        }
        let wallet = Some(person.wallet());
        let (hidden, news, fee_rate) = (vec![], vec![], Some(RATE));
        let (is_quiet, others) = (false, 0);
        Case { stand, door, signers, served, person, wallet, currency, token, hidden, is_quiet, fee_rate, others, news }
    }

    pub fn in_units(&self) -> bool {
        self.currency != Currency::Bitcoin
    }

    /// The name of a case in its currency.
    pub fn name(&self, name: &str) -> String {
        format!("{name}-in-{}", if self.in_units() { "units" } else { "bitcoin" })
    }

    pub fn wallet(&mut self) -> &mut Wallet {
        self.wallet.as_mut().unwrap()
    }

    pub fn mine(&self, blocks: u32) {
        let core = self.stand.core();
        core.mine_to(core.height() + blocks);
    }

    /// The nameservers get the log as the registrar has it now, with the operations that it hides.
    pub fn publish(&self) {
        if !self.is_quiet {
            self.stand.publish(&self.served, &self.hidden);
        }
    }

    pub fn try_order(&mut self, pay_first: bool) -> Result<u32, WalletError> {
        self.publish();
        let kind = Kind::Renewal { token: Some(self.token), pay_first };
        let (currency, fee_rate) = (self.currency, self.fee_rate);
        let order = OrderRequest { name: NAME, term: TERM, currency, kind, fee_rate, at_most: u64::MAX };
        self.wallet().order(&order, now())
    }

    pub fn order(&mut self) -> u32 {
        self.try_order(false).unwrap()
    }

    /// The wallet orders the renewal, and the registrar does not hear of its payment.
    pub fn pay_unheard(&mut self) -> u32 {
        self.door.set(&[Pass::Shut]);
        let number = self.order();
        self.until("a payment", has_no_answer);
        number
    }

    /// One step of the wallet on the log as it is now.
    pub fn step(&mut self) -> Vec<News> {
        self.publish();
        let news = step(self.wallet());
        if let Some(failed) = news.iter().find(|news| matches!(news, News::Failed(_))) {
            panic!("{failed:?} behind {:#?}", self.news);
        }
        self.news.extend(news.clone());
        news
    }

    /// Steps until one of the news is this one.
    #[track_caller]
    pub fn until(&mut self, what: &str, is_it: impl Fn(&News) -> bool) {
        assert!(self.comes(is_it), "{what} does not come: {:#?}", self.news);
    }

    /// Steps until one of the news is this one. False if it does not come in time.
    pub fn comes(&mut self, is_it: impl Fn(&News) -> bool) -> bool {
        let start = Instant::now();
        while !self.step().iter().any(&is_it) {
            if start.elapsed() > PATIENCE {
                return false;
            }
            thread::sleep(Duration::from_millis(100));
        }
        true
    }

    pub fn has_news(&self, is_it: impl Fn(&News) -> bool) -> bool {
        self.news.iter().any(is_it)
    }

    /// Another sale takes the next log coin. Its append waits for a block.
    pub fn other_line(&mut self) {
        self.others += 1;
        sell(&self.stand, &format!("other{}", self.others), TERM);
    }

    /// The append gets its confirmations, and the next one makes its line final.
    pub fn finish(&mut self) {
        confirm(self.stand.core());
        self.until("the line", works);
        self.other_line();
        confirm(self.stand.core());
        self.until("the final line", is_final);
    }

    pub fn path(&self, number: u32) -> PathBuf {
        self.person.path().join("orders").join(format!("{number:04}-{NAME}.json"))
    }

    /// The file of an order.
    pub fn file(&self, number: u32) -> Value {
        serde_json::from_slice(&fs::read(self.path(number)).unwrap()).unwrap()
    }

    /// The program of the wallet stops where it writes this file, and starts again.
    pub fn stop_at_write(&mut self, number: u32) {
        let new = self.path(number).with_extension("new");
        fs::create_dir(&new).unwrap();
        let start = Instant::now();
        while self.wallet().advance(now()).is_ok() {
            assert!(start.elapsed() < PATIENCE, "the wallet does not write the order {number}");
            thread::sleep(Duration::from_millis(100));
        }
        fs::remove_dir(new).unwrap();
        self.wallet = None;
        self.wallet = Some(self.person.wallet());
    }

    /// The program of the wallet stops before its last write to this file, and starts again.
    pub fn stop_before(&mut self, number: u32, write: impl FnOnce(&mut Value)) {
        self.wallet = None;
        let mut order = self.file(number);
        write(&mut order);
        fs::write(self.path(number), order.to_string()).unwrap();
        self.wallet = Some(self.person.wallet());
    }

    pub fn offer(&self, number: u32) -> Offer {
        SignedOffer::parse(self.file(number)["offer"].as_str().unwrap()).unwrap().offer().clone()
    }

    /// Every payment that the wallet signed for an order, the first one first.
    pub fn payments(&self, number: u32) -> Vec<WitnessBundle> {
        let order = self.file(number);
        let moved = order["moved"].as_array().cloned().unwrap_or_default();
        let operation = |payment: &Value| {
            let part = BASE64_STANDARD.decode(payment["paidFrom"]["append"]["part"].as_str().unwrap()).unwrap();
            let mut witness = file::load(&part, file::MAX_FILE).unwrap().bundles.iter().next().unwrap().clone();
            let tx = deserialize_hex::<Transaction>(payment["transaction"].as_str().unwrap()).unwrap();
            assert_eq!(witness.tx.compute_txid(), tx.compute_txid());
            witness.tx = tx;
            witness
        };
        moved.iter().chain([&order["payment"]]).map(operation).collect()
    }

    /// The registrar signs a payment that it has kept.
    pub fn sign_late(&self, mut witness: WitnessBundle) -> WitnessBundle {
        let spent = spent(self.stand.core(), &witness.tx);
        let keys = &self.stand.office.lab.logs[0].keys;
        keys.sign(&Secp256k1::new(), &mut witness.tx, &spent, 0, Leaf::Daily);
        witness
    }

    /// The program of the registrar has stopped. This operation goes on with the log and gets a block.
    pub fn goes_on(&mut self, witness: WitnessBundle) {
        let lab = &mut self.stand.office.lab;
        lab.core.mine_these(std::slice::from_ref(&witness.tx));
        lab.logs[0].bundles.push(witness.clone());
        self.hidden.push(witness);
    }

    /// The same with an append for another name.
    pub fn goes_on_with_another_line(&mut self) {
        let lab = &mut self.stand.office.lab;
        let other = lab.append(&[entry(&[sale("next", 99, BLOCKS)])], &[], FEE);
        let other = lab.sign_with_test_keys(other);
        self.goes_on(other);
    }

    /// What somebody else sees who checks the payment proof of the wallet.
    pub fn proved(&mut self, number: u32) -> Proved {
        let electrum = self.stand.core().electrum();
        let source = Core::new(&self.stand.core().url, "user", "word", Network::Regtest, Limits::default());
        let (network, chains, confirmations) = (BitcoinNetwork::Regtest, HashMap::new(), CONFIRMATIONS as u8);
        let transfers = TransferCheck { network, electrum, chains, confirmations };
        let logs = self.served[0].files().clone();
        let proof = self.wallet().payment_proof(NAME, Some(number)).unwrap();
        proof.check(&PaymentCheck { source: &source, logs: &logs, transfers }, now()).unwrap()
    }

    /// The payments that rgb-lib holds for a registrar: those in bitcoin, and the number of those in units.
    pub fn held(&mut self) -> (Vec<Txid>, usize) {
        self.wallet = None;
        let rgb = self.person.rgb();
        let held = (rgb.open_bitcoin().unwrap(), rgb.open_exchanges().unwrap().len());
        drop(rgb);
        self.wallet = Some(self.person.wallet());
        held
    }

    /// The end of the name by the log.
    pub fn end(&self) -> u32 {
        let files = self.served[0].files().clone();
        let end = |line: Line| match line {
            Line::Sale { label, end, .. } | Line::Renewal { label, end, .. } if label == NAME.as_bytes() => Some(end),
            _ => None,
        };
        let logs = files.chain().into_iter().filter_map(|id| files.log(id));
        let entries = logs.flat_map(|log| log.appends()).flat_map(|append| &append.entries);
        entries.filter_map(|entry| read_entry(entry)).flatten().filter_map(end).next_back().unwrap()
    }

    pub fn state(&mut self) -> State {
        self.publish();
        let money = self.wallet().balance().unwrap();
        State { bitcoin: money.confirmed + money.coloured, units: units(self.wallet()), end: self.end() }
    }

    /// What the last payment of the order takes from the wallet in satoshis, the price and the fee.
    pub fn costs(&self, number: u32) -> u64 {
        let tx = self.payments(number).pop().unwrap().tx;
        // the outputs behind the price are the change
        sum(&spent(self.stand.core(), &tx)[1..]) - sum(&tx.output[3..])
    }

    /// The name has more blocks, and the wallet paid for them once. `more`: the satoshis for other transactions.
    pub fn is_paid_once(&mut self, number: u32, before: &State, more: u64) -> bool {
        let (after, costs) = (self.state(), self.costs(number) + more);
        let tx = self.payments(number).pop().unwrap().tx;
        let units = if self.in_units() { UNITS } else { 0 };
        let expected = State {
            bitcoin: before.bitcoin - costs,
            units: (before.units.0 - units, before.units.1 - units),
            end: before.end + TERM,
        };
        let paying = self.stand.paying_to(&tx.output[2].script_pubkey);
        let is_done = self.file(number)["end"].is_string() && self.wallet().state().sends.is_empty();
        let held = self.held();
        let is_good = after == expected && paying == [tx.compute_txid()] && is_done && held == (vec![], 0);
        if !is_good {
            eprintln!("{after:?} instead of {expected:?}, paid by {paying:?}, {is_done}, held {held:?}");
        }
        is_good
    }

    /// Nothing was paid, and the wallet can use everything again. `more`: the satoshis for other transactions.
    pub fn is_unpaid(&mut self, before: &State, more: u64) -> bool {
        let (after, expected) = (self.state(), State { bitcoin: before.bitcoin - more, ..*before });
        let (is_done, held) = (self.wallet().state().sends.is_empty(), self.held());
        let is_good = after == expected && is_done && held == (vec![], 0);
        if !is_good {
            eprintln!("{after:?} instead of {expected:?}, {is_done}, held {held:?}");
        }
        is_good
    }

    /// The fees of the transactions with which the wallet took its money back.
    pub fn fees_of_the_way_back(&mut self) -> u64 {
        let backs: Vec<_> = self.wallet().state().sends.iter().map(|sent| sent.fee).collect();
        assert_eq!(backs.len(), 1);
        backs[0]
    }
}

pub fn did(news: &News, deed: impl Fn(&Deed) -> bool) -> bool {
    matches!(news, News::Did(it) if deed(it))
}

pub fn has_no_answer(news: &News) -> bool {
    matches!(news, News::Waits(Wait::Answer { .. }))
}

pub fn is_accepted(news: &News) -> bool {
    did(news, |deed| matches!(deed, Deed::Accepted(_)))
}

pub fn is_moved(news: &News) -> bool {
    did(news, |deed| matches!(deed, Deed::Moved(_)))
}

/// The append waits for its confirmations.
pub fn is_sent(news: &News) -> bool {
    matches!(news, News::Waits(Wait::Append(_)))
}

pub fn works(news: &News) -> bool {
    matches!(news, News::Waits(Wait::NextAppend { .. }))
}

pub fn is_final(news: &News) -> bool {
    did(news, |deed| matches!(deed, Deed::Final { .. }))
}

pub fn takes_back(news: &News) -> bool {
    matches!(news, News::Waits(Wait::TakesBack(_)))
}

pub fn is_overtaken(news: &News) -> bool {
    matches!(news, News::Waits(Wait::Overtaken(_)))
}

pub fn is_free(news: &News) -> bool {
    matches!(news, News::Ended(End::Free(_)))
}

/// The wallet lost a transaction that belongs to no order.
pub fn is_lost(news: &News) -> bool {
    matches!(news, News::Ended(End::Gone(_) | End::Unseen(_)))
}
