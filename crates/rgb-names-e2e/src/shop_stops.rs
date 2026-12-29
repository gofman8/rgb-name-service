//! Kills the program `rgb-names-registrar serve` around each of its calls and behind each of its writes. A proxy in
//! front of each server holds a call until the program is dead, so the kill stands behind all that it wrote before. A
//! folder that takes no new file ends the program's way right behind a write.
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::hex::DisplayHex;
use bitcoin::{Network, Script, Txid};
use rgb_lib::TransferStatus;
use rgb_names::offer::{Currency, SignedOffer};
use rgb_names_registrar::journal::{Built, Entry, Journal, Origin};
use rgb_names_registrar::offers::{Answer, Deal, Shelf, script_of};
use rgb_names_registrar::record::Records;
use rgb_names_registrar::service::open_wallet;
use rgb_names_registrar::settings::{RegistrarForm, network_of};
use rgb_names_registrar::signer::SIGNED;
use rgb_names_wallet::rgb::check::SaleInvoice;
use rgb_names_wallet::rgb::{Rgb, sale};
use serde_json::Value;

use crate::proxy::read_http;
use crate::test_buyer::Paying;
use crate::test_shop::{Doors, Running, launch, paying_to};
use crate::{TestBuyer, TestShop};

/// The longest run of the program until it reaches a stop.
const LIMIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(1);
/// The pause of a buyer before the same question.
const PAUSE: Duration = Duration::from_millis(20);
/// The most runs of the program for one stop.
const TRIES: u32 = 10;
const SEND: &str = "sendrawtransaction";
const BROADCAST: &str = "blockchain.transaction.broadcast";
/// The copy of the wallet, and the file that becomes it.
const BACKUP: &str = "wallet.backup";
const NEW_BACKUP: &str = "wallet.backup.new";
const OFFERS: &str = "offers";
/// What the program says about a folder that takes no new file.
const REFUSED: &str = "Permission denied";

/// A server of the registrar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server {
    Node,
    Electrum,
    Signer(usize),
    Nameserver(usize),
}

impl Server {
    /// The call with which it gets a transaction.
    fn gift(self) -> &'static str {
        match self {
            Server::Node => SEND,
            Server::Electrum => BROADCAST,
            Server::Signer(_) | Server::Nameserver(_) => "POST",
        }
    }
}

/// The side of a server on which the program is killed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The server never gets the call.
    Before,
    /// The server has done it, and the program gets no answer.
    Behind,
}

/// The server, the method and the parameters of a call. An HTTP server has its request line as the method.
type Call<'a> = (Server, &'a str, &'a Value);

struct Shared {
    choose: Box<dyn FnMut(Call<'_>) -> Option<Side> + Send>,
    round: u32,
    held: usize,
}

/// The proxies in front of all servers of the registrar.
#[derive(Clone)]
pub struct Gates(Arc<Mutex<Shared>>);

impl Gates {
    /// The registrar asks its servers through the gates from its next start on.
    pub fn new(shop: &mut TestShop) -> Self {
        let gates = Gates(Arc::new(Mutex::new(Shared { choose: Box::new(|_| None), round: 0, held: 0 })));
        let old = shop.settings.clone();
        let front = |server, target: &Value| {
            let target = target.as_str().expect("an address").trim_start_matches("http://");
            gates.clone().serve(server, shop.stack.port(), target.to_owned())
        };
        let web = |server, target| format!("http://{}", front(server, target));
        let node = web(Server::Node, &old["log"]["node"]["url"]);
        let signers = [0, 1].map(|n| web(Server::Signer(n), &old["log"]["signers"][n]));
        let nameservers = [0, 1].map(|n| web(Server::Nameserver(n), &old["log"]["nameservers"][n]));
        let electrum = front(Server::Electrum, &old["sales"]["wallet"]["electrum"]);
        shop.change(|settings| {
            settings["log"]["node"]["url"] = node.into();
            settings["log"]["signers"] = signers.to_vec().into();
            settings["log"]["nameservers"] = nameservers.to_vec().into();
            settings["sales"]["wallet"]["electrum"] = electrum.into();
        });
        gates
    }

    /// Gives `host:port` of a new proxy.
    fn serve(self, server: Server, port: u16, target: String) -> String {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("port {port}: {e}"));
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let (gates, target) = (self.clone(), target.clone());
                // a killed program closes its connections at any time
                thread::spawn(move || match server {
                    Server::Electrum => gates.lines(client, &target).ok(),
                    _ => gates.web(server, client, &target).ok(),
                });
            }
        });
        format!("127.0.0.1:{port}")
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks this about each call from now on.
    fn hold(&self, choose: impl FnMut(Call<'_>) -> Option<Side> + Send + 'static) {
        let mut shared = self.lock();
        (shared.choose, shared.held) = (Box::new(choose), 0);
        shared.round += 1;
    }

    /// Lets every call pass.
    fn open(&self) {
        self.hold(|_| None);
    }

    /// The number of the calls that are held.
    fn held(&self) -> usize {
        self.lock().held
    }

    fn choose(&self, call: Call<'_>) -> (u32, Option<Side>) {
        let mut shared = self.lock();
        (shared.round, (shared.choose)(call))
    }

    /// A call is held now. One of an earlier round does not count.
    fn note(&self, round: u32) {
        let mut shared = self.lock();
        shared.held += usize::from(shared.round == round);
    }

    fn web(&self, server: Server, client: TcpStream, target: &str) -> io::Result<()> {
        let mut client = BufReader::new(client);
        loop {
            let (head, body) = read_http(&mut client)?;
            let request: Value = serde_json::from_slice(&body).unwrap_or_default();
            let (round, side) = match request["method"].as_str() {
                Some(method) => self.choose((server, method, &request["params"])),
                None => self.choose((server, &head, &Value::Null)),
            };
            if side != Some(Side::Before) {
                let mut upstream = TcpStream::connect(target)?;
                upstream.write_all(&[head.as_bytes(), &body].concat())?;
                let (head, body) = read_http(&mut BufReader::new(upstream))?;
                if side.is_none() {
                    client.get_mut().write_all(&[head.as_bytes(), &body].concat())?;
                    continue;
                }
            }
            self.note(round);
            // the end comes from the client
            return io::copy(&mut client, &mut io::sink()).map(|_| ());
        }
    }

    /// Passes the lines of an Electrum connection on in both directions.
    fn lines(&self, client: TcpStream, target: &str) -> io::Result<()> {
        let mut server = TcpStream::connect(target)?;
        let muted = Arc::<Mutex<Option<(u32, Value)>>>::default();
        let (mut to_client, answers) = (client.try_clone()?, BufReader::new(server.try_clone()?));
        let (gates, silent) = (self.clone(), muted.clone());
        thread::spawn(move || {
            for line in answers.lines().map_while(Result::ok) {
                let answer: Value = serde_json::from_str(&line).unwrap_or_default();
                if let Some((round, id)) = &*silent.lock().unwrap_or_else(PoisonError::into_inner)
                    && *id == answer["id"]
                {
                    return gates.note(*round);
                }
                if to_client.write_all(format!("{line}\n").as_bytes()).is_err() {
                    break;
                }
            }
            // the server ended the connection, or the client did
            let _ = to_client.shutdown(Shutdown::Both);
        });
        for line in BufReader::new(client).lines().map_while(Result::ok) {
            let request: Value = serde_json::from_str(&line)?;
            let method = request["method"].as_str().unwrap_or_default();
            match self.choose((Server::Electrum, method, &request["params"])) {
                (round, Some(Side::Before)) => {
                    self.note(round);
                    continue;
                }
                (round, Some(Side::Behind)) => {
                    let mut muted = muted.lock().unwrap_or_else(PoisonError::into_inner);
                    *muted = Some((round, request["id"].clone()));
                }
                (_, None) => {}
            }
            server.write_all(format!("{line}\n").as_bytes())?;
        }
        server.shutdown(Shutdown::Both)
    }
}

/// How far an offer is on the disk of the registrar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Nothing,
    Offer,
    /// The payment is good, and the entry does not say that the network has it.
    Kept,
    Yes,
    /// The journal has the append without its signatures.
    Begun,
    Signed,
    /// The entry has the append for the buyer.
    Append,
    /// The journal says so too.
    Answered,
    /// The journal has the block of the append.
    Placed,
    No,
    GoesBack,
    /// The entry has the signed refund.
    Refund,
    Sent,
}

/// A file that the program writes, first to its folder and then to the copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Written {
    /// The entry that comes next does not reach the disk.
    Nothing,
    /// The transfer file of a payment.
    Transfer,
    /// The entry of the offer.
    Entry,
    /// The new copy of the wallet, which is not whole.
    Backup,
    /// The transfer file of a refund.
    Refund,
}

/// What the program has just done at a stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Did {
    /// It wrote this file, and no call follows.
    Wrote(Written),
    /// It asks this server a question that begins with this word, behind its writes.
    Asks(Server, &'static str),
    /// The same behind a new copy of the wallet.
    Copied,
    /// It has looked at the block of the payment, and asks for the first coin of the token.
    Looked,
    /// It gives the transaction to these servers.
    Gives(Vec<(Server, Side)>),
}

/// A place at which the program is killed.
#[derive(Clone, Debug)]
pub struct Stop {
    pub name: &'static str,
    pub stage: Stage,
    pub did: Did,
}

/// The place with this name: the offer is at this stage, and the program did this.
pub fn stop(name: &'static str, stage: Stage, did: Did) -> Stop {
    Stop { name, stage, did }
}

/// The files of the registrar with the offer for one name.
#[derive(Clone)]
struct Files {
    home: PathBuf,
    copy: PathBuf,
    name: String,
}

impl Files {
    fn deal(&self) -> Option<Arc<Deal>> {
        let shelf = Shelf::open(&self.home, None, Network::Regtest).expect("the offers");
        shelf.all().into_iter().rfind(|deal| deal.offer().label == self.name)
    }

    fn append(&self, deal: &Deal) -> Option<(Built, Journal)> {
        let journal = Journal::open(&self.home, None).expect("the journal");
        let own = journal.operations.iter().rfind(|built| built.origin == Some(Origin::Offer(deal.id))).cloned();
        own.map(|built| (built, journal))
    }

    fn stage(&self) -> Stage {
        let Some(deal) = self.deal() else { return Stage::Nothing };
        match (&deal.entry.refund, &deal.entry.goes_back, &deal.entry.payment) {
            (Some(refund), ..) if refund.is_sent => return Stage::Sent,
            (Some(_), ..) => return Stage::Refund,
            (_, Some(_), _) => return Stage::GoesBack,
            (.., None) => return Stage::Offer,
            (.., Some(payment)) => match payment.answer {
                Answer::YesNotSent => return Stage::Kept,
                Answer::No(_) => return Stage::No,
                Answer::Yes => {}
            },
        }
        let Some((append, journal)) = self.append(&deal) else { return Stage::Yes };
        let id = append.id();
        if journal.places.contains_key(&id) {
            Stage::Placed
        } else if journal.answered.get(&deal.id) == Some(&id) {
            Stage::Answered
        } else if deal.entry.append.as_ref().is_some_and(|append| append.txid == id) {
            Stage::Append
        } else if append.is_signed() {
            Stage::Signed
        } else {
            Stage::Begun
        }
    }

    /// A file of an offer.
    fn of(&self, deal: &Deal, end: &str) -> PathBuf {
        self.home.join(OFFERS).join(format!("{}.{end}", deal.id.as_hex()))
    }

    /// The time of the newest copy of the wallet.
    fn backup(&self) -> Option<SystemTime> {
        self.copy.join(BACKUP).metadata().and_then(|meta| meta.modified()).ok()
    }

    /// The program can write this and nothing behind it.
    fn close(&self, wrote: Written) -> Closed {
        // the last kill can have left a file without its copy
        Shelf::open(&self.home, Some(&self.copy), Network::Regtest).expect("the offers");
        let folder = match wrote {
            Written::Nothing => self.home.join(OFFERS),
            Written::Transfer | Written::Entry | Written::Refund => self.copy.join(OFFERS),
            Written::Backup => {
                fs::write(self.copy.join(NEW_BACKUP), "a part").expect("a file");
                self.copy.clone()
            }
        };
        Closed::new(folder)
    }
}

/// A folder that takes no new file and loses none.
struct Closed(PathBuf);

impl Closed {
    fn new(folder: PathBuf) -> Self {
        fs::set_permissions(&folder, PermissionsExt::from_mode(0o555)).expect("the folder closes");
        Closed(folder)
    }
}

impl Drop for Closed {
    fn drop(&mut self) {
        fs::set_permissions(&self.0, PermissionsExt::from_mode(0o755)).expect("the folder opens");
    }
}

/// The wallet of the registrar, which does not run now.
fn wallet(shop: &TestShop) -> Rgb {
    let form = RegistrarForm::load(&shop.home()).expect("the settings");
    let (chain, _) = network_of(&form.log.network).expect("a network");
    open_wallet(&shop.home(), &form.sales.expect("the part for the sale"), chain).expect("the wallet of the registrar")
}

/// An offer whose program is killed again and again.
pub struct Stopped {
    gates: Gates,
    files: Files,
    /// What the buyer asks until there is an answer.
    pub question: Option<(&'static str, Value)>,
}

impl Stopped {
    /// The offer for a name. The program does not run between the stops.
    pub fn new(shop: &TestShop, gates: &Gates, name: &str) -> Self {
        let files = Files { home: shop.home(), copy: shop.path("copy"), name: name.to_owned() };
        Stopped { gates: gates.clone(), files, question: None }
    }

    /// Kills the program at each of these places, one after the other, and gives their names.
    pub fn at(&self, shop: &TestShop, stops: &[Stop]) -> Vec<&'static str> {
        stops.iter().map(|stop| self.reach(shop, stop)).collect()
    }

    fn reach(&self, shop: &TestShop, stop: &Stop) -> &'static str {
        for _ in 0..TRIES {
            self.kill(shop, stop);
            let stage = self.files.stage();
            if stage == stop.stage && self.is_right(shop, stop) {
                println!("killed at: {} ({:?})", stop.name, self.files.name);
                return stop.name;
            }
            assert!(matches!(stop.did, Did::Wrote(_)), "{}: {stage:?} is another state", stop.name);
        }
        panic!("{}: no try reached it", stop.name)
    }

    /// Runs the program until it stands at the place, and kills it there.
    fn kill(&self, shop: &TestShop, stop: &Stop) {
        let (closed, count) = match &stop.did {
            Did::Wrote(wrote) => (Some(self.files.close(*wrote)), 0),
            Did::Gives(gifts) => (None, gifts.len()),
            _ => (None, 1),
        };
        self.hold(stop, self.files.backup());
        let (end, is_over) = (Instant::now() + LIMIT, Arc::<AtomicBool>::default());
        let mut program = launch(&shop.home());
        let buyer = self.question.clone().map(|(question, body)| {
            let (doors, is_over) = (shop.doors.clone(), is_over.clone());
            thread::spawn(move || ask(&doors, question, &body, &is_over))
        });
        let is_there = |program: &Running| match closed {
            Some(_) => program.says(REFUSED),
            None => self.gates.held() >= count,
        };
        while !is_there(&program) {
            assert!(program.is_running(), "{}: the program ended", stop.name);
            assert!(Instant::now() < end, "time-out: {}", stop.name);
            thread::sleep(POLL);
        }
        // the value kills the program and waits for its end
        drop(program);
        is_over.store(true, Ordering::Relaxed);
        drop(closed);
        self.gates.open();
        if let Some(buyer) = buyer {
            buyer.join().expect("the buyer asks");
        }
    }

    /// The gates hold the calls of this stop as soon as the files are at its stage.
    fn hold(&self, stop: &Stop, backup: Option<SystemTime>) {
        let (files, stop) = (self.files.clone(), stop.clone());
        let coin = files.deal().and_then(|deal| Some(deal.entry.order.first.as_ref()?.txid.to_string()));
        self.gates.hold(move |(server, method, params)| {
            let side = match &stop.did {
                Did::Wrote(_) => None,
                Did::Asks(asked, word) => (*asked == server && method.starts_with(word)).then_some(Side::Before),
                Did::Copied => {
                    let is_new = server == Server::Node && method == "gettxout";
                    (is_new && files.backup() != backup).then_some(Side::Before)
                }
                Did::Looked => {
                    let is_coin = method == "gettxout" && params[0].as_str() == coin.as_deref();
                    (server == Server::Node && is_coin).then_some(Side::Before)
                }
                Did::Gives(gifts) => {
                    let gift = gifts.iter().find(|(to, _)| *to == server && method.starts_with(to.gift()));
                    gift.map(|(_, side)| *side)
                }
            };
            side.filter(|_| files.stage() == stop.stage)
        });
    }

    /// True if everything else than the entry and the journal is as this stop says. The program is dead.
    fn is_right(&self, shop: &TestShop, stop: &Stop) -> bool {
        let deal = self.files.deal();
        let Some(deal) = deal.as_deref() else {
            // the wallet has an invoice that stands in no offer
            let last = shop_deals(shop).iter().filter_map(|deal| deal.entry.receive).max().unwrap_or(0);
            return wallet(shop).status(last + 1).expect("the receives").is_some();
        };
        let append = self.files.append(deal).map(|(built, _)| built.id());
        let payment = deal.entry.payment.as_ref().map(|payment| payment.txid);
        let refund = deal.entry.refund.as_ref().map(|refund| refund.txid);
        let receive = || {
            let receive = deal.entry.receive.map(|receive| wallet(shop).receive_of(receive).expect("the receive"));
            receive.map(|found| found.expect("the receive"))
        };
        match &stop.did {
            Did::Wrote(Written::Transfer) => self.files.of(deal, "transfer").exists(),
            Did::Wrote(Written::Backup) => {
                let is_taken = |found: sale::Received| found.is_taken() && found.txid == payment;
                receive().is_none_or(is_taken)
            }
            Did::Wrote(Written::Nothing) => {
                let to = SaleInvoice::parse(deal.refund_to()).expect("an invoice").recipient_id;
                let sent = wallet(shop).payment_to(&to).expect("the payments");
                sent.is_some_and(|sent| sent.status == TransferStatus::Initiated)
            }
            Did::Wrote(Written::Refund) => self.files.of(deal, "refund").exists(),
            Did::Looked => receive().is_none_or(|found| found.status == TransferStatus::Settled),
            Did::Gives(gifts) => {
                let tx = refund.or(append).or(payment).expect("a transaction");
                let is_right = |(server, side): &(Server, Side)| has(shop, *server, tx) == (*side == Side::Behind);
                gifts.iter().all(is_right)
            }
            Did::Wrote(Written::Entry) | Did::Asks(..) | Did::Copied => true,
        }
    }

    /// The signed offer on the disk.
    pub fn offer(&self) -> SignedOffer {
        self.files.deal().expect("the offer").signed.clone()
    }

    /// The operations of the journal for the offer.
    pub fn appends(&self) -> Vec<Txid> {
        let deal = self.files.deal().expect("the offer");
        let journal = Journal::open(&self.files.home, None).expect("the journal");
        let own = journal.operations.iter().filter(|built| built.origin == Some(Origin::Offer(deal.id)));
        own.map(Built::id).collect()
    }
}

fn shop_deals(shop: &TestShop) -> Vec<Arc<Deal>> {
    Shelf::open(&shop.home(), None, Network::Regtest).expect("the offers").all()
}

/// True if this server has the transaction.
fn has(shop: &TestShop, server: Server, tx: Txid) -> bool {
    match server {
        Server::Node | Server::Electrum => shop.stack.mempool().contains(&tx),
        Server::Nameserver(n) => shop.published_ids(n).contains(&tx),
        Server::Signer(n) => {
            let (_, records) = Records::open(&shop.path(&format!("signer-{n}")).join(SIGNED)).expect("the record");
            let id = |record: &Vec<u8>| match serde_json::from_slice(record).expect("an entry") {
                Entry::Operation(form) => form.read().map(|built| built.id()),
                _ => None,
            };
            records.iter().any(|record| id(record) == Some(tx))
        }
    }
}

/// A buyer asks until there is an answer or the program is dead.
fn ask(doors: &Doors, question: &str, body: &Value, is_over: &AtomicBool) {
    while !is_over.load(Ordering::Relaxed) {
        match doors.ask(question, body) {
            Err(why) if why == "0" || why == "503" => thread::sleep(PAUSE),
            _ => return,
        }
    }
}

/// What came to the place that an offer names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    pub payments: Vec<Txid>,
    /// The satoshis on the chain, or the units that the wallet of the registrar has.
    pub amount: u64,
}

/// What each payment brought behind this height, and all units in the wallet of the registrar. The service starts
/// again.
pub fn received(shop: &mut TestShop, start: u64, payments: &[&Paying]) -> (Vec<Received>, u64) {
    let mut found = (vec![], 0);
    shop.restart(|shop| {
        let mut rgb = wallet(shop);
        rgb.follow().expect("the wallet follows");
        let deals = shop_deals(shop);
        let of = |paying: &&Paying| {
            let deal = deals.iter().find(|deal| deal.signed == paying.offer).expect("the offer");
            let payments = paying_to(&shop.stack, start, &deal.script);
            let amount = match deal.entry.receive {
                Some(receive) => {
                    let taken = rgb.receive_of(receive).expect("the receive").expect("the receive");
                    let is_own = taken.status == TransferStatus::Settled && taken.txid == Some(paying.txid());
                    if is_own { taken.units } else { 0 }
                }
                None => payments.iter().map(|tx| satoshis(shop, *tx, &deal.script).0).sum(),
            };
            Received { payments, amount }
        };
        found = (payments.iter().map(of).collect(), rgb.units(&shop.asset).expect("a balance").0);
    });
    shop.settle();
    found
}

/// The satoshis of a transaction for a script, and its fee.
fn satoshis(shop: &TestShop, tx: Txid, to: &Script) -> (u64, u64) {
    let tx = shop.stack.transaction(&tx);
    let spent = tx.input.iter().map(|input| shop.output(input.previous_output).value.to_sat());
    let fee = spent.sum::<u64>() - tx.output.iter().map(|output| output.value.to_sat()).sum::<u64>();
    let own = tx.output.iter().filter(|output| *output.script_pubkey == *to);
    (own.map(|output| output.value.to_sat()).sum(), fee)
}

/// What came back for a payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Back {
    /// The refund in the answer, and the transactions that pay the place for a refund.
    pub named: Option<Txid>,
    pub refunds: Vec<Txid>,
    /// Satoshis, or the units that the buyer has more.
    pub amount: u64,
    /// Satoshis of the payment that the refund does not have. A refund in an asset takes its fee from the registrar.
    pub fee: u64,
}

/// What came back behind this height for a payment whose refund has a block.
pub fn back(shop: &TestShop, buyer: &mut TestBuyer, start: u64, paying: &Paying) -> Back {
    let refund = shop.ask_as("192.0.2.1", "payment", &paying.question()).1["refund"].take();
    let named = refund["txid"].as_str().map(|id| id.parse().expect("an ID"));
    let offer = paying.offer.offer();
    let to = offer.refund.as_deref().expect("a refund");
    let script = script_of(&offer.currency, to, Network::Regtest).expect("a script");
    let mut refunds = paying_to(&shop.stack, start, &script);
    // the change of the payment can go to the same address
    refunds.retain(|id| *id != paying.txid());
    let (amount, fee) = match (&offer.currency, named) {
        (Currency::Asset(_), _) => (take_units(shop, buyer, to, &refund), 0),
        (Currency::Bitcoin, Some(tx)) => satoshis(shop, tx, &script),
        (Currency::Bitcoin, None) => (0, 0),
    };
    Back { named, refunds, amount, fee }
}

/// The buyer takes the units of a refund. Gives how many more it has then.
fn take_units(shop: &TestShop, buyer: &mut TestBuyer, invoice: &str, refund: &Value) -> u64 {
    let Some(file) = refund["consignment"].as_str() else { return 0 };
    let before = buyer.units();
    buyer.take_refund(invoice, &BASE64_STANDARD.decode(file).expect("Base64"));
    shop.mine(1);
    buyer.units() - before
}
