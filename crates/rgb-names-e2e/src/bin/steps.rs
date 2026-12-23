//! A stop of the wallet before and after each write of its state and after each broadcast. It always goes on and pays
//! once.
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin::OutPoint;
use rgb_names::numbers::Numbers;
use rgb_names::replay::Kind;
use rgb_names_chain::Core;
use rgb_names_e2e::home::rgb_proxy;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::{Home, IssuedRoot, Proxy, Reply, Servers, Stack, StoppingSource, WriteStop};
use rgb_names_wallet::{Deed, News, RenewalRequest, WalletError};
use serde_json::Value;

const FUNDS: u64 = 60_000;
const RATE: Option<u64> = Some(2);

#[derive(Clone, Copy, Debug)]
enum Stop {
    BeforeWrite(usize),
    AfterWrite(usize),
    AfterBroadcast(usize),
}

enum Running {
    Write(Arc<WriteStop>),
    Broadcast(Arc<StoppingSource<Core>>),
}

struct Case {
    label: String,
    stop: Stop,
    home: Home,
    running: Option<Running>,
    /// The number of errors that the stop gave.
    stops: usize,
}

impl Case {
    fn new(stack: &Stack, root: &IssuedRoot, servers: &Servers, label: String, stop: Stop) -> Self {
        let home = Home::new(root, servers);
        home.fund(stack, 2, FUNDS);
        Case { label, stop, home, running: None, stops: 0 }
    }

    fn arm(&mut self, stack: &Stack) {
        let running = match self.stop {
            Stop::BeforeWrite(at) => Running::Write(WriteStop::before(at)),
            Stop::AfterWrite(at) => Running::Write(WriteStop::after(at)),
            Stop::AfterBroadcast(at) => Running::Broadcast(Arc::new(StoppingSource::after(stack.core(), at))),
        };
        match &running {
            Running::Write(stop) => self.home.stop_at(Some(stop.clone())),
            Running::Broadcast(source) => self.home.use_source(Some(source.clone())),
        }
        (self.running, self.stops) = (Some(running), 0);
    }

    /// Calls the wallet, and once more after a stop.
    fn call<T>(&mut self, mut call: impl FnMut(&Home) -> Result<T, WalletError>) -> T {
        match call(&self.home) {
            Err(WalletError::Save { .. }) => {
                self.stops += 1;
                call(&self.home).expect("the wallet goes on")
            }
            result => result.unwrap_or_else(|e| panic!("{} {:?}: {e}", self.label, self.stop)),
        }
    }

    fn advance(&mut self) -> Vec<News> {
        let advance = |home: &Home| {
            let reports = home.open().advance(now())?;
            Ok(reports.into_iter().map(|report| report.news).collect::<Vec<_>>())
        };
        let news = self.call(advance);
        if !news.iter().any(|news| matches!(news, News::Failed(_))) {
            return news;
        }
        self.stops += 1;
        let news = self.call(advance);
        assert!(!news.iter().any(|news| matches!(news, News::Failed(_))), "{} {:?}: {news:?}", self.label, self.stop);
        news
    }

    /// Checks that the wallet met its stop once, and removes it.
    fn finish(&mut self) {
        let steps = match self.running.take().expect("a stop") {
            Running::Write(stop) => stop.writes(),
            Running::Broadcast(source) => source.broadcasts(),
        };
        assert_eq!(self.stops, 1, "{} {:?} after {steps} steps", self.label, self.stop);
        self.home.stop_at(None);
        self.home.use_source(None);
    }
}

/// The confirmed payments to the claim address and to the renewal address.
fn payments(stack: &Stack, root: &IssuedRoot, label: &str) -> (usize, usize) {
    let payments = root.test.read(&stack.core(), label).expect("a known state").payments;
    let renewals = payments.iter().filter(|payment| payment.kind == Kind::Renewal).count();
    (payments.len() - renewals, renewals)
}

fn stops(writes: Range<usize>, broadcasts: Range<usize>) -> Vec<Stop> {
    let writes = writes.flat_map(|at| [Stop::BeforeWrite(at), Stop::AfterWrite(at)]);
    writes.chain(broadcasts.map(Stop::AfterBroadcast)).collect()
}

fn main() {
    let stack = Stack::from_env();
    let root = IssuedRoot::new(Numbers { start_height: 100, ..Numbers::regtest() });
    let numbers = root.root.numbers().clone();
    let servers = Servers::of(&stack);
    // the order, the commit, the claim, the start and the end of the import, the free output
    let mut claims: Vec<_> = (0..)
        .zip(stops(1..7, 1..3))
        .map(|(i, stop)| Case::new(&stack, &root, &servers, format!("claim-{i}"), stop))
        .collect();
    // the cancel, its end, and the next commit
    let mut cancels: Vec<_> = (0..)
        .zip(stops(3..6, 2..4))
        .map(|(i, stop)| Case::new(&stack, &root, &servers, format!("cancel-{i}"), stop))
        .collect();

    println!("{} registrations and {} cancels", claims.len(), cancels.len());
    stack.wait_electrs();
    for case in claims.iter_mut().chain(&mut cancels) {
        case.arm(&stack);
        let label = case.label.clone();
        // a stop after the write leaves the order on the disk
        case.call(|home| match home.open().register(&label, RATE, now()) {
            Err(WalletError::Known) => Ok(None),
            result => result,
        });
        case.advance();
    }
    let committed = stack.height() + 1;
    let open = |case: &Case| case.home.open().state().names[&case.label].attempt.clone();
    let old: Vec<OutPoint> =
        cancels.iter().map(|case| open(case).and_then(|attempt| attempt.coin()).expect("a commit").outpoint).collect();
    for tip in committed..=committed + 9 {
        stack.mine(1);
        stack.wait_electrs();
        claims.iter_mut().for_each(|case| drop(case.advance()));
        // these wallets miss the time for a claim
        if tip > committed + numbers.commit_max - 4 {
            cancels.iter_mut().for_each(|case| drop(case.advance()));
        }
    }
    for case in &mut claims {
        case.finish();
        let mut wallet = case.home.open();
        let status = wallet.status(now()).expect("a status").remove(0);
        let asset_id = status.own.unwrap_or_else(|| panic!("{} {:?}: {:?}", case.label, case.stop, status.work));
        assert_eq!((wallet.token_balance(&asset_id), wallet.state().next_key), (Ok(1), 1));
        assert_eq!((&wallet.state().spare, &wallet.state().importing), (&None, &None));
        assert_eq!(payments(&stack, &root, &case.label), (1, 0), "{} {:?}", case.label, case.stop);
    }
    for (case, output) in cancels.iter_mut().zip(old) {
        case.finish();
        let attempt = open(case).expect("the next commit");
        assert!(attempt.coin().expect("an output").outpoint != output && attempt.claim.is_none(), "{:?}", case.stop);
        let mut wallet = case.home.open();
        assert_eq!((wallet.state().next_key, stack.is_unspent(&output)), (2, false), "{:?}", case.stop);
        let money = wallet.balance().expect("a balance");
        let all = money.confirmed + money.pending + money.commits;
        assert!(all > 2 * FUNDS - 3_000, "{:?}: {money:?}", case.stop);
        assert_eq!(payments(&stack, &root, &case.label), (0, 0), "{} {:?}", case.label, case.stop);
    }

    renewals(&stack, &root, claims);
    println!("every wallet went on after its stop");
}

/// Each wallet renews its own name with a stop at the order, the signed payment, its broadcast, its end or the end of
/// the renewal.
fn renewals(stack: &Stack, root: &IssuedRoot, mut cases: Vec<Case>) {
    let unit = root.root.numbers().term_unit;
    let expiry = |label: &str| {
        let reading = root.test.read(&stack.core(), label).expect("a known state");
        reading.standing.confirmed.state.holder.expect("a holder").expiry
    };
    let stops = stops(1..5, 1..2);
    cases.truncate(stops.len());
    println!("{} renewals", cases.len());
    let mut before = vec![];
    for (case, stop) in cases.iter_mut().zip(stops) {
        case.stop = stop;
        before.push(expiry(&case.label));
        case.arm(stack);
        let label = case.label.clone();
        let request = RenewalRequest { units: 1, holder: None, accept_late: false, fee_rate: RATE };
        case.call(|home| home.open().renew(&label, &request, now()));
        case.advance();
    }
    for _ in 0..3 {
        stack.mine(1);
        stack.wait_electrs();
        cases.iter_mut().for_each(|case| drop(case.advance()));
    }
    for (case, before) in cases.iter_mut().zip(before) {
        case.finish();
        assert_eq!((expiry(&case.label), payments(stack, root, &case.label).1), (before + unit, 1), "{:?}", case.stop);
        assert_eq!(case.home.open().state().names[&case.label].renewal, None);
    }

    println!("a renewal whose server gives no answer from the broadcast on");
    let server = Proxy::electrum(stack.port(), stack.electrs());
    let servers = Servers { electrum: server.address(), core: None, rgb_proxy: rgb_proxy() };
    let home = Home::new(root, &servers);
    home.fund(stack, 1, FUNDS);
    let label = cases[0].label.clone();
    let holder = root.test.read(&stack.core(), &label).expect("a known state").standing.confirmed.state.holder;
    let holder = Some(holder.expect("a holder").owner.outpoint);
    let request = RenewalRequest { units: 1, holder, accept_late: false, fee_rate: RATE };
    home.open().renew(&label, &request, now()).expect("a renewal in time");
    let gone = AtomicBool::new(false);
    server.change(move |method: &str, _: &Value, answer| {
        if method == "blockchain.transaction.broadcast" {
            gone.store(true, Ordering::SeqCst);
        }
        if gone.load(Ordering::SeqCst) { Reply::Raw(vec![]) } else { answer.into() }
    });
    let news = home.try_advance(stack);
    assert!(matches!(news[..], [News::Failed(_)]), "{news:?}");
    let sent = stack.mempool();
    let payment = home.open().state().names[&label].renewal.clone().and_then(|renewal| renewal.payment);
    let payment = payment.expect("a signed payment");
    assert_eq!((&sent, payment.sent), (&vec![payment.tx.txid()], false));
    server.honest();
    let news = home.advance(stack);
    assert!(matches!(news[..], [News::Did(Deed::Renewal { txid, .. })] if txid == sent[0]), "{news:?}");
    assert_eq!(stack.mempool(), sent);
    stack.mine(2);
    assert!(matches!(home.advance(stack)[..], [News::Did(Deed::Renewed { .. })]));
    assert_eq!(payments(stack, root, &label).1, 2);
}
