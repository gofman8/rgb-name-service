//! The wallet and the registrar are both killed between a payment and its answer. The wallet pays each offer once, and
//! the log gets one line for it.
use std::thread;

use rgb_names_check::equal;
use rgb_names_e2e::stack::wait;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, asset_text};
use rgb_names_e2e::{Proxy, Reply, TestShop};
use rgb_names_registrar::offers::{Answer, Deal};

/// The units of the wallet at the start.
const STOCK: u64 = 100;
/// The questions of the registrar to its node about a payment.
const CHECK: &str = "testmempoolaccept";
const SEND: &str = "sendrawtransaction";

/// The moment at which both programs are killed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// The registrar has the payment and no answer on its disk.
    Asked,
    /// The yes is on the disk of the registrar, and the payment is not in the network.
    Kept,
    /// The payment is in the network, and the wallet has no answer.
    Sent,
}

impl Stop {
    /// The node of the registrar gives no answer to one question from now on.
    fn hold(self, node: &Proxy) {
        let silent = |held: &'static str| {
            node.change(move |method, _, answer| if method == held { Reply::Silence } else { answer.into() });
        };
        match self {
            Stop::Asked => silent(CHECK),
            // the node never gets the payment
            Stop::Kept => node.withhold(|method, _| {
                if method == SEND {
                    loop {
                        thread::park();
                    }
                }
                None
            }),
            Stop::Sent => silent(SEND),
        }
    }

    fn is_reached(self, shop: &TestShop, name: &str) -> bool {
        let there = shop.stack.mempool();
        let is_kept = |deal: &Deal, is_sent| {
            let payment = deal.entry.payment.as_ref();
            payment.is_some_and(|one| one.answer == Answer::YesNotSent && there.contains(&one.txid) == is_sent)
        };
        let has = |is_sent| shop.deals(name).iter().any(|deal| is_kept(deal, is_sent));
        match self {
            Stop::Asked => shop.node.calls().iter().any(|(method, _)| method == CHECK),
            Stop::Kept => has(false),
            Stop::Sent => has(true),
        }
    }
}

/// Both programs are killed during a purchase. The wallet comes back first and then the registrar.
fn buy(shop: &mut TestShop, wallet: &Buyer, stop: Stop, name: &str, currency: &str) {
    stop.hold(&shop.node);
    let mut program = wallet.start(&Buyer::order("buy", name, currency, &["--fee-rate", "5"]));
    wait("both programs are between payment and answer", || {
        assert_eq!(program.try_wait().expect("a state"), None, "{name}: the wallet has an answer");
        stop.is_reached(shop, name)
    });
    program.kill().expect("the wallet can be stopped");
    program.wait().expect("the wallet ends");
    shop.service = None;
    shop.node.honest();
    let alone = wallet.advance();
    assert!(!alone.contains("accepted"), "{alone}");
    shop.start();
    let output = wallet.advance();
    assert!(output.contains(&format!("{name}: the registrar accepted the payment ")), "{output}");
}

fn main() {
    let mut shop = TestShop::new(|_| {});
    let wallet = shop.wallet("wallet", &[]);
    shop.mine(1);
    shop.give(&wallet, STOCK);
    let (start, asset) = (shop.stack.height(), asset_text(&shop.asset));
    let purchases = [
        (Stop::Asked, "asked", BITCOIN),
        (Stop::Kept, "kept", &asset),
        (Stop::Sent, "sent0", BITCOIN),
        (Stop::Sent, "sent1", &asset),
    ];
    for (stop, name, currency) in purchases {
        buy(&mut shop, &wallet, stop, name, currency);
        // the next purchase needs the change of this one
        shop.mine(CONFIRMATIONS + DEPTH);
        wallet.advance();
        let line = wallet.name(name);
        assert!(line.starts_with(&format!("{name}: until height ")), "{line}");
    }
    let found = purchases.map(|(_, name, _)| (shop.payments(start, name).len(), shop.sales_of(name).len()));
    let appends = shop.log().appends().len();
    let names = purchases.map(|(stop, name, _)| format!("{name} ({stop:?})"));
    let fact = format!("one payment and one line in {appends} appends for each of {}", names.join(", "));
    equal("REQ-110", "both-programs-stopped-one-payment", (found, appends), ([(1, 1); 4], names.len()), fact);
}
