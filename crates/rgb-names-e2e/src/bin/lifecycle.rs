//! One name from its claim to its release, and its claim by another wallet that pays the premium.
use bitcoin::OutPoint;
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names_check::equal;
use rgb_names_e2e::stack::now;
use rgb_names_e2e::{Home, IssuedRoot, Servers, Stack};
use rgb_names_wallet::{Deed, News, RenewalRequest};

const LABEL: &str = "alice";
/// One term unit of the label.
const PRICE: u64 = 1_000;

struct Scenario {
    stack: Stack,
    root: IssuedRoot,
}

impl Scenario {
    /// Prints the height, the state and the expiry height with the depth, and gives them with the output of the holder.
    fn read(&self, event: &str) -> (u64, NameState, Option<(OutPoint, u64)>) {
        let standing = self.root.test.read(&self.stack.core(), LABEL).expect("a known state").standing;
        let holder = standing.settled.state.holder.map(|holder| (holder.owner.outpoint, holder.expiry));
        println!("height {}: {event}: {:?}, {holder:?}", standing.tip, standing.state);
        (standing.tip, standing.state, holder)
    }

    /// Mines blocks until the name has the state. Gives the height of this block.
    fn mine_until(&self, event: &str, state: NameState) -> u64 {
        for _ in 0..60 {
            self.stack.mine(1);
            let found = self.read(event);
            if found.1 == state {
                return found.0;
            }
        }
        panic!("{state:?} not after 60 blocks")
    }

    /// The program shows the name as one of the wallet.
    fn shown(&self, home: &Home) -> bool {
        self.stack.wait_electrs();
        home.call("names", &[]).expect("the names").starts_with(&format!("{LABEL}: "))
    }

    /// Registers the name. Gives the height of the claim, its output and its payment.
    fn register(&self, home: &Home) -> (u64, OutPoint, u64) {
        home.commit(&self.stack, LABEL);
        self.stack.mine(1);
        let (txid, paid) = home.advance_until(&self.stack, 4, |news| match news {
            News::Did(Deed::Claim { txid, value, .. }) => Some((*txid, *value)),
            _ => None,
        });
        self.stack.mine(1);
        let height = self.stack.height();
        assert_eq!(self.read("the claim has one confirmation").1, NameState::Pending);
        home.import(&self.stack);
        (height, OutPoint { txid, vout: 1 }, paid)
    }
}

fn main() {
    let stack = Stack::from_env();
    let numbers = Numbers { start_height: 100, ..Numbers::regtest() };
    let s = Scenario { stack, root: IssuedRoot::new(numbers.clone()) };
    let servers = Servers::of(&s.stack);
    let [first, second] = [(); 2].map(|()| Home::new(&s.root, &servers));
    for home in [&first, &second] {
        home.fund(&s.stack, 2, 40_000);
    }

    let (claimed, holder, _) = s.register(&first);
    let term = claimed + numbers.term_unit;
    let (claim_at, claim_state, held) = s.read("the claim has the depth");
    assert_eq!((held, s.shown(&first)), (Some((holder, term)), true));

    let request = RenewalRequest { units: 1, holder: None, accept_late: false, fee_rate: Some(2) };
    first.open().renew(LABEL, &request, now()).expect("a renewal");
    let sent = |news: &News| matches!(news, News::Did(Deed::Renewal { .. })).then_some(());
    first.advance_until(&s.stack, 0, sent);
    s.stack.mine(1);
    let renewed = s.stack.height();
    s.stack.mine(1);
    let expiry = term + numbers.term_unit;
    let (renewal_at, renewal_state, held) = s.read("the renewal has the depth");
    assert_eq!(held, Some((holder, expiry)));

    s.stack.mine_until(expiry);
    let (last, expiry_state, _) = s.read("the expiry height");
    let grace = s.mine_until("the next block", NameState::Grace);
    let (_, grace_state, held) = s.read("the grace period");
    assert_eq!(held, Some((holder, expiry)));
    let free = s.mine_until("the grace period goes on or ends", NameState::Free);
    let (_, free_state, _) = s.read("the release");
    assert!(!s.shown(&first));
    let status = first.call("status", &[]).expect("a status");
    assert!(status.contains(&format!("{LABEL}: free")), "{status}");

    let (taken, other, paid) = s.register(&second);
    let (taken_at, taken_state, held) = s.read("the claim of the other wallet has the depth");
    assert_eq!(held, Some((other, taken + numbers.term_unit)));
    assert_eq!((s.shown(&first), s.shown(&second)), (false, true));
    let premium = numbers.premium_after(taken - free);
    assert!(premium > 0);
    let states = [claim_state, renewal_state, expiry_state, grace_state, free_state, taken_state];
    let fact = format!(
        "claim in block {claimed}, {claim_state:?} at {claim_at}; renewal in block {renewed}, {renewal_state:?} at \
         {renewal_at}; expiry {last} {expiry_state:?}; grace period {grace} {grace_state:?}; release {free} \
         {free_state:?}; claim of another wallet in block {taken}, {taken_state:?} at {taken_at}, with {paid} sat, of \
         which {premium} are the premium"
    );
    let wanted = (expiry + 1, expiry + numbers.grace + 1, PRICE + premium);
    let wanted_states =
        [NameState::Held, NameState::Held, NameState::Held, NameState::Grace, NameState::Free, NameState::Held];
    equal("RUN-04", "life-cycle", (grace, free, paid, states), (wanted.0, wanted.1, wanted.2, wanted_states), fact);
}
