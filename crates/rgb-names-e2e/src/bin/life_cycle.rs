//! The life of one name with the real programs: sale, renewal, end, grace period, release and sale to another wallet.
//! At each step the log, the verifier, the registrar and both wallets answer.
use std::collections::BTreeSet;

use rgb_names_check::equal;
use rgb_names_e2e::TestShop;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, UNIT};
use rgb_names_verify::Proof;
use rgb_names_verify::logs::Says;

const NAME: &str = "vera";
/// The blocks between the end of a name and its release.
const GRACE: u32 = 8;

/// The answers of all programs at one height.
#[derive(Debug, PartialEq, Eq)]
struct Step {
    what: &'static str,
    height: u32,
    /// What the log says, with the end of the term.
    log: (String, Option<u32>),
    /// The end that a payer gets for the proof of the first wallet.
    proof: Option<u32>,
    /// The registrar sells the name to everybody.
    is_for_sale: bool,
    /// The wallets that show the name as their own.
    owns: [bool; 2],
}

struct Life {
    shop: TestShop,
    wallets: [Buyer; 2],
    proof: Option<Proof>,
    steps: Vec<Step>,
}

impl Life {
    fn step(&mut self, what: &'static str) {
        let (shop, names) = (&self.shop, self.shop.names());
        let says = names.says(NAME.as_bytes());
        let end = if let Says::Held(held) = says { Some(held.end) } else { None };
        let verified = self.proof.as_ref().and_then(|proof| shop.verify(proof).ok());
        self.steps.push(Step {
            what,
            height: names.tip,
            log: (says.to_string(), end),
            proof: verified.map(|verified| verified.holder.held.end),
            is_for_sale: shop.price(NAME, UNIT, false).is_ok(),
            owns: self.wallets.each_ref().map(|wallet| {
                let output = wallet.advance();
                let lines: BTreeSet<_> = output.lines().collect();
                assert_eq!(lines.len(), output.lines().count(), "a line stands twice: {output}");
                wallet.name(NAME).starts_with(&format!("{NAME}: until height {}, ", end.unwrap_or_default()))
            }),
        });
    }

    fn mine_until(&self, height: u32) {
        self.shop.mine(height - self.shop.stack.height() as u32);
    }
}

fn main() {
    let shop = TestShop::new(|_| {});
    let wallets = ["first", "second"].map(|name| shop.wallet(name, &[]));
    shop.mine(1);
    let mut life = Life { shop, wallets, proof: None, steps: vec![] };
    let start = life.shop.stack.height() as u32;
    life.step("before");

    life.shop.sell(&life.wallets[0], "buy", NAME, BITCOIN);
    life.wallets[0].ok(&["record", "publish", NAME]);
    life.proof = Some(life.wallets[0].proof(NAME));
    life.step("sale");
    life.shop.sell(&life.wallets[0], "renew", NAME, BITCOIN);
    life.step("renewal");
    let end = start + 1 + 2 * UNIT;
    life.mine_until(end);
    life.step("end");
    life.mine_until(end + 1);
    life.step("grace period");
    life.mine_until(end + GRACE - 1);
    life.step("last block of the grace period");
    life.mine_until(end + GRACE);
    life.step("release");
    life.shop.sell(&life.wallets[1], "buy", NAME, BITCOIN);
    life.step("sale to another wallet");

    let blocks = CONFIRMATIONS + DEPTH;
    let step = |what, height, says: &str, end, proof, is_for_sale, owns| Step {
        what,
        height,
        log: (says.into(), end),
        proof,
        is_for_sale,
        owns,
    };
    let held = |what, height, end| step(what, height, "held", Some(end), Some(end), false, [true, false]);
    let ended = |what, height| step(what, height, "ended", None, None, false, [false; 2]);
    let free = |what, height| step(what, height, "free", None, None, true, [false; 2]);
    let release = end + GRACE;
    let expected = [
        free("before", start),
        held("sale", start + blocks, start + 1 + UNIT),
        held("renewal", start + 2 * blocks, end),
        held("end", end, end),
        ended("grace period", end + 1),
        ended("last block of the grace period", release - 1),
        free("release", release),
        step("sale to another wallet", release + blocks, "held", Some(release + 1 + UNIT), None, false, [false, true]),
    ];
    let facts: Vec<_> = life
        .steps
        .iter()
        .map(|Step { what, height, log: (says, end), .. }| {
            format!("{height} {what}: {says}{}", end.map(|end| format!(" until {end}")).unwrap_or_default())
        })
        .collect();
    equal("RUN-07", "life-cycle", &life.steps[..], &expected[..], facts.join("; "));
}
