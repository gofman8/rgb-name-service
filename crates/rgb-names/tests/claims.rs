//! The rules for claims and renewals on real transactions, with the regtest numbers and a label of 5 bytes.
use std::collections::HashMap;

use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, absolute, transaction};
use rgb_names::address::{NameAddresses, RootKey};
use rgb_names::commit;
use rgb_names::numbers::Numbers;
use rgb_names::replay::{Effect, NameState, NoEffect, Payment, Position, Replay};
use rgb_names::replay::{fill_commit_ages, payments, replay, standing};
use rgb_names_check::{equal, holds, refused};

const ROOT_KEY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const CONTRACT_ID: [u8; 32] = [0xa5; 32];
const LABEL: &str = "alice";
/// The price of one term unit for the label.
const UNIT: u64 = 1_000;

fn owner(n: u8) -> ScriptBuf {
    ScriptBuf::from([&[0x00, 0x14][..], &[n; 20]].concat())
}

/// The commit value of the label for an owner script.
fn value(owner: &ScriptBuf) -> [u8; 32] {
    commit::value(&CONTRACT_ID, LABEL, owner)
}

fn op_return(data: &[u8]) -> ScriptBuf {
    let push = u8::try_from(data.len()).expect("one byte");
    ScriptBuf::from([&[0x6a, push][..], data].concat())
}

fn transaction(spent: &[OutPoint], outputs: &[(u64, ScriptBuf)]) -> Transaction {
    let input = |o: &OutPoint| TxIn { previous_output: *o, ..Default::default() };
    let output = |o: &(u64, ScriptBuf)| TxOut { value: Amount::from_sat(o.0), script_pubkey: o.1.clone() };
    Transaction {
        version: transaction::Version(3),
        lock_time: absolute::LockTime::ZERO,
        input: spent.iter().map(input).collect(),
        output: outputs.iter().map(output).collect(),
    }
}

/// Confirmed transactions, and the reader of the payments to one label.
struct Chain {
    numbers: Numbers,
    addresses: NameAddresses,
    /// The first one gives every other one an input without a commit.
    mined: Vec<(u64, u32, Transaction)>,
}

impl Chain {
    fn new() -> Self {
        let root = RootKey::new(ROOT_KEY.parse().expect("a key"), vec![]).expect("a tree without a leaf");
        let addresses = NameAddresses::new(&root, &CONTRACT_ID, LABEL).expect("two addresses");
        let funds = transaction(&[], &[(1_000, owner(0xee))]);
        Chain { numbers: Numbers::regtest(), addresses, mined: vec![(0, 0, funds)] }
    }

    fn mine(&mut self, height: u64, index: u32, spent: &[OutPoint], outputs: &[(u64, ScriptBuf)]) -> Txid {
        // an input of its own makes each transaction ID unique
        let number = u32::try_from(self.mined.len()).expect("a small chain");
        let own = OutPoint { txid: self.mined[0].2.compute_txid(), vout: number };
        let tx = transaction(&[spent, &[own]].concat(), outputs);
        let txid = tx.compute_txid();
        self.mined.push((height, index, tx));
        txid
    }

    /// Mines a transaction with these scripts before its change, and gives the change output.
    fn commit(&mut self, height: u64, scripts: &[ScriptBuf]) -> OutPoint {
        let outputs: Vec<_> = scripts.iter().cloned().chain([owner(0xee)]).map(|s| (0, s)).collect();
        let vout = u32::try_from(scripts.len()).expect("few outputs");
        OutPoint { txid: self.mine(height, 0, &[], &outputs), vout }
    }

    fn good_commit(&mut self, height: u64, owner: &ScriptBuf) -> OutPoint {
        self.commit(height, &[commit::script(&value(owner))])
    }

    fn claim(&mut self, height: u64, index: u32, spent: &[OutPoint], paid: u64, owner: &ScriptBuf) -> Position {
        let outputs = [(paid, self.addresses.claim.clone()), (1_000, owner.clone())];
        self.mine(height, index, spent, &outputs);
        Position { height, index, vout: 0 }
    }

    /// A claim with a commit of the minimum age.
    fn register(&mut self, height: u64, index: u32, paid: u64, owner: &ScriptBuf) -> Position {
        let spent = self.good_commit(height - self.numbers.commit_min, owner);
        self.claim(height, index, &[spent], paid, owner)
    }

    fn renew(&mut self, height: u64, index: u32, paid: u64) -> Position {
        let script = self.addresses.renewal.clone();
        self.mine(height, index, &[], &[(paid, script)]);
        Position { height, index, vout: 0 }
    }

    /// Reads the payments and the commit ages from the transactions.
    fn payments(&self) -> Vec<Payment> {
        let by_txid: HashMap<_, _> =
            self.mined.iter().map(|(height, _, tx)| (tx.compute_txid(), (*height, tx))).collect();
        let read = |(height, index, tx): &(u64, u32, Transaction)| payments(tx, *height, *index, &self.addresses);
        let mut found: Vec<_> = self.mined.iter().flat_map(read).collect();
        let ages = |claim: &Payment| {
            let transaction = |txid: &Txid| Ok(by_txid.get(txid).map(|(_, tx)| (*tx).clone()));
            let height = |txid: &Txid| Ok(by_txid.get(txid).map(|(height, _)| *height));
            commit::ages::<commit::Missing>(&CONTRACT_ID, &self.numbers, LABEL, claim, transaction, height)
        };
        fill_commit_ages(&self.numbers, LABEL, &mut found, ages).expect("every transaction is in the chain");
        found
    }

    fn replay(&self) -> Replay {
        replay(&self.numbers, LABEL, &self.payments())
    }

    fn effect(&self, at: Position) -> Result<Effect, NoEffect> {
        let effects = self.replay().effects;
        effects.iter().find(|(position, _)| *position == at).expect("a payment at this place").1
    }

    fn expiry(&self) -> u64 {
        self.replay().state.holder.expect("a holder").expiry
    }

    fn holder(&self) -> ScriptBuf {
        self.replay().state.holder.expect("a holder").owner.script
    }

    fn state(&self, tip: u64) -> NameState {
        standing(&self.numbers, LABEL, &self.payments(), tip).state
    }
}

/// The effect of a claim that spends the outputs of these commits: their heights and scripts.
fn claim_after(commits: &[(u64, &[ScriptBuf])]) -> Result<Effect, NoEffect> {
    let mut chain = Chain::new();
    let spent: Vec<_> = commits.iter().map(|(height, scripts)| chain.commit(*height, scripts)).collect();
    let claim = chain.claim(176, 1, &spent, UNIT, &owner(1));
    chain.effect(claim)
}

const TAKEN: Result<Effect, NoEffect> = Ok(Effect::Claim { expiry: 196 });

#[test]
fn a_commit_is_one_exact_output() {
    let (good, hash) = (commit::script(&value(&owner(1))), value(&owner(1)));
    assert_eq!(claim_after(&[(173, std::slice::from_ref(&good))]), TAKEN);
    // the commit output can stand behind another output
    assert_eq!(claim_after(&[(173, &[owner(9), good.clone()])]), TAKEN);

    let no_commit = "spends a commit for this label";
    for second in [good.clone(), op_return(&[]), op_return(&[1; 32])] {
        for scripts in [[good.clone(), second.clone()], [second, good.clone()]] {
            refused("REQ-12", "two-op-returns-no-effect", claim_after(&[(173, &scripts)]), no_commit);
        }
    }
    let pushdata = ScriptBuf::from([&[0x6a, 0x4c, 0x20][..], &hash].concat());
    let more = op_return(&[&hash[..], &[0]].concat());
    for wrong in [op_return(&hash[..31]), more, pushdata, op_return(&[])] {
        refused("REQ-12", "wrong-length-no-effect", claim_after(&[(173, &[wrong])]), no_commit);
    }
}

#[test]
fn the_commit_age_has_two_inclusive_bounds() {
    let good = [commit::script(&value(&owner(1)))];
    let claim = |height| claim_after(&[(height, &good)]);
    for (case, height) in [("minimum-age-ok", 173), ("maximum-age-ok", 166)] {
        let found = claim(height);
        equal("REQ-14", case, found, TAKEN, format!("commit at {height}, claim at 176: {found:?}"));
    }
    refused("REQ-14", "below-minimum-no-effect", claim(174), "younger than the minimum");
    refused("REQ-14", "above-maximum-no-effect", claim(165), "older than the maximum");
    assert_eq!(claim(176), Err(NoEffect::CommitTooYoung));
}

#[test]
fn a_commit_names_the_label_the_root_and_the_owner() {
    let script = |id: &[u8; 32], label: &str, n: u8| [commit::script(&commit::value(id, label, &owner(n)))];
    let claim = |scripts: [ScriptBuf; 1]| claim_after(&[(173, &scripts)]);
    assert_eq!(claim(script(&CONTRACT_ID, LABEL, 1)), TAKEN);
    let no_commit = "for this label and this owner output";
    refused("REQ-15", "other-label-no-effect", claim(script(&CONTRACT_ID, "alicf", 1)), no_commit);
    refused("REQ-15", "other-root-no-effect", claim(script(&[0xa6; 32], LABEL, 1)), no_commit);
    refused("REQ-15", "other-owner-no-effect", claim(script(&CONTRACT_ID, LABEL, 2)), no_commit);
}

#[test]
fn one_good_commit_is_enough() {
    let good = [commit::script(&value(&owner(1)))];
    let (young, old, none) = ((175, &good[..]), (160, &good[..]), (170, &[owner(9)][..]));
    assert_eq!(claim_after(&[none, young]), Err(NoEffect::CommitTooYoung));
    assert_eq!(claim_after(&[old, none]), Err(NoEffect::CommitTooOld));
    assert_eq!(claim_after(&[none]), Err(NoEffect::NoCommit));
    let found = claim_after(&[none, young, old, (170, &good)]);
    equal("REQ-17", "one-good-commit-is-enough", found, TAKEN, format!("ages none, 1, 16 and 6: {found:?}"));
}

#[test]
fn the_first_claim_takes_the_name() {
    let mut chain = Chain::new();
    let later = chain.register(176, 2, 9 * UNIT, &owner(2));
    assert_eq!((chain.effect(later).is_ok(), chain.holder()), (true, owner(2)));
    let first = chain.register(176, 1, UNIT, &owner(1));
    // an earlier claim without a commit
    let void = chain.claim(175, 1, &[], 9 * UNIT, &owner(3));
    let effects = [void, first].map(|at| chain.effect(at));
    let fact = format!("at 175 {:?}, in block 176 at place 1 {:?}", effects[0], effects[1]);
    let expected = ([Err(NoEffect::NoCommit), TAKEN], owner(1));
    equal("REQ-13", "first-claim-takes-name", (effects, chain.holder()), expected, fact);
    refused("REQ-13", "later-claim-no-effect", chain.effect(later), "the name is not free");

    let mut chain = Chain::new();
    let spent = chain.good_commit(173, &owner(1));
    let outputs = [owner(7), chain.addresses.claim.clone(), owner(1), owner(8)].map(|script| (UNIT, script));
    let txid = chain.mine(176, 1, &[spent], &outputs);
    let holder = chain.replay().state.holder.expect("a holder").owner;
    let fact = format!("payment at output 1, holder at output {}", holder.outpoint.vout);
    let found = (holder.outpoint, holder.script);
    equal("REQ-13", "owner-is-next-output", found, (OutPoint { txid, vout: 2 }, owner(1)), fact);
}

#[test]
fn an_owner_output_can_be_a_payment_itself() {
    let mut chain = Chain::new();
    let claim = chain.addresses.claim.clone();
    let spent = [chain.good_commit(173, &claim), chain.good_commit(173, &owner(2))];
    chain.mine(176, 1, &spent, &[claim.clone(), claim.clone(), owner(2)].map(|script| (UNIT, script)));
    let effects: Vec<_> = chain.replay().effects.into_iter().map(|(_, effect)| effect).collect();
    assert_eq!((effects, chain.holder()), (vec![TAKEN, Err(NoEffect::NotFree)], claim));
}

#[test]
fn a_claim_needs_an_output_after_the_payment() {
    // the outputs in the other order are a good claim
    let claim = |payment_first: bool| {
        let mut chain = Chain::new();
        let spent = chain.good_commit(173, &owner(1));
        let mut outputs = vec![(1_000, owner(1)), (9 * UNIT, chain.addresses.claim.clone())];
        if payment_first {
            outputs.reverse();
        }
        chain.mine(176, 1, &[spent], &outputs);
        chain.replay().effects[0].1
    };
    assert_eq!(claim(true), Ok(Effect::Claim { expiry: 231 }));
    refused("REQ-16", "payment-in-last-output-no-effect", claim(false), "no output after the payment");
}

#[test]
fn a_claim_pays_the_premium_and_one_unit() {
    // one halving interval after the start height the premium is half
    let claim = |paid: &[u64]| {
        let mut chain = Chain::new();
        let spent = chain.good_commit(152, &owner(1));
        let outputs: Vec<_> =
            paid.iter().flat_map(|paid| [(*paid, chain.addresses.claim.clone()), (1_000, owner(1))]).collect();
        chain.mine(155, 1, &[spent], &outputs);
        chain.replay().effects.into_iter().map(|(_, effect)| effect).collect::<Vec<_>>()
    };
    let exact = claim(&[3_000]);
    equal(
        "REQ-18",
        "exact-amount-ok",
        &exact,
        &vec![Ok(Effect::Claim { expiry: 175 })],
        format!("3000 sat: {exact:?}"),
    );
    refused("REQ-18", "one-satoshi-less-no-effect", claim(&[2_999])[0], "release premium and one term unit");
    let halves = claim(&[1_500, 1_500]);
    let fact = format!("two outputs of 1500 sat: {halves:?}");
    equal("REQ-18", "two-halves-no-effect", halves, vec![Err(NoEffect::ClaimValue); 2], fact);
}

#[test]
fn a_claim_buys_whole_units_up_to_the_maximum() {
    let expiry = |paid| {
        let mut chain = Chain::new();
        chain.register(176, 1, paid, &owner(1));
        chain.expiry()
    };
    equal("REQ-20", "one-unit", expiry(UNIT), 196, format!("claim at 176, expiry {}", expiry(UNIT)));
    assert_eq!(expiry(2 * UNIT), 216);
    let three = expiry(3 * UNIT);
    equal("REQ-20", "three-units-stop-at-maximum", three, 231, format!("claim at 176, expiry {three}"));
    assert_eq!(expiry(21_000_000 * 100_000_000), 231);
    let remainder = (expiry(2 * UNIT - 1), expiry(3 * UNIT - 1));
    equal("REQ-20", "remainder-ignored", remainder, (196, 216), format!("1999 and 2999 sat: {remainder:?}"));
}

/// The effect of one renewal after a claim of one unit, and the expiry height.
fn renewed(height: u64, paid: u64) -> (Result<Effect, NoEffect>, u64) {
    let mut chain = Chain::new();
    chain.register(176, 1, UNIT, &owner(1));
    let renewal = chain.renew(height, 1, paid);
    assert_eq!(chain.holder(), owner(1));
    (chain.effect(renewal), chain.expiry())
}

#[test]
fn a_renewal_adds_its_units_to_the_old_expiry() {
    let renewal = |expiry| (Ok(Effect::Renewal { expiry }), expiry);
    // the maximum term ahead cuts the second unit
    let in_term = [UNIT, 2 * UNIT].map(|paid| renewed(180, paid));
    equal("REQ-21", "renewal-in-term", in_term, [216, 235].map(renewal), format!("at 180: {in_term:?}"));
    let in_grace = renewed(200, UNIT);
    equal("REQ-21", "renewal-in-grace-from-old-expiry", in_grace, renewal(216), format!("at 200: {in_grace:?}"));
    let four = renewed(204, 4 * UNIT);
    equal("REQ-21", "four-units-in-last-grace-block-give-259", four, renewal(259), format!("at 204: {four:?}"));
    let found = [UNIT - 1, UNIT].map(|paid| renewed(204, paid));
    let expected = [(Err(NoEffect::RenewalValue), 196), renewal(216)];
    equal("REQ-21", "below-one-unit-no-effect", found, expected, format!("999 and 1000 sat at 204: {found:?}"));
}

#[test]
fn a_name_resolves_until_its_expiry() {
    let mut chain = Chain::new();
    chain.register(176, 1, UNIT, &owner(1));
    let expiry = chain.expiry();
    let at = |tip| (tip, chain.state(tip));
    equal("REQ-23", "resolves-at-expiry", at(196), (expiry, NameState::Held), format!("{:?}", at(196)));
    equal("REQ-23", "not-one-block-later", at(197), (expiry + 1, NameState::Grace), format!("{:?}", at(197)));

    let grace: Vec<_> = (197..=204).map(|tip| chain.state(tip)).collect();
    let fact = format!("{} blocks from 197 on: {:?}", grace.len(), grace[0]);
    equal("REQ-24", "grace-does-not-resolve", grace, vec![NameState::Grace; 8], fact);
    chain.renew(200, 1, UNIT);
    let states = [199, 200, 201, 216, 217].map(|tip| (tip, chain.state(tip)));
    let (held, grace) = (NameState::Held, NameState::Grace);
    let expected = [(199, grace), (200, grace), (201, held), (216, held), (217, grace)];
    equal("REQ-24", "renewal-in-grace-resolves-again", states, expected, format!("renewal at 200: {states:?}"));
}

#[test]
fn the_last_grace_block_is_expiry_plus_grace() {
    let last = renewed(204, UNIT);
    equal("REQ-25", "renewal-in-last-grace-block-ok", last.1, 216, format!("at 204: {last:?}"));
    refused("REQ-25", "renewal-one-block-later-no-effect", renewed(205, 9 * UNIT).0, "the name is free");

    let claim = |height| {
        let mut chain = Chain::new();
        chain.register(176, 1, UNIT, &owner(1));
        let second = chain.register(height, 1, 5 * UNIT, &owner(2));
        (chain.effect(second), chain.holder())
    };
    assert_eq!(claim(204), (Err(NoEffect::NotFree), owner(1)));
    let taken = claim(205);
    let expected = (Ok(Effect::Claim { expiry: 225 }), owner(2));
    equal("REQ-25", "claim-one-block-later-ok", taken.clone(), expected, format!("at 205: {:?}", taken.0));
}

#[test]
fn a_root_starts_at_its_start_height() {
    let claim = |height, paid| {
        let mut chain = Chain::new();
        let claim = chain.register(height, 1, paid, &owner(1));
        chain.effect(claim)
    };
    let found = [4_999, 5_000].map(|paid| claim(150, paid));
    let expected = [Err(NoEffect::ClaimValue), Ok(Effect::Claim { expiry: 170 })];
    equal("REQ-27", "full-premium-at-start-height", found, expected, format!("4999 and 5000 sat at 150: {found:?}"));
    refused("REQ-27", "below-start-height-no-effect", claim(149, 5_000), "below the start height");

    let mut chain = Chain::new();
    chain.register(150, 1, 5_000, &owner(1));
    let early = chain.renew(149, 1, UNIT);
    assert_eq!((chain.effect(early), chain.expiry()), (Err(NoEffect::BelowStart), 170));
}

#[test]
fn nobody_takes_a_name_that_is_not_free() {
    let second_claim = |height| {
        let mut chain = Chain::new();
        chain.register(176, 1, UNIT, &owner(1));
        let second = chain.register(height, 2, 99 * UNIT, &owner(2));
        (chain.effect(second), chain.holder(), chain.expiry())
    };
    let lost = (Err(NoEffect::NotFree), owner(1), 196);
    for (case, heights) in [("claim-in-term-no-effect", 176..=196), ("claim-in-grace-no-effect", 197..=204)] {
        let found: Vec<_> = heights.clone().map(second_claim).collect();
        let fact = format!("a second claim at each height of {heights:?}: {:?}, expiry {}", found[0].0, found[0].2);
        equal("REQ-28", case, &found, &vec![lost.clone(); found.len()], fact);
    }
    assert_eq!(second_claim(205), (Ok(Effect::Claim { expiry: 260 }), owner(2), 260));
}

/// Every order of the items.
fn orders<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![vec![]];
    }
    let with_first = |i: usize| {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        orders(&rest).into_iter().map(move |tail| [vec![first.clone()], tail].concat())
    };
    (0..items.len()).flat_map(with_first).collect()
}

#[test]
fn payments_apply_in_the_order_of_the_chain() {
    let mut chain = Chain::new();
    chain.register(176, 4, UNIT, &owner(1));
    chain.register(176, 5, 2 * UNIT, &owner(2));
    chain.renew(176, 3, UNIT);
    chain.renew(204, 1, UNIT);
    chain.renew(225, 0, 9 * UNIT);
    chain.register(230, 1, 3 * UNIT, &owner(3));
    let expected = chain.replay();
    let taken = expected.effects.iter().filter(|(_, effect)| effect.is_ok()).count();
    let shuffled = orders(&chain.payments());
    let equal_states = shuffled.iter().filter(|p| replay(&chain.numbers, LABEL, p) == expected).count();
    let found = (equal_states, shuffled.len(), taken, chain.expiry());
    let fact = format!("{equal_states} orders of 6 payments: {taken} take effect and give the expiry {}", found.3);
    equal("REQ-31", "shuffled-input-same-state", found, (720, 720, 3, 250), fact);
    // the same output twice is one payment
    let twice = [chain.payments(), chain.payments()].concat();
    assert_eq!(replay(&chain.numbers, LABEL, &twice), expected);

    // two rivals in one block, read in both orders; the payment at the lower position has the higher output index
    let mut winners = vec![];
    for positions in [[1, 2], [2, 1]] {
        let mut chain = Chain::new();
        for (position, n) in positions.into_iter().zip([1, 2]) {
            let spent = chain.good_commit(173, &owner(n));
            let mut outputs = vec![(UNIT, chain.addresses.claim.clone()), (1_000, owner(n))];
            if position == 1 {
                outputs.insert(0, (1_000, owner(9)));
            }
            chain.mine(176, position, &[spent], &outputs);
        }
        winners.push(chain.holder());
    }
    let fact = format!("holders {:x} and {:x}", winners[0], winners[1]);
    equal("REQ-31", "order-by-position", winners, vec![owner(1), owner(2)], fact);

    // one transaction: a renewal, a claim, a second claim, a renewal
    let mut chain = Chain::new();
    let spent = [chain.good_commit(173, &owner(1)), chain.good_commit(173, &owner(2))];
    let (claim, renewal) = (chain.addresses.claim.clone(), chain.addresses.renewal.clone());
    let scripts = [&renewal, &claim, &owner(1), &claim, &owner(2), &renewal];
    chain.mine(176, 1, &spent, &scripts.map(|script| (UNIT, script.clone())));
    let mut read = chain.payments();
    read.reverse();
    let effects: Vec<_> =
        replay(&chain.numbers, LABEL, &read).effects.into_iter().map(|(at, e)| (at.vout, e)).collect();
    let expected = vec![
        (0, Err(NoEffect::Free)),
        (1, TAKEN),
        (3, Err(NoEffect::NotFree)),
        (5, Ok(Effect::Renewal { expiry: 216 })),
    ];
    let fact = format!("effects by output: {effects:?}");
    holds("REQ-31", "order-by-output", effects == expected && chain.holder() == owner(1), fact);
}
