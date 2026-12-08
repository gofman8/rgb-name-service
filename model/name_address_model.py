#!/usr/bin/env python3
"""Reference model of the name-address rules for ONE label under ONE root, with property checks.

A label has two computed Bitcoin addresses, the claim address and the renewal address.
A payment to the claim address is a CLAIM; a payment to the renewal address is a RENEWAL.

A verifier reads the confirmed payments to both addresses in chain order and replays them.
The model takes each payment as already read from chain data:

  kind      'claim' or 'renew' (the address that the output pays)
  h         height of the block that confirms the payment
  value     satoshis of the output
  owner     for a claim: the owner output (the output after the payment; the first UTXO of the
            name token), or None if that output is missing
  ages      for a claim: for each input that spends a commit output for (label, owner output key),
            h minus the height of the block that confirms that commit output

Root rules (all fixed in the genesis of the root):
  PRICE     satoshis for one term unit, for the length of this label
  U         term unit, in blocks
  G         grace period, in blocks
  M         maximum term ahead, in blocks: no payment moves the expiry beyond h + M
  NMIN,NMAX bounds of the commit age, in blocks
  P0,HALF,W release premium: P0 satoshis, halved every HALF blocks, zero from W blocks on
  H0        start height

A root must keep PRICE >= 1, 0 <= G < U <= M, 1 <= NMIN < NMAX, HALF >= 1, P0 >= 0, W >= 0.
With G < U a renewal in the grace period always moves the expiry past the height of the renewal.

State: (holder, expiry, free_since). The name is FREE at h iff holder is None or h > expiry + G.
free_since is H0 for a label that never had a holder, else expiry + G + 1 of the last holder.
The name RESOLVES at x iff holder is not None and x <= expiry.
"""
import random
import sys
from collections import namedtuple

Rules = namedtuple("Rules", "PRICE U G M NMIN NMAX P0 HALF W H0")
Pay = namedtuple("Pay", "h kind value owner ages")


def valid_rules(r):
    return (r.PRICE >= 1 and 0 <= r.G < r.U <= r.M and 1 <= r.NMIN < r.NMAX
            and r.HALF >= 1 and r.P0 >= 0 and r.W >= 0)


def max_units(r):
    return -(-r.M // r.U)  # ceil(M / U): more units than this cannot count


def premium(r, blocks_free):
    """Release premium for a claim confirmed `blocks_free` blocks after the name became free."""
    if blocks_free >= r.W:
        return 0
    return r.P0 >> (blocks_free // r.HALF)


def is_free(state, h, r):
    holder, exp, _ = state
    return holder is None or h > exp + r.G


def free_since(state, r):
    holder, exp, since = state
    return since if holder is None else exp + r.G + 1


def apply(state, p, r):
    """Return (new_state, effect) for one payment. effect is 'claim', 'renew' or None (no effect)."""
    holder, exp, since = state
    if p.h < r.H0:
        return state, None
    if p.kind == "claim":
        if p.owner is None or not is_free(state, p.h, r):
            return state, None
        if not any(r.NMIN <= a <= r.NMAX for a in p.ages):
            return state, None
        prem = premium(r, p.h - free_since(state, r))
        units = min((p.value - prem) // r.PRICE, max_units(r)) if p.value >= prem else 0
        if units < 1:
            return state, None
        return (p.owner, p.h + min(units * r.U, r.M), since), "claim"
    units = min(p.value // r.PRICE, max_units(r))
    if units < 1 or is_free(state, p.h, r):
        return state, None
    return (holder, min(exp + units * r.U, p.h + r.M), since), "renew"


def start(r):
    return (None, None, r.H0)


def replay(pays, r):
    state = start(r)
    trace = []
    for p in pays:
        state, effect = apply(state, p, r)
        trace.append((p, effect, state))
    return state, trace


def holder_at(pays, r, x):
    state, _ = replay([p for p in pays if p.h <= x], r)
    holder, exp, _ = state
    return holder if holder is not None and x <= exp else None


def check(pays, r):
    """Properties that must hold for every chain of payments."""
    state = start(r)
    for p in pays:
        before = state
        state, effect = apply(state, p, r)
        (h0, e0, _), (h1, e1, _) = before, state
        # P1 the holder changes only by a claim with effect on a free name
        if h1 != h0:
            assert effect == "claim" and is_free(before, p.h, r), ("P1", pays, p)
        # P2 a renewal never changes the holder and never shortens the term
        if effect == "renew":
            assert h1 == h0 and e1 >= e0, ("P2", pays, p)
        # P3 during the term and the grace period nobody else becomes the holder
        if h0 is not None and p.h <= e0 + r.G:
            assert h1 == h0, ("P3", pays, p)
        # P4 a payment with effect sets an expiry after its own height and at most M blocks ahead
        if effect is not None:
            assert p.h < e1 <= p.h + r.M, ("P4", pays, p)
        # P6 a claim with effect paid the premium and at least one unit, with a commit of the right age
        if effect == "claim":
            prem = premium(r, p.h - free_since(before, r))
            assert p.value >= prem + r.PRICE and any(r.NMIN <= a <= r.NMAX for a in p.ages), ("P6", pays, p)
    # P5 payments without effect change nothing: replay without them gives the same result
    final, trace = replay(pays, r)
    kept = [p for (p, effect, _) in trace if effect is not None]
    assert replay(kept, r)[0] == final, ("P5", pays)
    return True


def all_chains(n, r, values, age_sets, owners="AB"):
    steps = sorted({0, 1, r.U, r.U + r.G, r.U + r.G + 1})

    def pays_at(h):
        for v in values:
            yield Pay(h, "renew", v, None, ())
            for o in owners:
                for ages in age_sets:
                    yield Pay(h, "claim", v, o, ages)

    def rec(prefix, h, left):
        for p in pays_at(h):
            cur = prefix + [p]
            if left == 1:
                yield cur
            else:
                for d in steps:
                    yield from rec(cur, h + d, left - 1)

    yield from rec([], r.H0 + r.W, n)


def scenarios(r):
    """Named cases that the note describes. They start after the launch premium has ended."""
    P, U, G = r.PRICE, r.U, r.G
    t = r.H0 + r.W + 200
    ok, young, old = (r.NMIN,), (r.NMIN - 1,), (r.NMAX + 1,)
    term = min(U, r.M)
    # A claim with a commit that is too young or too old has no effect.
    for ages in (young, old, ()):
        assert replay([Pay(t, "claim", 9 * P, "eve", ages)], r)[0][0] is None
    # Two matching commit inputs: one of the right age is enough.
    assert replay([Pay(t, "claim", P, "alice", young + ok)], r)[0][0] == "alice"
    # A claim without an owner output has no effect.
    assert replay([Pay(t, "claim", P, None, ok)], r)[0][0] is None
    # Front-running: the sniper has no commit of the minimum age, so its earlier claim has no effect.
    pays = [Pay(t, "claim", P, "sniper", young), Pay(t, "claim", P, "victim", ok)]
    assert replay(pays, r)[0][0] == "victim"
    # A sniper with a standing commit wins. The later claim has no effect and does not extend the term.
    pays = [Pay(t, "claim", P, "sniper", ok), Pay(t, "claim", 5 * P, "victim", ok)]
    state, trace = replay(pays, r)
    assert state[:2] == ("sniper", t + term) and trace[1][1] is None
    # Anyone renews; the holder stays.
    pays = [Pay(t, "claim", P, "alice", ok), Pay(t + U, "renew", P, None, ())]
    assert replay(pays, r)[0][:2] == ("alice", min(t + 2 * U, t + U + r.M))
    # A renewal in the grace period counts from the old expiry, and the name resolves again.
    if term == U:
        pays = [Pay(t, "claim", P, "alice", ok), Pay(t + U + G, "renew", P, None, ())]
        assert replay(pays, r)[0][:2] == ("alice", min(t + 2 * U, t + U + G + r.M))
        if G >= 2:
            assert holder_at(pays, r, t + U + 1) is None
        assert holder_at(pays, r, t + U + G) == "alice"
    # After the grace period a renewal has no effect, and a new claim takes the name if it pays the premium.
    lapse = t + term + G + 1
    full = premium(r, 0) + P
    pays = [Pay(t, "claim", P, "alice", ok), Pay(lapse, "renew", 9 * P, None, ()),
            Pay(lapse, "claim", full - 1, "carol", ok), Pay(lapse, "claim", full, "bob", ok)]
    state, trace = replay(pays, r)
    assert trace[1][1] is None and trace[2][1] is None and state[0] == "bob"
    # The premium falls to zero: W blocks after the release the plain price is enough.
    pays = [Pay(t, "claim", P, "alice", ok), Pay(lapse + r.W, "claim", P, "bob", ok)]
    assert replay(pays, r)[0][0] == "bob"
    # At the start height every label carries the full premium.
    assert replay([Pay(r.H0, "claim", full - 1, "early", ok)], r)[0][0] is None
    assert replay([Pay(r.H0, "claim", full, "early", ok)], r)[0][0] == "early"
    # A payment before the start height has no effect.
    assert replay([Pay(r.H0 - 1, "claim", 99 * full, "early", ok)], r)[0][0] is None
    # More units than the maximum term ahead do not count.
    state, _ = replay([Pay(t, "claim", 10 ** 9 * P, "alice", ok)], r)
    assert state[:2] == ("alice", t + r.M)
    # A claim during the term has no effect.
    pays = [Pay(t, "claim", P, "alice", ok), Pay(t + 1, "claim", 9 * P, "bob", ok)]
    assert replay(pays, r)[0][:2] == ("alice", t + term)
    # The premium never rises while a name stays free.
    last = premium(r, 0)
    for d in range(1, r.W + 2):
        assert premium(r, d) <= last
        last = premium(r, d)
    assert premium(r, r.W) == 0
    return True


def main():
    count = 0
    rule_sets = [
        Rules(10, 2, 1, 5, 2, 4, 40, 2, 6, 50),
        Rules(10, 3, 0, 3, 1, 2, 0, 1, 0, 50),
        Rules(10, 3, 2, 7, 2, 3, 80, 1, 4, 50),
        Rules(10, 4, 3, 4, 1, 2, 16, 3, 9, 50),
    ]
    for r in rule_sets:
        assert valid_rules(r)
        scenarios(r)
        good, bad = (r.NMIN,), (r.NMAX + 1,)
        wide = dict(values=[r.PRICE - 1, r.PRICE, 2 * r.PRICE], age_sets=[(r.NMIN - 1,), good, bad])
        narrow = dict(values=[r.PRICE, 9 * r.PRICE], age_sets=[good, bad])
        for n, opts in [(3, wide), (4, narrow)]:
            c = 0
            for pays in all_chains(n, r, **opts):
                check(pays, r)
                c += 1
            print(f"ok   all chains of {n} payments under {tuple(r)}: {c:,}")
            count += c
    rng = random.Random(11)
    for _ in range(400_000):
        u = rng.randint(1, 6)
        nmin = rng.randint(1, 3)
        r = Rules(10, u, rng.randint(0, u - 1), rng.randint(u, 3 * u), nmin, nmin + rng.randint(1, 4),
                  rng.choice([0, 15, 40, 300]), rng.randint(1, 4), rng.randint(0, 12), 100)
        assert valid_rules(r)
        h = 100 - rng.randint(0, 2)
        pays = []
        for _ in range(rng.randint(1, 12)):
            h += rng.randint(0, r.U + r.G + 2)
            v = rng.choice([5, 10, 15, 20, 30, 60, 400])
            if rng.random() < 0.5:
                pays.append(Pay(h, "renew", v, None, ()))
            else:
                ages = tuple(rng.randint(0, r.NMAX + 2) for _ in range(rng.randint(0, 2)))
                pays.append(Pay(h, "claim", v, rng.choice(["A", "B", "C", None]), ages))
        check(pays, r)
    print("ok   400,000 random chains of up to 12 payments")
    print(f"ALL CHECKS PASS ({count + 400_000:,} chains)")


if __name__ == "__main__":
    sys.exit(main())
