#!/usr/bin/env python3
"""Brute-force check of the term rule for one label of one registry.

Model
  A registry is a chain of batches. Batch i confirms at height h[i]; heights do not
  decrease along the chain. A batch holds at most one leaf for the label: (token, expiry).
  M = maximum term, G = grace period, both in blocks.

Rule under test
  A leaf (T, E) in batch i is IN RANGE iff h[i] < E <= h[i] + M. A leaf out of range
  counts as an empty leaf.
  A leaf (T, E) in batch i is EFFECTIVE iff it is in range and every in-range leaf
  (T', E') with T' != T in an earlier batch j has E' + G < h[i].
  With a window W the rule reads only earlier batches with h[j] >= h[i] - W.
  T HOLDS the label at height x iff some effective leaf (T, E) in a batch with
  h <= x has x <= E.
  Frozen variant: T also holds after E while no batch confirms in (E, x].

Checks
  C1  at most one token holds the label at any height
  C2  after an effective leaf (T, E), no leaf of another token in a batch at or
      below E + G is effective
  C3  the rule with window M + G gives the same result as the rule without a window
  C4  for an honest registrar every leaf is effective, and the holder equals the
      holder of a plain replay (holder, expiry) state machine
  C5  C1 for the frozen variant
  Negative controls: a window one block shorter breaks C2 (C1 when G = 0).
"""
import itertools
import random
import sys
import time

H0 = 10


def in_range(h, leaf, M):
    return leaf is not None and h < leaf[1] <= h + M


def effective_flags(seq, M, G, W):
    out = []
    for i, (h, leaf) in enumerate(seq):
        ok = in_range(h, leaf, M)
        if ok:
            T = leaf[0]
            for j in range(i):
                hj, lj = seq[j]
                if not in_range(hj, lj, M) or lj[0] == T:
                    continue
                if W is not None and hj < h - W:
                    continue
                if lj[1] + G >= h:
                    ok = False
                    break
        out.append(ok)
    return out


def holders(seq, eff, x):
    return {leaf[0] for (h, leaf), e in zip(seq, eff) if e and h <= x <= leaf[1]}


def holders_frozen(seq, eff, x):
    res = set()
    for (h, leaf), e in zip(seq, eff):
        if not e or h > x:
            continue
        T, E = leaf
        if x <= E or not any(E < hk <= x for hk, _ in seq):
            res.add(T)
    return res


def violations(seq, M, G, W):
    """Return the names of the checks that the sequence breaks under window W."""
    bad = []
    eff = effective_flags(seq, M, G, W)
    if eff != effective_flags(seq, M, G, None):
        bad.append("C3")
    # Two holding intervals that overlap both contain the later start, so batch heights suffice.
    for x in {h for h, _ in seq}:
        if len(holders(seq, eff, x)) > 1 and "C1" not in bad:
            bad.append("C1")
        if len(holders_frozen(seq, eff, x)) > 1 and "C5" not in bad:
            bad.append("C5")
    for i, (h, leaf) in enumerate(seq):
        if not eff[i]:
            continue
        T, E = leaf
        for j in range(i + 1, len(seq)):
            hj, lj = seq[j]
            if lj is not None and lj[0] != T and hj <= E + G and eff[j] and "C2" not in bad:
                bad.append("C2")
    return bad


def all_sequences(n, M, G, tokens):
    """Every chain of n batches: first height fixed, steps 0..M+G+1, leaf empty or any (token, expiry)
    with the expiry from h (out of range) to h + M + 1 (out of range)."""
    steps = range(0, M + G + 2)

    def leaves(h):
        yield None
        for t in tokens:
            for e in range(h, h + M + 2):
                yield (t, e)

    def rec(prefix, h, left):
        if left == 0:
            yield prefix
            return
        for leaf in leaves(h):
            cur = prefix + [(h, leaf)]
            if left == 1:
                yield cur
            else:
                for d in steps:
                    yield from rec(cur, h + d, left - 1)

    yield from rec([], H0, n)


def sm_holder(seq, G, x):
    holder, exp = None, None
    for h, leaf in seq:
        if h > x:
            break
        if leaf is None:
            continue
        T, E = leaf
        if holder is None or h > exp + G:
            holder, exp = T, E
        else:
            assert T == holder, "generator made a dishonest step"
            exp = max(exp, E)
    return {holder} if holder is not None and x <= exp else set()


def honest_sequences(n, M, G, tokens):
    """Every chain an honest registrar can write: a leaf for another token only after the term
    and the grace period of the holder have passed."""
    steps = range(0, M + G + 2)

    def rec(prefix, h, left, holder, exp):
        if left == 0:
            yield prefix
            return
        options = [(None, holder, exp)]
        for t in tokens:
            free = holder is None or h > exp + G
            if free or t == holder:
                for e in range(h + 1, h + M + 1):
                    if free:
                        options.append(((t, e), t, e))
                    else:
                        options.append(((t, e), holder, max(exp, e)))
        for leaf, nh, ne in options:
            cur = prefix + [(h, leaf)]
            if left == 1:
                yield cur
            else:
                for d in steps:
                    yield from rec(cur, h + d, left - 1, nh, ne)

    yield from rec([], H0, n, None, None)


def run_exhaustive(n, M, G, tokens="AB"):
    t0 = time.time()
    count = 0
    for seq in all_sequences(n, M, G, tokens):
        count += 1
        bad = violations(seq, M, G, M + G)
        if bad:
            print(f"FAIL M={M} G={G} {bad}: {seq}")
            return False
    print(f"ok   all chains      n={n} M={M} G={G}: {count:>9,} chains, C1 C2 C3 C5 hold ({time.time()-t0:.0f} s)")
    return True


def run_honest(n, M, G, tokens="AB"):
    t0 = time.time()
    count = 0
    for seq in honest_sequences(n, M, G, tokens):
        count += 1
        eff = effective_flags(seq, M, G, M + G)
        for (h, leaf), e in zip(seq, eff):
            if leaf is not None and not e:
                print(f"FAIL C4 (honest leaf without effect) M={M} G={G}: {seq}")
                return False
        last = max(h for h, _ in seq) + M + G + 2
        for x in range(H0, last + 1):
            if holders(seq, eff, x) != sm_holder(seq, G, x):
                print(f"FAIL C4 (holder differs at {x}) M={M} G={G}: {seq}")
                return False
    print(f"ok   honest chains   n={n} M={M} G={G}: {count:>9,} chains, C4 holds ({time.time()-t0:.0f} s)")
    return True


def run_random(samples, seed=7):
    rng = random.Random(seed)
    t0 = time.time()
    for _ in range(samples):
        M = rng.randint(1, 7)
        G = rng.randint(0, 5)
        n = rng.randint(2, 10)
        tokens = "ABC"
        h = H0
        seq = []
        for _ in range(n):
            if rng.random() < 0.2:
                leaf = None
            else:
                leaf = (rng.choice(tokens), rng.randint(h, h + M + 1))
            seq.append((h, leaf))
            h += rng.randint(0, M + G + 2)
        bad = violations(seq, M, G, M + G)
        if bad:
            print(f"FAIL random M={M} G={G} {bad}: {seq}")
            return False
    print(f"ok   random chains   {samples:,} chains with up to 10 batches, M up to 7, G up to 5, 3 tokens ({time.time()-t0:.0f} s)")
    return True


def negative_control(M, G):
    """A window one block shorter must break a check; else the checks have no teeth."""
    W = M + G - 1
    want = "C2" if G > 0 else "C1"
    for seq in all_sequences(2, M, G, "AB"):
        if want in violations(seq, M, G, W):
            print(f"ok   control         M={M} G={G}: window {W} breaks {want}, for example {seq}")
            return True
    print(f"FAIL control M={M} G={G}: window {W} breaks nothing")
    return False


def main():
    ok = True
    for n, M, G in [(5, 1, 0), (5, 1, 1), (4, 2, 0), (4, 2, 1), (4, 2, 2), (4, 3, 1), (3, 3, 3), (3, 4, 2)]:
        ok &= run_exhaustive(n, M, G)
    for n, M, G in [(5, 1, 1), (5, 2, 1), (4, 3, 2), (4, 4, 1)]:
        ok &= run_honest(n, M, G)
    ok &= run_random(400_000)
    for M, G in [(2, 0), (2, 1), (3, 2)]:
        ok &= negative_control(M, G)
    print("ALL CHECKS PASS" if ok else "SOME CHECK FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
