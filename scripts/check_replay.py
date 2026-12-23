#!/usr/bin/env python3
"""REQ-36: the rules library and model/name_address_model.py agree on random chains of payments, and planted rule
errors in the model give differences.

  python3 -I scripts/check_replay.py [--seed N] [--chains N]

Each run takes a new seed and prints it. A chain is one label under one root with 1 to 12 payments. Their heights,
values and commit ages are often a bound of a rule. The library gets the payments of each chain in random order.
"""
import argparse
import concurrent.futures
import json
import multiprocessing
import os
import random
import subprocess
import sys
import time
from collections import Counter, namedtuple
from pathlib import Path
from types import ModuleType

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

BATCH = 10_000
PROCESSES = 4
MAX_U64 = 2**64 - 1

Numbers = namedtuple("Numbers", "min_label max_label prices term_unit grace max_ahead commit_min commit_max "
                     "premium premium_half premium_window confirmations start_height")
Payment = namedtuple("Payment", "at pay")  # at = (height, position in the block, output index)
Chain = namedtuple("Chain", "numbers label tip payments")

REGTEST = Numbers(1, 63, (4000, 4000, 3000, 2000, 1000), 20, 8, 55, 3, 10, 4000, 4, 16, 2, 150)
SIGNET = Numbers(1, 63, (16000, 16000, 8000, 4000, 1000), 52560, 4032, 105120, 6, 144, 100000, 144, 2448, 6, 200000)
UNIT = Numbers(1, 63, (330,), 5, 4, 5, 1, 2, 5001, 1, 100, 1, 100)
LARGE = Numbers(1, 63, (330, 1), 2**32 - 1, 2**32 - 2, 2**32 - 1, 1, 65535, 21 * 10**14, 1, 2**32 - 1, 255, 2**32 - 1)

# a wrong rule: its name, a text of the model, the text that replaces it
MODEL_ERRORS = [
    ("the minimum commit age is not enough", "r.NMIN <= a <= r.NMAX", "r.NMIN < a <= r.NMAX"),
    ("the maximum commit age is too much", "r.NMIN <= a <= r.NMAX", "r.NMIN <= a < r.NMAX"),
    ("every commit of a claim must have a good age", "not any(r.NMIN", "not p.ages or not all(r.NMIN"),
    ("the grace period ends one block early", "exp + r.G", "exp + r.G - 1"),
    ("the grace period ends one block late", "exp + r.G", "exp + r.G + 1"),
    ("a claim pays no premium", "prem = premium(r, p.h - free_since(state, r))", "prem = 0"),
    ("the units of a claim count the premium", "(p.value - prem) // r.PRICE", "p.value // r.PRICE"),
    ("the premium window is one block longer", "blocks_free >= r.W", "blocks_free > r.W"),
    ("the premium halves one block early", "blocks_free // r.HALF", "(blocks_free + 1) // r.HALF"),
    ("the premium starts at the expiry height", "else exp + r.G + 1", "else exp + 1"),
    ("a claim has no maximum term", "p.h + min(units * r.U, r.M)", "p.h + units * r.U"),
    ("a renewal has a maximum number of units", "units = p.value // r.PRICE",
     "units = min(p.value // r.PRICE, -(-r.M // r.U))"),
    ("a renewal in the grace period counts from its height", "exp + units * r.U", "max(exp, p.h) + units * r.U"),
    ("the maximum term counts from the old expiry", "p.h + r.M), since", "exp + r.M), since"),
    ("a renewal revives a lapsed name", "units < 1 or is_free(state, p.h, r)", "units < 1 or holder is None"),
    ("a renewal in the grace period has no effect", "units < 1 or is_free(state, p.h, r)",
     "units < 1 or holder is None or p.h > exp"),
    ("a claim needs no owner output", "p.owner is None or not is_free", "not is_free"),
    ("the start height is one block later", "if p.h < r.H0", "if p.h <= r.H0"),
]
# a wrong reading of the chain or of the root: its name and the switch of `expected`
READING_ERRORS = [
    ("the payments apply in the order of the input", "input-order"),
    ("the output index goes before the position in the block", "output-first"),
    ("the first price is for the length 1", "price-from-1"),
    ("a payment counts one block after the depth", "late-depth"),
    ("a waiting payment leaves the name free", "no-pending"),
]


def load_model(old="", new=""):
    """The reference model, with one text replaced."""
    path = TOP / "model/name_address_model.py"
    source = path.read_text("utf-8")
    if old not in source:
        cases.holds("REQ-36", "planted-errors-found", False, "the model does not have the text: " + old)
    model = ModuleType("name_address_model")
    exec(compile(source.replace(old, new) if old else source, str(path), "exec"), model.__dict__)
    return model


def rules_of(model, numbers, label, error=""):
    first = 1 if error == "price-from-1" else numbers.min_label
    price = numbers.prices[min(len(label) - first, len(numbers.prices) - 1)]
    return model.Rules(price, numbers.term_unit, numbers.grace, numbers.max_ahead, numbers.commit_min,
                       numbers.commit_max, numbers.premium, numbers.premium_half, numbers.premium_window,
                       numbers.start_height)


def name_state(model, r, numbers, tip, trace, error):
    """The state at the tip: from the payments at the confirmation depth and from all confirmed payments."""
    def after(last):
        state = model.start(r)
        for pay, _, following in trace:
            if pay.h > last:
                break
            state = following
        return state

    settled = after(tip - numbers.confirmations + (0 if error == "late-depth" else 1))
    if not model.is_free(settled, tip, r):
        return "Held" if tip <= settled[1] else "Grace"
    waiting = error != "no-pending" and not model.is_free(after(tip), tip, r)
    return "Pending" if waiting or tip + 1 < r.H0 else "Free"


def expected(model, chain, error=""):
    """The answer that the library must give for a chain."""
    r = rules_of(model, chain.numbers, chain.label, error)
    order = {"input-order": lambda p: 0, "output-first": lambda p: (p.at[0], p.at[2], p.at[1])}
    payments = sorted(chain.payments, key=order.get(error, lambda p: p.at))
    state, trace = model.replay([p.pay for p in payments], r)
    holder, expiry, _ = state
    out = ["- -" if expiry is None else f"{holder} {expiry}", str(model.free_since(state, r)),
           name_state(model, r, chain.numbers, chain.tip, trace, error)]
    for payment, (_, effect, after) in zip(payments, trace):
        out.append("{}:{}:{}:".format(*payment.at) + (f"{effect}{after[1]}" if effect else "none"))
    return " ".join(out)


def line(chain):
    """The chain as the text that the example program reads."""
    out = [",".join(map(str, n)) if isinstance(n, tuple) else str(n) for n in chain.numbers]
    out += [chain.label, str(chain.tip)]
    for at, p in chain.payments:
        owner = "" if p.owner is None else p.owner
        out.append(":".join(map(str, (p.kind, *at, p.value, owner, ",".join(map(str, p.ages))))))
    return " ".join(out)


def random_numbers(rng):
    pick = rng.random()
    if pick < 0.2:
        return rng.choice([REGTEST, SIGNET, UNIT, LARGE])
    unit, commit_min, min_label = rng.randint(1, 6), rng.randint(1, 3), rng.randint(1, 4)
    prices = tuple(rng.choice([1, 7, 10, 330]) for _ in range(rng.randint(1, 5)))
    return Numbers(min_label, 63, prices, unit, rng.randint(0, unit - 1), rng.randint(unit, 4 * unit), commit_min,
                   commit_min + rng.randint(1, 4), rng.choice([0, 15, 40, 300, 5001]), rng.randint(1, 4),
                   rng.randint(0, 12), rng.randint(1, 6), 100)


def next_height(rng, r, state, height):
    """Often the first or last block of a period, never below `height`."""
    _, expiry, _ = state
    free = r.H0 if expiry is None else expiry + r.G + 1
    marks = [height, height, height + 1, free - 1, free, free, free + r.HALF - 1, free + r.HALF, free + r.W - 1,
             free + r.W]
    marks += [r.H0 - 1] if expiry is None else [expiry, expiry + 1, expiry + r.G]
    mark = rng.choice(marks)
    return mark if mark >= height else height + rng.randint(0, r.U + r.G + 2)


def next_payment(model, rng, r, state, height, owner):
    free = model.is_free(state, height, r)
    premium = model.premium(r, max(0, height - model.free_since(state, r))) if free else 0
    most = -(-r.M // r.U)
    units = rng.choice([1, 1, 1, 2, most, most + 1, 3 * most])
    value = premium + units * r.PRICE + rng.choice([0, 0, 0, -1, rng.randint(0, r.PRICE - 1)])
    value = min(MAX_U64, rng.choice([value] * 8 + [units * r.PRICE, premium, r.PRICE - 1, MAX_U64]))
    if rng.random() < (0.25 if free else 0.7):
        return model.Pay(height, "renew", value, None, ())
    good = [(r.NMIN,), (r.NMAX,), (rng.randint(r.NMIN, r.NMAX),), (r.NMIN - 1, r.NMAX), (r.NMAX + 1, r.NMIN)]
    bad = [(), (r.NMIN - 1,), (r.NMAX + 1,), (r.NMAX + 1, r.NMIN - 1)]
    ages = rng.choice(good if rng.random() < 0.75 else bad)
    return model.Pay(height, "claim", value, None if rng.random() < 0.05 else owner, ages)


def random_chain(model, rng, seen):
    """A chain in random order. `seen` counts the bounds that it reaches."""
    numbers = random_numbers(rng)
    longest = rng.random() < 0.1
    label = "a" * (numbers.max_label if longest else numbers.min_label + rng.randint(0, len(numbers.prices)))
    r = rules_of(model, numbers, label)
    assert model.valid_rules(r)
    state, payments, at = model.start(r), [], (r.H0 - rng.randint(0, 2), 0, 0)
    for owner in range(rng.randint(1, 12)):
        height = next_height(rng, r, state, at[0])
        if height > at[0]:
            at = (height, rng.randint(0, 2), rng.randint(0, 2))
        elif rng.random() < 0.5:
            at = (height, at[1], at[2] + rng.randint(1, 2))
        else:
            at = (height, at[1] + 1, rng.randint(0, 2))
        pay = next_payment(model, rng, r, state, height, owner)
        after, effect = model.apply(state, pay, r)
        count_bounds(model, r, state, pay, after, effect, seen)
        seen["payments in the block of another payment"] += bool(payments) and payments[-1].at[0] == height
        seen["payments in the transaction of another payment"] += bool(payments) and payments[-1].at[:2] == at[:2]
        payments.append(Payment(at, pay))
        state = after
    marks = [at[0] + rng.randint(-2, numbers.confirmations + 1), r.H0 - 2, r.H0 - 1]
    if state[1] is not None:
        marks += [state[1], state[1] + 1, state[1] + r.G, state[1] + r.G + 1]
    rng.shuffle(payments)
    return Chain(numbers, label, max(0, rng.choice(marks)), payments)


def count_bounds(model, r, state, p, after, effect, seen):
    seen["payments"] += 1
    seen["payments with effect"] += effect is not None
    holder, expiry, _ = state
    if p.kind == "claim":
        good = model.apply(state, p._replace(ages=(r.NMIN,)), r)[1] is not None
        seen["claims with the minimum commit age"] += effect is not None and p.ages == (r.NMIN,)
        seen["claims with the maximum commit age"] += effect is not None and p.ages == (r.NMAX,)
        seen["claims one block below the minimum age"] += good and p.ages == (r.NMIN - 1,)
        seen["claims one block above the maximum age"] += good and p.ages == (r.NMAX + 1,)
        seen["claims in the first block after the grace period"] += (effect is not None and holder is not None
                                                                     and p.h == expiry + r.G + 1)
        seen["claims at the start height"] += effect is not None and p.h == r.H0
        free = model.is_free(state, p.h, r) and p.h >= r.H0
        premium = model.premium(r, p.h - model.free_since(state, r)) if free else 0
        with_one_more = model.apply(state, p._replace(value=p.value + 1), r)[1]
        seen["claims with exactly the premium and one unit"] += (premium > 0 and effect is not None
                                                                 and p.value == premium + r.PRICE)
        seen["claims one satoshi below the premium and one unit"] += (premium > 0 and effect is None
                                                                      and with_one_more is not None)
    elif holder is not None and p.value >= r.PRICE:
        seen["renewals in the last grace block"] += p.h == expiry + r.G
        seen["renewals in the first block after the grace period"] += p.h == expiry + r.G + 1
    seen["payments that reach the maximum term ahead"] += effect is not None and after[1] == p.h + r.M


def run_batch(job):
    """Compares one batch. Returns the counts, the first difference, and the planted errors that the batch finds."""
    seed, batch, count, program, plant = job
    model, rng, seen = load_model(), random.Random(f"{seed}/{batch}"), Counter()
    chains = [random_chain(model, rng, seen) for _ in range(count)]
    text = "\n".join(map(line, chains)) + "\n"
    run = subprocess.run([program], input=text.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if run.returncode != 0:
        return seen, "the example program ends with: " + run.stderr.decode("utf-8", "replace")[-400:], []
    answers = run.stdout.decode().splitlines()
    if len(answers) != count:
        return seen, f"{len(answers)} answers for {count} chains", []
    for n, (chain, answer) in enumerate(zip(chains, answers)):
        right = expected(model, chain)
        if answer != right:
            return seen, f"batch {batch}, chain {n}: {line(chain)} | model {right} | library {answer}", []

    def first_difference(model, error=""):
        return next((n for n, chain in enumerate(chains) if expected(model, chain, error) != answers[n]), None)

    found = []
    if plant:
        found = [(name, first_difference(load_model(old, new))) for name, old, new in MODEL_ERRORS]
        found += [(name, first_difference(model, error)) for name, error in READING_ERRORS]
    return seen, None, found


def build():
    """Builds the example program and returns its path."""
    command = ["cargo", "build", "--locked", "-p", "rgb-names", "--example", "replay_chains", "--message-format=json"]
    out = subprocess.run(command, cwd=str(TOP), stdout=subprocess.PIPE, check=True).stdout.decode()
    programs = [m["executable"] for m in map(json.loads, out.splitlines()) if m.get("executable")]
    return programs[-1]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seed", type=int, default=int.from_bytes(os.urandom(6), "big"))
    parser.add_argument("--chains", type=int, default=400_000)
    args = parser.parse_args()
    program = build()
    print(f"seed {args.seed}", flush=True)
    start, seen, found = time.time(), Counter(), []
    sizes = [min(BATCH, args.chains - done) for done in range(0, args.chains, BATCH)]
    jobs = [(args.seed, batch, size, program, batch == 0) for batch, size in enumerate(sizes)]
    # a worker that ends also ends the check
    with concurrent.futures.ProcessPoolExecutor(PROCESSES, multiprocessing.get_context("spawn")) as pool:
        for counts, difference, planted in pool.map(run_batch, jobs):
            if difference:
                cases.holds("REQ-36", "random-chains-no-difference", False, f"seed {args.seed}: {difference}")
            seen.update(counts)
            found += planted
    for name, count in sorted(seen.items()):
        print(f"  {name}: {count:,}")
    rare = [name for name, count in seen.items() if count < args.chains // 1000]
    if rare:
        sys.exit("the chains do not reach these bounds often enough: " + ", ".join(rare))
    cases.holds("REQ-36", "random-chains-no-difference", args.chains >= 200_000,
                f"{args.chains:,} chains with {seen['payments']:,} payments, {seen['payments with effect']:,} with "
                f"effect, 0 differences, seed {args.seed}, {time.time() - start:.0f} s")
    for name, first in found:
        print(f"  planted: {name}: " + ("no difference" if first is None else f"first difference in chain {first}"))
    missed = [name for name, first in found if first is None]
    cases.holds("REQ-36", "planted-errors-found", len(found) >= 10 and not missed,
                f"{len(found) - len(missed)} of {len(found)} planted errors give a difference"
                + "".join("; missed: " + name for name in missed))


if __name__ == "__main__":
    main()
