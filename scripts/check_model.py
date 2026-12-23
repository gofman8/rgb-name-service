#!/usr/bin/env python3
"""RUN-01: the reference model passes its own checks and limits a renewal only by the maximum term ahead."""
import re
import subprocess
import sys
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(TOP / "scripts"), str(TOP / "model")]
import cases  # noqa: E402
import name_address_model as model  # noqa: E402

# the regtest numbers for a label of 5 bytes
RULES = model.Rules(1000, 20, 8, 55, 3, 10, 4000, 4, 16, 150)


def main():
    assert model.valid_rules(RULES)
    claim = model.Pay(176, "claim", 1000, "owner", (3,))
    renewal = model.Pay(204, "renew", 4000, None, ())
    state, trace = model.replay([claim, renewal], RULES)
    assert [effect for _, effect, _ in trace] == ["claim", "renew"] and trace[0][2][1] == 196
    assert state[:2] == ("owner", 204 + 55), f"expiry {state[1]}, expected 259"
    run = subprocess.run([sys.executable, "-I", str(TOP / "model/name_address_model.py")],
                         stdout=subprocess.PIPE, check=True)
    last = run.stdout.decode().strip().splitlines()[-1]
    found = re.fullmatch(r"ALL CHECKS PASS \(([\d,]+) chains\)", last)
    cases.holds("RUN-01", "model-passes", bool(found),
                f"{last}, a renewal of 4 units in the last grace block gives {state[1]}")


if __name__ == "__main__":
    main()
