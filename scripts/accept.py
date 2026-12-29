#!/usr/bin/env python3
"""Runs the acceptance checks of RGB Name Service and prints one line for each requirement.

  python3 -I scripts/accept.py               full run on a fresh clone of the pushed commit; stores the result
  python3 -I scripts/accept.py --show        prints the stored result of this commit; PASS only if it is still the pushed commit and the checkout is clean
  python3 -I scripts/accept.py --here [NAME ...]  runs commands in this checkout during development; stores only their logs

  tests/acceptance.tsv   ID <tab> case names separated by spaces <tab> statement
  tests/commands.tsv     name <tab> time limit in minutes <tab> shell command

A check reports with "CASE <ID> <case> ok <fact>" or "CASE <ID> <case> FAIL <reason>" in its output.
A case passes if it is reported, and every report of it is ok with a fact and comes from a command with exit code 0.
Each command runs in bash with -e and pipefail and gets RNS_RUN=accept (full run) or RNS_RUN=here, so that it can
choose its own ports and names. Processes that a command leaves behind are ended.
"""
import fcntl
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

BRANCH = "main"
# The list of this design comes behind this commit, which has a list already: the days count from the first later commit of the list.
BASE = "dde52236556d01ec43061576ef9374f4ea5b837a"
LIST = "tests/acceptance.tsv"
COMMANDS = "tests/commands.tsv"
SCRIPT = "scripts/accept.py"
CASE = re.compile(r"CASE ([A-Z]+-\d+) ([a-z0-9-]+) (ok|FAIL)\b(.*?)(?=CASE [A-Z]+-\d|$)")
COLOUR = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def git(top, *args):
    r = subprocess.run(["git", "-C", str(top), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else ""


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12] if path.is_file() else "none"


def rows(path, columns):
    out = []
    for n, line in enumerate(path.read_text("utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != columns or not all(p.strip() for p in parts):
            sys.exit(f"{path}:{n}: expected {columns} columns separated by tabs")
        out.append(parts)
    return out


def requirements(top):
    out = {}
    for rid, cases, _ in rows(top / LIST, 3):
        names = cases.split()
        if rid in out or len(set(names)) != len(names):
            sys.exit(f"{LIST}: repeated ID or case in {rid}")
        out[rid] = names
    return out


def state(top):
    added = git(top, "log", "--format=%ct", BASE + "..HEAD", "--", LIST).split()
    day = int((time.time() - int(added[-1])) // 86400) + 1 if added else 0
    remote = git(top, "ls-remote", "origin", "refs/heads/" + BRANCH).split()
    return {
        "head": git(top, "rev-parse", "HEAD") or "none",
        "remote": remote[0] if remote else "none",
        "dirty": len(git(top, "status", "--porcelain").splitlines()),
        "list": digest(top / LIST),
        "script": digest(top / SCRIPT),
        "day": day,
    }


def tail(s):
    return (f"head {s['head'][:12]} | remote {s['remote'][:12]} | dirty {s['dirty']} | "
            f"list {s['list']} | script {s['script']} | day {s['day']}")


def stop(p):
    """Ends every process that is left in the process group of one command."""
    for sig, wait in ((signal.SIGTERM, 20), (signal.SIGKILL, 5)):
        end = time.time() + wait
        try:
            os.killpg(p.pid, sig)
            while time.time() < end:
                p.poll()
                os.killpg(p.pid, 0)
                time.sleep(0.2)
        except (ProcessLookupError, PermissionError):
            return


def run(command, minutes, cwd, log, mode):
    """Runs one shell command in its own process group and returns its exit code, or None after a time-out."""
    env = dict(os.environ, RNS_RUN=mode)
    with open(log, "wb") as out:
        p = subprocess.Popen(["bash", "-eo", "pipefail", "-c", command], cwd=str(cwd), env=env,
                             stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            return p.wait(timeout=float(minutes) * 60)
        except subprocess.TimeoutExpired:
            return None
        finally:
            stop(p)


def run_all(commands, cwd, logs, mode):
    """Returns the reports {(ID, case): [(good, text)]} and the list of commands that did not end with exit code 0."""
    logs.mkdir(parents=True, exist_ok=True)
    reports, broken = {}, []
    for name, minutes, command in commands:
        log = logs / (re.sub(r"[^A-Za-z0-9._-]", "_", name) + ".log")
        start = time.time()
        code = run(command, minutes, cwd, log, mode)
        found = 0
        for line in log.read_text("utf-8", "replace").splitlines():
            for m in CASE.finditer(COLOUR.sub("", line)):
                rid, case, word, fact = m.group(1), m.group(2), m.group(3), m.group(4).strip()
                good = word == "ok" and code == 0 and bool(re.search(r"\w", fact))
                why = fact if good or word == "FAIL" else ("no fact" if code == 0 else f"command {name} failed")
                reports.setdefault((rid, case), []).append((good, why))
                found += 1
        if code != 0:
            broken.append(name)
        result = "time-out" if code is None else f"exit {code}"
        print(f"  {name}: {result}, {found} cases, {time.time() - start:.0f} s, log {log}", file=sys.stderr, flush=True)
    return reports, broken


def judge(needed, reports, partial=False):
    lines, ids, cases, total = [], 0, 0, 0
    for rid, names in needed.items():
        listed = len(names)
        if partial:
            names = [c for c in names if (rid, c) in reports]
            if not names:
                continue
        good, bad, fact = 0, [], ""
        for c in names:
            seen = reports.get((rid, c), [])
            if seen and all(g for g, _ in seen):
                good, fact = good + 1, seen[-1][1]
            elif seen:
                bad.append(c + ": " + next(t for g, t in seen if not g))
            else:
                bad.append(c + ": not reported")
        total += len(names)
        cases += good
        ids += good == len(names)
        verdict = "FAIL" if bad else "PASS" if good == listed else "PART"
        lines.append(f"{rid} {verdict} {good}/{listed} | {('; '.join(bad) or fact)[:90]}")
    return lines, ids, len(lines), cases, total


def unlisted(needed, reports):
    names = sorted({f"{r} {c}" for r, c in reports if c not in needed.get(r, [])})
    return ["cases that the list does not name: " + ", ".join(names)[:200]] if names else []


def store_of(top):
    return top.parent / (top.name + "-accept")


def full(top):
    s = state(top)
    if s["dirty"] or s["head"] != s["remote"] or git(top, "branch", "--show-current") != BRANCH:
        print(f"RESULT NONE | commit and push to {BRANCH} first | " + tail(s))
        return 1
    base, commit = store_of(top), s["head"]
    work = base / commit[:12]
    base.mkdir(exist_ok=True)
    lock = open(base / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("RESULT NONE | another full run is active | " + tail(s))
        return 1
    for old in base.iterdir():
        if old.is_dir() and re.fullmatch(r"[0-9a-f]{12}", old.name):
            shutil.rmtree(old)
    url = git(top, "remote", "get-url", "origin")
    subprocess.run(["git", "clone", "--quiet", url, str(work)], check=True)
    subprocess.run(["git", "-C", str(work), "checkout", "--quiet", commit], check=True)
    commands, needed = rows(work / COMMANDS, 3), requirements(work)
    start = time.time()
    reports, broken = run_all(commands, work, base / (commit[:12] + "-logs"), "accept")
    lines, ids, id_total, cases, case_total = judge(needed, reports)
    head = (f"=== RGB Name Service acceptance | run {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} | "
            f"commit {commit[:12]} | {len(commands)} commands | {(time.time() - start) / 60:.0f} min ===")
    if broken:
        lines.append("commands that failed: " + ", ".join(broken))
    lines += unlisted(needed, reports)
    good = ids == id_total and not broken
    count = f"{ids}/{id_total} | cases {cases}/{case_total}"
    part = base / (commit + ".part")
    part.write_text("\n".join([head, *lines, f"{'PASS' if good else 'FAIL'} {count}"]) + "\n", "utf-8")
    part.replace(base / (commit + ".txt"))
    return show(top)


def show(top):
    s = state(top)
    stored = store_of(top) / (s["head"] + ".txt")
    if not stored.is_file():
        print("RESULT NONE | no run is stored for this commit | " + tail(s))
        return 1
    *block, last = stored.read_text("utf-8").splitlines()
    verdict, count = last.split(" ", 1)
    good = verdict == "PASS" and s["head"] == s["remote"] and s["dirty"] == 0
    print("\n".join(block))
    print(f"RESULT {'PASS' if good else 'FAIL'} {count} | " + tail(s))
    return 0 if good else 1


def here(top, names):
    commands, needed = rows(top / COMMANDS, 3), requirements(top)
    unknown = set(names) - {c[0] for c in commands}
    if unknown:
        sys.exit("no such command: " + ", ".join(sorted(unknown)))
    chosen = [c for c in commands if not names or c[0] in names]
    logs = store_of(top) / ("here-logs" + os.environ.get("RNS_SLOT", ""))
    reports, broken = run_all(chosen, top, logs, "here")
    lines, ids, id_total, cases, case_total = judge(needed, reports, partial=True)
    extra = unlisted(needed, reports)
    print("\n".join(lines + extra))
    print(f"PARTIAL {ids}/{id_total} IDs that these commands report | cases {cases}/{case_total} | "
          f"failed commands: {', '.join(broken) or 'none'} | not a result")
    return 1 if broken or extra or cases < case_total else 0


def main():
    top = Path(git(Path(__file__).resolve().parent, "rev-parse", "--show-toplevel"))
    if top.resolve() / SCRIPT != Path(__file__).resolve():
        sys.exit("this script is not at the root of a git checkout: make a copy of the code with git clone")
    sys.stdout.reconfigure(errors="replace")
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: sys.exit(1))
    args = sys.argv[1:]
    if not args:
        return full(top)
    if args == ["--show"]:
        return show(top)
    if args[0] == "--here":
        return here(top, args[1:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
