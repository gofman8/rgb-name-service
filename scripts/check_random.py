#!/usr/bin/env python3
"""REQ-46: the two readers of a registrar's log give the same answers for random copies of the logs of random registrars.

The Rust side plays the registrars and answers for each copy. The Python side, model/audit_log_model.py, reads the same
copies. Then errors are planted into copies of the Python program, one at a time, and each one has to give a difference.
RNS_SEED takes another seed.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

MODEL = TOP / "model" / "audit_log_model.py"
SEED = 20261225
REGISTRARS, PART, PROCESSES = 608, 16, 8
FIRST = 8 * PART  # these registrars look for every error, the others for the errors that are left
LEAST_REGISTRARS, LEAST_COPIES, LEAST_ERRORS = 500, 20_000, 25
SECONDS = 300  # for one run of the Python program
RESULT = re.compile(r"^(\d+) copies, (\d+) with a difference$", re.M)
# what the Python program says of a copy that it cannot read, and what a program with an error says: no difference
UNREADABLE = '[("exception", None, f"{type(error).__name__}: {error}")]', "[]"

ANSWERS = ["held", "pending", "free", "ended", "not proven", "unknown"]
# the least count of each answer, of each case of a link, and of each thing that a registrar or a stranger does
LEAST = {
    1000: ANSWERS + ["link that keeps the last append", "link that drops a good append",
                     "link that drops an unreadable append", "link behind a payment", "link without effect",
                     "list that goes on", "holders compared", "name read alone", "reader with a larger depth"],
    100: ["name with a zone", "ended list", "sale", "renewal", "key line", "settings line", "broken entry", "unknown kind",
          "line at a limit", "entry without a line", "append with another lock time", "append that does not count",
          "append that nobody can read", "operation that nobody sent", "wrong payment", "move",
          "move in front of a link", "payment with an operation of another log", "reorganization",
          "deep reorganization", "link", "move and link in one transaction", "link and append in one transaction",
          "append in front of the link",
          "old files", "older file of a log", "file cut", "operation left out", "operation repeated",
          "operations in another order", "output of a right hidden", "operation of a transaction left out",
          "operation with another transaction", "operation nobody can read", "transaction of an operation added",
          "other transaction left out", "other transaction added", "proof left out", "one proof alone", "proof forged",
          "proof of the last transaction alone", "proof of another transaction", "log left out",
          "logs in another order", "second file of a log"],
    20: ["move behind its link", "payment behind the link", "link in front of the link before it",
         "payment to the log address", "payment of 64 bytes", "link that pays the log address"],
    10: ["proof of another branch", "registrar with many waiting appends", "registrar with many heights"],
}

# section of RULES.md, what the error does, the expression, and what stands in its place
ERRORS = [
    ("2.2", "a genesis that does not fit starts a next log",
     "            except ValueError:\n                continue",
     "            except ValueError:\n                pass"),
    ("2.2", "the last file of a log counts", 'if log["id"] in seen:', "if False:"),
    ("4", "a label can be shorter than the smallest length", 'rules["label"]["smallest"] <= len(label)',
     "1 <= len(label)"),
    ("5.1", "any Merkle branch is good", "return node == header[36:68]", "return True"),
    ("5.1", "a repeated hash can stand on the left", "if beside == node:", "if False:"),
    ("5.1", "a position can lie outside the tree", " or not 0 <= position < 1 << len(branch)", ""),
    ("5.1", "a transaction of 64 bytes has a proof", "tx.size == 64 or ", ""),
    ("5.1", "one confirmation too few", 'chain["height"] + 1 - height, depth)', 'chain["height"] - height, depth)'),
    ("5.1", "only the newest input shows a parent", "reached += [parent for", "reached = [parent for"),
    ("5.1", "the lowest number of confirmations counts", "(numbers[height], height), reverse=True)",
     "(numbers[height], height))"),
    ("5.2", "the height is the lock time", "append.tx.lock + 1)", "append.tx.lock)"),
    ("5.2", "a lock time that Bitcoin does not enforce counts", "lock if enforced and ", "lock if "),
    ("5.2", "the lock time 500,000,000 is a height", "lock < 500_000_000", "lock <= 500_000_000"),
    ("5.2", "a height can go down", "max(self.height, append.tx.lock + 1)", "append.tx.lock + 1"),
    ("6", "the lines before a broken one count", "    except InputError:\n        return []\n    return lines",
     "    except InputError:\n        pass\n    return lines"),
    ("6", "the last line of an entry applies first", "lines.append(line)", "lines.insert(0, line)"),
    ("7.1", "the last entry of an append applies first", "for entry in append.entries:",
     "for entry in append.entries[::-1]:"),
    ("7.2", "output 1 can pay another address", " and pays(bundle.tx, log.address)):", "):"),
    ("7.2", "the next right can stand on another output", 'operation["seal"] == "own:1" and ', ""),
    ("7.2", "an append behind a refused one counts", 'if operation["kind"] != "append":',
     'if operation["kind"] != "append" or not bundle.accepted:'),
    ("7.3", "an append has more confirmations than the link before it", "min(most, copy.standing[append.tx.id])",
     "copy.standing[append.tx.id]"),
    ("8.2", "a link can pay the log address", "if pays(tx, log.address) or any(", "if any("),
    ("8.2", "a move needs no block", "[moved.id for moved, _ in operations[:place + 1]]", "[tx.id]"),
    ("8.2", "case 1 is missing", "if spends == right:", "if False:"),
    ("8.2", "case 2 keeps the last append", "drops = True  # case 2", "drops = False  # case 2"),
    ("8.2", "the second form of case 2 is missing", "elif spends is None and any(pays(", "elif False and any(pays("),
    ("8.2", "an append is a wrong payment", " and not pays(other, log.address)]", "]"),
    ("8.2", "the link is a wrong payment", " and other.id != tx.id", ""),
    ("8.3", "the wrong payment gives the link no limit", "needed.append(max(wrong, key=copy.standing.get))", "pass"),
    ("8.3", "a link has no limit from the link before it", "links + 1, min(most, link.confirmations)",
     "links + 1, link.confirmations"),
    ("8.3", "a next log can have other rules", ' or following.rules != copy.logs[data["root"]].rules', ""),
    ("8.3", "a next log can follow another log", " or following.name != log.id",
     " or following.name != log.id and links > len(copy.logs)"),
    ("9", "a name is free in its last grace block", "self.names[label][2] < height", "self.names[label][2] <= height"),
    ("9", "a sale can end at its own height", 'line["end"] > self.height\n', 'line["end"] >= self.height\n'),
    ("9", "a sale has no maximum term", 'end = min(line["end"], self.height + self.term)\n            self',
     'end = line["end"]\n            self'),
    ("9", "the null output is a first coin", " and coin != NULL_COIN", ""),
    ("9", "a renewal can name another token", 'line["token"] == token and ', "token and "),
    ("9", "no renewal in the last grace block", "old_last >= self.height", "old_last > self.height"),
    ("9", "a renewal can take time away", 'max(old_end, min(line["end"], self.height + self.term))',
     'min(line["end"], self.height + self.term)'),
    ("9", "a renewal can take grace blocks away", "max(old_last, end + self.grace)", "end + self.grace"),
    ("9", "a settings line keeps the grace period", 'self.term, self.grace = line["term"], line["grace"]',
     'self.term = line["term"]'),
    ("9", "a settings line can have any grace period",
     '\n                and grace["smallest"] <= line["grace"] <= grace["largest"]', ""),
    ("9", "a zone line needs no sale in its append", 'line["label"] in self.sold_here', 'line["label"] in self.names'),
    ("9", "the last zone line of a sale counts", ' and self.names[line["label"]][3] is None', ""),
    ("9", "a renewal takes the zone away", "end + self.grace), zone", "end + self.grace), None"),
    ("3", "a reader can go below the smallest depth", 'max(data["depth"], self.rules["smallestDepth"])',
     'data["depth"] or self.rules["smallestDepth"]'),
    ("3", "every reader has the smallest depth", 'max(data["depth"], self.rules["smallestDepth"])',
     'self.rules["smallestDepth"]'),
    ("10", "the next sale of a name has the token of the sale before it", "self.tokens[sold], end, end",
     "self.names.get(label, (self.tokens[sold],))[0], end, end"),
    ("11.1", "a waiting transaction spends the last log coin", "if not copy.ask(coin)[0]:",
     "if not copy.ask(coin)[1]:"),
    ("11.1", "any transaction behind the last append shows it", " and pays(tx, log.address) for tx in", " for tx in"),
    ("11.1", "a waiting transaction shows the last append", "any(tx.id in copy.standing and pays(", "any(pays("),
    ("11.2", "the append that is left out stays out", "left_out + waiting", "waiting"),
    ("11.2", "a waiting append can have a spent log coin", "[1]:\n        waiting.pop()", "[0]:\n        waiting.pop()"),
    ("11.2", "a spent log coin is open", "if coin and not copy.ask(coin)[1]:", "if False:"),
    ("11.2", "one confirmation more than the depth", '>= copy.depth', '> copy.depth'),
    ("11.2", "a waiting append sets the offer key", '"key": key,', '"key": names.offer_key,'),
    ("11.3", "a chain that is old gives answers", 'if copy.chain["old"]:', "if False:"),
    ("11.3", "a name does not resolve at its end", "first[1] >= newest", "first[1] > newest"),
    ("11.3", "a name of the longer list ends one block earlier", "longer[1] >= newest", "longer[1] > newest"),
    ("11.3", "a name is free one block later", "name[2] < newest + 1", "name[2] < newest"),
    ("11.3", "a label that is not valid is free", " and label_is_valid(label, copy.rules):\n            return",
     ":\n            return"),
    ("11.3", "free without an open log coin", "coin and all(free)", "all(free)"),
    ("11.3", "ended if one list says so", "coin and not any(free)", "coin and not all(free)"),
    ("11.4", "all waiting appends count", "waiting = waiting[:MOST_WAITING]", "pass"),
    ("11.4", "the proofs of all heights count", "looked_at > MOST_HEIGHTS", "False"),
    ("11.4", "a height that shows nothing new counts", "numbers[height] < 1 or not needed", "numbers[height] < 1"),
]


def build():
    """The program that plays the registrars."""
    command = ["cargo", "build", "--locked", "-p", "rgb-names-testkit", "--example", "random_copies",
               "--message-format=json-render-diagnostics"]
    lines = subprocess.run(command, cwd=TOP, stdout=subprocess.PIPE, check=True).stdout.decode().splitlines()
    made = [json.loads(line).get("executable") for line in lines if line.startswith("{")]
    return [path for path in made if path][-1]


def plant(folder):
    """One Python program for each error. Its expression has to stand exactly once in the reader."""
    source = MODEL.read_text("utf-8")
    assert source.count(UNREADABLE[0]) == 1, UNREADABLE[0]
    source, programs = source.replace(*UNREADABLE), []
    for number, (section, what, old, new) in enumerate(ERRORS):
        assert source.count(old) == 1, f"{section} {what}: the expression stands {source.count(old)} times"
        path = folder / f"error-{number}.py"
        path.write_text(source.replace(old, new), "utf-8")
        programs.append(path)
    return programs


def compare(program, copies):
    """The output of the Python program, the copies that it read, and those with a difference."""
    run = subprocess.run([sys.executable, "-I", str(program), "--compare", str(copies)], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, timeout=SECONDS)
    text = run.stdout.decode("utf-8", "replace")
    result = RESULT.search(text)
    if result is None or run.returncode != int(int(result[2]) > 0):
        sys.exit(f"{program.name}: exit code {run.returncode}, no result: {text[-2000:]}")
    return text, int(result[1]), int(result[2])


def play(program, seed, first, folder, errors):
    """One part of the registrars: the counts of both sides, names with two holders, and the copies that find errors."""
    copies = folder / f"copies-{first}.jsonl"
    run = subprocess.run([program, str(seed), str(first), str(PART), str(copies)], stdout=subprocess.PIPE, check=True)
    made = json.loads(run.stdout.decode())
    text, count, different = compare(MODEL, copies)
    found = {error: compare(error, copies)[2] for error in errors} if not different else {}
    copies.unlink()
    answers = re.search(r"^answers: (.*)$", text, re.M)[1].split(", ")
    answers = {name: int(number) for name, number in (answer.rsplit(" ", 1) for answer in answers)}
    return {"counts": made["counts"], "two": made["two holders"], "read": count, "different": different,
            "text": text if different else "", "answers": answers, "found": found}


def main():
    seed = int(os.environ.get("RNS_SEED") or SEED)
    print(f"seed {seed}", flush=True)
    program = build()
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        errors, parts, found = plant(folder), [], Counter()
        with ThreadPoolExecutor(min(PROCESSES, os.cpu_count() or 1)) as pool:
            for registrars in range(0, FIRST, PART), range(FIRST, REGISTRARS, PART):
                left = [error for error in errors if not found[error]]
                parts += pool.map(lambda first: play(program, seed, first, folder, left), registrars)
                found = sum((Counter(part["found"]) for part in parts), Counter())
        whole = [error in left for error in errors]
        found = [found[error] for error in errors]
    counts, answers = Counter(), Counter()
    for part in parts:
        counts.update(part["counts"])
        answers.update(part["answers"])
        if part["text"]:
            print(part["text"])
    print(", ".join(f"{name} {count}" for name, count in sorted(counts.items())))
    read, different = sum(part["read"] for part in parts), sum(part["different"] for part in parts)
    assert counts["registrars"] >= LEAST_REGISTRARS and read >= LEAST_COPIES, (counts["registrars"], read)
    assert read == counts["copies"], (read, counts["copies"])
    few = [f"{name}: {counts[name]}, not {least}" for least, names in LEAST.items() for name in names
           if counts[name] < least]
    assert not few, few
    said = {name: counts[name] for name in ANSWERS}
    assert different or dict(answers) == said, (dict(answers), said)
    links = ", ".join(f"{counts[name]} {word}" for word, name in [
        ("keep the last append", "link that keeps the last append"), ("drop it", "link that drops a good append"),
        ("drop an unreadable one", "link that drops an unreadable append"),
        ("stand behind a payment", "link behind a payment"), ("have no effect", "link without effect")])
    cases.equal("REQ-46", "random-registrars-no-difference", different, 0,
                f"seed {seed}, {counts['registrars']} registrars, {read} copies, {different} differences; answers: "
                + ", ".join(f"{count} {name}" for name, count in said.items()) + "; links: " + links
                + f"; {counts['ended list']} ended lists, "
                + f"{counts['reorganization'] + counts['deep reorganization']} reorganizations")
    two = [name for part in parts for name in part["two"]]
    cases.equal("REQ-46", "no-name-has-two-holders", two, [],
                f"{counts['holders compared']} times a copy gave a name the token that an older copy of the same registrar "
                f"had given it at the same state of the chain, {len(two)} times another token; each new block and each "
                "reorganization is a state of its own")
    for (section, what, _, _), number, is_whole in zip(ERRORS, found, whole):
        print(f"section {section}: {what}: {number} copies of {REGISTRARS if is_whole else FIRST} registrars differ")
    missed = [f"{section} {what}" for (section, what, _, _), number in zip(ERRORS, found) if not number]
    assert len(ERRORS) >= LEAST_ERRORS, len(ERRORS)
    sections = sorted({section.split(".")[0] for section, _, _, _ in ERRORS}, key=int)
    cases.equal("REQ-46", "planted-errors-found", missed, [],
                f"{len(ERRORS)} errors in the sections {', '.join(sections)}, one at a time; the reader without one has "
                f"{different} differences; {sum(found)} copies differ, at least {min(found)} for each error")


if __name__ == "__main__":
    main()
