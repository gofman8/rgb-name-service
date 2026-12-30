"""Reads a public log of names by the rules of ../spec/registrar-v1/RULES.md.

RGB is the work of another program: it gives the decoded operations of a copy as JSON, with the verdict of the
RGB library on each transaction. Everything else is computed here. Section numbers are those of RULES.md.

    python3 -I model/audit_log_model.py                    checks the vector files
    python3 -I model/audit_log_model.py --compare <file>   compares the answers for the copies of a file
"""

import json
import re
import sys
from collections import Counter, namedtuple
from functools import lru_cache
from hashlib import sha256
from itertools import takewhile
from pathlib import Path

SPEC = Path(__file__).resolve().parent.parent / "spec" / "registrar-v1"
NAME, FORMAT = "names", "rgb-names/1"
NULL_COIN = {"txid": "00" * 32, "vout": 0xFFFFFFFF}
FIELD_PRIME = 2**256 - 2**32 - 977
MOST_HEIGHTS, MOST_WAITING = 1000, 100  # section 11.4
LINES = {b"\1": ("sale", ("label", "coin", "time", "random", "end")), b"\2": ("renewal", ("label", "token", "end")),
         b"\3": ("key", ("key",)), b"\4": ("settings", ("term", "grace", "terms")),
         b"\5": ("zone", ("label", "root"))}  # section 6

# inputs: (transaction ID, output number); lock: the lock time if it counts by section 5.2, else None
Tx = namedtuple("Tx", "id size inputs scripts lock")
Append = namedtuple("Append", "id tx entries")
Log = namedtuple("Log", "id name genesis rules address coin bundles")
Bundle = namedtuple("Bundle", "accepted tx proof operations")
Link = namedtuple("Link", "next_log drops_append confirmations")


class InputError(Exception):
    """The JSON of a copy is wrong or does not hold what the rules ask for."""


class Fields:
    """Takes fields from the front of some bytes. A number has its lowest byte first (section 1)."""

    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, size):
        start, self.at = self.at, self.at + size
        if self.at > len(self.data):
            raise InputError("the bytes end inside a field")
        return self.data[start:self.at]

    def number(self, size, signed=False):
        return int.from_bytes(self.take(size), "little", signed=signed)

    def size(self):
        first = self.number(1)
        return first if first < 253 else self.number(1 << (first - 252))

    def txid(self):
        return self.take(32)[::-1].hex()

    def done(self):
        return self.at == len(self.data)


# --- Bitcoin: transactions and block proofs (section 5) ---


def double_sha256(data):
    return sha256(sha256(data).digest()).digest()


def read_tx(text):
    raw = bytes.fromhex(text)
    fields = Fields(raw)
    fields.take(4)
    witness = raw[4:6] == b"\x00\x01"
    if witness:
        fields.take(2)
    start, inputs, scripts, enforced = fields.at, [], [], False
    for _ in range(fields.size()):
        inputs.append((fields.txid(), fields.number(4)))
        fields.take(fields.size())
        enforced |= fields.number(4) != 0xFFFFFFFF
    for _ in range(fields.size()):
        fields.take(8)
        scripts.append(fields.take(fields.size()))
    end = fields.at
    if witness:
        for _ in inputs:
            for _ in range(fields.size()):
                fields.take(fields.size())
    lock = fields.number(4)
    if not fields.done():
        raise InputError("bytes behind the end of a transaction")
    plain = raw[:4] + raw[start:end] + raw[-4:]
    return Tx(double_sha256(plain)[::-1].hex(), len(plain), inputs, scripts,
              lock if enforced and lock < 500_000_000 else None)


def proof_is_good(tx, proof, header):
    """Section 5.1. The caller checks that the height is not above the newest block."""
    branch, position = proof["merkle"], proof["pos"]
    if header is None or tx.size == 64 or len(branch) > 32 or not 0 <= position < 1 << len(branch):
        return False
    node = bytes.fromhex(tx.id)[::-1]
    for text in branch:
        beside = bytes.fromhex(text)[::-1]
        if position & 1:
            if beside == node:
                return False
            node = double_sha256(beside + node)
        else:
            node = double_sha256(node + beside)
        position >>= 1
    header = bytes.fromhex(header)
    if len(header) != 80:
        raise InputError("a header has 80 bytes")
    return node == header[36:68]


def count_confirmations(transactions, proofs, chain, depth):
    """The confirmations of each transaction that stands in the chain (section 5.1), at most the depth."""
    at_height, standing, looked_at = {}, {}, 0
    for tx, proof in proofs:
        at_height.setdefault(proof["height"], []).append((tx, proof))
    # The highest number goes first, so the first number that reaches a transaction is its highest one.
    numbers = {height: min(chain["height"] + 1 - height, depth) for height in at_height}
    for height in sorted(numbers, key=lambda height: (numbers[height], height), reverse=True):
        needed = [(tx, proof) for tx, proof in at_height[height] if tx.id not in standing]
        if numbers[height] < 1 or not needed:
            continue
        looked_at += 1
        if looked_at > MOST_HEIGHTS:
            break
        reached = [tx.id for tx, proof in needed if proof_is_good(tx, proof, chain["headers"].get(str(height)))]
        while reached:
            txid = reached.pop()
            if txid not in standing:
                standing[txid] = numbers[height]
                reached += [parent for parent, number in transactions[txid].inputs
                            if parent in transactions and number < len(transactions[parent].scripts)]
    return standing


# --- The rules field, labels and entries (sections 3, 4 and 6) ---


def is_key(data):
    """A valid x-only key of BIP 340: the x coordinate of a point on the curve."""
    x = int.from_bytes(data, "big")
    square = (x**3 + 7) % FIELD_PRIME
    return x < FIELD_PRIME and pow(square, (FIELD_PRIME + 1) // 4, FIELD_PRIME) ** 2 % FIELD_PRIME == square


@lru_cache(maxsize=1024)
def read_rules(data, rule_set):
    """The values of a rules field, or ValueError with the reason (section 3)."""
    def refuse(wrong, reason):
        if wrong:
            raise ValueError("rules field: " + reason)

    refuse(len(data) != 91, "not 91 bytes")
    fields = Fields(data)
    rules = {"ruleSet": fields.take(32).hex(), "smallestDepth": fields.number(1),
             "label": {"smallest": fields.number(1), "largest": fields.number(1)}}
    for name in ("term", "grace"):
        rules[name] = {which: fields.number(4) for which in ("first", "smallest", "largest")}
    key = fields.take(32)
    rules["offerKey"] = key.hex()
    refuse(rules["ruleSet"] != rule_set, "another rule-set hash")
    refuse(rules["smallestDepth"] == 0, "smallest confirmation depth 0")
    refuse(rules["label"]["smallest"] == 0, "smallest length 0")
    refuse(rules["label"]["smallest"] > rules["label"]["largest"], "smallest length above the largest")
    refuse(rules["label"]["largest"] > 63, "largest length above 63")
    for name, most in ("term", 525_600), ("grace", 52_560):
        refuse(rules[name]["smallest"] == 0, f"smallest {name} 0")
        refuse(rules[name]["largest"] > most, f"largest {name} above {most}")
        refuse(rules[name]["first"] < rules[name]["smallest"], f"first {name} below the smallest")
        refuse(rules[name]["first"] > rules[name]["largest"], f"first {name} above the largest")
    refuse(not is_key(key), "no valid offer key")
    return rules


def write_rules(rules):
    numbers = [rules[name][which] for name in ("term", "grace") for which in ("first", "smallest", "largest")]
    return (bytes.fromhex(rules["ruleSet"])
            + bytes([rules["smallestDepth"], rules["label"]["smallest"], rules["label"]["largest"]])
            + b"".join(number.to_bytes(4, "little") for number in numbers) + bytes.fromhex(rules["offerKey"]))


def label_is_valid(label, rules):
    return (re.fullmatch("[a-z0-9-]+", label) is not None
            and rules["label"]["smallest"] <= len(label) <= rules["label"]["largest"]
            and not label.startswith("xn--")
            and not (len(label) == 60 and label.startswith("k1")))


def read_field(fields, name):
    if name == "label":
        return fields.take(fields.number(1)).decode("latin-1")  # one character for each byte
    if name == "coin":
        return {"txid": fields.txid(), "vout": fields.number(4)}
    if name == "time":
        return fields.number(8, signed=True)
    if name == "random":
        return str(fields.number(8))
    return fields.take(32).hex() if name in ("token", "key", "terms", "root") else fields.number(4)


def write_field(name, value):
    if name == "label":
        return bytes([len(value)]) + value.encode("latin-1")
    if name == "coin":
        return bytes.fromhex(value["txid"])[::-1] + value["vout"].to_bytes(4, "little")
    if name in ("time", "random"):
        return int(value).to_bytes(8, "little", signed=name == "time")
    return bytes.fromhex(value) if name in ("token", "key", "terms", "root") else value.to_bytes(4, "little")


def read_entry(data):
    """The lines of an entry. An unknown kind or one line of another form leaves no line at all (section 6)."""
    fields, lines = Fields(data[1:]), []
    if data[:1] not in LINES:
        return []
    kind, names = LINES[data[:1]]
    try:
        while not fields.done():
            line = {"kind": kind}
            for name in names:
                line[name] = read_field(fields, name)
            lines.append(line)
    except InputError:
        return []
    return lines


def write_entry(lines):
    first, names = next((first, names) for first, (kind, names) in LINES.items() if kind == lines[0]["kind"])
    return first + b"".join(write_field(name, line[name]) for line in lines for name in names)


# --- What the lines do (section 9) ---


class Names:
    """The state of all labels behind the appends that were applied. A name is (token ID, end, last grace block, zone)."""

    def __init__(self, rules, tokens):
        self.rules, self.tokens, self.names, self.height = rules, tokens, {}, 0
        self.sold_here = set()  # the names that this append has sold
        self.term, self.grace, self.offer_key = rules["term"]["first"], rules["grace"]["first"], rules["offerKey"]

    def is_free(self, label, height):
        return label not in self.names or self.names[label][2] < height

    def apply(self, append):
        if append.tx.lock is not None:  # section 5.2
            self.height = max(self.height, append.tx.lock + 1)
        self.sold_here = set()
        for entry in append.entries:
            for line in read_entry(bytes.fromhex(entry)):
                getattr(self, line["kind"])(line)

    def sale(self, line):
        label, coin = line["label"], line["coin"]
        if (label_is_valid(label, self.rules) and line["end"] > self.height
                and self.is_free(label, self.height) and coin != NULL_COIN):
            sold = f"{label}|{coin['txid']}:{coin['vout']}|{line['time']}|{line['random']}"
            if sold not in self.tokens:
                raise InputError("the copy has no token ID for the sale " + sold)
            end = min(line["end"], self.height + self.term)
            self.names[label] = self.tokens[sold], end, end + self.grace, None
            self.sold_here.add(label)

    def renewal(self, line):
        token, old_end, old_last, zone = self.names.get(line["label"], (None, 0, 0, None))
        if line["token"] == token and line["end"] > self.height and old_last >= self.height:
            end = max(old_end, min(line["end"], self.height + self.term))
            self.names[line["label"]] = token, end, max(old_last, end + self.grace), zone

    def zone(self, line):
        if line["label"] in self.sold_here and self.names[line["label"]][3] is None:
            self.names[line["label"]] = *self.names[line["label"]][:3], line["root"]

    def key(self, line):
        self.offer_key = line["key"]

    def settings(self, line):
        term, grace = self.rules["term"], self.rules["grace"]
        if (term["smallest"] <= line["term"] <= term["largest"]
                and grace["smallest"] <= line["grace"] <= grace["largest"]):
            self.term, self.grace = line["term"], line["grace"]


# --- The list (sections 2, 7 and 8) ---


class Copy:
    """The logs and the transactions of a copy (section 2.2)."""

    def __init__(self, data):
        self.logs, self.chain, proofs, seen = {}, data["chain"], [], set()
        root = next((log for log in data["logs"] if log["id"] == data["root"]), None)
        if root is None:
            raise ValueError("the copy does not hold the log of the root")
        self.rules = check_genesis(root, data)
        if root["name"] != NAME:  # section 2.3, point 5
            raise ValueError(f"the log of the root has the name {root['name']!r}, not {NAME!r}")
        self.depth = max(data["depth"], self.rules["smallestDepth"])  # section 3
        for log in data["logs"]:
            if log["id"] in seen:  # only the first file of a log counts
                continue
            seen.add(log["id"])
            try:
                check_genesis(log, data)
            except ValueError:
                continue
            # Section 7.2: what RGB refuses is left out, so its transaction and its proof are not read.
            bundles = [Bundle(bundle["accepted"], read_tx(bundle["tx"]) if bundle["accepted"] else None,
                              bundle["proof"], bundle["operations"]) for bundle in log["bundles"]]
            self.logs[log["id"]] = Log(log["id"], log["name"], log["genesis"], log["rules"],
                                       bytes.fromhex(log["address"]), read_coin(log["appendCoin"]), bundles)
            proofs += [(bundle.tx, bundle.proof) for bundle in bundles if bundle.accepted]
        proofs += [(read_tx(other["tx"]), other["proof"]) for other in data["others"]]
        self.transactions = {tx.id: tx for tx, _ in proofs}
        self.standing = count_confirmations(self.transactions, [pair for pair in proofs if pair[1]], self.chain,
                                           self.depth)
        self.spenders = {}
        for tx in self.transactions.values():
            for coin in set(tx.inputs):
                self.spenders.setdefault(coin, []).append(tx)

    def ask(self, coin):
        """What the source says of a coin: (unspent in the chain, exists and unspent also for waiting ones)."""
        if show_coin(coin) not in self.chain["coins"]:
            raise InputError("the copy has no answer for the coin " + show_coin(coin))
        return self.chain["coins"][show_coin(coin)]


def read_coin(text):
    return None if text is None else (text.split(":")[0], int(text.split(":")[1]))


def show_coin(coin):
    return f"{coin[0]}:{coin[1]}"


def check_genesis(log, data):
    """Section 2.3, points 2 to 4. Gives the values of the rules field."""
    if log["network"] != data["network"]:
        raise ValueError(f"the network of the genesis is {log['network']}, not {data['network']}")
    if log["format"] != FORMAT:
        raise ValueError(f"the format is {log['format']!r}, not {FORMAT!r}")
    return read_rules(bytes.fromhex(log["rules"]), data["ruleSet"])


def pays(tx, address):
    return len(tx.scripts) > 1 and tx.scripts[1] == address


def read_appends(log, standing):
    """The appends of a log that count (section 7.2) and the waiting ones behind them (section 11.2)."""
    right, counted, waiting = log.genesis, [], []
    for bundle in log.bundles:
        for operation in bundle.operations:
            if operation["kind"] != "append":
                continue
            if not (bundle.accepted and operation["spendsAppendRightOf"] == right
                    and operation["seal"] == "own:1" and pays(bundle.tx, log.address)):
                return counted, waiting
            right = operation["id"]
            append = Append(right, bundle.tx, operation["entries"])
            if bundle.tx.id not in standing:
                waiting.append(append)
            elif waiting:
                return counted, waiting
            else:
                counted.append(append)
    return counted, waiting


def find_link(log, last, copy):
    """The link of a log if it counts (section 8.2). `last` is the last append that counts, or None."""
    operations = [(bundle.tx, operation) for bundle in log.bundles if bundle.accepted
                  for operation in bundle.operations if operation["kind"] != "append"]
    place = next((at for at, (_, operation) in enumerate(operations) if operation["kind"] == "link"), None)
    if place is None:
        return None
    tx, link = operations[place]
    needed = [moved.id for moved, _ in operations[:place + 1]]  # the link and all moves before it
    if pays(tx, log.address) or any(txid not in copy.standing for txid in needed):
        return None
    right, coin = (last.id, (last.tx.id, 1)) if last else (log.genesis, log.coin)
    spenders, spends, drops = copy.spenders.get(coin, []), link["spendsAppendRightOf"], False
    if spends == right:
        pass  # case 1
    elif spends is None and last and coin in tx.inputs:
        drops = True  # case 2, first form
    elif spends is None and any(pays(other, log.address) and (other.id, 1) in tx.inputs for other in spenders):
        pass  # case 2, second form
    else:  # case 3
        wrong = [other.id for other in spenders
                 if other.id in copy.standing and other.id != tx.id and not pays(other, log.address)]
        if not wrong:
            return None
        needed.append(max(wrong, key=copy.standing.get))
    return Link(link["nextLog"], drops, min(copy.standing[txid] for txid in needed))


# --- The answers (section 11) ---


def read(data, labels):
    copy = Copy(data)
    log, links, most, listed = copy.logs[data["root"]], 0, copy.chain["height"] + 1, []
    while True:
        appends, waiting = read_appends(log, copy.standing)
        link = find_link(log, appends[-1] if appends else None, copy)
        if link and link.drops_append:
            appends.pop()
        listed += [(append, min(most, copy.standing[append.tx.id])) for append in appends]
        if link is None:
            break
        links, most = links + 1, min(most, link.confirmations)
        following = copy.logs.get(link.next_log)
        if following is None or following.name != log.id or following.rules != copy.logs[data["root"]].rules:
            log, appends, waiting = None, [], []  # section 8.3: the list has ended
            break
        log = following

    # Section 11.1: a link has decided about the last append of an earlier log already.
    coin = None if log is None else (appends[-1].tx.id, 1) if appends else log.coin
    left_out = []
    if appends and not any(tx.id in copy.standing and pays(tx, log.address) for tx in copy.spenders.get(coin, [])):
        if not copy.ask(coin)[0]:
            left_out, coin = [listed.pop()[0]], None

    # Section 11.2: the last waiting append with an unspent log coin decides how many of them count.
    waiting = waiting[:MOST_WAITING]
    while waiting and not copy.ask((waiting[-1].tx.id, 1))[1]:
        waiting.pop()
    if waiting:
        coin, behind = (waiting[-1].tx.id, 1), left_out + waiting
    else:
        behind = []
        if coin and not copy.ask(coin)[1]:
            coin = None

    # The first list is the front of the list, because an append never has more confirmations than one before it.
    deep = len(list(takewhile(lambda item: item[1] >= copy.depth, listed)))
    names = Names(copy.rules, data["tokens"])
    for append, _ in listed[:deep]:
        names.apply(append)
    first_list = dict(names.names)
    for append, _ in listed[deep:]:
        names.apply(append)
    key = names.offer_key
    for append in behind:
        names.apply(append)

    newest = copy.chain["height"]

    def answer(label):
        first, longer = first_list.get(label), names.names.get(label)
        if copy.chain["old"]:
            return "unknown"
        if first and first[1] >= newest:
            held = dict(zip(("token", "end", "last", "zone"), first))
            return held if held["zone"] else {name: held[name] for name in ("token", "end", "last")}
        if longer and longer[1] >= newest:
            return "pending"
        free = [name is None or name[2] < newest + 1 for name in (first, longer)]
        if coin and all(free) and label_is_valid(label, copy.rules):
            return "free"
        return "ended" if coin and not any(free) else "not proven"

    return {"names": {label: answer(label) for label in labels}, "key": key, "links": links,
            "all": len(listed), "deep": deep, "coin": show_coin(coin) if coin else None,
            "log": log.id if log else None}


# --- The command line ---


def read_case(case):
    """The answers for a case and what differs: (field, value in the file, value of the model)."""
    expected = case["answers"]
    try:
        measured = read(case["copy"], list(expected.get("names", {})))
    except (InputError, ValueError) as error:
        return {}, [("exception", None, f"{type(error).__name__}: {error}")]
    pairs = [(field, value, measured.get(field, "no such field")) for field, value in expected.items()
             if field != "names"]
    pairs += [(f"names[{label!r}]", value, measured["names"][label])
              for label, value in expected.get("names", {}).items()]
    return measured, [pair for pair in pairs if pair[1] != pair[2]]


def refused_rules(good):
    """Every refused form of section 3: (the reason to expect, the bytes)."""
    def change(at, value, size):
        return good[:at] + value.to_bytes(size, "little") + good[at + size:]

    yield "not 91 bytes", good[:-1]
    yield "not 91 bytes", good + b"\0"
    yield "another rule-set hash", bytes([good[0] ^ 1]) + good[1:]
    yield "smallest confirmation depth 0", change(32, 0, 1)
    yield "smallest length 0", change(33, 0, 1)
    yield "smallest length above the largest", change(33, good[34] + 1, 1)
    yield "largest length above 63", change(34, 64, 1)
    for name, at, most in ("term", 35, 525_600), ("grace", 47, 52_560):
        smallest, largest = (int.from_bytes(good[at + 4 * n:at + 4 * n + 4], "little") for n in (1, 2))
        yield f"first {name} below the smallest", change(at, smallest - 1, 4)
        yield f"first {name} above the largest", change(at, largest + 1, 4)
        yield f"smallest {name} 0", change(at + 4, 0, 4)
        yield f"largest {name} above {most}", change(at + 8, most + 1, 4)
    yield "no valid offer key", good[:59] + FIELD_PRIME.to_bytes(32, "big")
    off_curve = next(x for x in range(1, 100) if not is_key(x.to_bytes(32, "big")))
    yield "no valid offer key", good[:59] + off_curve.to_bytes(32, "big")


def token_form_is_right(token):
    hexadecimal = [token["root"], token["token"], token["coin"]["txid"]]
    return (all(re.fullmatch("[0-9a-f]{64}", text) for text in hexadecimal)
            and re.fullmatch("[a-z0-9-]{1,63}", token["label"]) is not None and isinstance(token["network"], str)
            and 0 <= token["coin"]["vout"] < 2**32 and -2**63 <= token["time"] < 2**63
            and re.fullmatch("0|[1-9][0-9]*", token["random"]) is not None and int(token["random"]) < 2**64)


def refusal(data):
    try:
        return "accepted" if read_rules(data, "11" * 32) else None
    except ValueError as error:
        return str(error)


def no_root(copy, log):
    """Why the reader does not take this log of a copy as the root."""
    try:
        read({**copy, "root": log}, [])
    except ValueError as error:
        return str(error)
    return None


def check_vectors():
    vectors = json.loads((SPEC / "entries.json").read_text())
    tokens = json.loads((SPEC / "tokens.json").read_text())["tokens"]
    data = bytes.fromhex
    groups = {
        "rules fields, bytes": [(item["name"], write_rules(item).hex() == item["hex"]) for item in vectors["rules"]],
        "rules fields, values": [(item["name"], {"name": item["name"], "hex": item["hex"],
                                                 **read_rules(data(item["hex"]), "11" * 32)} == item)
                                 for item in vectors["rules"]],
        "refused rules fields": [(reason, refusal(field) == "rules field: " + reason)
                                 for reason, field in refused_rules(data(vectors["rules"][0]["hex"]))],
        "entries, bytes": [(item["hex"], write_entry(item["lines"]).hex() == item["hex"])
                           for item in vectors["entries"]],
        "entries, values": [(item["hex"], read_entry(data(item["hex"])) == item["lines"])
                            for item in vectors["entries"]],
        "entries without effect": [(item["why"], read_entry(data(item["hex"])) == []) for item in vectors["noEffect"]],
        "form of the token values": [(token["label"], token_form_is_right(token)) for token in tokens]}
    if (SPEC / "worked-cases.json").exists():
        groups["worked cases"], groups["next logs, no root"] = [], []
        for case in json.loads((SPEC / "worked-cases.json").read_text())["cases"]:
            measured, found = read_case(case)
            print(f"{case['name']}: {json.dumps(measured)}")
            groups["worked cases"].append((f"{case['name']} {found}", not found))
            for log in case["copy"]["logs"]:
                if log["id"] != case["copy"]["root"]:
                    refused = no_root(case["copy"], log["id"])
                    groups["next logs, no root"].append((f"{case['name']} {refused}", "has the name" in str(refused)))
    else:
        print("worked cases: no file worked-cases.json")
    wrong = []
    for name, checks in groups.items():
        print(f"{name}: {len(checks)} checked")
        wrong += [f"{name}: {what}" for what, passed in checks if not passed]
        wrong += [] if checks else [f"{name}: nothing to check"]
    print("\n".join(["DIFFERENT: " + text for text in wrong] or ["ALL CHECKS PASS"]))
    return 1 if wrong else 0


def compare(path):
    copies = different = shown = 0
    kinds = Counter()
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            case = json.loads(line)
            measured, found = read_case(case)
            copies += 1
            different += bool(found)
            kinds.update("held" if isinstance(name, dict) else name for name in measured.get("names", {}).values())
            for field, expected, value in found[:5 - shown]:
                shown += 1
                print(f"{case['name']}: {field}\n  file:  {json.dumps(expected)}\n  model: {json.dumps(value)}")
    print(f"{copies} copies, {different} with a difference")
    print("answers: " + (", ".join(f"{kind} {count}" for kind, count in sorted(kinds.items())) or "none"))
    return 1 if different or not copies else 0


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.exit(check_vectors())
    if len(sys.argv) == 3 and sys.argv[1] == "--compare":
        sys.exit(compare(sys.argv[2]))
    sys.exit(__doc__)
