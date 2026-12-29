#!/usr/bin/env python3
"""Computes spec/free-v1/aliases.json and spec/free-v1/records.json again, without the Rust code, and compares every
byte. Computes the keys, the address scripts and the signed offers of spec/messages.json from its secret keys.

  python3 -I scripts/check_records.py          checks the three files
  python3 -I scripts/check_records.py --write  writes the first two; the mnemonic comes from aliases.json

Own code for BIP 32, 143, 322, 340, 341, 350, RFC 6979 and RFC 8032, checked first against the vectors of these
documents, and an own parser and an own selection of records.
"""
import base64
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

SPEC = TOP / "spec/free-v1"
MESSAGES = TOP / "spec/messages.json"
BIP322 = TOP / "crates/rgb-names/tests/vectors/bip-0322-basic-test-vectors.json"
ED25519 = TOP / "tests/ed25519-test-key.json"
NOW, MONTH, YEAR, LAST = 1_800_000_000, 1_802_592_000, 1_831_536_000, 2**53 - 1


def sha(data):
    return hashlib.sha256(data).digest()


def tagged(tag, data):
    return sha(sha(tag.encode()) * 2 + data)


# secp256k1: BIP 340, ECDSA with RFC 6979, BIP 32 and the BIP 341 tweak of a key without a script tree
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def num(data):
    return int.from_bytes(data, "big")


def b32(n):
    return n.to_bytes(32, "big")


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def mul(k, point=G):
    out = None
    while k:
        if k & 1:
            out = add(out, point)
        point, k = add(point, point), k >> 1
    return out


def lift(x):
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if x >= P or y * y % P != (x**3 + 7) % P:
        raise ValueError("no point of the curve")
    return x, y if y % 2 == 0 else P - y


def xonly(d):
    return b32(mul(d)[0])


def even(d):
    return d if mul(d)[1] % 2 == 0 else N - d


def schnorr_sign(d, msg, aux=bytes(32)):
    d, x = even(d), xonly(d)
    k = num(tagged("BIP0340/nonce", b32(d ^ num(tagged("BIP0340/aux", aux))) + x + msg)) % N
    k, r = even(k), xonly(k)
    return r + b32((k + num(tagged("BIP0340/challenge", r + x + msg)) * d) % N)


def schnorr_ok(x, msg, sig):
    e = num(tagged("BIP0340/challenge", sig[:32] + x + msg)) % N
    r = add(mul(num(sig[32:])), mul(N - e, lift(num(x))))
    return len(sig) == 64 and num(sig[32:]) < N and r is not None and r[1] % 2 == 0 and b32(r[0]) == sig[:32]


def ecdsa_sign(d, digest):
    key, value = bytes(32), b"\x01" * 32
    for mark in (b"\x00", b"\x01"):
        key = hmac.new(key, value + mark + b32(d) + b32(num(digest) % N), "sha256").digest()
        value = hmac.new(key, value, "sha256").digest()
    k = num(hmac.new(key, value, "sha256").digest())
    r = mul(k)[0] % N
    s = pow(k, -1, N) * (num(digest) + r * d) % N
    parts = b""
    for n in (r, min(s, N - s)):
        raw = n.to_bytes(n.bit_length() // 8 + 1, "big")
        parts += b"\x02" + bytes([len(raw)]) + raw
    return b"\x30" + bytes([len(parts)]) + parts


def compressed(d):
    x, y = mul(d)
    return bytes([2 + y % 2]) + b32(x)


def derive(mnemonic, path):
    seed = hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), b"mnemonic", 2048)
    node = hmac.new(b"Bitcoin seed", seed, "sha512").digest()
    for step in path.split("/")[1:]:
        d, index = num(node[:32]), int(step.rstrip("'")) + (2**31 if step.endswith("'") else 0)
        data = (b"\x00" + b32(d) if index >= 2**31 else compressed(d)) + index.to_bytes(4, "big")
        out = hmac.new(node[32:], data, "sha512").digest()
        node = b32((num(out[:32]) + d) % N) + out[32:]
    return num(node[:32])


def output_key(d):
    d = even(d)
    return (d + num(tagged("TapTweak", xonly(d)))) % N


# Ed25519 of RFC 8032, with the checks of a strict verifier
Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, Q) % Q


def ed_add(a, b):
    t = D * a[0] * b[0] * a[1] * b[1] % Q
    return ((a[0] * b[1] + b[0] * a[1]) * pow(1 + t, -1, Q) % Q, (a[1] * b[1] + a[0] * b[0]) * pow(1 - t, -1, Q) % Q)


def ed_mul(k, point):
    out = (0, 1)
    while k:
        if k & 1:
            out = ed_add(out, point)
        point, k = ed_add(point, point), k >> 1
    return out


def ed_write(point):
    return (point[1] | (point[0] & 1) << 255).to_bytes(32, "little")


def ed_read(data):
    y, sign = int.from_bytes(data, "little") & (2**255 - 1), data[31] >> 7
    square = (y * y - 1) * pow(D * y * y + 1, -1, Q) % Q
    x = pow(square, (Q + 3) // 8, Q)
    if x * x % Q != square:
        x = x * pow(2, (Q - 1) // 4, Q) % Q
    if y >= Q or x * x % Q != square or (x == 0 and sign):
        raise ValueError("no point of the curve")
    return (x if x & 1 == sign else Q - x), y


ED_BASE = ed_read((4 * pow(5, -1, Q) % Q).to_bytes(32, "little"))


def ed_key(secret):
    h = bytearray(hashlib.sha512(secret).digest())
    h[0] &= 248
    h[31] = h[31] & 127 | 64
    return int.from_bytes(h[:32], "little"), bytes(h[32:])


def ed_public(secret):
    return ed_write(ed_mul(ed_key(secret)[0], ED_BASE))


def ed_hash(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % L


def ed_sign(secret, msg):
    (a, prefix), public = ed_key(secret), ed_public(secret)
    r = ed_hash(prefix, msg)
    start = ed_write(ed_mul(r, ED_BASE))
    return start + ((r + ed_hash(start, public, msg) * a) % L).to_bytes(32, "little")


def ed_not_strict(secret, msg):
    """A signature whose R is the neutral point. It fulfils the equation, and only a strict verifier refuses it."""
    start = ed_write((0, 1))
    return start + (ed_hash(start, ed_public(secret), msg) * ed_key(secret)[0] % L).to_bytes(32, "little")


def ed_strong(data):
    point = ed_read(data)
    return ed_write(point) == data and ed_mul(8, point) != (0, 1)


def ed_ok(public, msg, sig):
    s, x_y = int.from_bytes(sig[32:], "little"), ed_read(public)
    h = ed_hash(sig[:32], public, msg)
    r = ed_add(ed_mul(s, ED_BASE), ed_mul(h, (Q - x_y[0], x_y[1])))
    return s < L and ed_strong(public) and ed_strong(sig[:32]) and ed_write(r) == sig[:32]


# Bech32 and Bech32m
CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32, BECH32M = 1, 0x2BC830A3


def polymod(values):
    c = 1
    for v in values:
        top, c = c >> 25, (c & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            c ^= g if top >> i & 1 else 0
    return c


def expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def to_fives(data):
    bits = "".join(f"{b:08b}" for b in data)
    return [int(bits[i:i + 5].ljust(5, "0"), 2) for i in range(0, len(bits), 5)]


def bech_write(hrp, fives, kind):
    c = polymod(expand(hrp) + fives + [0] * 6) ^ kind
    return hrp + "1" + "".join(CHARS[v] for v in fives + [c >> 5 * (5 - i) & 31 for i in range(6)])


def bech_read(text, kind):
    hrp, _, rest = text.rpartition("1")
    if any(c not in CHARS for c in rest) or polymod(expand(hrp) + [CHARS.index(c) for c in rest]) != kind:
        raise ValueError("checksum")
    return hrp, [CHARS.index(c) for c in rest[:-6]]


def alias(key):
    return bech_write("k", to_fives(key), BECH32M)


def alias_key(text):
    hrp, fives = bech_read(text, BECH32M)
    bits = "".join(f"{v:05b}" for v in fives)
    key = bytes(int(bits[i:i + 8], 2) for i in range(0, 256, 8)) if len(bits) == 260 else b""
    if hrp != "k" or len(text) != 60 or alias(key) != text:
        raise ValueError("not the canonical text of a key")
    lift(num(key))
    return key


def script_of(address):
    fives = bech_read(address, BECH32 if address[3] == "q" else BECH32M)[1]
    bits = "".join(f"{v:05b}" for v in fives[1:])
    program = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) // 8 * 8, 8))
    return bytes([0x50 + fives[0] if fives[0] else 0, len(program)]) + program


# BIP 322, simple format, for a Taproot key path and for P2WPKH
def txid(raw):
    return sha(sha(raw))


def to_sign(script, message):
    digest = tagged("BIP0322-signed-message", message)
    spend = (bytes(4) + b"\x01" + bytes(32) + b"\xff" * 4 + b"\x22\x00\x20" + digest + bytes(4)
             + b"\x01" + bytes(8) + bytes([len(script)]) + script + bytes(4))
    output = b"\x01" + bytes(8) + b"\x01\x6a"
    sign = bytes(4) + b"\x01" + txid(spend) + bytes(4) + b"\x00" + bytes(4) + output + bytes(4)
    return txid(spend), sign


def sighash(script, message):
    spent = to_sign(script, message)[0] + bytes(4)
    output = bytes(8) + b"\x01\x6a"
    if script[:2] == b"\x51\x20":
        parts = (spent, bytes(8), bytes([len(script)]) + script, bytes(4), output)
        return tagged("TapSighash", bytes(10) + b"".join(sha(p) for p in parts) + bytes(5))
    code = b"\x19\x76\xa9\x14" + script[2:] + b"\x88\xac"
    return txid(bytes(4) + txid(spent) + txid(bytes(4)) + spent + code + bytes(12) + txid(output) + bytes(4)
                + b"\x01\x00\x00\x00")


def bip322_sign(d, script, message):
    if script[:2] == b"\x51\x20":
        items = [schnorr_sign(output_key(d), sighash(script, message))]
    else:
        items = [ecdsa_sign(d, sighash(script, message)) + b"\x01", compressed(d)]
    raw = bytes([len(items)]) + b"".join(bytes([len(i)]) + i for i in items)
    return "smp" + base64.b64encode(raw).decode()


def bip322_ok(d, script, message, sig):
    """Taproot is verified with the output key; a P2WPKH signature is deterministic and compared."""
    if not sig.startswith("smp"):
        return False
    raw = base64.b64decode(sig[3:], validate=True)
    if script[:2] == b"\x51\x20":
        return raw[:2] == b"\x01\x40" and schnorr_ok(script[2:], sighash(script, message), raw[2:])
    return sig == bip322_sign(d, script, message)


def check_code():
    """The code above gives the values of the vectors of the documents that it implements."""
    known = json.loads(BIP322.read_text("utf-8"))
    for v in known["tx_hashes"]:
        script, message = script_of(v["address"]), v["message"].encode()
        spend, sign = to_sign(script, message)
        assert tagged("BIP0322-signed-message", message).hex() == v["message_hash"]
        assert (spend[::-1].hex(), txid(sign)[::-1].hex()) == (v["to_spend_tx_hash"], v["to_sign_tx_hash"])
    for v in (v for v in known["simple"] if v["type"] == "p2wpkh"):
        wif = 0
        for c in v["private_keys"][0]:
            wif = wif * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(c)
        d = num(wif.to_bytes(38, "big")[1:33])
        assert bip322_sign(d, script_of(v["address"]), v["message"].encode()) in v["bip322_signatures"]
    taproot = next(v for v in known["simple"] if v["type"] == "p2tr")
    raw = base64.b64decode(taproot["bip322_signatures"][0])
    script = script_of(taproot["address"])
    assert schnorr_ok(script[2:], sighash(script, taproot["message"].encode()), raw[2:])
    # BIP 340, index 0
    assert xonly(3).hex() == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    assert schnorr_sign(3, bytes(32)).hex() == ("e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
                                                "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")
    ed25519 = json.loads(ED25519.read_text("utf-8"))
    secret = bytes.fromhex(ed25519["secret"])
    assert ed_public(secret).hex() == ed25519["public"]
    assert ed_sign(secret, bytes.fromhex(ed25519["message"])).hex() == ed25519["signature"]


# The text of a record and of a delegation, its parser and the selection
def digest(text):
    return tagged(text.split("\n")[0], text.encode())


HEX, NUMBER = "[0-9a-f]{64}", "(0|[1-9][0-9]{0,15})"
HEAD = (rf"\nroot:({HEX})\nname:([a-z0-9-]{{1,63}})"
        rf"\nsigner:(utxo:{HEX}:(?:0|[1-9][0-9]{{0,9}})|key:{HEX}|delegation:{HEX})\n")
RECORD = re.compile(rf"rgb-names/1/record{HEAD}seq:{NUMBER}\nexpires:{NUMBER}\nuri:([ -~]+)")
DELEGATION = re.compile(
    rf"rgb-names/1/delegation{HEAD}record-key:((?:bip340|ed25519):{HEX})\nseq:{NUMBER}\nexpires:{NUMBER}")
SIGNATURE = re.compile("[A-Za-z0-9+/=]+")
UNRESERVED = r"A-Za-z0-9._~\-"
PARAMETER = re.compile(rf"([a-z0-9-]+)=((?:[{UNRESERVED}!$'()*+,;:@/?]|%[0-9A-F]{{2}})+)")
RGB = re.compile(rf"(?:[{UNRESERVED}]|%[0-9A-F]{{2}})+")


def need(condition, why):
    if not condition:
        raise ValueError(why)


def read_uri(uri):
    """The bytes of the value of rgb, which need not be an invoice."""
    need(uri.startswith("bitcoin:?") and len(uri) <= 2048, "scheme or length of the URI")
    pairs = [PARAMETER.fullmatch(p) for p in uri[9:].split("&")]
    need(all(pairs), "parameter of the URI")
    keys = [p.group(1) for p in pairs]
    need(not any(k in ("bc", "tb", "bcrt") or k.startswith("req-") for k in keys), "key of the URI")
    need(keys.count("rgb") == 1, "number of rgb parameters")
    value = pairs[keys.index("rgb")].group(2)
    escaped = {chr(int(h, 16)) for h in re.findall("%(..)", value)}
    need(RGB.fullmatch(value) and not any(re.fullmatch(f"[{UNRESERVED}]", c) for c in escaped), "value of rgb")
    return bytes.fromhex(re.sub("%(..)|(.)", lambda m: m.group(1) or f"{ord(m.group(2)):02x}", value))


def parse(signed):
    """Returns the parts of a signed text, or raises ValueError."""
    text, mark, sig = signed.rpartition("\nsig:")
    need(mark and len(signed) <= 4096 and len(sig) <= 512, "signature line or length")
    record, delegation = RECORD.fullmatch(text), DELEGATION.fullmatch(text)
    need(record or delegation, "form")
    root, name, signer, a, b, c = (record or delegation).groups()
    seq, expires, key = (int(a), int(b), None) if record else (int(b), int(c), a)
    need(1 <= seq <= LAST and expires <= LAST, "number")
    if len(name) == 60 and name.startswith("k1"):
        need(signer == "key:" + alias_key(name).hex() or signer.startswith("delegation:"), "signer of an alias")
    else:
        need(not name.startswith("xn--") and not signer.startswith("key:"), "label or signer of a label")
    if signer.startswith("utxo:"):
        need(int(signer.split(":")[2]) < 2**32, "output index")
    if delegation:
        need(not signer.startswith("delegation:"), "delegation of a delegation")
        kind, raw = key.split(":")[0], bytes.fromhex(key.split(":")[1])
        need(ed_strong(raw) if kind == "ed25519" else lift(num(raw)), "record key")
    else:
        read_uri(c)
    need(SIGNATURE.fullmatch(sig), "signature characters")
    return dict(kind="record" if record else "delegation", root=root, name=name, signer=signer, seq=seq,
                expires=expires, key=key, uri=c if record else None, text=text, digest=digest(text), sig=sig)


def key_ok(key, t):
    kind, raw = key.split(":")[0], bytes.fromhex(key.split(":")[1])
    if len(t["sig"]) != 128:
        return False
    return (ed_ok if kind == "ed25519" else schnorr_ok)(raw, t["digest"], bytes.fromhex(t["sig"]))


def select(holder, network, now, signed):
    """The signed text of the record that gives the answer, or None."""
    texts = []
    for s in signed:
        try:
            texts.append((parse(s), s))
        except ValueError:
            pass
    texts = [(t, s) for t, s in texts if (t["root"], t["name"]) == (holder["root"], holder["name"])]

    def by_holder(t):
        if t["signer"] != holder["signer"]:
            return False
        if t["signer"].startswith("key:"):
            return key_ok("bip340:" + t["signer"][4:], t)
        return bip322_ok(holder["d"], bytes.fromhex(holder["script"]), t["text"].encode(), t["sig"])

    def first(chosen):
        return min(chosen, key=lambda x: (-x[0]["seq"], x[0]["digest"]), default=None)

    d = first([x for x in texts if x[0]["kind"] == "delegation" and by_holder(x[0])])
    if d and now >= d[0]["expires"]:
        d = None
    r = first([x for x in texts if x[0]["kind"] == "record" and (
        by_holder(x[0]) or d and x[0]["signer"] == "delegation:" + d[0]["digest"].hex() and key_ok(d[0]["key"], x[0]))])
    if not r or now >= r[0]["expires"]:
        return None
    value = read_uri(r[0]["uri"])
    invoice = value.isascii() and re.fullmatch(r"rgb:[^/]+/[^/]+/[^/]+/([a-z0-9]+):[^?]+\??(.*)", value.decode())
    if not invoice or invoice.group(1) != network:
        return None
    ends = [int(v[7:]) for v in invoice.group(2).split("&") if v.startswith("expiry=")]
    return r[1] if all(now < e for e in ends) else None


# The two files
def write_uri(invoice, more=""):
    return "bitcoin:?" + more + "rgb=" + quote(invoice, safe="")


def alias_vectors(mnemonic):
    rows = []
    for network, n in (("mainnet", 0), ("test networks", 1)):
        for index in range(2):
            path = f"m/827883'/{n}'/0'/{index}'"
            key = xonly(derive(mnemonic, path))
            rows.append({"network": network, "index": index, "path": path, "key": key.hex(), "alias": alias(key)})
    good, raw = rows[0]["alias"], bytes.fromhex(rows[0]["key"])
    fives = to_fives(raw)
    refused = {
        "bad checksum": good[:-1] + ("q" if good[-1] != "q" else "p"),
        "checksum of Bech32": bech_write("k", fives, BECH32),
        "other prefix": bech_write("n", fives, BECH32M),
        "one byte less": bech_write("k", to_fives(raw[:31]), BECH32M),
        "one byte more": bech_write("k", to_fives(raw + b"\x00"), BECH32M),
        "no BIP 340 key: 5 is no x coordinate": bech_write("k", to_fives(b32(5)), BECH32M),
        "padding bits that are not zero": bech_write("k", fives[:-1] + [fives[-1] | 1], BECH32M),
        "upper case": good.upper(),
        "mixed case": good[:-1] + good[-1].upper() if good[-1].isalpha() else good[:2] + good[2:].upper(),
    }
    for why, text in refused.items():
        try:
            alias_key(text)
        except ValueError:
            continue
        sys.exit(f"the alias is accepted: {why}")
    return {"mnemonic": mnemonic, "aliases": rows, "refused": refused}


def check_unused_path(mnemonic):
    """No vector has a key at the path number 2', which the rules never use."""
    unused = [xonly(derive(mnemonic, f"m/827883'/{n}'/2'/{i}'")) for n in range(2) for i in range(2)]
    for name in ("aliases.json", "records.json"):
        text = (SPEC / name).read_text("utf-8")
        if re.search(r"m/827883'/[01]'/2'", text) or any(k.hex() in text or alias(k) in text for k in unused):
            sys.exit(f"spec/free-v1/{name} has a key at the path number 2'")


INVOICE = ("rgb:~/~/~/{}:wvout:BfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg?expiry={}"
           "&pk=3776db34bebb2f17b4fee15c140b1c926eadb5efe2f9fea501d9f80fca281292&endpoints=rpcs://proxy.example/{}")


def record_vectors(mnemonic):
    def holder(label, name, signer, path, script):
        root = sha(f"example {label} root".encode()).hex()
        return dict(root=root, name=name, signer=signer, path=path, script=script)

    def outpoint(what, index):
        return f"utxo:{sha(what.encode()).hex()}:{index}"

    paths = {"paid": "m/86'/827167'/0'/0/0", "paid P2WPKH": "m/84'/0'/0'/0/0", "free": "m/827883'/1'/0'/0'"}
    secret = {k: derive(mnemonic, p) for k, p in paths.items()}
    taproot = b"\x51\x20" + xonly(output_key(secret["paid"]))
    # BIP 84 gives the address of this path
    known = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
    assert compressed(secret["paid P2WPKH"]).hex() == known
    wpkh = script_of("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
    # BIP 86 gives the output key of its first path
    assert xonly(output_key(derive(mnemonic, "m/86'/0'/0'/0/0"))).hex() == (
        "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c")
    name_key = xonly(secret["free"])
    holders = {
        "paid": holder("paid", "alice", outpoint("example claim", 1), paths["paid"], taproot.hex()),
        "paid P2WPKH": holder("paid", "a-", outpoint("example transfer", 4294967295), paths["paid P2WPKH"], wpkh.hex()),
        "free": holder("free", alias(name_key), "key:" + name_key.hex(), paths["free"], None),
    }
    ed_seed = sha(b"example Ed25519 record key")
    keys = {"bip340 " + str(i): {"path": f"m/827883'/1'/1'/{i}'"} for i in (7, 1234567)}
    for v in keys.values():
        v["public"] = "bip340:" + xonly(derive(mnemonic, v["path"])).hex()
    keys["ed25519"] = {"secret": ed_seed.hex(), "public": "ed25519:" + ed_public(ed_seed).hex()}

    def sign_key(key, text):
        if key == "ed25519":
            return ed_sign(ed_seed, digest(text)).hex()
        return schnorr_sign(derive(mnemonic, keys[key]["path"]), digest(text)).hex()

    def sign_holder(kind, text):
        if kind == "free":
            return schnorr_sign(secret[kind], digest(text)).hex()
        return bip322_sign(secret[kind], bytes.fromhex(holders[kind]["script"]), text.encode())

    texts = []

    def entry(name, kind, text, sig, by):
        signed = f"{text}\nsig:{sig}"
        t = {"name": name, "holder": kind, "signed_by": by, "digest": digest(text).hex(), "signed": signed}
        texts.append(t)
        return t

    def record(name, kind, seq, expires, uri, under=None, key=None):
        h = holders[kind]
        signer = f"delegation:{under['digest']}" if under else h["signer"]
        text = (f"rgb-names/1/record\nroot:{h['root']}\nname:{h['name']}\nsigner:{signer}\n"
                f"seq:{seq}\nexpires:{expires}\nuri:{uri}")
        return entry(name, kind, text, sign_key(key, text) if under else sign_holder(kind, text), key or "holder")

    def delegation(name, kind, seq, expires, key):
        h = holders[kind]
        text = (f"rgb-names/1/delegation\nroot:{h['root']}\nname:{h['name']}\nsigner:{h['signer']}\n"
                f"record-key:{keys[key]['public']}\nseq:{seq}\nexpires:{expires}")
        return entry(name, kind, text, sign_holder(kind, text), "holder")

    def uri(path, network="bcrt", expiry=MONTH, more=""):
        return write_uri(INVOICE.format(network, expiry, path), more)

    first, second = "bip340 7", "bip340 1234567"
    scenarios = []
    for kind in ("paid", "free"):
        r1 = record("record 1", kind, 1, MONTH, uri(1))
        r2 = record("record 2", kind, 2, MONTH, uri(2, more="lno=lno1example&"))
        r2b = record("other record 2", kind, 2, MONTH, uri(3))
        r3 = record("expired record 3", kind, 3, NOW, uri(4))
        net = record("record 4 with an invoice of mainnet", kind, 4, MONTH, uri(5, "bc"))
        old = record("record 5 with an expired invoice", kind, 5, MONTH, uri(6, expiry=NOW))
        open_end = record("record 6 with an invoice without an expiry", kind, 6, MONTH,
                          write_uri(INVOICE.partition("?")[0].format("bcrt")))
        letter = record("record 7 without an invoice", kind, 7, MONTH, "bitcoin:?rgb=r")
        byte = record("record 8 without an invoice in UTF-8", kind, 8, MONTH, "bitcoin:?rgb=%FF")
        d1 = delegation("delegation 1", kind, 1, YEAR, first)
        d2 = delegation("delegation 2", kind, 2, YEAR, second)
        d2b = delegation("other delegation 2", kind, 2, YEAR, "ed25519")
        d3 = delegation("expired delegation 3", kind, 3, NOW, "ed25519")
        u1 = record("record 7 under delegation 1", kind, 7, MONTH, uri(7), d1, first)
        last = record("last record under delegation 1", kind, LAST, MONTH, uri(8), d1, first)
        u2 = record("record 1 under delegation 2", kind, 1, MONTH, uri(9), d2, second)
        thief = record("record under delegation 2 by the key of delegation 1", kind, LAST, MONTH, uri(10), d2, first)
        u2b = record("record 1 under other delegation 2", kind, 1, MONTH, uri(11), d2b, "ed25519")
        u3 = record("record 9 under delegation 3", kind, 9, MONTH, uri(12), d3, "ed25519")
        lower, higher = sorted((r2, r2b), key=lambda t: t["digest"])
        low_d, high_d = sorted((d2, d2b), key=lambda t: t["digest"])
        for name, given, answer in (
            ("one record", [r1], r1),
            ("the highest record counts", [r2, r1], r2),
            ("an expired highest record leaves none", [r1, r2, r3], None),
            ("equal records, the lower digest wins", [higher, r1, lower], lower),
            ("the winner has an invoice of another network", [r1, r2, net], None),
            ("the winner has an expired invoice", [r1, r2, old], None),
            ("the winner has an invoice without an expiry", [r1, r2, open_end], open_end),
            ("the winner has a letter in the place of an invoice", [r1, r2, letter], None),
            ("the winner has a byte outside of UTF-8 in the place of an invoice", [r1, r2, byte], None),
            ("a record under a delegation", [u1, r1, d1], u1),
            ("a record without its delegation", [u1, r1], r1),
            ("a record under a replaced delegation", [d1, d2, last], None),
            ("the new record key wins against the last number", [last, d1, u2, d2], u2),
            ("the replaced key signs under the new delegation", [thief, last, d1, u2, d2], u2),
            ("equal delegations, the lower digest wins", [high_d, u2, u2b, low_d], u2 if low_d is d2 else u2b),
            ("an expired highest delegation leaves none", [d1, u1, d3, u3], None),
            ("a record of the holder beside an expired delegation", [d1, u1, d3, u3, r2], r2),
        ):
            names = [t["name"] for t in given]
            scenarios.append({"case": name, "holder": kind, "texts": names, "answer": answer and answer["name"]})
            found = select(dict(holders[kind], d=secret[kind]), "bcrt", NOW, [t["signed"] for t in given])
            assert found == (answer and answer["signed"]), f"selection: {kind}, {name}"
    record("record 1", "paid P2WPKH", 1, MONTH, uri(1))
    delegation("delegation 1", "paid P2WPKH", 1, YEAR, first)
    for t in texts:
        read, by = parse(t["signed"]), t["signed_by"]
        assert read["digest"].hex() == t["digest"], t["name"]
        if by != "holder":
            good = key_ok(keys[by]["public"], read)
        elif t["holder"] == "free":
            good = key_ok("bip340:" + name_key.hex(), read)
        else:
            script = bytes.fromhex(holders[t["holder"]]["script"])
            good = bip322_ok(secret[t["holder"]], script, read["text"].encode(), read["sig"])
        assert good, f"signature of {t['name']}"
    signed = next(t for t in texts if t["signed_by"] == "ed25519")
    not_strict = ed_not_strict(ed_seed, bytes.fromhex(signed["digest"])).hex()
    assert not key_ok(keys["ed25519"]["public"], dict(parse(signed["signed"]), sig=not_strict))
    not_strict = {"holder": signed["holder"], "text": signed["name"], "signature": not_strict}
    return {"now": NOW, "network": "bcrt", "holders": holders, "record_keys": keys, "texts": texts,
            "selection": scenarios, "refused": refused_texts(texts), "not_strict": not_strict}


def refused_texts(texts):
    """Texts that a parser refuses. Each one differs from a good text in one place."""
    def good(holder, name):
        return next(t["signed"] for t in texts if (t["holder"], t["name"]) == (holder, name))

    record, delegation, free = good("paid", "record 1"), good("paid", "delegation 1"), good("free", "record 1")
    out = {}

    def change(why, old, new, text=record):
        assert old in text, why
        out[why] = text.replace(old, new, 1)

    def upper(why, field):
        value = re.search(rf"{field}([0-9a-f]{{64}})", record).group(1)
        change(why, value, value.upper())

    out["CR LF line ends"] = record.replace("\n", "\r\n")
    out["line feed at the end"] = record + "\n"
    out["empty first line"] = "\n" + record
    out["no signature line"] = record.rpartition("\nsig:")[0]
    change("empty signature", record.rpartition("\nsig:")[2], "")
    change("signature of more than 512 characters", "\nsig:", "\nsig:" + "A" * 512)
    change("space after the colon", "seq:1", "seq: 1")
    change("space at the end of a line", "seq:1", "seq:1 ")
    change("tab", "seq:1", "seq:1\t")
    change("NUL", "seq:1", "seq:1\0")
    change("plus sign", "seq:1", "seq:+1")
    change("minus sign", "seq:1", "seq:-1")
    change("exponent", "seq:1", "seq:1e3")
    change("leading zero", "seq:1", "seq:01")
    change("empty number", "seq:1", "seq:")
    change("sequence number 0", "seq:1", "seq:0")
    change("sequence number 2^53", "seq:1", f"seq:{2**53}")
    change("sequence number 2^64 + 1", "seq:1", f"seq:{2**64 + 1}")
    change("expiry 2^53", f"expires:{MONTH}", f"expires:{2**53}")
    change("output index 2^32", ":1\nseq", f":{2**32}\nseq")
    change("output index with a leading zero", ":1\nseq", ":01\nseq")
    change("no output index", ":1\nseq", "\nseq")
    upper("root in upper case", "root:")
    upper("transaction ID in upper case", "utxo:")
    change("root with the prefix rgb:", "root:", "root:rgb:")
    change("label in upper case", "name:alice", "name:Alice")
    change("label with the domain", "name:alice", "name:alice@names.example")
    change("empty label", "name:alice", "name:")
    change("label that starts with xn--", "name:alice", "name:xn--alice")
    change("label of 64 bytes", "name:alice", "name:" + "a" * 64)
    change("label with the form of an alias", "name:alice", "name:k1" + "q" * 58)
    change("letter outside of ASCII", "name:alice", "name:\u0430lice")
    change("fields in another order", f"seq:1\nexpires:{MONTH}", f"expires:{MONTH}\nseq:1")
    change("field twice", "seq:1", "seq:1\nseq:1")
    change("field missing", "seq:1\n", "")
    change("unknown field", "seq:1", "seq:1\nnote:x")
    change("unknown type tag", "rgb-names/1/record", "rgb-names/2/record")
    change("type tag in upper case", "rgb-names/1/record", "RGB-NAMES/1/record")
    change("type tag of the other kind", "rgb-names/1/record", "rgb-names/1/delegation")
    change("unknown kind of signer", "signer:utxo:", "signer:output:")
    change("name key as the signer of a label", record.split("\n")[3], free.split("\n")[3])
    change("output as the signer of an alias", free.split("\n")[3], record.split("\n")[3], free)
    change("key of another alias", free.split("\n")[3][-64:], xonly(3).hex(), free)
    key = delegation.split("\n")[4]
    change("delegation by a delegation", delegation.split("\n")[3], "signer:delegation:" + "ab" * 32, delegation)
    change("unknown type of record key", "bip340:", "rsa:", delegation)
    change("record key without a type", "bip340:", "", delegation)
    change("BIP 340 record key that is no point", key, "record-key:bip340:" + b32(5).hex(), delegation)
    change("Ed25519 record key of small order", key, "record-key:ed25519:01" + "00" * 31, delegation)
    # the second encoding of the point with y = 3
    change("Ed25519 record key that is not canonical", key, "record-key:ed25519:f0" + "ff" * 30 + "7f", delegation)
    change("scheme in upper case", "uri:bitcoin:", "uri:BITCOIN:")
    change("address in the path", "bitcoin:?", "bitcoin:bcrt1qexample?")
    change("no rgb parameter", "?rgb=", "?lno=")
    change("two rgb parameters", "?rgb=", "?rgb=rgb&rgb=")
    change("empty rgb parameter", "?rgb=", "?rgb=&x=")
    change("empty parameter", "?rgb=", "?&rgb=")
    change("parameter without a value", "?rgb=", "?lno&rgb=")
    change("key in upper case", "?rgb=", "?LNO=x&rgb=")
    change("address of mainnet as a parameter", "?rgb=", "?bc=bc1qexample&rgb=")
    change("address of a test network as a parameter", "?rgb=", "?tb=tb1qexample&rgb=")
    change("address of regtest as a parameter", "?rgb=", "?bcrt=bcrt1qexample&rgb=")
    change("required parameter", "?rgb=", "?req-x=1&rgb=")
    change("escape in lower case", "rgb%3A", "rgb%3a")
    change("escape that is cut off", "%3A", "%3")
    change("escape of an unreserved byte", "rgb=rgb", "rgb=%72gb")
    change("colon that is not escaped", "%3A", ":")
    change("space in the URI", "?rgb=", "?x=a b&rgb=")
    change("fragment", "?rgb=", "?x=a#b&rgb=")
    change("URI of more than 2048 bytes", "?rgb=", "?x=" + "a" * 2048 + "&rgb=")
    for why, text in out.items():
        try:
            parse(text)
        except (ValueError, UnicodeError):
            continue
        sys.exit(f"the text is accepted: {why}")
    return out


# The offers and the address scripts of spec/messages.json
NO_KEY = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
RECEIVER = "[!-~]+"
OFFER = re.compile(
    rf"rgb-names/1/offer\nroot:{HEX}\nname:[a-z0-9-]{{1,63}}\ntoken:{HEX}\nend:{NUMBER}\ncurrency:(?:bitcoin|{HEX})\n"
    rf"amount:{NUMBER}\npay-to:{RECEIVER}\nrefund:{RECEIVER}\npay-until:{NUMBER}\nappend-until:{NUMBER}\n"
    rf"renewal:(?:none|{NUMBER}:{NUMBER}:{NUMBER})")


def tree_script(*groups):
    """The output script of tr(NO_KEY, tree) with one leaf multi_a(2, ...) for each of one or two groups of keys."""
    leaves = []
    for keys in groups:
        script = b"".join(b"\x20" + key + (b"\xba" if i else b"\xac") for i, key in enumerate(keys)) + b"\x52\x9c"
        leaves.append(tagged("TapLeaf", b"\xc0" + bytes([len(script)]) + script))
    root = leaves[0] if len(leaves) == 1 else tagged("TapBranch", b"".join(sorted(leaves)))
    return b"\x51\x20" + b32(add(lift(num(NO_KEY)), mul(num(tagged("TapTweak", NO_KEY + root))))[0])


def check_messages():
    """The values of spec/messages.json that follow from its secret keys and its texts."""
    given = json.loads(MESSAGES.read_text("utf-8"))
    secrets = {who: [bytes([n]) * 32 for n in numbers] for who, numbers in
               (("daily", (1, 2, 3)), ("offline", (4, 5, 6)), ("offer", (7,)))}
    keys = {who: [{"secret": s.hex(), "public": xonly(num(s)).hex()} for s in found] for who, found in secrets.items()}
    public = {who: [xonly(num(s)) for s in found] for who, found in secrets.items()}
    scripts = {"log": tree_script(public["daily"], public["offline"]).hex(), "link": tree_script(public["offline"]).hex()}
    offers = []
    for text in (offer["text"] for offer in given["offers"]):
        need(OFFER.fullmatch(text), "form of an offer")
        signature = schnorr_sign(num(secrets["offer"][0]), digest(text))
        need(schnorr_ok(public["offer"][0], digest(text), signature), "signature of an offer")
        offers.append({"text": text, "digest": digest(text).hex(), "signature": signature.hex()})
    for name, computed in (("keys", keys), ("scripts", scripts), ("offers", offers)):
        if given[name] != computed:
            sys.exit(f"spec/messages.json does not have the computed {name}: {json.dumps(computed, indent=2)}")


def main():
    check_code()
    mnemonic = json.loads((SPEC / "aliases.json").read_text("utf-8"))["mnemonic"]
    files = {"aliases.json": alias_vectors(mnemonic), "records.json": record_vectors(mnemonic)}
    for name, value in files.items():
        data = (json.dumps(value, indent=1) + "\n").encode()
        if sys.argv[1:] == ["--write"]:
            (SPEC / name).write_bytes(data)
        elif (SPEC / name).read_bytes() != data:
            sys.exit(f"spec/free-v1/{name} does not have the computed bytes")
    aliases, records = files.values()
    if sys.argv[1:]:
        return
    check_unused_path(mnemonic)
    check_messages()
    texts = records["texts"]
    fact = f"{len(texts)} texts, {len(records['selection'])} selections, {len(records['refused'])} refusals, in Python"
    cases.holds("REQ-56", "golden-texts-equal", len({t["digest"] for t in texts}) == len(texts), fact)
    cases.holds("REQ-62", "golden-alias", len(aliases["aliases"]) == 4,
                f"{aliases['aliases'][0]['alias']} at {aliases['aliases'][0]['path']} computed in Python")


if __name__ == "__main__":
    main()
