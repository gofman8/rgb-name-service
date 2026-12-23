#!/usr/bin/env python3
"""REQ-09: computes the name addresses and the commit values in pure Python and compares them with spec/v1.

  python3 -I scripts/check_vectors.py                                         compares spec/v1 with the computed values
  python3 -I scripts/check_vectors.py write                                   writes addresses.json and commits.json
  python3 -I scripts/check_vectors.py commit <contract ID> <label> <script>   prints the commit value, all bytes in hex
"""
import hashlib
import json
import sys
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

SPEC = TOP / "spec/v1"
FIELD = 2**256 - 2**32 - 977
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GENERATOR = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
             0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
PREFIXES = {"mainnet": "bc", "signet": "tb", "regtest": "bcrt"}


def add(a, b):
    """The sum of two points; None is the point at infinity."""
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % FIELD == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, FIELD)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, FIELD)
    x = (slope * slope - a[0] - b[0]) % FIELD
    return x, (slope * (a[0] - x) - a[1]) % FIELD


def times_generator(k):
    total, power = None, GENERATOR
    while k:
        if k & 1:
            total = add(total, power)
        power = add(power, power)
        k >>= 1
    return total


def lift(key):
    """The point with this x coordinate and an even y."""
    x = int.from_bytes(key, "big")
    y = pow(x**3 + 7, (FIELD + 1) // 4, FIELD)
    assert x < FIELD and (y * y - x**3 - 7) % FIELD == 0, "no valid key: " + key.hex()
    return x, y if y % 2 == 0 else FIELD - y


def sha256(data):
    return hashlib.sha256(data).digest()


def tagged(tag, *parts):
    return sha256(sha256(tag.encode()) * 2 + b"".join(parts))


def tweaked(key, tweak):
    """The x coordinate of the even point of `key` plus `tweak` times the generator."""
    number = int.from_bytes(tweak, "big")
    assert number < ORDER
    return add(lift(key), times_generator(number))[0].to_bytes(32, "big")


def compact_size(n):
    assert n < 0xFD
    return bytes([n])


def merkle_root(tree):
    """The root of a script tree from its leaves (depth, version, script) in depth-first order; empty without a leaf."""
    open_nodes = []
    for depth, version, script in tree:
        node = tagged("TapLeaf", bytes([version]), compact_size(len(script)), script)
        while open_nodes and open_nodes[-1][0] == depth:
            node, depth = tagged("TapBranch", *sorted([open_nodes.pop()[1], node])), depth - 1
        open_nodes.append((depth, node))
    assert not tree or [depth for depth, _ in open_nodes] == [0], "the tree is not complete"
    return open_nodes[0][1] if tree else b""


def root_of(tree):
    """The same for leaves whose scripts are in hex."""
    return merkle_root([(depth, version, bytes.fromhex(script)) for depth, version, script in tree])


def taproot_script(internal, root):
    return bytes([0x51, 0x20]) + tweaked(internal, tagged("TapTweak", internal, root))


def bech32m(prefix, script):
    """The address of a Taproot script by BIP 350."""
    bits = int.from_bytes(script[2:], "big") << 4
    data = [1] + [bits >> 5 * i & 31 for i in reversed(range(52))]
    check = 1
    for value in [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] + data + [0] * 6:
        top, check = check >> 25, (check & 0x1FFFFFF) << 5 ^ value
        for i, part in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            check ^= part if top >> i & 1 else 0
    check ^= 0x2BC830A3
    return prefix + "1" + "".join(BECH32[v] for v in data + [check >> 5 * i & 31 for i in reversed(range(6))])


def name_address(kind, root_key, root, contract_id, label):
    tweak = tagged("rgb-names/1/" + kind, root_key, contract_id, sha256(label.encode("ascii")))
    internal = tweaked(root_key, tweak)
    script = taproot_script(internal, root)
    addresses = {network: bech32m(prefix, script) for network, prefix in PREFIXES.items()}
    return {"tweak": tweak.hex(), "internal_key": internal.hex(), "script": script.hex(), **addresses}


def commit_value(contract_id, label, owner_script):
    return tagged("rgb-names/1/commit", contract_id, sha256(label.encode("ascii")), owner_script)


# public keys, contract IDs and trees that no real root uses
KEY = {
    1: "fc79d7d0ebe9f818e6083b90d3ce0afe3fccc7d0d4bcf15c0fbcab5e64a8ee07",
    2: "5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc",
    3: "774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb",
}
LEAF_KEY = ["f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13",
            "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"]
SINGLE = "20{}ac".format(LEAF_KEY[0])
TWO_OF_THREE = "20{}ac20{}ba20{}ba529c".format(*LEAF_KEY)
CONTRACT_ID = {1: bytes(range(32)).hex(), 2: "a5" * 32, 3: bytes(range(255, 223, -1)).hex()}
LONGEST = "the-longest-label-has-63-bytes-and-this-one-reaches-that-length"

ROOTS = [
    (KEY[1], CONTRACT_ID[1], [], ["alice", "a", LONGEST, "-a-", "my-name-2"]),
    (KEY[1], CONTRACT_ID[2], [], ["alice"]),
    (KEY[2], CONTRACT_ID[2], [(0, 0xC0, SINGLE)], ["alice", "0", LONGEST, "-"]),
    (KEY[3], CONTRACT_ID[3], [(1, 0xC0, SINGLE), (3, 0xC0, TWO_OF_THREE), (3, 0xFA, "51"), (2, 0xC0, SINGLE)],
     ["alice", "z", LONGEST, "a--b"]),
]
OWNERS = ["5120" + KEY[2], "5120" + KEY[3], "0014751e76e8199196d454941c45d1b3a323f1433bd6", "0014" + "5a" * 20]


def addresses():
    out = []
    for key, contract_id, tree, labels in ROOTS:
        root = root_of(tree)
        args = bytes.fromhex(key), root, bytes.fromhex(contract_id)
        out.append({
            "root_key": key, "contract_id": contract_id,
            "tree": [{"depth": depth, "version": version, "script": script} for depth, version, script in tree],
            "merkle_root": root.hex(),
            "names": [{"label": label, "claim": name_address("claim", *args, label),
                       "renewal": name_address("renewal", *args, label)} for label in labels],
        })
    return out


def commits():
    out = []
    for contract_id, label in ((CONTRACT_ID[1], "alice"), (CONTRACT_ID[2], "alice"), (CONTRACT_ID[1], LONGEST)):
        for owner in OWNERS:
            value = commit_value(bytes.fromhex(contract_id), label, bytes.fromhex(owner)).hex()
            out.append({"contract_id": contract_id, "label": label, "owner_script": owner, "value": value,
                        "script": "6a20" + value})
    return out


# published values of BIP 341: internal key, leaves, address
BIP_341 = [
    ("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d", [],
     "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5"),
    ("ee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf3786592",
     [(1, 0xC0, "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac"),
      (1, 0xFA, "06424950333431")],
     "bc1pwyjywgrd0ffr3tx8laflh6228dj98xkjj8rum0zfpd6h0e930h6saqxrrm"),
    ("e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6f",
     [(1, 0xC0, "2072ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69ac"),
      (2, 0xC0, "202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac"),
      (2, 0xC0, "207337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186aac")],
     "bc1pjxmy65eywgafs5tsunw95ruycpqcqnev6ynxp7jaasylcgtcxczs6n332e"),
]


def differences(place, found, computed):
    """The places at which a file differs from the computed values."""
    if isinstance(computed, dict) and isinstance(found, dict) and found.keys() == computed.keys():
        return [d for key in computed for d in differences(f"{place}.{key}", found[key], computed[key])]
    if isinstance(computed, list) and isinstance(found, list) and len(found) == len(computed):
        return [d for i, pair in enumerate(zip(found, computed)) for d in differences(f"{place}[{i}]", *pair)]
    return [] if found == computed else [f"{place}: file {found}, computed {computed}"]


def check():
    wrong = []
    for key, tree, address in BIP_341:
        wrong += differences("BIP 341", address, bech32m("bc", taproot_script(bytes.fromhex(key), root_of(tree))))
    files = {"addresses": addresses(), "commits": commits()}
    for name, computed in files.items():
        wrong += differences(name, json.loads((SPEC / (name + ".json")).read_text("ascii")), computed)
    names = [name for root in files["addresses"] for name in root["names"]]
    fact = (f"{2 * len(PREFIXES) * len(names)} addresses of {len(files['addresses'])} roots, "
            f"{len(files['commits'])} commits, first {names[0]['claim']['regtest']}")
    cases.holds("REQ-09", "python-vectors", not wrong, wrong[0] if wrong else fact)


def main():
    args = sys.argv[1:]
    if not args:
        check()
    elif args == ["write"]:
        for name, computed in (("addresses.json", addresses()), ("commits.json", commits())):
            (SPEC / name).write_text(json.dumps(computed, indent=1) + "\n", "ascii")
    elif len(args) == 4 and args[0] == "commit":
        contract_id, label, owner_script = bytes.fromhex(args[1]), args[2], bytes.fromhex(args[3])
        if len(contract_id) != 32:
            sys.exit("the contract ID does not have 32 bytes")
        print(commit_value(contract_id, label, owner_script).hex())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
