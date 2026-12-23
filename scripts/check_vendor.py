#!/usr/bin/env python3
"""RUN-02: each vendored crate equals its crates.io release plus the patch in patches/."""
import hashlib
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

CRATES = [
    ("rgb-lib", "0.3.0-beta.9", "8981f34a99934a671d5b8649e03a5638d2edaca88236f53d2e8bb63b90a502f1"),
    ("dnssec-prover", "0.6.11", "b768505664ffde2b55affd92533c21a1135e555dced576bcc1c49692ef9b33a6"),
]


def download(url):
    for attempt in range(5):
        try:
            with urllib.request.urlopen(url, timeout=60) as answer:
                return answer.read()
        except OSError:
            if attempt == 4:
                raise
            time.sleep(2 ** attempt)


def tree(top):
    return {str(p.relative_to(top)): (p.stat().st_mode & 0o111 != 0, p.read_bytes())
            for p in top.rglob("*") if p.is_file()}


def main():
    others = {p.name for p in (TOP / "vendor").iterdir() if p.is_dir()} - {name for name, _, _ in CRATES}
    for name, version, digest in CRATES:
        data = download(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
        found = hashlib.sha256(data).hexdigest()
        assert found == digest, f"{name}: SHA-256 {found}"
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "crate"
            archive.write_bytes(data)
            with tarfile.open(archive) as tar:
                for member in tar.getmembers():
                    assert member.isfile() or member.isdir(), f"{name}: {member.name} is no file"
                    assert member.name.split("/")[0] == f"{name}-{version}" and ".." not in member.name.split("/")
                tar.extractall(folder)
            release = Path(folder) / f"{name}-{version}"
            before = tree(release)
            with open(TOP / "patches" / f"{name}-{version}.patch", "rb") as patch:
                subprocess.run(["patch", "-s", "-p1", "-d", str(release)], stdin=patch, check=True)
            expected, vendored = tree(release), tree(TOP / "vendor" / name)
            changed = sorted(f for f in expected if expected[f] != before.get(f))
            wrong = sorted(f for f in expected.keys() | vendored.keys() if expected.get(f) != vendored.get(f))
            assert changed and set(before) == set(expected), f"{name}: the patch adds or removes a file, or changes none"
            if name == CRATES[-1][0]:
                wrong += [f"vendor/{other} without a release" for other in sorted(others)]
            cases.equal("RUN-02", f"{name}-equals-release-plus-patch", wrong, [],
                        f"{len(expected)} files, SHA-256 {digest[:12]}, patched: {', '.join(changed)}")


if __name__ == "__main__":
    main()
