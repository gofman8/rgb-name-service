#!/usr/bin/env python3
"""RUN-14: each fault of tests/faults.txt, planted in a copy of the code, is caught by the case that it names.

usage: check_faults.py [name of a fault]...
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

LEAST = 25
AREAS = ["check 1", "check 2", "check 3", "check 4", "check 5", "check 6",
         "reader of the log", "sale", "renewal", "link", "token", "offer", "registrar program", "signer program",
         "offline program", "record parser", "nameserver", "resolver", "purchase by the wallet", "exchange",
         "promise to renew"]
KEYS = {"area", "case", "check", "file"}
LINE = re.compile(rb"^CASE ([A-Z]+-\d+ [a-z0-9-]+) (ok|FAIL)\b ?(.*)", re.M)


def read_faults():
    """A fault: its name in brackets, four keys, the lines that go (`-`) and the lines that come (`+`)."""
    faults = []
    for number, line in enumerate((TOP / "tests/faults.txt").read_text("utf-8").splitlines(), 1):
        if line.startswith("[") and line.endswith("]"):
            faults.append({"name": line[1:-1], "old": "", "new": ""})
        elif line.startswith(("-", "+")):
            faults[-1]["old" if line[0] == "-" else "new"] += line[1:] + "\n"
        elif line and not line.startswith("#"):
            key, _, value = line.partition(": ")
            assert key in KEYS and value and key not in faults[-1], f"tests/faults.txt:{number}: {line}"
            faults[-1][key] = value
    for fault in faults:
        assert KEYS <= set(fault) and fault["old"] and fault["old"] != fault["new"], fault["name"]
        assert fault["area"] in AREAS + ["other"], fault["area"]
    assert len({f["name"] for f in faults}) == len(faults), "two faults have one name"
    return faults


def copy_code(target):
    """A clone of the last commit, with the changes of the checkout on top."""
    subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(TOP), str(target)], check=True)
    changed = b""
    for words in ("diff --name-only --no-renames -z HEAD", "ls-files -z -o --exclude-standard"):
        changed += subprocess.run(["git", "-C", str(TOP)] + words.split(), stdout=subprocess.PIPE, check=True).stdout
    for name in filter(None, changed.decode().split("\0")):
        if (TOP / name).is_file():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(TOP / name, target / name)
        else:
            (target / name).unlink()


def build_of(check):
    """The command that compiles what the check runs, and runs nothing."""
    words = check.split()
    if words[0] == "scripts/e2e.sh":
        build = "cargo build --locked -p"
        programs = [("cli", "rgb-names"), ("registrar", "rgb-names-registrar"), ("e2e", words[1])]
        return " && ".join(f"{build} rgb-names-{crate} --bin {name}" for crate, name in programs)
    assert words[:2] == ["cargo", "test"] and "--" in words, f"no known build: {check}"
    return " ".join(words[:words.index("--")] + ["--no-run"])


class Copy:
    def __init__(self, folder):
        self.code, self.logs = folder / "code", folder / "logs"
        self.logs.mkdir()
        copy_code(self.code)
        self.env = dict(os.environ, RNS_RUN="faults", CARGO_TARGET_DIR=str(folder / "target"))

    def run(self, command, log):
        """The exit code of the command, and for each case the pairs of word and fact of its CASE lines."""
        path = self.logs / log
        with open(path, "wb") as out:
            code = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", command], cwd=self.code, env=self.env,
                                  stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT).returncode
        found = {}
        for case, *line in LINE.findall(path.read_bytes()):
            found.setdefault(case.decode(), set()).add(tuple(part.decode("utf-8", "replace") for part in line))
        return code, found

    def tail(self, log):
        """The end of a log, in a form that accept.py does not count."""
        text = (self.logs / log).read_text("utf-8", "replace").replace("CASE ", "case ")
        return "\n".join("  | " + line for line in text.splitlines()[-40:])

    def plant(self, fault, facts):
        """Why the fault is not caught, or None. `facts` are the ok facts of its case in the unchanged copy."""
        name, path = fault["name"], self.code / fault["file"]
        right = path.read_text("utf-8")
        assert right.count(fault["old"]) == 1, f"{name}: the lines stand {right.count(fault['old'])} times in the file"
        path.write_text(right.replace(fault["old"], fault["new"]), "utf-8")
        try:
            if self.run(build_of(fault["check"]), name + ".build.log")[0] != 0:
                return "the copy does not compile\n" + self.tail(name + ".build.log")
            code, found = self.run(fault["check"], name + ".log")
        finally:
            path.write_text(right, "utf-8")
        wrong = {case: {fact for word, fact in lines if word == "FAIL"} for case, lines in found.items()}
        failed = sorted(case for case in wrong if wrong[case])
        if code == 0 or failed != [fault["case"]]:
            return f"exit code {code}, failed cases {failed}\n" + self.tail(name + ".log")
        if same := wrong[fault["case"]] & facts:
            return f"{fault['case']} fails with a fact of the unchanged copy and not with the wrong value: {same.pop()}"
        return None


def main():
    faults = read_faults()
    if sys.argv[1:]:
        faults = [f for f in faults if f["name"] in sys.argv[1:]]
        assert len(faults) == len(set(sys.argv[1:])), "tests/faults.txt does not have each of these names"
    with tempfile.TemporaryDirectory(prefix="rgb-names-faults-") as folder:
        copy, facts = Copy(Path(folder)), {}
        for number, check in enumerate(sorted({f["check"] for f in faults})):
            log = f"unchanged-{number}.log"
            code, found = copy.run(check, log)
            named = {f["case"] for f in faults if f["check"] == check}
            missing = sorted(case for case in named if {word for word, _ in found.get(case, ())} != {"ok"})
            if code != 0 or missing:
                sys.exit(f"the unchanged copy: {check}: exit code {code}, not ok: {missing}\n{copy.tail(log)}")
            facts |= {(check, case): {fact for _, fact in found[case]} for case in named}
            print(f"unchanged copy: {check}: {len(named)} named cases ok", flush=True)
        missed = []
        for fault in faults:
            why = copy.plant(fault, facts[fault["check"], fault["case"]])
            print(f"{fault['name']}: {'not caught: ' + why if why else 'caught by ' + fault['case']}", flush=True)
            missed += [fault["name"]] if why else []
    if sys.argv[1:]:
        sys.exit(1 if missed else 0)
    open_areas = [a for a in AREAS if a not in {f["area"] for f in faults}]
    cases.equal("RUN-14", "planted-faults-caught", (missed, open_areas, len(faults) >= LEAST), ([], [], True),
                f"{len(faults)} faults in {len({f['area'] for f in faults})} areas, {len(missed)} not caught")


if __name__ == "__main__":
    main()
