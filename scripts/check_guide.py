#!/usr/bin/env python3
"""RUN-09: the README names every top folder, the demo tells its story to the end, and the guide shows its commands.

It also fails if the guide has another command that the program does not know, or leaves out a key of the configuration.
"""
import difflib
import json
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

STORY = "The demo step by step"
# places in the configuration of a publisher, each with a key that does not exist
UNKNOWN_KEYS = ('{"?":0}', '{"paidRoot":{"?":0}}', '{"source":{"core":{"?":0}}}', '{"source":{"electrum":{"?":0}}}',
                '{"dns":{"?":0}}', '{"mirrorOf":{"?":0}}', '{"limits":{"?":0}}')


def section(text, title):
    """The part of a document below a heading of the second level."""
    parts = re.split(r"(?m)^## (.+)\n", text)
    return dict(zip(parts[1::2], parts[2::2])).get(title, "")


def joined(lines):
    """The commands in these lines. A line that ends with a backslash goes on in the next one."""
    return [line for line in re.sub(r"\\\n\s*", "", "\n".join(lines)).split("\n") if line]


def steps(output):
    """The steps of the demo as (sentence, command, result)."""
    found = []
    for block in re.split(r"\n\n+", output):
        head, mark, rest = ("\n" + block).partition("\n$ ")
        if mark:
            command = re.match(r"(?:.*\\\n)*.*", rest).group()
            found.append((head.strip(), joined(command.split("\n"))[0], rest[len(command):]))
    return found


def built():
    """The path of the program. The demo has built it with the same options."""
    command = ["cargo", "build", "--locked", "--quiet", "--message-format=json", "-p", "rgb-names-cli", "-p", "rgb-names-e2e",
               "--bin", "rgb-names", "--bin", "regtest"]
    parts = subprocess.run(command, cwd=TOP, stdout=subprocess.PIPE, check=True, universal_newlines=True).stdout
    found = [part["executable"] for part in map(json.loads, parts.splitlines()) if part.get("executable")]
    return next(path for path in found if Path(path).name == "rgb-names")


def answer(*command):
    return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True)


def is_open(port):
    with socket.socket() as line:
        line.settimeout(3)
        return line.connect_ex(("127.0.0.1", port)) == 0


def check_readme():
    listed = subprocess.run(["git", "-C", str(TOP), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            stdout=subprocess.PIPE, check=True).stdout.decode().split("\0")
    folders = sorted({name.split("/")[0] for name in listed if "/" in name})
    text = section((TOP / "README.md").read_text("utf-8"), "In this repository")
    missing = [folder for folder in folders if not re.search(rf"(?<![\w./-]){re.escape(folder)}/", text)]
    cases.equal("RUN-09", "readme-names-every-part", missing, [], f"{len(folders)} top folders: {', '.join(folders)}")


def check_demo():
    """Runs the demo, judges what it printed and gives its commands."""
    start = time.time()
    run = subprocess.run([str(TOP / "scripts/demo.sh")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, universal_newlines=True)
    seconds, output = time.time() - start, run.stdout
    print(output, flush=True)
    told = steps(output)
    results = {name: "\n".join(result for _, command, result in told if re.search(pattern, command))
               for name, pattern in (("register", r"^rgb-names wallet (register|advance) .*alice"),
                                     ("publish", r"^rgb-names wallet record publish .* alice$"),
                                     ("alice", r"^rgb-names wallet assets --wallet alice-wallet"))}
    expiry = re.search(r"alice: the name is registered until height (\d+)", results["register"])
    record = re.search(r"alice: published the record (\d+)", results["publish"])
    paid = [int(n) for _, command, _ in told for n in re.findall(r"^rgb-names pay .* --amount (\d+)", command)]
    balances = [int(n) for n in re.findall(r"settled (\d+)", results["alice"])]
    folder = re.search(r"in the folder (\S+)", output)
    left = [f"port {port}" for port in sorted(set(re.findall(r"127\.0\.0\.1:(\d+)", output))) if is_open(int(port))]
    left += [folder.group(1)] if folder and Path(folder.group(1)).exists() else []
    silent = [command for sentence, command, _ in told if not sentence.endswith((".", ":"))]
    fact = (f"exit {run.returncode} after {seconds:.0f} s; alice is registered until height {expiry and expiry.group(1)}, "
            f"record {record and record.group(1)} is published, payments of {paid} units make the balances {balances}; "
            f"{len(told)} commands, without a sentence: {silent}; left behind: {left}")
    arrived = len(paid) > 1 and balances == [sum(paid[:n + 1]) for n in range(len(paid))]
    good = run.returncode == 0 and expiry and record and arrived and folder and not silent and not left
    cases.holds("RUN-09", "demo-runs", bool(good), fact)
    return [command for _, command, _ in told]


def check_guide(commands):
    guide = (TOP / "docs/GUIDE.md").read_text("utf-8")
    fence = re.compile(r"(?ms)^```sh\n(.*?)^```$")
    story = section(guide, STORY)
    shown = [command for block in fence.findall(story) for command in joined(block.split("\n"))]
    lines = [line for line in difflib.ndiff(shown, commands) if line[0] in "+-"]
    differences = [("only in the guide: " if line[0] == "-" else "only in the demo: ") + line[2:] for line in lines]
    cases.equal("RUN-09", "guide-equals-demo", differences, [], f"{len(shown)} commands in the guide, {len(commands)} "
                f"commands of the demo, {len(differences)} differences")

    program = built()
    # the help comes only after every option before it is known
    others = [command for block in fence.findall(guide.replace(story, "")) for command in joined(block.split("\n"))]
    for command in (command for command in others if command.startswith("rgb-names ")):
        reply = answer(program, *shlex.split(command)[1:], "--help")
        if reply.returncode != 0:
            sys.exit(f"the program does not know a command of the guide: {command}\n{reply.stderr}")
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "publisher.json"
        for place in UNKNOWN_KEYS:
            file.write_text(place)
            refusal = answer(program, "publisher", "check", "--config", str(file)).stderr
            keys = re.findall(r"`(\w+)`", refusal.partition("expected")[2])
            missing = [key for key in keys if f"`{key}`" not in guide]
            if missing or not keys:
                sys.exit(f"the guide leaves out keys of the configuration: {missing or refusal}")


def main():
    check_readme()
    check_guide(check_demo())


if __name__ == "__main__":
    main()
