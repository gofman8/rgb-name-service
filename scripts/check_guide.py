#!/usr/bin/env python3
"""RUN-12: the README names every top folder, the demo tells its story to the end, and the guide shows its commands.

It also fails if the programs do not know a command or an argument of the guide, or if the guide leaves out a setting.
A block "sh" of the guide is one command of the demo. A block "bash" has commands for other days.
"""
import difflib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

PROGRAMS = ("rgb-names", "rgb-names-registrar")
# a point of the curve that nobody has the secret key of
KEY = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
# places in the settings of each program, each with a key that does not exist
UNKNOWN_KEYS = {
    ("rgb-names", "nameserver", "check", "--config", "settings.json"): (
        '{"?":0}', '{"logRoot":{"?":0}}', '{"source":{"?":0}}', '{"source":{"core":{"?":0}}}',
        '{"source":{"electrum":{"?":0}}}', '{"dns":{"?":0}}', '{"mirrorOf":{"?":0}}', '{"limits":{"?":0}}'),
    ("rgb-names-registrar", "signer", "--folder", "."): ('{"?":0}', '{"node":{"?":0}}', '{"keys":{"?":0}}'),
    ("rgb-names-registrar", "offline", "--folder", ".", "--request", "request.json"): ('{"?":0}',),
    ("rgb-names-registrar", "look", "--folder", "."): (
        '{"?":0}', '{"log":{"?":0}}', '{"log":{"node":{"?":0}}}', '{"sales":{"?":0}}', '{"sales":{"assets":[{"?":0}]}}',
        '{"sales":{"assets":[{"chain":{"?":0}}]}}', '{"sales":{"wallet":{"?":0}}}', '{"sales":{"exchange":{"?":0}}}'),
}
# stands in for a program: it asks the real one for the help behind the arguments, which it gives only if it knows them
STAND_IN = """#!/bin/sh
echo "$*" >>"$CALLS"
"{program}" "$@" --help >/dev/null 2>"$CALLS.error" || {{ echo "{name} $*"; cat "$CALLS.error"; }} >>"$CALLS.unknown"
[ "$1" = key ] && echo {key} || echo answer
"""


def unique(items):
    return list(dict.fromkeys(items))


def answer(*command, **options):
    return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, **options)


def is_open(port):
    with socket.socket() as line:
        line.settimeout(3)
        return line.connect_ex(("127.0.0.1", port)) == 0


def check_readme():
    listed = subprocess.run(["git", "-C", str(TOP), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            stdout=subprocess.PIPE, check=True).stdout.decode().split("\0")
    folders = sorted({name.split("/")[0] for name in listed if "/" in name})
    text = (TOP / "README.md").read_text("utf-8").partition("\n## In this repository\n")[2]
    missing = [folder for folder in folders if not re.search(rf"(?<![\w./-]){re.escape(folder)}/", text)]
    cases.equal("RUN-12", "readme-names-every-part", missing, [], f"{len(folders)} top folders: {', '.join(folders)}")


def steps(output):
    """The commands in the output of the demo, each with the line above it."""
    found = re.findall(r"(?m)^(.*)\n\$ (.*(?:\n> .*)*)", output)
    return [(sentence, command.replace("\n> ", "\n")) for sentence, command in found]


def run_demo():
    """The demo prints its own case. This gives its commands and fails if something is left behind."""
    demo = subprocess.Popen([str(TOP / "scripts/demo.sh")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, universal_newlines=True)
    lines = []
    for line in demo.stdout:
        lines.append(line)
        print(line, end="", flush=True)
    if demo.wait() != 0:
        sys.exit(f"the demo ends with the exit code {demo.returncode}")
    output = "".join(lines)
    left = [f"port {port}" for port in sorted(set(re.findall(r"127\.0\.0\.1:(\d+)", output))) if is_open(int(port))]
    folder = re.search(r"(?m)^It works in the folder (.+)$", output).group(1)
    left += [folder] if Path(folder).exists() else []
    silent = [command for sentence, command in steps(output) if not sentence.endswith(".")]
    if left or silent:
        sys.exit(f"the demo leaves behind {left}, and these commands have no sentence: {silent}")
    return [command for _, command in steps(output)]


def built():
    """The paths of the programs. The demo has built them with the same options."""
    command = ["cargo", "build", "--locked", "--quiet", "--message-format=json", "-p", "rgb-names-cli",
               "-p", "rgb-names-registrar", "-p", "rgb-names-e2e"]
    command += [part for name in (*PROGRAMS, "regtest") for part in ("--bin", name)]
    parts = subprocess.run(command, cwd=TOP, stdout=subprocess.PIPE, check=True, universal_newlines=True).stdout
    paths = [part["executable"] for part in map(json.loads, parts.splitlines()) if part.get("executable")]
    return {Path(path).name: path for path in paths if Path(path).name in PROGRAMS}


def helps(path, words):
    """The help of a command and of all commands below it, by their words."""
    text = answer(path, *words[1:], "--help").stdout
    found = {" ".join(words): text}
    for name in re.findall(r"(?m)^  ([a-z][a-z-]*)(?:  |$)", text.partition("\nCommands:\n")[2].partition("\n\n")[0]):
        if name != "help":
            found.update(helps(path, [*words, name]))
    return found


def options(text):
    return set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", text))


def count_known(programs, blocks):
    """Runs these blocks with a stand-in for each program and counts their commands. An unknown one ends the check."""
    script = "\n".join(blocks)
    with tempfile.TemporaryDirectory() as folder:
        place, calls = Path(folder), Path(folder) / "calls"
        for name, path in programs.items():
            (place / name).write_text(STAND_IN.format(program=path, name=name, key=KEY))
            (place / name).chmod(0o755)
        names = dict.fromkeys(re.findall(r"\$\{?([A-Z][A-Z0-9_]*)", script), KEY)
        names.update(NODE="http://127.0.0.1:1", CALLS=str(calls), PATH=f"{place}:{os.environ['PATH']}")
        run = answer("bash", "-euc", script, cwd=folder, env={**os.environ, **names})
        unknown = Path(f"{calls}.unknown")
        if run.returncode != 0 or unknown.exists():
            sys.exit(f"commands of the guide do not work:\n{run.stderr}{unknown.read_text() if unknown.exists() else ''}")
        return len(calls.read_text().splitlines())


def settings(programs):
    """All settings of the programs, as their messages for an unknown one name them."""
    found = set()
    with tempfile.TemporaryDirectory() as folder:
        for (name, *arguments), places in UNKNOWN_KEYS.items():
            for place in places:
                (Path(folder) / "settings.json").write_text(place)
                refusal = answer(programs[name], *arguments, cwd=folder).stderr
                keys = re.findall(r"`(\w+)`", refusal.partition(" `?`, expected ")[2])
                if not keys:
                    sys.exit(f"{name} names no settings for {place}: {refusal}")
                found.update(keys)
    rules = json.loads((TOP / "spec/regtest.json").read_text("utf-8"))
    return found.union(rules, *(value for value in rules.values() if isinstance(value, dict)))


def check_guide(commands):
    guide = (TOP / "docs/GUIDE.md").read_text("utf-8")
    blocks = re.findall(r"(?ms)^```(\w*)\n(.*?)\n```$", guide)
    shown = [text for kind, text in blocks if kind == "sh"]
    lines = [line for line in difflib.ndiff(shown, unique(commands)) if line[0] in "+-"]
    differences = [("only in the guide: " if line[0] == "-" else "only in the demo: ") + line[2:] for line in lines]

    programs = built()
    known = {}
    for name in PROGRAMS:
        known.update(helps(programs[name], [name]))
    spans = set(re.findall(r"`([^`\n]+)`", re.sub(r"(?ms)^```.*?^```$", "", guide)))
    named = [re.sub(r"^wallet ", "rgb-names wallet ", span) for span in sorted(spans)
             if re.match(r"(rgb-names|rgb-names-registrar|wallet) ", span)]
    others = count_known(programs, [text for kind, text in blocks if kind == "bash"] + named)
    every_option = options("\n".join(known.values()) + (TOP / "scripts/demo.sh").read_text("utf-8"))
    wrong = sorted(options("\n".join(spans)) - every_option)
    keys = settings(programs)
    wallet = options(known["rgb-names wallet create"] + known["rgb-names wallet restore"]) - {"--help"}
    missing = sorted((keys | wallet) - spans)
    if wrong or missing:
        sys.exit(f"the guide names {wrong}, which no program knows, and it leaves out {missing}")
    cases.equal("RUN-12", "guide-equals-demo", differences, [], f"{len(shown)} commands stand in the guide and in the demo; "
                f"the programs know {others} more commands of the guide, and it explains all {len(keys)} settings")


def main():
    check_readme()
    check_guide(run_demo())


if __name__ == "__main__":
    main()
