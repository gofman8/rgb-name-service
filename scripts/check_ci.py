#!/usr/bin/env python3
"""RUN-15: the workflow ran the checks of this commit with success, and GitHub verified the signature of the commit."""
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOP / "scripts"))
import cases  # noqa: E402

WORKFLOW = "checks.yml"
WAIT_CODES = {403, 404, 429}


def git(*args):
    return subprocess.run(["git", "-C", str(TOP), *args], stdout=subprocess.PIPE, check=True).stdout.decode().strip()


def has_login():
    if not shutil.which("gh"):
        return False
    return subprocess.run(["gh", "auth", "status"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def read(path, login):
    """The JSON answer, or None if the program has to wait and ask again."""
    if login:
        run = subprocess.run(["gh", "api", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if run.returncode == 0:
            return json.loads(run.stdout)
        code = re.search(r"HTTP (\d+)", run.stderr.decode("utf-8", "replace"))
        code = int(code.group(1)) if code else 0
    else:
        try:
            with urllib.request.urlopen("https://api.github.com/" + path, timeout=30) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as error:
            code = error.code
        except OSError:
            code = 0
    if code == 0 or code in WAIT_CODES or code >= 500:
        print(f"waiting: {path} answers {code or 'nothing'}", flush=True)
        return None
    sys.exit(f"{path}: HTTP {code}")


def wait(path, login, ready):
    """Asks until `ready` gives a value; accept.py holds the time limit."""
    while True:
        answer = read(path, login)
        value = ready(answer) if answer is not None else None
        if value is not None:
            return value
        time.sleep(20 if login else 125)


def check_jobs():
    """Every command except ci and blocked runs in a job of the workflow. Gives their number and the jobs."""
    text = (TOP / ".github/workflows" / WORKFLOW).read_text("utf-8")
    text = re.sub(r"(?m)^ *#.*\n?", "", text)
    names = [line.split("\t")[0] for line in (TOP / "tests/commands.tsv").read_text("utf-8").splitlines()
             if line.strip() and not line.startswith("#")]
    names = [n for n in names if n not in ("ci", "blocked")]
    lists = re.findall(r"accept\.py --here (.+)", text) + re.findall(r"commands: (.+)", text)
    in_jobs = {word for line in lists for word in line.split()}
    for line in lists:
        if "tests/commands.tsv" in line:
            left_out = re.search(r"grep -vxE '([^']+)'", line).group(1)
            in_jobs |= {n for n in names if not re.fullmatch(left_out, n)}
    missing = [n for n in names if n not in in_jobs]
    assert not missing, f"commands in no job of the workflow: {', '.join(missing)}"
    jobs = re.findall(r"^  ([\w-]+):$", text.split("\njobs:\n")[1], re.M)
    assert jobs, "the workflow has no job"
    assert "continue-on-error" not in text, "GitHub gives success to a step whose failure does not count"
    return len(names), jobs


def main():
    count, jobs = check_jobs()
    commit = git("rev-parse", "HEAD")
    url = git("remote", "get-url", "origin")
    repo = re.search(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?$", url).group(1)
    login = has_login()

    def finished(answer):
        runs = [r for r in answer["workflow_runs"] if r["head_sha"] == commit and r["event"] == "push"]
        if not runs:
            print("waiting: no run of this commit", flush=True)
            return None
        last = max(runs, key=lambda r: (r["run_number"], r["run_attempt"]))
        if last["status"] != "completed":
            print(f"waiting: run {last['id']} is {last['status']}", flush=True)
            return None
        return last

    run = wait(f"repos/{repo}/actions/workflows/{WORKFLOW}/runs?head_sha={commit}&per_page=20", login, finished)
    # the run is a success also without a job or a step that was left out
    ran = wait(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100", login, lambda a: a["jobs"])
    found = {job["name"]: [job["conclusion"]] + [step["conclusion"] for step in job["steps"]
                                                 if "accept.py --here" in step["name"]] for job in ran}
    cases.equal("RUN-15", "ci-success", (run["conclusion"], found), ("success", dict.fromkeys(jobs, ["success"] * 2)),
                f"run {run['id']} of commit {commit[:12]}, {count} commands, jobs with success: {', '.join(found)}")
    seen = wait(f"repos/{repo}/commits/{commit}", login, lambda a: a if a["sha"] == commit else None)
    check = seen["commit"]["verification"]
    cases.equal("RUN-15", "commit-verified", check["verified"], True, f"commit {commit[:12]}, reason {check['reason']}")


if __name__ == "__main__":
    main()
