"""Two-stage synthetic business acceptance. Never a production runner.

The handoff contains only generated fixture state; no private live state or
credentials. A trusted caller compares the stage-1 file SHA before stage 2.
The original business probe runs in a child with a minimal fixture environment.
"""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "acceptance" / "runner_probe.py"
FILES = {"private.bundle", "public.bundle", "budget.sqlite", "report.json"}
ZERO = "0" * 40
PIN = "refs/heads/gate-state-pin-v1"
PREFIX = "refs/heads/checkpoints/"
SHA = re.compile(r"[0-9a-f]{40}")
EXPECTED = [(False, False), (True, False), (True, False), (True, True), (True, True), (False, True)]


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def child_env():
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_ALLOW_PROTOCOL="file",
        GIT_TERMINAL_PROMPT="0",
        GIT_AUTHOR_NAME="Synthetic fixture",
        GIT_AUTHOR_EMAIL="fixture@example.invalid",
        GIT_COMMITTER_NAME="Synthetic fixture",
        GIT_COMMITTER_EMAIL="fixture@example.invalid",
        PYTHONDONTWRITEBYTECODE="1",
    )
    return env


def execute(*args, data=None, timeout=90):
    return subprocess.run(args, input=data, capture_output=True, check=True, timeout=timeout, env=child_env()).stdout


def git(repo, *args, data=None):
    return execute("git", "--git-dir=" + str(repo), "-c", "core.hooksPath=/dev/null", *args, data=data)


def init(base):
    for name in ("state", "private", "public"):
        p = base / (name + ".git")
        execute("git", "init", "--bare", str(p))
        p.chmod(0o700)


def bootstrap(base):
    repo = base / "public.git"
    marker = dict(schema=1, status="uninitialized", generation=0, checkpoint_commit=None)
    blob = git(repo, "hash-object", "-w", "--stdin", data=json.dumps(marker).encode()).strip()
    tree = git(repo, "mktree", data=b"100644 blob " + blob + b"\tstate-pin.json\n").decode().strip()
    pin = git(repo, "commit-tree", tree, data=b"Fixture bootstrap\n").decode().strip()
    git(repo, "update-ref", PIN, pin, ZERO)
    return pin


def head(base):
    return git(base / "public.git", "rev-parse", PIN).decode().strip()


def charge(base):
    with sqlite3.connect((base / "budget.sqlite").as_uri() + "?mode=ro", uri=True) as c:
        require(c.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "budget integrity")
        records = c.execute("select state from ledger").fetchall()
    require(len(records) == 1, "budget missing")
    return sum(e["count"] for e in json.loads(records[0][0])["entries"].values())


def rounds(base, prior, first, last):
    rows = list(prior)
    pin = head(base)
    for n in range(first, last + 1):
        raw = execute(sys.executable, str(PROBE), str(ROOT), str(base), str(n), pin, "transfer")
        r = json.loads(raw)
        require(
            r["round"] == n
            and r["generation"] == n
            and r["budget_charged"] == n
            and r["requests"] == 1
            and r["observations"] == n,
            "cycle state/ledger mismatch",
        )
        require((r["contains_A"], r["contains_B"]) == EXPECTED[n - 1], "fixture publication mismatch")
        require(not rows or r["before"] == rows[-1]["after"], "previous publication not restored")
        require(head(base) == r["version"] and SHA.fullmatch(r["version"]) is not None, "pin mismatch")
        require(charge(base) == n, "independent budget mismatch")
        rows.append(r)
        pin = r["version"]
    return rows


def stage1(out, run):
    require(not out.exists(), "output already exists")
    with tempfile.TemporaryDirectory(prefix="fixture-stage1-") as t:
        base = Path(t)
        init(base)
        bootstrap(base)
        rows = rounds(base, [], 1, 3)
        for name in ("private", "public"):
            git(base / (name + ".git"), "bundle", "create", str(base / (name + ".bundle")), "--all")
        report = {
            "synthetic": True,
            "run": run,
            "stage": 1,
            "pin": head(base),
            "rows": rows,
            "file_hashes": {n: digest(base / n) for n in FILES - {"report.json"}},
        }
        (base / "report.json").write_text(json.dumps(report), encoding="utf-8")
        with zipfile.ZipFile(out, "x", zipfile.ZIP_DEFLATED) as z:
            for n in sorted(FILES):
                z.write(base / n, n)
    return {
        "stage": 1,
        "run": run,
        "sha256": digest(out),
        "rounds": 3,
        "budget": 3,
        "real_worker_requests": 0,
        "synthetic": True,
    }


def stage2(handoff, expected, run):
    require(digest(handoff) == expected, "handoff hash mismatch")
    with tempfile.TemporaryDirectory(prefix="fixture-stage2-") as t:
        base = Path(t)
        with zipfile.ZipFile(handoff) as z:
            require(len(z.infolist()) == len(FILES) and set(z.namelist()) == FILES, "unexpected handoff files")
            for info in z.infolist():
                require(info.file_size <= 16 * 1024 * 1024, "oversized fixture file")
                (base / info.filename).write_bytes(z.read(info))
        p = json.loads((base / "report.json").read_text())
        require(
            p["synthetic"] is True and p["run"] == run and p["stage"] == 1 and len(p["rows"]) == 3,
            "handoff metadata mismatch",
        )
        require(p["file_hashes"] == {n: digest(base / n) for n in FILES - {"report.json"}}, "handoff files mismatch")
        require(SHA.fullmatch(p["pin"]) is not None, "invalid pin")
        init(base)
        git(base / "private.git", "fetch", "--no-tags", str(base / "private.bundle"), PREFIX + "*:" + PREFIX + "*")
        git(base / "public.git", "fetch", "--no-tags", str(base / "public.bundle"), PIN + ":" + PIN)
        require(
            head(base) == p["pin"] and p["rows"][-1]["version"] == p["pin"] and charge(base) == 3,
            "handoff authority/ledger mismatch",
        )
        rows = rounds(base, p["rows"], 4, 6)
        # Independently execute the original uninterrupted baseline, with no handoff.
        baseline = json.loads(execute(sys.executable, str(PROBE), str(ROOT), timeout=180))
        keys = ("requests", "refused", "contains_A", "contains_B", "observations", "budget_charged", "unchanged")
        for a, b in zip(rows, baseline["continuous"], strict=True):
            require(all(a[k] == b[k] for k in keys), "split runner differs from continuous fixture")
        require(
            baseline["stale_version_rejected"] and not baseline["legacy_history_transfer_gap"], "baseline integrity"
        )
        return {
            "stage": 2,
            "run": run,
            "rounds": 6,
            "budget": charge(base),
            "real_worker_requests": 0,
            "synthetic": True,
            "continuous_match": True,
            "rows": rows,
        }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("stage", choices=["1", "2"])
    p.add_argument("handoff", type=Path)
    p.add_argument("--run", required=True)
    p.add_argument("--sha256")
    a = p.parse_args()
    require(re.fullmatch(r"[a-zA-Z0-9-]{1,80}", a.run), "invalid fixture run id")
    if a.stage == "1":
        r = stage1(a.handoff.resolve(), a.run)
    else:
        require(a.sha256 and re.fullmatch(r"[0-9a-f]{64}", a.sha256), "expected SHA-256 required")
        r = stage2(a.handoff.resolve(), a.sha256, a.run)
    print(json.dumps(r, indent=2))


if __name__ == "__main__":
    main()
