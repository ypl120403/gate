"""Offline migration drill. Run from the project root with python -m acceptance.rehearse."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from gate_budget import CLOUD_MARGIN, RUN_WINDOW, WINDOW, Budget, BudgetError, LocalStore
from gate_budget_cloud import CloudStore
from gate_budget_recovery import quarantine
from pages_recovery import PAGES_FILES, restore_artifact

RELEASE = "ac56869613bee64ca00cdefcb58856df313aefc407c14c9f4000672638c3938f"


class SimulatedAuthority(CloudStore):
    """Substitute local SQLite commits and a simulated clock for GitHub."""

    def __init__(self, db, existing):
        self.local = LocalStore(db, require_initialized=existing)

    def update(self, fn):
        return self.local.update(fn)


def require(ok):
    if not ok:
        raise RuntimeError("offline rehearsal invariant violated")


def budget_drill(db):
    db.touch(exist_ok=False)
    now = 1800000000

    def runner(existing=True):
        return Budget(SimulatedAuthority(db, existing), clock=lambda: now, expiry_margin=CLOUD_MARGIN)

    first = runner(False)
    key, count, _ = first.reserve(200)
    require(count == 200)
    first.finish(key, 200)
    try:
        quarantine(first, writers_isolated=False)
    except BudgetError:
        pass
    else:
        raise RuntimeError("unsafe migration admitted")
    until = quarantine(first, writers_isolated=True)
    require(until - now >= WINDOW + 60)
    require(sum(e["count"] for e in first.store.update(lambda s: s["entries"]).values()) == 200)
    now = until - 1
    require(runner().reserve(1)[2] == "cooldown")
    now = until
    _, count, _ = runner().reserve(76)
    require(count == 76)
    # Simulate process loss before settlement. Another runner must wait.
    now += RUN_WINDOW + CLOUD_MARGIN - 1
    require(runner().reserve(1)[2] == "active_run")
    now += 1
    key, remaining, _ = runner().reserve(1000)
    require(remaining == 924)
    runner().finish(key, remaining)
    require(runner().reserve(1)[2] == "budget_exhausted")
    db.write_bytes(b"corrupt simulation")
    try:
        runner().reserve(1)
    except BudgetError:
        pass
    else:
        raise RuntimeError("corrupt ledger admitted")
    return {"post_crash_remaining": remaining, "corruption_blocked": True}


def snapshot(path):
    return {name: hashlib.sha256((path / name).read_bytes()).digest() for name in PAGES_FILES}


def rehearse(archive):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            result = budget_drill(root / "simulation.db")
        finally:
            gc.collect()  # Close SQLite cycles before Windows removes the temporary folder.
        old = root / "old"
        restore_artifact(archive, old, rollback_sha256=RELEASE)
        expected = snapshot(old)
        # Simulate a release pointer swap, not a live Pages deployment.
        current = root / "current"
        current.write_text("old")
        staged = root / "staged"
        staged.write_text("candidate")
        candidate = root / "candidate"
        candidate.mkdir()
        for name in PAGES_FILES:
            (candidate / name).write_bytes(b"synthetic outage")
        staged.replace(current)
        require(snapshot(root / current.read_text()) != expected)
        bad = root / "damaged.tar"
        bad.write_bytes(b"truncated")
        try:
            restore_artifact(bad, root / "invalid", rollback_sha256=RELEASE)
        except ValueError:
            require(not (root / "invalid").exists() and current.read_text() == "candidate")
        else:
            raise RuntimeError("damaged release accepted")
        restored = root / "restored"
        restore_artifact(archive, restored, rollback_sha256=RELEASE)
        require(snapshot(restored) == expected)
        staged.write_text("restored")
        staged.replace(current)
        require(snapshot(root / current.read_text()) == expected)
        return {**result, "restored_files": len(expected), "damaged_release_refused": True, "offline": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    print(json.dumps(rehearse(parser.parse_args().archive)))
