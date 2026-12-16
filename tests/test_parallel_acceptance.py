"""Only local, synthetic data. No production authority or endpoint access."""

import json
import sqlite3

import pytest

import gate_checkpoint_bridge as bridge
from gate_budget import BRANCH, Budget, GitStore, LocalStore
from gate_budget_cloud import RECOVERY_WAIT, CloudStore
from tests.test_E1_cloud import Authority, git
from tests.test_E_backend_run import record
from tests.test_E_checkpoint_bridge import authority as authority_fixture
from tests.test_E_checkpoint_bridge import execute

authority = authority_fixture


def charged(path):
    with sqlite3.connect(path) as db:
        state = json.loads(db.execute("SELECT state FROM ledger WHERE id=1").fetchone()[0])
    return sum(row["count"] for row in state["entries"].values())


def test_failed_public_commit_does_not_refund_separate_budget(authority, tmp_path, monkeypatch):
    private, public, initial = authority
    ledger = tmp_path / "separate-budget.sqlite"
    reserve = Budget(LocalStore(ledger), clock=lambda: 1800000000)
    pin, prior = execute(authority, lambda _: False, first=True)

    def task(work):
        lease, count, _ = reserve.reserve(3)
        assert count == 3
        reserve.finish(lease, 3)
        record(work, "1", 11, publish=True)
        return True

    with monkeypatch.context() as m:

        def failed_pin(*args):
            raise bridge.BridgeError("synthetic publication handoff failure")

        m.setattr(public, "append_pin", failed_pin)
        with pytest.raises(bridge.BridgeError):
            execute((private, public, pin), task, now=11)
    assert public.read_pin()[0] == pin
    assert charged(ledger) == 3
    assert prior.publication is None
    _, result = execute((private, public, pin), lambda _: False, now=12)
    assert result.publication is None
    assert charged(ledger) == 3


def test_frozen_bootstrap_copy_never_grants_and_quarantine_is_conservative(tmp_path):
    # Exact schema/values from the real dormant ledger; only a disposable copy.
    snapshot = {
        "version": 1,
        "last": 0,
        "cooldown": 253402300799,
        "epoch": 0,
        "entries": {"bootstrap-hold": {"at": 0, "count": 1000, "active": False, "purpose": "legacy"}},
    }
    remote, a, b = (tmp_path / n for n in ("remote.git", "a", "b"))
    git(tmp_path, "init", "--bare", remote)
    git(tmp_path, "clone", remote, a)
    git(tmp_path, "clone", remote, b)
    git(remote, "config", "receive.denyNonFastForwards", "true")
    git(remote, "config", "receive.denyDeletes", "true")
    store = GitStore(a, init=True)
    store.update(lambda s: s.update(snapshot))
    clock = Authority(remote)
    anchor = clock.sample()[0]

    def make(cwd):
        cloud = CloudStore(GitStore(cwd), "fixture/repo", anchor, clock, monotonic=lambda: clock.mono)
        return Budget(cloud, clock=cloud.clock, expiry_margin=60)

    # Future mock wall-clock advancement still cannot lift the frozen deadline.
    for stamp in (1800000000, 1800000000 + 10 * RECOVERY_WAIT):
        clock.stamp = stamp
        assert make(a).reserve(1)[1] == 0
        assert make(b).reserve(1)[1] == 0
    # Without explicit isolation, recovery must be rejected and tip unchanged.
    tip = clock.sample()[0]
    from gate_budget import BudgetError

    with pytest.raises(BudgetError):
        make(a).store.quarantine_existing(tip, writers_stopped=False)
    assert clock.sample()[0] == tip
    # Simulated supervised recovery is NOT evidence of a real writer freeze.
    result = make(a).store.quarantine_existing(tip, writers_stopped=True)
    assert result["granted"] == 0
    assert result["not_before"] == clock.stamp + RECOVERY_WAIT
    clock.stamp = result["not_before"] - 1
    assert make(b).reserve(1)[1] == 0
    assert git(remote, "show", f"{BRANCH}:budget.json").stdout
