import concurrent.futures
import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from gate_budget import BRANCH, WINDOW, Budget, BudgetError, GitStore, LocalStore
from gate_budget_guard import GuardedStore, configured_budget

T = 1800000000


class Clock:
    boot = "boot-a"
    ns = 10_000_000_000

    def __call__(self):
        return self.boot, self.ns

    def advance(self, seconds):
        self.ns += seconds * 1_000_000_000


def grant(b, n):
    key, count, _ = b.reserve(n, minimum=n)
    if key:
        b.finish(key, count)
    return count


@pytest.fixture
def setup(tmp_path):
    p = tmp_path / "ledger"
    a = tmp_path / "anchor"
    c = Clock()
    old = Budget(LocalStore(p), clock=lambda: T)
    assert grant(old, 1) == 1
    g = GuardedStore(LocalStore(p), a, sample=c)
    g.migrate_existing()
    return p, a, c, g, Budget(g, clock=g.clock)


def test_migration_preserves_used(setup):
    p, a, c, g, b = setup
    assert grant(b, 1000) == 0
    assert grant(b, 999) == 999
    assert grant(b, 1) == 0
    c.advance(WINDOW)
    assert grant(b, 1000) == 1000


@pytest.mark.parametrize(
    "fault", ["missing", "rollback", "empty", "row", "table", "missing_anchor", "reboot", "monotonic_backward"]
)
def test_fail_closed(setup, tmp_path, fault):
    p, a, c, g, b = setup
    backup = tmp_path / "backup"
    shutil.copyfile(p, backup)
    assert grant(b, 999) == 999
    if fault == "missing":
        p.unlink()
    elif fault == "rollback":
        shutil.copyfile(backup, p)
    elif fault in ("empty", "row", "table"):
        with sqlite3.connect(p) as db:
            if fault == "empty":
                s = json.loads(db.execute("SELECT state FROM ledger").fetchone()[0])
                s["entries"] = {}
                db.execute("UPDATE ledger SET state=?", (json.dumps(s),))
            elif fault == "row":
                db.execute("DELETE FROM ledger")
            else:
                db.execute("DROP TABLE ledger")
    elif fault == "missing_anchor":
        a.unlink()
    elif fault == "reboot":
        c.boot = "other"
    else:
        c.ns -= 1
    with pytest.raises(BudgetError):
        grant(b, 999)


def test_wall_clock_ignored(setup, monkeypatch):
    _, _, c, _, b = setup
    assert grant(b, 999) == 999
    import gate_budget_guard

    monkeypatch.setattr(gate_budget_guard.time, "time", lambda: T + WINDOW * 10)
    c.advance(1)
    assert grant(b, 999) == 0
    monkeypatch.setattr(gate_budget_guard.time, "time", lambda: T - WINDOW * 10)
    c.advance(WINDOW)
    assert grant(b, 1000) == 1000


def test_no_implicit_bootstrap(tmp_path):
    g = GuardedStore(LocalStore(tmp_path / "no-ledger"), tmp_path / "anchor", sample=Clock())
    with pytest.raises(BudgetError):
        g.migrate_existing()
    assert not (tmp_path / "no-ledger").exists()
    with pytest.raises(BudgetError):
        g.migrate_existing()


def test_no_second_migration(setup):
    _, _, _, g, b = setup
    assert grant(b, 999) == 999
    with pytest.raises(BudgetError):
        g.migrate_existing()
    assert grant(b, 1) == 0


def test_concurrent_same_anchor(setup):
    p, a, c, g, b = setup

    def worker(_):
        s = GuardedStore(LocalStore(p), a, sample=c)
        return grant(Budget(s, clock=s.clock), 999)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(worker, range(8))) == 999


def test_shared_instance_thread_clock(setup):
    p, a, c, g, b = setup

    def worker(_):
        return grant(Budget(g, clock=g.clock), 999)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(worker, range(8))) == 999


def test_committed_mirror_anchor_failure(setup, monkeypatch):
    p, a, c, g, b = setup
    real = g._apply

    def fail_after_commit(fn, **kw):
        real(fn, **kw)
        raise BudgetError("injected after mirror commit")

    monkeypatch.setattr(g, "_apply", fail_after_commit)
    with pytest.raises(BudgetError):
        b.reserve(999)
    monkeypatch.setattr(g, "_apply", real)
    with pytest.raises(BudgetError):
        b.reserve(1)


def git(*args, cwd):
    return subprocess.check_output(["git", *map(str, args)], cwd=cwd, stderr=subprocess.STDOUT, text=True).strip()


def test_git_rollback_and_shared_clone(tmp_path):
    r = tmp_path / "remote.git"
    a = tmp_path / "a"
    b = tmp_path / "b"
    anchor = tmp_path / "authority"
    c = Clock()
    git("init", "--bare", r, cwd=tmp_path)
    git("clone", r, a, cwd=tmp_path)
    git("clone", r, b, cwd=tmp_path)
    assert grant(Budget(GitStore(a, init=True), clock=lambda: T), 1) == 1
    g = GuardedStore(GitStore(a), anchor, sample=c)
    g.migrate_existing()
    old = git("rev-parse", BRANCH, cwd=r)
    h = GuardedStore(GitStore(b), anchor, sample=c)
    assert grant(Budget(h, clock=h.clock), 999) == 999
    assert grant(Budget(g, clock=g.clock), 1) == 0
    git("update-ref", BRANCH, old, cwd=r)
    with pytest.raises(BudgetError):
        grant(Budget(g, clock=g.clock), 999)


def test_required_configuration(setup, monkeypatch, tmp_path):
    p, a, c, g, b = setup
    monkeypatch.setenv("GATE_BUDGET_REQUIRE_GUARD", "true")
    monkeypatch.delenv("GATE_BUDGET_GUARD_FILE", raising=False)
    with pytest.raises(BudgetError):
        configured_budget(LocalStore(p), 1000, tmp_path / "public")
    monkeypatch.setenv("GATE_BUDGET_GUARD_FILE", str(a))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(BudgetError):
        configured_budget(LocalStore(p), 1000, tmp_path / "public")
    monkeypatch.delenv("GITHUB_ACTIONS")
    monkeypatch.setenv("GATE_BUDGET_GUARD_FILE", str(tmp_path / "public" / "authority"))
    with pytest.raises(BudgetError):
        configured_budget(LocalStore(p), 1000, tmp_path / "public")


def test_configured_both_entries(setup, monkeypatch, tmp_path):
    import gate_budget_guard
    import gate_measure
    import vpngate

    p, a, c, g, b = setup
    monkeypatch.setenv("GATE_BUDGET_REQUIRE_GUARD", "true")
    monkeypatch.setenv("GATE_BUDGET_GUARD_FILE", str(a))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(gate_budget_guard, "boot_sample", c)
    d = vpngate.configured_budget(LocalStore(p), 1000, tmp_path / "public")
    m = gate_measure.configured_budget(LocalStore(p, require_initialized=True), 1000, tmp_path / "public")
    assert grant(d, 900) == 900
    k, n, _ = m.reserve(99, purpose="measurement", measurement_limit=100)
    assert n == 99
    m.finish(k, 99)
    assert grant(d, 1) == 0


def test_real_child_exit_after_reservation(tmp_path):
    p = tmp_path / "ledger"
    a = tmp_path / "anchor"
    assert grant(Budget(LocalStore(p), clock=lambda: T), 1) == 1
    g = GuardedStore(LocalStore(p), a)
    g.migrate_existing()
    code = "from gate_budget import Budget,LocalStore; from gate_budget_guard import GuardedStore; import sys,os; g=GuardedStore(LocalStore(sys.argv[1]),sys.argv[2]); assert Budget(g,clock=g.clock).reserve(999)[1]==999; os._exit(77)"
    r = subprocess.run([sys.executable, "-c", code, str(p), str(a)], cwd=Path(__file__).resolve().parents[1])
    assert r.returncode == 77
    assert grant(Budget(g, clock=g.clock), 1) == 0


def test_double_rollback_boundary(setup, tmp_path):
    # Negative-control demonstration, NOT a safety pass.
    p, a, c, g, b = setup
    x = tmp_path / "copy-p"
    y = tmp_path / "copy-a"
    shutil.copyfile(p, x)
    shutil.copyfile(a, y)
    assert grant(b, 999) == 999
    shutil.copyfile(x, p)
    shutil.copyfile(y, a)
    assert grant(b, 999) == 999


def test_git_rollback_during_push(tmp_path, monkeypatch):
    r = tmp_path / "remote.git"
    a = tmp_path / "a"
    c = Clock()
    anchor = tmp_path / "authority"
    git("init", "--bare", r, cwd=tmp_path)
    git("clone", r, a, cwd=tmp_path)
    assert grant(Budget(GitStore(a, init=True), clock=lambda: T), 1) == 1
    old = git("rev-parse", BRANCH, cwd=r)
    g = GuardedStore(GitStore(a), anchor, sample=c)
    g.migrate_existing()
    real = g.store.git
    done = False

    def race(*args, **kwargs):
        nonlocal done
        if args[0] == "push" and not done:
            done = True
            git("update-ref", BRANCH, old, cwd=r)
        return real(*args, **kwargs)

    monkeypatch.setattr(g.store, "git", race)
    with pytest.raises(BudgetError):
        grant(Budget(g, clock=g.clock), 999)
    assert git("rev-parse", BRANCH, cwd=r) == old
