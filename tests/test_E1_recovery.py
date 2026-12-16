"""Actual disposable Git repositories; no external service calls."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from gate_budget import BRANCH, BudgetError, GitStore
from tests.test_E1_cloud import git, grant
from tests.test_E1_cloud import setup as setup_fixture
from tests.test_integration import server as server_fixture

setup = setup_fixture
server = server_fixture


def corrupt(a, clock, payload):
    store = GitStore(a)
    parent = clock.sample()[0]
    blob = store.git("hash-object", "-w", "--stdin", input=payload).stdout.strip()
    tree = store.git("mktree", input=f"100644 blob {blob}\tbudget.json\n").stdout.strip()
    commit = store.git("commit-tree", tree, "-p", parent, input="corruption fixture\n").stdout.strip()
    store.git("push", "origin", f"{commit}:{BRANCH}")
    return commit


@pytest.mark.parametrize("payload", ["not json", "{}", '{"version": 1, "last": 0, "cooldown": 0, "entries": {}}'])
def test_damaged_ledger_wait_then_resume(setup, payload):
    r, a, b, clock, anchor, make = setup
    assert grant(make(), 999) == 999
    tip = corrupt(a, clock, payload)
    with pytest.raises(BudgetError):
        grant(make(b), 1)
    result = make(b).store.quarantine_existing(tip, writers_stopped=True)
    assert result["granted"] == 0
    assert git(r, "rev-parse", BRANCH).stdout.strip() == result["commit"]
    assert git(r, "rev-parse", result["commit"] + "^").stdout.strip() == tip
    assert make(a).reserve(1)[1] == 0
    clock.stamp = result["not_before"] - 1
    assert make(b).reserve(1)[1] == 0
    clock.stamp += 1
    assert grant(make(a), 1000) == 1000
    assert grant(make(b), 1) == 0


def test_pending_old_lease_cannot_release_hold(setup):
    _, a, b, clock, _, make = setup
    old, n, _ = make().reserve(999)
    assert n == 999
    tip = corrupt(a, clock, "{}")
    make(b).store.quarantine_existing(tip, writers_stopped=True)
    with pytest.raises(BudgetError):
        make(a).finish(old, 0)
    assert make(b).reserve(1)[1] == 0


def test_requires_freeze_and_exact_tip(setup):
    _, a, _, clock, anchor, make = setup
    assert grant(make(), 999) == 999
    tip = corrupt(a, clock, "{}")
    with pytest.raises(BudgetError):
        make().store.quarantine_existing(tip)
    with pytest.raises(BudgetError):
        make().store.quarantine_existing(anchor, writers_stopped=True)
    assert clock.sample()[0] == tip


def test_missing_branch_not_recreated(setup):
    r, _, _, clock, anchor, make = setup
    git(r, "update-ref", "-d", BRANCH)
    with pytest.raises(BudgetError):
        make().store.quarantine_existing(anchor, writers_stopped=True)
    assert git(r, "rev-parse", BRANCH, check=False).returncode


def test_recovery_time_stale_no_commit(setup):
    _, a, _, clock, _, make = setup
    tip = corrupt(a, clock, "{}")
    store = make().store
    store.monotonic = lambda: clock.mono + 31
    with pytest.raises(BudgetError):
        store.quarantine_existing(tip, writers_stopped=True)
    assert clock.sample()[0] == tip


def test_two_recovery_writers_only_one_commit(setup):
    _, a, b, clock, _, make = setup
    tip = corrupt(a, clock, "{}")

    def worker(cwd):
        try:
            return make(cwd).store.quarantine_existing(tip, writers_stopped=True)
        except BudgetError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(worker, (a, b)))
    # Identical concurrent commits can share the same SHA; no grants in either case.
    assert any(results)
    assert all(not x or x["granted"] == 0 for x in results)
    assert len({x["commit"] for x in results if x}) == 1
    assert make().reserve(1)[1] == 0


def test_main_preserves_output_during_recovery(setup, server, monkeypatch, tmp_path):
    """Real main and local Git; GitHub identity and server time are mocked."""
    import shutil
    import time
    from pathlib import Path
    from unittest.mock import Mock

    import vpngate as v
    from gate_budget_cloud import GitHubAuthority
    from tests.test_integration import CHECK_OK, make_csv, prepare_env

    _, a, _, clock, anchor, make = setup
    shutil.copytree(Path(v.__file__).parent / "web", a / "web")
    monkeypatch.setattr(v, "REPO_DIR", str(a))
    pub = tmp_path / "public"
    prepare_env(
        monkeypatch,
        server(make_csv(), CHECK_OK),
        pub,
        GATE_BUDGET_BACKEND="git",
        GATE_CLOUD_BUDGET="true",
        GATE_CLOUD_RULES_VERIFIED="true",
        GATE_CLOUD_ANCHOR=anchor,
        GATE_GITHUB_TOKEN="fixture-token",
    )
    real_git = GitStore.git

    def redirected_identity(self, *args, **kwargs):
        if args in [("remote", "get-url", "origin"), ("remote", "get-url", "--push", "origin")]:
            return type("Output", (), {"stdout": "https://github.com/owner/repo.git\n"})()
        return real_git(self, *args, **kwargs)

    monkeypatch.setattr(GitStore, "git", redirected_identity)
    monkeypatch.setattr(GitHubAuthority, "sample", lambda self: (clock.sample()[0], clock.stamp, time.monotonic()))
    checks = Mock(wraps=v.check_all)
    monkeypatch.setattr(v, "check_all", checks)
    v.main()
    assert checks.call_count == 1
    before = {p.name: p.read_bytes() for p in pub.iterdir() if p.is_file()}
    assert "nodes.txt" in before
    tip = corrupt(a, clock, "{}")
    with pytest.raises(SystemExit):
        v.main()
    assert checks.call_count == 1
    assert {p.name: p.read_bytes() for p in pub.iterdir() if p.is_file()} == before
    hold = make().store.quarantine_existing(tip, writers_stopped=True)
    clock.stamp = hold["not_before"] - 1
    with pytest.raises(SystemExit):
        v.main()
    assert checks.call_count == 1
    assert {p.name: p.read_bytes() for p in pub.iterdir() if p.is_file()} == before
    clock.stamp += 1
    v.main()
    assert checks.call_count == 2
