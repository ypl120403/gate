import pytest

from gate_budget import WINDOW, Budget, LocalStore


def test_measurement_does_not_advance_detection_epoch(tmp_path):
    path = tmp_path / "ledger"
    now = [100000]
    for epoch in range(7):
        b = Budget(LocalStore(path), clock=lambda: now[0])
        k, n, _ = b.reserve(4, purpose="measurement", pace_seconds=3600, split_pace=True)
        assert n == 4
        b.finish(k, n)
        b = Budget(LocalStore(path), clock=lambda: now[0])
        k, n, _ = b.reserve(36, pace_seconds=3600, split_pace=True)
        assert n == 36 and b.probe_epoch == epoch
        b.finish(k, n)
        now[0] += 3600


@pytest.mark.parametrize("limit,period,split", [(1000, 1800, True), (900, 3600, True), (1000, 0, False)])
def test_policy_conflict(tmp_path, limit, period, split):
    path = tmp_path / "ledger"
    b = Budget(LocalStore(path), clock=lambda: 100000)
    k, n, _ = b.reserve(4, purpose="measurement", pace_seconds=3600, split_pace=True)
    b.finish(k, n)
    b = Budget(LocalStore(path), limit=limit, clock=lambda: 100000)
    assert b.reserve(1, pace_seconds=period, split_pace=split)[2] == "policy_conflict"


def test_policy_transition(tmp_path):
    now = [100000]
    b = Budget(LocalStore(tmp_path / "ledger"), clock=lambda: now[0])
    k, n, _ = b.reserve(10)
    b.finish(k, n)
    assert b.reserve(4, pace_seconds=3600, split_pace=True)[2] == "policy_transition"
    now[0] += WINDOW
    k, n, _ = b.reserve(4, pace_seconds=3600, split_pace=True)
    assert n == 4
    b.finish(k, n)
    now[0] += WINDOW
    assert b.reserve(4)[1] == 4


def test_crash_and_cooldown_mixed(tmp_path):
    now = [100000]
    b = Budget(LocalStore(tmp_path / "ledger"), clock=lambda: now[0])
    k, n, _ = b.reserve(36, pace_seconds=3600, split_pace=True)
    assert n == 36 and b.reserve(4, purpose="measurement", pace_seconds=3600, split_pace=True)[2] == "active_run"
    now[0] += 3600
    k, n, _ = b.reserve(4, purpose="measurement", pace_seconds=3600, split_pace=True)
    b.finish(k, 2, cooldown=600)
    assert b.reserve(36, pace_seconds=3600, split_pace=True)[2] == "cooldown"
    now[0] += 600
    k, n, _ = b.reserve(36, pace_seconds=3600, split_pace=True)
    assert n == 36 and b.probe_epoch == 1
