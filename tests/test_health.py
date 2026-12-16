from copy import deepcopy

import pytest

from gate_budget import CLOUD_MARGIN, WINDOW, Budget, BudgetError, LocalStore, empty
from gate_health import repository_status, snapshot, storage


def test_reporting_does_not_release_or_disclose():
    d = empty()
    d.update(last=42, entries={"private-id": dict(count=76, active=True, at=42, purpose="detection")})
    before = deepcopy(d)
    assert snapshot(d, 42)["blockers"] == ["active_run"]
    assert snapshot(d, 3702)["budget_headroom"] == 924
    assert snapshot(d, 42 + WINDOW + CLOUD_MARGIN)["budget_headroom"] == 1000
    assert "private-id" not in str(snapshot(d, 42))
    with pytest.raises(BudgetError):
        snapshot(d, 41)
    assert before == d


def test_storage_missing_and_growth():
    class Fake:
        repo = "test/example"

        def get(self, path):
            return {"full_name": self.repo, "private": False, "size": 8}, 1, 1

    assert repository_status(Fake())["alert"] == "unknown"
    assert storage(8)["delta_kib"] is None
    assert storage(40000, 8)["alert"]
    with pytest.raises(ValueError):
        storage(False)


def test_study_margin(tmp_path):
    # Worst case 13 full study rounds within the accounting horizon.
    now = 1797494369
    b = Budget(LocalStore(tmp_path / "ledger.db"), 1000, clock=lambda: now, expiry_margin=CLOUD_MARGIN)
    b.store.update(lambda s: s.update(cooldown=now, recovery={"not_before": now}))
    for i in range(13):
        k, n, _ = b.reserve(76, pace_seconds=7200)
        assert n == 76
        b.finish(k, n)
        assert b.reserve(1, purpose="measurement")[2] == ("outside_study_gap" if i < 12 else "budget_exhausted")
        if i < 3:
            now += 1800
            key, n, _ = b.reserve(4, minimum=4, purpose="measurement", measurement_limit=12, pace_seconds=7200)
            assert n == 4
            b.finish(key, n)
            assert b.reserve(1, purpose="measurement")[2] == "study_margin"
        elif i == 3:
            now += 1800
            assert b.reserve(1, purpose="measurement")[2] == "measurement_quota"
            now -= 1800
        if i < 12:
            now += 5400 if i < 3 else 7200
    assert b.reserve(1, purpose="measurement", measurement_limit=12)[1] == 0
