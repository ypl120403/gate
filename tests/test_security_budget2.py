import pytest

from gate_budget import MEASUREMENT_BYTES_CAP, Budget, BudgetError, LocalStore, consume_pilot


def test_pause_and_stale_lease(tmp_path):
    t = [100000]
    store = LocalStore(tmp_path / "budget.db")
    b = Budget(store, clock=lambda: t[0], expiry_margin=60, hourly_cap=40)
    store.update(lambda d: d.update(operator={"paused": True}))
    assert b.reserve(1)[2] == "paused"
    store.update(lambda d: d.update(operator={"paused": False}))
    k, _, _ = b.reserve(40)
    t[0] += 3660
    with pytest.raises(BudgetError):
        b.finish(k, 0)
    assert b.reserve(1)[2] == "hard_hourly_cap"


def test_bytes_and_local_pilot(tmp_path):
    b = Budget(LocalStore(tmp_path / "budget.db"), hourly_cap=40)
    k, _, _ = b.reserve(1, purpose="measurement")
    with pytest.raises(BudgetError):
        consume_pilot()
    b.finish(k, 1)
    assert b.reserve(1, purpose="measurement", measurement_bytes=MEASUREMENT_BYTES_CAP)[2] == "measurement_byte_quota"
