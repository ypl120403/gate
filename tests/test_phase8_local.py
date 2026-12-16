import hashlib

import pytest

from gate_budget import Budget, BudgetError, LocalStore
from gate_local import preflight
from gate_measure import measure


def test_split_lanes(tmp_path):
    b = Budget(LocalStore(tmp_path / "ledger"), clock=lambda: 100000)
    k, n, _ = b.reserve(4, purpose="measurement", measurement_limit=100, pace_seconds=3600, split_pace=True)
    assert n == 4
    b.finish(k, n)
    k, n, _ = b.reserve(200, pace_seconds=3600, split_pace=True)
    assert n == 36
    b.finish(k, n)
    assert b.reserve(1, pace_seconds=3600, split_pace=True)[2] == "paced"
    assert b.reserve(1, purpose="measurement", pace_seconds=3600, split_pace=True)[2] == "paced"


def test_detection_first(tmp_path):
    b = Budget(LocalStore(tmp_path / "ledger"), clock=lambda: 100000)
    k, n, _ = b.reserve(200, pace_seconds=3600, split_pace=True)
    assert n == 36
    b.finish(k, n)
    k, n, _ = b.reserve(4, purpose="measurement", pace_seconds=3600, split_pace=True)
    assert n == 4
    b.finish(k, n)


def test_no_minimum_bypass(tmp_path):
    b = Budget(LocalStore(tmp_path / "ledger"), limit=10, clock=lambda: 100000)
    assert b.reserve(1, purpose="measurement", pace_seconds=1800, split_pace=True)[2] == "paced"
    with pytest.raises(BudgetError):
        b.reserve(1, split_pace=True)


def test_measurement_pacing(tmp_path):
    b = Budget(LocalStore(tmp_path / "ledger"), clock=lambda: 100000)
    calls = []

    def probe(*args):
        calls.append(1)
        return {"ok": False, "error": "fixture"}

    r = measure(b, "https://example.invalid/ip", count=5, probe=probe, measurement_limit=100, shared_pace_minutes=60)
    assert r["status"] == "paced" and not calls
    r = measure(b, "https://example.invalid/ip", count=3, probe=probe, measurement_limit=100, shared_pace_minutes=60)
    assert len(calls) == 3


def test_preflight_readonly(tmp_path, monkeypatch):
    import gate_local

    monkeypatch.setattr(gate_local, "check_curl", lambda: None)
    ledger = tmp_path / "ledger"
    b = Budget(LocalStore(ledger), clock=lambda: 100000)
    k, n, _ = b.reserve(1)
    b.finish(k, n)
    before = hashlib.sha256(ledger.read_bytes()).hexdigest()
    out = tmp_path / "private.json"
    result = preflight(ledger, out, tmp_path / "public", "https://example.invalid/ip", 10808)
    assert result["network_requests"] == 0 and not result["route_identity_verified"]
    assert hashlib.sha256(ledger.read_bytes()).hexdigest() == before and not out.exists()


@pytest.mark.parametrize("case", ["missing", "public", "existing", "badurl", "badport"])
def test_preflight_refuses(tmp_path, monkeypatch, case):
    import gate_local

    monkeypatch.setattr(gate_local, "check_curl", lambda: None)
    ledger = tmp_path / "ledger"
    b = Budget(LocalStore(ledger), clock=lambda: 100000)
    k, n, _ = b.reserve(1)
    b.finish(k, n)
    public = tmp_path / "public"
    public.mkdir()
    out = tmp_path / "private.json"
    url = "https://example.invalid/ip"
    port = 10808
    if case == "missing":
        ledger = tmp_path / "missing"
    if case == "public":
        out = public / "report.json"
    if case == "existing":
        out.touch()
    if case == "badurl":
        url = "http://example.invalid/ip"
    if case == "badport":
        port = 0
    with pytest.raises(ValueError):
        preflight(ledger, out, public, url, port)
