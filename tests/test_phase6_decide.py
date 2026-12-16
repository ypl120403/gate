import copy

import pytest

from gate_budget import Budget, LocalStore
from gate_decide import evaluate
from gate_measure import measure, summarize

NOW = 1000000


def batch(route, at, times, context="test", mismatch=False):
    samples = [
        {"ok": False, "error": "fixture"}
        if x is None
        else {
            "ok": True,
            "observed_ip": "8.8.8.8",
            "timing_ms": dict(
                time_namelookup=0, time_connect=1, time_appconnect=2, time_starttransfer=x, time_total=x + 1
            ),
        }
        for x in times
    ]
    return {
        "route": route,
        "context": context,
        "report": {
            "status": "completed",
            "requested_samples": len(samples),
            "observed_at": at,
            "endpoint_sha256": "a" * 64,
            "mode": "ip",
            "measurement_scope": "operator_host_only",
            "path": "local_http_proxy",
            "samples": samples,
            "summary": summarize(samples, "1.1.1.1" if mismatch else None),
        },
    }


def series(route, times, count=3, **kwargs):
    return [batch(route, NOW - 180 + i * 60, times, **kwargs) for i in range(count)]


def decide(rows):
    return evaluate(rows, now=NOW, incumbent="base")


def test_stability_before_latency():
    r = decide(series("base", [50] * 5) + series("fast", [None, 5, 5, 5, 5]) + series("better", [30] * 5))
    assert r["review_candidate"] == "better" and not r["routes"]["fast"]["eligible"]
    assert not r["automatic_switch"] and not r["route_identity_verified"]


def test_abstain_small_or_unstable_incumbent():
    assert decide(series("better", [10] * 5))["reason"] == "incumbent_evidence_insufficient"
    assert decide(series("base", [50] * 5, count=1) + series("better", [10] * 5))["review_candidate"] == "base"


def test_abstain_mismatch_and_tiny_improvement():
    r = decide(series("base", [50] * 5) + series("fast", [10] * 5, mismatch=True) + series("tiny", [48] * 5))
    assert r["review_candidate"] == "base" and not r["routes"]["fast"]["eligible"]


def test_expired_reports_and_tail():
    r = series("base", [50] * 5) + series("fast", [5] * 5)
    for row in r[3:]:
        row["report"]["observed_at"] -= 86400
    result = decide(r)
    assert set(result["routes"]) == {"base"} and result["routes"]["base"]["ttfb_p95_ms"] is None


@pytest.mark.parametrize(
    "mutation", ["duplicate", "context", "endpoint", "negative", "identity", "overlap", "count", "nan"]
)
def test_bad_inputs(mutation):
    r = series("base", [50] * 5)
    if mutation == "duplicate":
        r.append(copy.deepcopy(r[0]))
    if mutation == "context":
        r[-1]["context"] = "other"
    if mutation == "endpoint":
        r[-1]["report"]["endpoint_sha256"] = "b" * 64
    if mutation == "negative":
        r[-1]["report"]["samples"][0]["timing_ms"]["time_starttransfer"] = -1
    if mutation == "identity":
        r[-1]["report"]["summary"]["route_identity_verified"] = True
    if mutation == "overlap":
        r[-1]["report"]["observed_at"] -= 59
    if mutation == "count":
        r[-1]["report"]["requested_samples"] = 10
    if mutation == "nan":
        r[-1]["report"]["samples"][0]["timing_ms"]["time_starttransfer"] = float("nan")
    with pytest.raises(ValueError):
        decide(r)


def test_subquota_persists_and_detection_still_available(tmp_path):
    p = tmp_path / "budget.db"
    b = Budget(LocalStore(p), 1000, clock=lambda: NOW)
    k, n, _ = b.reserve(100, purpose="measurement", measurement_limit=100)
    assert n == 100
    b.finish(k, 100)
    b = Budget(LocalStore(p), 1000, clock=lambda: NOW + 1)
    assert b.reserve(1, purpose="measurement", measurement_limit=100)[2] == "measurement_quota"
    k, n, _ = b.reserve(1000)
    assert n == 900
    b.finish(k, 900)
    assert b.reserve(1)[2] == "budget_exhausted"


def test_measurement_crash_reservation_counts(tmp_path):
    p = tmp_path / "budget.db"
    b = Budget(LocalStore(p), 1000, clock=lambda: NOW)
    assert b.reserve(100, purpose="measurement", measurement_limit=100)[1] == 100
    b = Budget(LocalStore(p), 1000, clock=lambda: NOW + 3601)
    assert b.reserve(1, purpose="measurement", measurement_limit=100)[2] == "measurement_quota"


def test_measurement_quota_enforced_before_probe(tmp_path):
    b = Budget(LocalStore(tmp_path / "budget.db"), 1000, clock=lambda: NOW)

    def forbidden(*args):
        raise AssertionError("unexpected request")

    r = measure(b, "https://example.invalid/ip", 3, probe=forbidden, measurement_limit=2)
    assert r["status"] == "measurement_quota" and not r["samples"]


def test_disjoint_windows_do_not_recommend():
    rows = series("base", [50] * 5) + series("better", [10] * 5)
    for r in rows[3:]:
        r["report"]["observed_at"] -= 400
    assert decide(rows)["review_candidate"] == "base"


def test_old_last_observation_ineligible():
    rows = series("base", [50] * 5) + series("better", [10] * 5)
    for r in rows[3:]:
        r["report"]["observed_at"] -= 900
    assert not decide(rows)["routes"]["better"]["eligible"]
