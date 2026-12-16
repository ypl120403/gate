import pytest

from gate_decide import evaluate
from tests.test_phase6_decide import NOW, batch, series


def matched(route, ms, at=NOW - 10):
    rows = series(route, [ms] * 5)
    rows.append(batch(route, at, [ms] * 5))
    for r in rows:
        r["report"]["summary"]["expected_ip_comparison"] = "all_observed_match"
    return rows


def fail(error="curl_failure", code=28):
    r = batch("base", NOW - 10, [None] * 3)
    for row in r["report"]["samples"]:
        row.update(error=error, curl_code=code)
    return r


def ev(rows):
    return evaluate(rows, now=NOW, incumbent="base", quick_review=True)


def test_fresh_preview_preserves_normal():
    rows = matched("base", 50) + matched("good", 30)
    r = ev(rows)
    q = r.pop("quick_review")
    assert r == evaluate(rows, now=NOW, incumbent="base")
    assert q["candidate"] == "good" and q["new_requests"] == 0 and not q["automatic_switch"]


def test_emergency_after_transport_failure():
    rows = series("base", [50] * 5) + [fail()] + matched("good", 30)
    r = ev(rows)
    assert r["review_candidate"] == "base" and r["quick_review"]["candidate"] == "good"
    assert r["quick_review"]["reason"] == "transport_failure_review"


@pytest.mark.parametrize(
    "error,code", [("http_status", 503), ("curl_failure", 60), ("invalid_measurement", 0), ("proxy_connect_failed", 0)]
)
def test_no_emergency_for_other_errors(error, code):
    assert ev(series("base", [50] * 5) + [fail(error, code)] + matched("good", 30))["quick_review"]["candidate"] is None


@pytest.mark.parametrize(
    "kind", ["stale", "not_matched", "too_few", "unstable", "small_gain", "missing_base", "unpaired"]
)
def test_abstain(kind):
    base = matched("base", 50)
    good = matched("good", 30)
    if kind == "stale":
        good = good[:-1]
    if kind == "not_matched":
        good[-1]["report"]["summary"]["expected_ip_comparison"] = "not_compared"
    if kind == "too_few":
        good = good[-1:]
    if kind == "unstable":
        good[0]["report"]["samples"][0]["ok"] = False
    if kind == "small_gain":
        good = matched("good", 48)
    if kind == "missing_base":
        base = []
    if kind == "unpaired":
        base = matched("base", 50, at=NOW - 59)
        for r in base[:-1]:
            r["report"]["observed_at"] -= 30
        good = matched("good", 30, at=NOW - 1)
    assert ev(base + good)["quick_review"]["candidate"] is None


@pytest.mark.parametrize("kind", ["missing_ip", "different_ip", "incomplete"])
def test_reject_inconsistent_fresh_evidence(kind):
    rows = matched("base", 50) + matched("good", 30)
    report = rows[-1]["report"]
    if kind == "missing_ip":
        del report["samples"][0]["observed_ip"]
    if kind == "different_ip":
        report["samples"][0]["observed_ip"] = "1.1.1.1"
    if kind == "incomplete":
        report.update(status="stopped_early", requested_samples=6)
    assert ev(rows)["quick_review"]["candidate"] is None
