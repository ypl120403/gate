import json
from datetime import datetime, timedelta, timezone

import pytest

from gate_admin import assess, read_json, render, report
from gate_budget import empty

NOW = datetime(2026, 12, 15, 18, 15, tzinfo=timezone.utc)


def sample():
    ledger = empty()
    ledger.update(cooldown=253402300799, entries={"secret-key": {"at": 0, "count": 1000, "active": False}})
    return {
        "observed_at": NOW.isoformat(),
        "ledger": ledger,
        "pin": {"schema": 1, "status": "uninitialized", "generation": 0, "checkpoint_commit": None},
        "legacy": {"state": "active", "inflight_runs": 2},
        "secret": "<script>secret-token</script>",
    }


def test_frozen_snapshot():
    r = assess(sample(), NOW)
    assert r["budget_status"] == "frozen" and r["ledger_reserved"] == 1000
    assert r["pin_status"] == "uninitialized" and r["inflight_runs"] == 2
    assert r["production_authorized"] is False


@pytest.mark.parametrize("minutes", [-1, 31, 90])
def test_bad_time(minutes):
    s = sample()
    s["observed_at"] = (NOW - timedelta(minutes=minutes)).isoformat()
    r = assess(s, NOW)
    assert r["budget_status"] == "unknown" and r["ledger_reserved"] is None


@pytest.mark.parametrize("snapshot", [None, [], {}, {"observed_at": "bad"}, {"observed_at": 1}])
def test_missing_snapshot(snapshot):
    r = assess(snapshot, NOW)
    assert not r["production_authorized"] and r["ledger_reserved"] is None


def test_invalid_ledger():
    s = sample()
    s["ledger"]["entries"]["secret-key"]["count"] = 1001
    assert assess(s, NOW)["ledger_reserved"] is None


def test_no_authorization_and_no_leak():
    s = sample()
    s.update(cloud_full_verified=True, migration_verified=True)
    result = report(s, None, NOW)
    assert result["monitor"] is None and not result["production_authorized"]
    for output in (render(result), json.dumps(result)):
        assert "secret-token" not in output and "secret-key" not in output and "<script>" not in output


def test_legacy_unknown():
    s = sample()
    s["legacy"] = {"state": "malformed", "inflight_runs": True}
    r = assess(s, NOW)
    assert r["legacy_status"] == "unknown" and r["inflight_runs"] is None


def test_bounded_json(tmp_path):
    p = tmp_path / "data"
    p.write_text('{"a": 1}')
    assert read_json(p)["a"] == 1
    with pytest.raises(ValueError):
        read_json(p, 2)


def test_empty_monitor():
    r = report(sample(), [], NOW)
    assert r["monitor"]["normal_metric_runs"] == 0 and r["monitor"]["publication_age_hours"] is None


def test_cloud_summary():
    from gate_admin import assess_cloud

    s = {
        "observed_at": NOW.isoformat(),
        "budget": "frozen",
        "ledger_reserved": 1000,
        "pin": "uninitialized",
        "generation": 0,
        "legacy_state": "active",
        "inflight_count": 0,
        "cloud_full_verified": True,
        "migration_verified": True,
        "production_authorized": True,
    }
    r = assess_cloud(s, NOW)
    assert r["source"] == "cloud_summary" and r["budget_status"] == "frozen"
    assert r["inflight_runs"] == 0 and r["active_reservations"] is None
    assert not r["cloud_full_verified"] and not r["production_authorized"]
    h = render(r)
    assert "旧工作流仍启用" in h and "报告生成时间" in h


def test_cloud_aggregate_invalid():
    from gate_admin import assess_cloud

    r = assess_cloud(
        {
            "observed_at": NOW.isoformat(),
            "budget": "frozen",
            "ledger_reserved": 1001,
            "pin": "uninitialized",
            "generation": True,
            "inflight_count": -1,
        },
        NOW,
    )
    assert r["budget_status"] == "unknown" and r["pin_status"] == "unknown"
    assert r["inflight_runs"] is None


def test_snapshot_not_mutated():
    s = sample()
    s["ledger"].pop("epoch")
    assess(s, NOW)
    assert "epoch" not in s["ledger"]


def test_local_report_shows_timed_hold_until_boundary_but_never_authorizes():
    s = sample()
    end = NOW + timedelta(minutes=12)
    s["ledger"]["cooldown"] = int(end.timestamp())
    held = assess(s, NOW)
    assert held["budget_status"] == "cooldown"
    assert held["budget_hold_until"] == end.isoformat()
    assert end.isoformat() in render(held)
    expired = assess(s, end)
    assert expired["budget_status"] == "recorded_not_authorized"
    assert expired["budget_hold_until"] is None
    assert expired["ledger_reserved"] == 1000
    assert expired["production_authorized"] is False


def test_cloud_hold_uses_observed_timestamp_but_ages_out_without_authorizing():
    from gate_admin import assess_cloud

    end = NOW + timedelta(minutes=12)
    snapshot = {
        "observed_at": NOW.isoformat(),
        "budget": "cooldown",
        "budget_hold_until": end.isoformat(),
        "ledger_reserved": 1000,
    }
    held = assess_cloud(snapshot, NOW)
    assert held["budget_status"] == "cooldown"
    assert held["budget_hold_until"] == end.isoformat()
    expired = assess_cloud(snapshot, end)
    assert expired["budget_status"] == "recorded_not_authorized"
    assert not expired["production_authorized"]
    assert assess_cloud(snapshot, NOW + timedelta(minutes=31))["budget_status"] == "unknown"
    for invalid in ("unknown", NOW.isoformat(), "2026-12-15T20:00:00"):
        assert assess_cloud(dict(snapshot, budget_hold_until=invalid), NOW)["budget_status"] == "unknown"


def test_cloud_preflight_uses_same_readonly_hold_status(monkeypatch, tmp_path, capsys):
    from datetime import datetime, timezone

    from acceptance import round4_cloud_preflight as preflight

    last = int(datetime.now(timezone.utc).timestamp())
    s = sample()["ledger"]
    s.update(last=last, cooldown=last + 1800)
    monkeypatch.setattr(preflight, "file", lambda name, _ref: s if name == "budget.json" else sample()["pin"])
    monkeypatch.setattr(
        preflight, "api", lambda path: {"total_count": 0} if "/runs?" in path else {"state": "disabled_manually"}
    )
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    preflight.main()
    result = json.loads(capsys.readouterr().out)
    assert result["budget"] == "cooldown"
    assert result["budget_hold_until"] == datetime.fromtimestamp(last + 1800, tz=timezone.utc).isoformat()
    assert not result["production_authorized"]
