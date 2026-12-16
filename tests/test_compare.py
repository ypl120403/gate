import copy
import hashlib
import json
from datetime import datetime, timezone

import pytest

import gate_compare as compare
import vpngate

NOW = 1800000000


def arm(offset, **fields):
    t = NOW + offset
    return {
        "at": t,
        "backend": "legacy",
        "version": "1.2.7",
        "budget": 20,
        "submitted": 15,
        "worker_success": 6,
        "published": 5,
        "context_sha256": "a" * 64,
        "candidate_set_sha256": "b" * 64,
        "run_sha256": hashlib.sha256(str(t).encode()).hexdigest(),
        "records": [
            {
                "subject": "d" * 64,
                "route_identity_verified": True,
                "edge": "private.invalid:443",
                "expected_ip": "1.1.1.1",
                "samples": [
                    {
                        "observed_at": t + i,
                        "ok": True,
                        "observed_ip": "1.1.1.1",
                        "ttfb_ms": 140 + i,
                        "download_mbps": 30 + i,
                    }
                    for i in range(3)
                ]
                + [{"observed_at": t + 4, "ok": False}],
            }
        ],
        **fields,
    }


def pair(offset=0):
    return {
        "baseline": arm(offset),
        "candidate": arm(offset + 30, version="1.2.8-beta.1", submitted=14, cpu_exceeded=0),
    }


def test_nonzero_denominators_and_private_output():
    sample = pair()
    sample["candidate"]["records"][0]["samples"][0]["observed_ip"] = "8.8.8.8"
    result = compare.paired([sample], as_of=NOW + 300)
    report = result["windows"][24]
    old, new = report["baseline"], report["candidate"]
    assert old["client_success_rate"] == 0.75 and old["coverage_of_published"] == 0.2
    assert old["ttfb_ms_median"] == 141 and old["download_mbps_median"] == 31
    assert old["exit_consistency_rate"] == 1 and new["exit_consistency_rate"] == 0
    assert old["cpu_exceeded"] is None and new["cpu_exceeded"] == 0
    assert old["measured_requests"] is None and old["ledger_charged"] is None
    assert "cpu_exceeded" not in report["paired_candidate_minus_baseline"]
    assert report["paired_candidate_minus_baseline"]["submitted"] == {"median": -1, "pairs": 1}
    for word in ["1.1.1.1", "8.8.8.8", "private.invalid", "d" * 64]:
        assert word not in json.dumps(result)


def test_absent_samples_remain_unknown():
    sample = pair()
    sample["candidate"].pop("records")
    result = compare.paired([sample], as_of=NOW + 300)["windows"][24]
    new = result["candidate"]
    assert new["client_success_rate"] is new["exit_consistency_rate"] is new["ttfb_ms_median"] is None
    assert "client_success_rate" not in result["paired_candidate_minus_baseline"]


def test_group_windows_without_inventing_uptime():
    records = [pair(-hours * 3600) for hours in (169, 80, 26, 22, 0)]
    result = compare.paired(records, as_of=NOW + 300)["windows"]
    assert [result[h]["pairs"] for h in (24, 72, 168)] == [2, 3, 4]
    assert result[168]["sampled_utc_hours"] == 4
    assert result[168]["span_hours"] == 80
    assert result[72]["candidate"]["longitudinal_client"]["success_at_least_90pct"] == 0
    assert result[24]["candidate"]["longitudinal_client"]["success_at_least_90pct"] is None


@pytest.mark.parametrize(
    "key,value",
    [
        ("backend", "custom"),
        ("candidate_set_sha256", "c" * 64),
        ("context_sha256", "f" * 64),
        ("budget", 19),
        ("at", NOW + 301),
        ("at", NOW + 601),
        ("published", -1),
        ("ledger_charged", 1),
        ("submitted", 21),
        ("measured_requests", True),
        ("cpu_exceeded", -1),
    ],
)
def test_misaligned_inputs(key, value):
    record = pair()
    record["candidate"][key] = value
    with pytest.raises(ValueError):
        compare.paired([record], as_of=NOW + 600)


def test_duplicate_or_unbound_records():
    record = pair()
    with pytest.raises(ValueError):
        compare.paired([record, copy.deepcopy(record)], as_of=NOW + 300)
    duplicate = copy.deepcopy(record["baseline"]["records"])
    record["candidate"]["records"] = duplicate
    with pytest.raises(ValueError):
        compare.paired([record], as_of=NOW + 300)
    record["candidate"]["records"][0]["route_identity_verified"] = False
    with pytest.raises(ValueError):
        compare.paired([record], as_of=NOW + 300)


def test_replay_against_published_scope_only(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("comparison may not make network calls")

    monkeypatch.setattr(vpngate, "make_session", forbidden)
    files = []
    for n in range(3):
        node = {
            "host": "fixture.invalid",
            "port": 443,
            "ip": "192.0.2.1",
            "published": True,
            "request_submitted": True,
            "worker_error": False,
            "success": True,
            "failure_code": None,
            "exit": {"ip": "1.1.1.1"},
            "history_checks": 3,
            "history_successes": 2,
            "latency_ms": 334,
            "country": "Japan",
            "country_code": "JP",
            "residential": "unknown",
        }
        publication = vpngate.build_outputs([node], 2, 2, "fixture", 5, 0)
        publication["generated_at"] = datetime.fromtimestamp(NOW + n * 3600, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
        publication["build"] = {"version": "1.2.7", "commit": "a" * 12, "run_id": str(n + 1)}
        publication["stats"].update(published=1, submitted=2, checked=2)
        path = tmp_path / f"{n}.json"
        path.write_text(json.dumps(publication))
        files.append(path)
    report = compare.replay(files[::-1], vpngate.select_for_publish)
    assert report["worker_success_per_submission"] == 0.5
    assert report["unique_successful_subjects"] == 1
    assert [r["replay"]["candidate_repeated_current_only"] for r in report["runs"]] == [0, 1, 1]
    assert "fixture.invalid" not in json.dumps(report)
    with pytest.raises(ValueError):
        compare.replay(files + files, vpngate.select_for_publish)


def test_unpinned_source_forbidden(tmp_path):
    (tmp_path / "gate_history.py").write_text("raise AssertionError()")
    with pytest.raises(ValueError):
        compare.original_selector(tmp_path)
