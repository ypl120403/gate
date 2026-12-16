import json
from dataclasses import replace

import pytest

import gate_compare
import gate_trial as trial
import vpngate
from gate_planner import plan

NODES = [vpngate.Node(f"host{i}.invalid", 443, f"192.0.2.{i}", "Japan", "JP", i, 20 - i) for i in range(1, 12)]
SCOPE = "a" * 64


def checked(node, **kwargs):
    return {**vpngate.new_result(node), "request_submitted": True, "success": True, **kwargs}


@pytest.mark.parametrize("budget", [0, 1, 2, 3, 4, 7, 10, 21, 22, 40, 1000])
def test_balanced_budget_and_exact_priority(budget):
    nodes = NODES[::-1] + [NODES[0]]
    history = {
        f"{NODES[-1].host}:443": {"scope": SCOPE, "source_ip": NODES[-1].ip, "outcomes": [True], "last_seen": 1000}
    }
    for epoch in range(6):
        all_nodes, base, candidate = trial.choose_pair(nodes, history, budget, epoch, 1300, SCOPE)
        size = min(budget // 2, len(NODES))
        assert base == vpngate.prioritize(vpngate.dedupe_nodes(nodes))[:size]
        assert candidate == plan(NODES, history, size, epoch, 1300, SCOPE)
        assert {n.host for n in all_nodes} == {n.host for n in base + candidate}
        assert len({n.host for n in all_nodes}) == len(all_nodes) <= budget
        if size:
            assert all_nodes[0] == (candidate if epoch % 2 else base)[0]


def test_equal_arms_common_observation_no_refill():
    all_nodes, base, candidate = trial.choose_pair(NODES, {}, 6, 0, 100, SCOPE)
    assert all_nodes == base == candidate == NODES[:3]
    summary = trial.summarize_pair(base, candidate, [checked(n) for n in all_nodes])
    assert summary["comparable"] and summary["shared_successes"] == 3
    assert summary["union"]["submitted"] == 3
    assert summary["baseline"] == summary["candidate"] == summary["union"]


def test_privacy_and_scoring():
    a, b, c = NODES[:3]
    result = trial.summarize_pair(
        [a, b], [b, c], [checked(a, success=False, failure_code="reported_timeout"), checked(b), checked(c)]
    )
    assert result["comparable"] and result["union"]["worker_success"] == 2
    assert result["baseline"]["worker_success"] == result["shared_successes"] == 1
    assert result["candidate"]["worker_success"] == 2
    assert result["client_success_rate"] is result["measured_requests"] is result["cpu_exceeded"] is None
    assert not any(item in json.dumps(result) for item in ("host1.invalid", "192.0.2.", "vpn:vpn"))
    assert trial.cohort_sha256(NODES) == trial.cohort_sha256(NODES[::-1])
    assert trial.cohort_sha256(NODES) != trial.cohort_sha256([replace(a, ping=10)] + NODES[1:])


def test_mixed_incomplete_measurements():
    a, b, c, d, e, f = NODES[:6]
    results = [
        checked(a),
        checked(a),
        checked(b, request_submitted=False),
        checked(d, success=False, worker_error=True, failure_code="resource_limit"),
        checked(e, success=False, failure_code="deadline"),
        checked(replace(f, ip="192.0.2.125")),
    ]
    result = trial.summarize_pair([a, b, c], [d, e, f], results)
    assert not result["comparable"] and result["unexpected_rows"] == 1
    combined = result["union"]
    assert combined["not_submitted"] == combined["duplicate_subjects"] == 1
    assert combined["missing"] == combined["submitted"] == 2
    assert combined["service_errors"] == combined["resource_limit_signals"] == 1
    assert combined["worker_success"] == combined["confirmed_node_failures"] == combined["conclusive"] == 0


def test_multiple_ports_are_not_multiple_hosts():
    a = NODES[0]
    b = replace(a, port=1443)
    result = trial.summarize_pair([a], [b], [checked(a), checked(b)])
    assert result["union"]["worker_success"] == 2 and result["union"]["successful_hosts"] == 1


@pytest.mark.parametrize("budget", [True, -1, 8.5, 1001])
def test_bad_reservations_rejected(budget):
    with pytest.raises(ValueError):
        trial.choose_pair(NODES, {}, budget, 0, 100, SCOPE)


def test_multiple_trial_summaries_count_union_even_when_stopped():
    a, b, c = NODES[:3]
    rows = []
    for i, (arm, results) in enumerate(
        (
            ([a, b], [checked(a), checked(b)]),
            ([b, c], [checked(a, success=False, failure_code="reported_timeout"), checked(b), checked(c)]),
            ([b, c], [checked(b, success=False, worker_error=True, failure_code="resource_limit")]),
        )
    ):
        row = trial.summarize_pair([a, b], arm, results)
        row.update(
            run=str(i + 1),
            backend="legacy",
            cohort=trial.cohort_sha256(NODES),
            at=10000 + i * 3600,
            charged=len(results),
            send_attempts=len(results),
        )
        rows.append(row)
    result = gate_compare.trials(rows, as_of=20000)["windows"][24]
    assert result["runs"] == 3
    assert result["distinct_comparable_runs"] == result["fully_overlapping_runs"] == result["incomplete_runs"] == 1
    assert result["all_ledger_charged"] == result["all_send_attempts"] == 6
    assert result["candidate_minus_baseline_median_on_distinct_runs"] == 1
    assert result["comparable_worker_success"] == {"baseline": 3, "candidate": 4}
    assert result["all_resource_limit_signals"] == 1 and result["cpu_exceeded"] is None
    with pytest.raises(ValueError):
        gate_compare.trials([*rows, rows[0]], as_of=20000)
    rows[0]["charged"] = 1
    with pytest.raises(ValueError):
        gate_compare.trials(rows, as_of=20000)


def test_offline_pipeline_trial_settles_union_and_publishes_only_candidate(tmp_path, monkeypatch):
    from tests.helpers import FakeResponse
    from tests.test_integration import CHECK_OK, prepare_env
    from tests.test_phase1_resource_guard import Scenario

    monkeypatch.chdir(tmp_path)
    public = tmp_path / "public"
    prepare_env(
        monkeypatch,
        "http://127.0.0.1:9999",
        public,
        GATE_INCREMENTAL="true",
        GATE_PAIRED_TRIAL="true",
        PROBE_443="false",
        CHECK_REQUEST_BUDGET="6",
        GITHUB_RUN_ID="1234",
    )
    monkeypatch.setattr(vpngate, "collect_sstp_nodes", lambda *_: ([{}] * len(NODES), NODES, "fixture"))
    monkeypatch.setattr(trial, "plan", lambda ranked, history, size, *_: ranked[-size:])
    session = Scenario(lambda *_: FakeResponse(CHECK_OK))
    monkeypatch.setattr(vpngate, "make_session", lambda **_: session)
    vpngate.main()
    report = json.loads((tmp_path / "trial-summary.json").read_text())
    assert session.calls == report["send_attempts"] == report["charged"] == report["union"]["submitted"] == 6
    assert report["baseline"]["worker_success"] == report["candidate"]["worker_success"] == 3
    assert gate_compare.trials([report], as_of=report["at"])["windows"][24]["all_ledger_charged"] == 6
    pub = json.loads((public / "data.json").read_bytes())
    assert {n["host"] for g in pub["countries"].values() for n in g["nodes"]} == {n.host for n in NODES[-3:]}
