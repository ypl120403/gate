import copy
import json
from concurrent.futures import Future
from pathlib import Path

import pytest

import gate_history
import vpngate
from tests.helpers import FakeResponse, make_config


def node_result(host, kind="unknown", success=True, latency=20, port=443, **kwargs):
    return {
        "host": host,
        "port": port,
        "country": "Japan",
        "country_code": "JP",
        "residential": kind,
        "success": success,
        "latency_ms": latency,
        **kwargs,
    }


def make_data(results):
    return vpngate.build_outputs(results, len(results), len(results), "fixture", 1, 0)


def test_unknown_quota_default_preserves_all_30_nodes():
    results = [node_result(f"unknown-{i}.invalid") for i in range(30)]
    results += [node_result(f"datacenter-{i}.invalid", "datacenter") for i in range(15)]
    data = make_data(results)
    selected = vpngate.select_for_publish(data, make_config(max_publish_total=0))
    assert len(selected) == 40
    assert sum(node["residential"] == "unknown" for _, node in selected) == 30
    assert sum(node["residential"] == "datacenter" for _, node in selected) == 10


def test_three_independent_quotas_and_duplicates():
    nodes = [
        node_result(f"{kind}-{index}.invalid", kind)
        for kind in ("residential", "datacenter", "unknown")
        for index in range(3)
    ]
    data = make_data([nodes[0], *nodes])
    cfg = make_config(max_residential_per_country=2, max_datacenter_per_country=1, max_unknown_per_country=3)
    selected = vpngate.select_for_publish(data, cfg)
    assert len(selected) == 6
    assert len({node["host"] for _, node in selected}) == 6


def test_publish_accounting_has_no_logging_side_effect(capsys):
    cfg = make_config(max_unknown_per_country=1)
    data = make_data([node_result("a.invalid"), node_result("b.invalid")])
    vpngate.record_publish_counts(data, cfg)
    before = copy.deepcopy(data)
    vpngate.log_country_table(data)
    assert data == before
    assert data["stats"]["published"] == data["countries"]["JP"]["published"] == 1
    assert "发布 1" in capsys.readouterr().out


def test_static_entries_first_by_default(monkeypatch):
    cfg = make_config(edge_hosts=("static.invalid:443", "duplicate.invalid:443"))
    monkeypatch.setattr(vpngate, "fetch_optimal_endpoints", lambda *_: ["api.invalid:443", "duplicate.invalid:443"])
    assert vpngate.get_combined_edge_hosts(cfg, object()) == [
        "static.invalid:443",
        "duplicate.invalid:443",
        "api.invalid:443",
    ]


def test_invalid_configured_entries_are_counted(capsys):
    assert vpngate.parse_edge_hosts("valid.invalid,cf_node.invalid,-a.invalid,,") == ["valid.invalid:443"]
    assert "2 个格式无效" in capsys.readouterr().out


def test_invalid_api_entries_are_counted(capsys):
    class Session:
        def get(self, *_args, **_kwargs):
            return FakeResponse(content=b"valid.invalid:443\ncf_node.invalid:443\nvalid.invalid:443\n")

    assert vpngate.fetch_optimal_endpoints(make_config(optimal_api="https://fixture.invalid"), Session()) == [
        "valid.invalid:443"
    ]
    assert "丢弃 1 个" in capsys.readouterr().out


def test_443_candidates_preserve_original_and_dedupe():
    nodes = [
        vpngate.Node("a.invalid", 8443, "", "", ""),
        vpngate.Node("a.invalid", 443, "", "", ""),
        vpngate.Node("b.invalid", 1194, "", "", ""),
    ]
    expanded = vpngate.expand_443_candidates(nodes)
    assert [(node.host, node.port) for node in expanded] == [
        ("a.invalid", 8443),
        ("a.invalid", 443),
        ("b.invalid", 1194),
        ("b.invalid", 443),
    ]


def test_historical_stability_changes_selection():
    stable = "stable.invalid"
    unstable = "unstable.invalid"
    history = {}
    now = 1_000_000
    for offset in range(4):
        history = gate_history.record_history(
            history,
            [
                node_result(stable, success=True),
                node_result(unstable, success=False),
            ],
            now + offset,
        )
    fresh = [node_result(unstable, latency=1), node_result(stable, latency=100)]
    gate_history.record_history(history, fresh, now + 4)
    selected = vpngate.select_for_publish(make_data(fresh), make_config(max_unknown_per_country=1))
    assert selected[0][1]["host"] == stable
    assert fresh[0]["history_successes"] == 1
    assert fresh[1]["history_successes"] == 5


def test_worker_errors_and_timeouts_do_not_penalize_history():
    now = 1_000_000
    history = gate_history.record_history({}, [node_result("test.invalid")], now)
    result = gate_history.record_history(
        history,
        [
            node_result("test.invalid", success=False, worker_error=True),
            node_result("test.invalid", success=False, error="整体检测超时，未完成"),
        ],
        now + 1,
    )
    assert result == history


def test_history_window_retention_and_io(tmp_path):
    now = 1_000_000
    history = {}
    for i in range(12):
        history = gate_history.record_history(history, [node_result("fixture.invalid", success=i % 2 == 0)], now + i)
    assert len(history["fixture.invalid:443"]["outcomes"]) == 8
    path = tmp_path / "history.json"
    path.write_text(json.dumps({"version": 1, "nodes": history}), encoding="utf-8")
    assert gate_history.load_history(str(tmp_path / "missing.json")) == {}
    assert gate_history.record_history(history, [], now + 12 + gate_history.RETENTION_SECONDS) == {}
    with pytest.raises(ValueError):
        path.write_text("{}", encoding="utf-8")
        gate_history.load_history(str(path))


def test_history_config_rejects_public_location(monkeypatch, tmp_path):
    monkeypatch.setenv("CHECK_WORKER", "fixture.invalid")
    monkeypatch.setenv("PUBLIC_DIR", str(tmp_path / "public"))
    monkeypatch.setenv("HISTORY_FILE", str(tmp_path / "public" / "history.json"))
    with pytest.raises(vpngate.ConfigError):
        vpngate.Config.load()


def test_completed_result_at_deadline_is_retained(monkeypatch):
    node = vpngate.Node("fixture.invalid", 443, "", "", "")
    future = Future()
    future.set_result(node_result(node.host))

    class Executor:
        def __init__(self, **kwargs):
            pass

        def submit(self, *args):
            return future

        def shutdown(self, **kwargs):
            pass

    def deadline(*args, **kwargs):
        raise TimeoutError()

    monkeypatch.setattr(vpngate, "ThreadPoolExecutor", Executor)
    monkeypatch.setattr(vpngate, "as_completed", deadline)
    results, timed_out = vpngate.check_all([node], object(), make_config())
    assert timed_out == 0
    assert results[0]["success"]


def test_submission_error_is_recorded_and_pool_is_cleaned(monkeypatch):
    closed = []

    class Executor:
        def __init__(self, **kwargs):
            pass

        def submit(self, *args):
            raise RuntimeError("executor shutdown")

        def shutdown(self, **kwargs):
            closed.append(kwargs)

    monkeypatch.setattr(vpngate, "ThreadPoolExecutor", Executor)
    results, timed_out = vpngate.check_all([vpngate.Node("fixture.invalid", 443, "", "", "")], object(), make_config())
    assert timed_out == 0
    assert results[0]["worker_error"]
    assert not results[0]["success"]
    assert closed == [{"wait": False, "cancel_futures": True}]


def test_production_workflow_has_schedule_and_durable_state_gate():
    root = Path(vpngate.REPO_DIR) / ".github/workflows"
    workflow = (root / "gate-production.yml").read_text(encoding="utf-8")
    retired = (root / "check.yml").read_text(encoding="utf-8")
    assert "cron: '47 * * * *'" in workflow
    assert "vars.GATE_PRODUCTION_ENABLED == 'true'" in workflow
    assert "GATE_CLOUD_BUDGET: 'true'" in workflow
    assert "GATE_INIT_BUDGET: 'false'" in workflow
    assert "gate_production.py --output staged-public" in workflow
    assert "needs: check" in workflow
    assert workflow.index("Verify authorities, perform bounded transaction") < workflow.index("Upload artifact")
    assert workflow.index("Reject stale publication before deployment") < workflow.index("Deploy to GitHub Pages")
    assert "schedule:" not in retired and "vpngate.py" not in retired
