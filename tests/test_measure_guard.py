"""Shared-ledger probes use local fixture repositories and no outbound network."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

import gate_budget as budget
import gate_measure as measurement
from gate_budget_cloud import CloudStore
from tests.test_E1_cloud import Authority, git

URL = "https://fixture.invalid/download"
MIB = budget.SAMPLE_BODY_CAP


def fail_probe(*args):
    pytest.fail("unexpected probe")


def rate_limit(*args):
    return {"ok": False, "status": 429}


@pytest.mark.parametrize("proxy", [None, 10808])
def test_offline_file_never_authorizes_external_probe(tmp_path, monkeypatch, proxy):
    path = tmp_path / "ledger"
    b = budget.Budget(budget.LocalStore(path))
    monkeypatch.setattr(measurement, "_curl_sample", fail_probe)
    kwargs = {} if not proxy else dict(proxy_port=proxy, isolated_client=True, worker_requests_per_sample=2)
    with pytest.raises(budget.BudgetError):
        measurement.measure(b, URL, **kwargs)
    with pytest.raises(budget.BudgetError):
        measurement.sample(URL, "ip", proxy_port=proxy)
    assert not path.exists()


def test_cli_rejects_standalone_ledger_before_curl(tmp_path, monkeypatch):
    path = tmp_path / "ledger"
    budget.LocalStore(path).update(lambda _: None)
    before = path.read_bytes()
    target = tmp_path / "report"
    monkeypatch.setattr(measurement, "check_curl", fail_probe)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "gate_measure.py",
            "--ledger-file",
            str(path),
            "--url",
            URL,
            "--proxy-port",
            "10808",
            "--output",
            str(target),
            "--authorized",
        ],
    )
    assert measurement.main() == 2
    assert not target.exists() and path.read_bytes() == before


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"isolated_client": True},
        {"worker_requests_per_sample": 1},
        {"isolated_client": True, "worker_requests_per_sample": True},
        {"isolated_client": True, "worker_requests_per_sample": 0},
    ],
)
def test_isolated_proxy_confirmation_before_network(tmp_path, monkeypatch, kwargs):
    monkeypatch.setattr(measurement, "_verify_authority", fail_probe)
    with pytest.raises(budget.BudgetError):
        measurement.measure(budget.Budget(budget.LocalStore(tmp_path / "ledger")), URL, proxy_port=10808, **kwargs)


def test_byte_window_and_early_errors(tmp_path):
    t = 1_800_000_000
    db = budget.LocalStore(tmp_path / "ledger")
    b = budget.Budget(db, clock=lambda: t)
    result = measurement.measure(b, URL, 2, "download", byte_limit=2 * MIB, probe=rate_limit)
    assert result["status"] == "stopped_early"
    assert result["accounting"]["body_bytes_reservation"] == 2 * MIB
    assert result["accounting"]["successful_body_bytes"] == 0
    assert result["accounting"]["wire_bytes"] is None
    t += budget.WINDOW - 1
    reopened = budget.Budget(db, clock=lambda: t)
    assert (
        measurement.measure(reopened, URL, 1, byte_limit=2 * MIB, probe=fail_probe)["status"]
        == "measurement_byte_quota"
    )
    assert reopened.reserve(1)[1] == 1
    t += 1
    # Existing detection lease blocks both types of work, even after byte expiry.
    assert measurement.measure(reopened, URL, 1, byte_limit=2 * MIB, probe=fail_probe)["status"] == "active_run"
    t += budget.RUN_WINDOW
    assert measurement.measure(reopened, URL, 1, byte_limit=2 * MIB, probe=rate_limit)["summary"]["attempts"] == 1


def test_measurement_crash_holds_bytes_and_requests(tmp_path):
    t = 1_800_000_000
    db = budget.LocalStore(tmp_path / "ledger")
    b = budget.Budget(db, clock=lambda: t)

    def crash(*args):
        raise RuntimeError("interrupted")

    with pytest.raises(RuntimeError):
        measurement.measure(b, URL, 3, "download", probe=crash)
    t += budget.RUN_WINDOW + 1
    assert (
        measurement.measure(b, URL, 1, "download", byte_limit=3 * MIB, probe=fail_probe)["status"]
        == "measurement_byte_quota"
    )
    assert b.reserve(1000)[1] == 997


def test_atomic_byte_cap_concurrent(tmp_path):
    db = budget.LocalStore(tmp_path / "ledger")

    def attempt(_):
        b = budget.Budget(db)
        return measurement.measure(b, URL, 1, "download", byte_limit=MIB, probe=rate_limit)["summary"]["attempts"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(attempt, range(8))) == 1


def test_pre_upgrade_samples_charge_maximum(tmp_path):
    b = budget.Budget(budget.LocalStore(tmp_path / "ledger"))
    key, _, _ = b.reserve(16, purpose="measurement", measurement_limit=100)
    b.finish(key, 16)
    assert measurement.measure(b, URL, 1, probe=fail_probe)["status"] == "measurement_byte_quota"
    with pytest.raises(budget.BudgetError):
        measurement.measure(b, URL, 1, probe=fail_probe, byte_limit=budget.MEASUREMENT_BYTES_CAP + 1)


@pytest.fixture
def shared(tmp_path, monkeypatch):
    remote = tmp_path / "remote.git"
    clone = tmp_path / "workspace"
    git(tmp_path, "init", "--bare", remote)
    git(tmp_path, "clone", remote, clone)
    api = Authority(remote)
    initial = budget.Budget(budget.GitStore(clone, init=True), clock=lambda: api.stamp)
    first, _, _ = initial.reserve(1)
    initial.finish(first, 1)
    anchor = api.sample()[0]
    cloud = CloudStore(budget.GitStore(clone), measurement.PUBLIC, anchor, api, monotonic=lambda: api.mono)
    b = budget.Budget(cloud, clock=cloud.clock, expiry_margin=budget.CLOUD_MARGIN)
    api.get = lambda path: ({"state": "disabled_manually", "total_count": 0}, api.stamp, api.mono)
    for k in ("GATE_CLOUD_RULES_VERIFIED", "GATE_WRITERS_ISOLATED", "GATE_CLOUD_BUDGET"):
        monkeypatch.setenv(k, "true")
    monkeypatch.setenv("GATE_CLOUD_REPOSITORY", measurement.PUBLIC)
    monkeypatch.setenv("GATE_CLOUD_ANCHOR", anchor)
    monkeypatch.setenv("GATE_INIT_BUDGET", "false")
    monkeypatch.setattr(measurement, "_curl_sample", fail_probe)
    monkeypatch.setattr(measurement, "check_curl", lambda: None)
    return b, remote, api


def migrate(b):
    key, _, _ = b.reserve(1)
    b.finish(key, 1)


def test_migration_and_legacy_must_be_verified(shared):
    b, remote, api = shared
    with pytest.raises(budget.BudgetError, match="pre-migration"):
        measurement.measure(b, URL)
    migrate(b)
    tip = api.sample()[0]
    api.get = lambda path: ({"state": "active"}, api.stamp, api.mono)
    with pytest.raises(budget.BudgetError, match="legacy workflow"):
        measurement.measure(b, URL)
    api.get = lambda path: ({"state": "disabled_manually", "total_count": 1}, api.stamp, api.mono)
    with pytest.raises(budget.BudgetError, match="legacy runs"):
        measurement.measure(b, URL)
    assert api.sample()[0] == tip


def test_shared_proxy_multiplier_before_any_probe(shared, monkeypatch):
    b, remote, api = shared
    migrate(b)
    attempts = []

    def observe(*args):
        active = json.loads(git(remote, "show", budget.BRANCH + ":budget.json").stdout)["entries"]
        entries = [e for e in active.values() if e["active"]]
        assert len(entries) == 1 and entries[0]["count"] == 9 and entries[0]["measurement_bytes"] == 3 * MIB
        attempts.append(1)
        return rate_limit()

    monkeypatch.setattr(measurement, "_curl_sample", observe)
    kwargs = dict(proxy_port=10808, isolated_client=True, worker_requests_per_sample=3)
    report = measurement.measure(b, URL, 3, "download", client_label="client-v1", site_label="siteA-wifi", **kwargs)
    assert len(attempts) == 1 and report["status"] == "stopped_early"
    accounting = report["accounting"]
    assert accounting["request_charge"] == 9 and accounting["ledger_total_after"] == 11
    assert accounting["worker_requests_observed"] is None
    assert report["context"]["operator_site"] == "siteA-wifi" and len(report["context_sha256"]) == 64
    assert report["summary"]["route_identity_verified"] is False
    assert measurement.measure(b, URL, 1, "download", **kwargs)["status"] == "cooldown"
    api.stamp += 3601
    assert (
        measurement.measure(b, URL, 1, "download", byte_limit=3 * MIB, **kwargs)["status"] == "measurement_byte_quota"
    )


def test_curl_only_receives_runtime_environment(monkeypatch):
    for key in ("EDGETUNNEL_PASSWORD", "GATE_GITHUB_TOKEN", "GATE_STATE_TOKEN", "http_proxy", "CURL_CA_BUNDLE"):
        monkeypatch.setenv(key, "fixture-canary")
    assert "fixture-canary" not in measurement.clean_env().values()


def test_context_labels_cannot_include_connection_strings(tmp_path):
    b = budget.Budget(budget.LocalStore(tmp_path / "budget"))
    with pytest.raises(ValueError):
        measurement.measure(b, URL, client_label="https://client.invalid/profile", probe=fail_probe)
