from dataclasses import replace

import pytest

import vpngate
from tests.helpers import make_config, run_check


@pytest.mark.parametrize("raw", ["a..b:443", "-a.test:443", "a-.test:443", "999.0.0.1:443"])
def test_invalid_endpoint_hosts(raw):
    assert vpngate.normalize_endpoint(raw) is None


def test_endpoint_equivalent_spellings_are_deduplicated():
    assert vpngate.parse_edge_hosts("ABC.test,abc.test:443,2001:0db8::1,[2001:db8::1]:443") == [
        "abc.test:443",
        "[2001:db8::1]:443",
    ]


@pytest.mark.parametrize("raw", ["nan", "inf", "-inf", "-0.1", "1.01"])
def test_invalid_success_ratio(monkeypatch, raw):
    monkeypatch.setenv("CHECK_WORKER", "fixture.invalid")
    monkeypatch.setenv("MIN_SUCCESS_RATIO", raw)
    with pytest.raises(vpngate.ConfigError):
        vpngate.Config.load()


@pytest.mark.parametrize("raw", ["nan", "inf", "-inf"])
def test_invalid_check_timeout(monkeypatch, raw):
    monkeypatch.setenv("CHECK_WORKER", "fixture.invalid")
    monkeypatch.setenv("CHECK_TIMEOUT", raw)
    with pytest.raises(vpngate.ConfigError):
        vpngate.Config.load()


@pytest.mark.parametrize("domain", ["fixture.invalid", "https://fixture.invalid/", "https://fixture.invalid/check"])
def test_domain_secret_accepts_complete_and_bare_addresses(monkeypatch, domain):
    monkeypatch.delenv("CHECK_WORKER", raising=False)
    monkeypatch.setenv("DOMAIN", domain)
    assert vpngate.Config.load().worker_base == "https://fixture.invalid/check?sstp=vpn:vpn@"


@pytest.mark.parametrize(
    "value",
    [
        "ftp://fixture.invalid",
        "https://user@fixture.invalid",
        "https://fixture.invalid:99999",
        "https://fixture.invalid/#frag",
        "https://a..test",
    ],
)
def test_invalid_worker_urls(value):
    with pytest.raises(vpngate.ConfigError):
        vpngate.normalize_worker_base(value)


def test_worker_query_keeps_sstp_last_and_accepts_legitimate_domain():
    assert vpngate.normalize_worker_base("https://your-service.invalid/check?sstp=vpn:vpn@&token=abc") == (
        "https://your-service.invalid/check?token=abc&sstp=vpn:vpn@"
    )


def test_flat_mirror_rows_with_host():
    row = {"host": "fixture", "ip": "192.0.2.1"}
    flat = vpngate.parse_mirror_json([row])
    assert len(flat) == 1
    assert flat == vpngate.parse_mirror_json({"servers": [row]})


@pytest.mark.parametrize(
    "raw,expected",
    [("20", 20), (12, 12), ("NaN", None), (float("inf"), None), (-1, None), (True, None), (None, None), ([], None)],
)
def test_worker_latency_normalized(raw, expected):
    result = run_check({"success": True, "responseTime": raw})
    assert result["success"]
    assert result["latency_ms"] == expected


def test_mixed_worker_latencies_can_be_sorted():
    results = []
    for index, raw in enumerate([12, "20", "NaN"]):
        result = run_check({"success": True, "responseTime": raw})
        result["host"] = f"fixture-{index}.invalid"
        results.append(result)
    data = vpngate.build_outputs(results, 3, 3, "fixture", 1, 0)
    assert [node["latency_ms"] for node in data["countries"]["JP"]["nodes"]] == [12, 20, None]


def test_non_datacenter_without_evidence_remains_unknown():
    assert vpngate.classify_network("", False) == "unknown"
    assert vpngate.classify_network("SOMEOCNETWORK", None) == "unknown"
    assert vpngate.classify_network("NTT EAST", False) == "residential"


def test_dynamic_entries_are_used_first(monkeypatch):
    cfg = make_config(edge_hosts=("static.invalid:443", "duplicate.invalid:443"), edge_priority="api")
    monkeypatch.setattr(vpngate, "fetch_optimal_endpoints", lambda *_: ["api.invalid:443", "duplicate.invalid:443"])
    assert vpngate.get_combined_edge_hosts(cfg, object()) == [
        "api.invalid:443",
        "duplicate.invalid:443",
        "static.invalid:443",
    ]


def test_direct_empty_subscription_preserves_outputs(tmp_path):
    path = tmp_path / "data.json"
    path.write_text("previous", encoding="utf-8")
    cfg = replace(make_config(), public_dir=str(tmp_path))
    with pytest.raises(SystemExit):
        vpngate.write_outputs({}, cfg, "")
    assert path.read_text(encoding="utf-8") == "previous"


def test_invalid_exit_country_falls_back_to_registered():
    result = run_check({"success": True, "exit": {"country_code": "invalid"}})
    data = vpngate.build_outputs([result], 1, 1, "fixture", 1, 0, group_by="exit")
    assert list(data["countries"]) == ["JP"]
    assert data["stats"]["country_mismatch"] == 0


def test_worker_address_removed_from_failure_summary():
    result = run_check({"success": False, "error": "HTTP 503 from w.example.net"})
    summary = vpngate.summarize_failures([result])
    assert "w.example.net" not in str(summary)
    assert summary == {vpngate.FAILURE_LABELS["check_failed"]: 1}


def test_endpoint_rejects_scoped_ipv6():
    assert vpngate.normalize_endpoint("fe80::1%eth0") is None
