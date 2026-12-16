import base64

import pytest

import vpngate
from tests.helpers import make_config, run_check
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert vpngate.normalize_worker_base("abc.workers.dev") == "https://abc.workers.dev/check?sstp=vpn:vpn@"


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check") == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_classify_prefers_worker_flag():
    assert vpngate.classify_network("GOOGLE LLC", False) == "datacenter"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network(None, None) == "unknown"


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10},
                ],
            }
        }
    }


def test_build_nodes_text_caps_and_formats():
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("a.example.com:443#日本-住宅-01$sstp://vpn:vpn@a.opengw.net:443")
    assert lines[1].startswith("a.example.com:443#日本-机房-01$sstp://vpn:vpn@c.opengw.net:443")


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {
        "countries": {
            "XX": {
                "code": "XX",
                "name": "Bad#Name$X",
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
                    {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
                ],
            }
        }
    }
    cfg = make_config()
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert "#" in lines[0]
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {
            "host": "a.opengw.net",
            "port": 443,
            "success": True,
            "country": "Japan",
            "country_code": "JP",
            "residential": "residential",
            "latency_ms": 40,
            "worker_error": False,
        },
        {
            "host": "b.opengw.net",
            "port": 443,
            "success": True,
            "country": "Japan",
            "country_code": "JP",
            "residential": "datacenter",
            "latency_ms": 10,
            "worker_error": False,
        },
        {
            "host": "c.opengw.net",
            "port": 443,
            "success": False,
            "country": "Japan",
            "country_code": "JP",
            "residential": "unknown",
            "latency_ms": None,
            "worker_error": True,
        },
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    assert data["stats"]["success"] == 2
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    group = data["countries"]["JP"]
    assert group["count"] == 2
    assert group["residential"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data
    assert "worker_host" not in data
    assert data["stats"]["fail_reasons"] == {"未知": 1}


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp-*")) == []


# ---------------------------------------------------------------------------
# 回归：入口池、占位符、严格布尔、截止时间、配额、分组
# ---------------------------------------------------------------------------
def test_default_edge_hosts_are_all_valid_and_not_concatenated():
    assert "www.speedtest.net:443" in vpngate.DEFAULT_EDGE_HOSTS
    assert "saas.sin.fan:443" in vpngate.DEFAULT_EDGE_HOSTS
    for host in vpngate.DEFAULT_EDGE_HOSTS:
        assert vpngate.normalize_endpoint(host) == host


@pytest.mark.parametrize("raw", ["www.speedtest.net:443saas.sin.fan:443", "[bad:::]:443", "a:b:c"])
def test_normalize_endpoint_rejects_garbage_ipv6(raw):
    assert vpngate.normalize_endpoint(raw) is None


def test_placeholder_check_uses_hostname_not_substring():
    assert vpngate.normalize_worker_base("myexample.com").startswith("https://myexample.com/")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("check.example.com")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("example.com")


def test_normalize_worker_strips_duplicated_scheme():
    assert (
        vpngate.normalize_worker_base("https://https://abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


@pytest.mark.parametrize("value", ["false", "False", "0", 0, None, "", []])
def test_check_one_does_not_treat_falsey_strings_as_success(value):
    assert run_check({"success": value})["success"] is False


def test_check_one_accepts_true_and_numeric_asn():
    result = run_check(
        {"success": True, "exit": {"ip": "1.2.3.4", "country_code": "JP", "asn": 2516, "is_datacenter": False}}
    )
    assert result["success"] is True
    assert result["exit"]["asn"] == 2516
    assert result["residential"] == "unknown"


def test_check_one_marks_bad_payload_and_http_errors_as_worker_error():
    assert run_check(["not", "a", "dict"])["worker_error"] is True
    assert run_check({}, status_code=503)["error"] == "HTTP 503"
    assert run_check({}, error=RuntimeError("boom"))["worker_error"] is True


def test_summarize_failures_hides_exception_details():
    results = [
        {"success": False, "error": "ConnectionError: host='secret.workers.dev'"},
        {"success": False, "error": "ConnectionError: host='secret.workers.dev'"},
        {"success": False, "error": "HTTP 503"},
        {"success": True, "error": None},
    ]
    summary = vpngate.summarize_failures(results)
    assert summary == {"ConnectionError": 2, "HTTP 503": 1}
    assert "secret" not in str(summary)


def test_check_all_returns_at_deadline_instead_of_waiting(monkeypatch):
    import time

    def slow_check(node, session, worker_base, timeout):
        time.sleep(1.5)
        return vpngate.new_result(node)

    monkeypatch.setattr(vpngate, "check_one", slow_check)
    nodes = [Node(f"n{i}.opengw.net", 443, "1.1.1.1", "Japan", "JP") for i in range(4)]
    cfg = make_config(concurrency=2, deadline_s=0.3)

    started = time.monotonic()
    results, timed_out = vpngate.check_all(nodes, object(), cfg)

    assert time.monotonic() - started < 1.0
    assert len(results) == 4
    assert timed_out == 4
    assert all(r["error"] == "整体检测超时，未完成" for r in results)


def test_quota_zero_means_unlimited():
    cfg = make_config(max_residential_per_country=0, max_datacenter_per_country=0)
    lines = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg).strip().splitlines()
    assert len(lines) == 3


def test_unknown_nodes_have_an_independent_quota():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "nodes": [
                    {"host": f"h{i}.opengw.net", "port": 443, "residential": "unknown", "latency_ms": i}
                    for i in range(3)
                ],
            }
        }
    }
    cfg = make_config(max_residential_per_country=20, max_datacenter_per_country=2)
    assert len(vpngate.select_for_publish(data, cfg)) == 3
    limited = make_config(max_unknown_per_country=2)
    assert len(vpngate.select_for_publish(data, limited)) == 2


def exit_result(host, registered, exit_code):
    return {
        "host": host,
        "port": 443,
        "success": True,
        "country": "Japan",
        "country_code": registered,
        "exit": {"country_code": exit_code, "country": "United States"},
        "residential": "residential",
        "latency_ms": 10,
        "worker_error": False,
    }


def test_group_by_exit_uses_measured_country_and_counts_mismatch():
    results = [exit_result("a.opengw.net", "JP", "US"), exit_result("b.opengw.net", "JP", "JP")]
    kwargs = dict(results=results, raw_count=2, sstp_count=2, source="x", duration_s=1.0, timed_out=0)

    registered = vpngate.build_outputs(**kwargs)
    assert list(registered["countries"]) == ["JP"]
    assert registered["stats"]["country_mismatch"] == 1

    by_exit = vpngate.build_outputs(**kwargs, group_by="exit")
    assert sorted(by_exit["countries"]) == ["JP", "US"]
    assert by_exit["countries"]["US"]["nodes"][0]["host"] == "a.opengw.net"


def test_invalid_group_by_is_rejected(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://abc.workers.dev/check?sstp=vpn:vpn@")
    monkeypatch.setenv("GROUP_BY", "bogus")
    with pytest.raises(ConfigError):
        vpngate.Config.load()


def test_mirror_age_hours():
    import time

    assert vpngate.mirror_age_hours([{"servers": []}]) is None
    one_day_ago_ms = (time.time() - 24 * 3600) * 1000
    age = vpngate.mirror_age_hours([{"servers": []}, one_day_ago_ms])
    assert age is not None and 23.9 < age < 24.1
