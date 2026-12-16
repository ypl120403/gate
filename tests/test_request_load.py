"""订阅条数控制与客户端请求量估算：订阅有多少行，客户端就有多少个节点。"""

from pathlib import Path

import pytest

import vpngate
from tests.helpers import make_config


def node(host, port=443, kind="residential", latency=10, **extra):
    item = {"host": host, "port": port, "residential": kind, "latency_ms": latency, "success": True}
    item.update(extra)
    return item


def countries(**groups):
    return {
        "countries": {
            code: {"code": code, "name": code, "count": len(nodes), "nodes": nodes} for code, nodes in groups.items()
        }
    }


def hosts(data, cfg):
    return [n["host"] for _, n in vpngate.select_for_publish(data, cfg)]


def test_same_host_is_published_once_and_prefers_443_on_tie():
    data = countries(KR=[node("a.opengw.net", 8443), node("a.opengw.net", 443), node("b.opengw.net", 995)])
    chosen = [(n["host"], n["port"]) for _, n in vpngate.select_for_publish(data, make_config())]
    assert chosen == [("a.opengw.net", 443), ("b.opengw.net", 995)]


def test_same_host_prefers_lower_latency_over_port():
    data = countries(KR=[node("a.opengw.net", 443, latency=900), node("a.opengw.net", 8443, latency=100)])
    assert [n["port"] for _, n in vpngate.select_for_publish(data, make_config())] == [8443]


def test_skipped_duplicate_does_not_consume_quota():
    data = countries(
        KR=[
            node("a.opengw.net", 443, latency=1),
            node("a.opengw.net", 8443, latency=2),
            node("b.opengw.net", 443, latency=3),
        ]
    )
    assert len(hosts(data, make_config(max_residential_per_country=2))) == 2


def test_duplicates_are_removed_across_countries_too():
    data = countries(KR=[node("a.opengw.net")], JP=[node("A.opengw.net")])
    assert len(hosts(data, make_config())) == 1


def test_total_cap_keeps_the_best_nodes_globally():
    many = [node(f"h{i}.opengw.net", latency=100 - i) for i in range(10)]
    data = countries(KR=many, JP=[node("dc.opengw.net", kind="datacenter", latency=1)])
    chosen = hosts(data, make_config(max_publish_total=3))
    assert len(chosen) == 3
    assert "dc.opengw.net" not in chosen  # 住宅优先于机房，即使机房延迟更低


def test_total_cap_zero_means_unlimited_and_large_cap_changes_nothing():
    data = countries(KR=[node(f"h{i}.opengw.net") for i in range(40)])
    cfg = make_config(max_residential_per_country=0, max_publish_total=0)
    assert len(hosts(data, cfg)) == 40
    assert len(hosts(data, make_config(max_residential_per_country=0, max_publish_total=500))) == 40
    assert len(hosts(data, make_config(max_residential_per_country=0, max_publish_total=25))) == 25


def test_cap_applies_to_nodes_text_and_published_counts():
    data = vpngate.build_outputs(
        results=[
            {**node(f"h{i}.opengw.net", latency=i), "country_code": "KR", "country": "Korea", "worker_error": False}
            for i in range(10)
        ],
        raw_count=10,
        sstp_count=10,
        source="x",
        duration_s=1.0,
        timed_out=0,
    )
    cfg = make_config(max_publish_total=4, max_residential_per_country=0)
    text = vpngate.build_nodes_text(data, ["e.invalid:443"], cfg)
    vpngate.record_publish_counts(data, cfg)
    assert len(text.strip().splitlines()) == 4
    assert data["stats"]["published"] == 4
    assert sum(1 for n in data["countries"]["KR"]["nodes"] if n["published"]) == 4


def test_estimate_client_load_matches_interval_arithmetic():
    assert vpngate.estimate_client_load(30) == {5: 8640, 10: 4320, 30: 1440}
    assert vpngate.estimate_client_load(0) == {5: 0, 10: 0, 30: 0}
    # 默认的 5 分钟自动测速下，约 350 条订阅就足以单靠测速耗尽 10 万次日额度
    assert vpngate.estimate_client_load(350)[5] > vpngate.FREE_DAILY_REQUESTS


def test_max_publish_total_config(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://abc.workers.dev/check?sstp=vpn:vpn@")
    monkeypatch.delenv("MAX_PUBLISH_TOTAL", raising=False)
    assert vpngate.Config.load().max_publish_total == 30
    monkeypatch.setenv("MAX_PUBLISH_TOTAL", "30")
    assert vpngate.Config.load().max_publish_total == 30
    for bad in ("-1", "1001", "many"):
        monkeypatch.setenv("MAX_PUBLISH_TOTAL", bad)
        with pytest.raises(vpngate.ConfigError):
            vpngate.Config.load()


def test_workflow_defaults_to_a_bounded_subscription():
    workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "gate-production.yml"
    text = workflow.read_text(encoding="utf-8")
    assert "MAX_PUBLISH_TOTAL: ${{ vars.MAX_PUBLISH_TOTAL || '30' }}" in text


def test_cross_group_duplicate_uses_existing_rank_before_group_quota():
    data = countries(
        KR=[node("same.opengw.net", latency=800), node("b.opengw.net", latency=100), node("c.opengw.net", latency=100)],
        JP=[node("same.opengw.net", latency=10)],
    )
    chosen = vpngate.select_for_publish(data, make_config(max_publish_total=1))
    assert len(chosen) == 1
    assert chosen[0][0] == "JP"
    assert chosen[0][1]["host"] == "same.opengw.net"
    assert chosen[0][1]["latency_ms"] == 10


def test_config_object_default_is_bounded():
    assert make_config().max_publish_total == 30
    data = countries(KR=[node(f"h{i}.opengw.net") for i in range(40)])
    assert len(hosts(data, make_config(max_residential_per_country=0))) == 30


def test_offline_preview_reports_publish_limit(monkeypatch, capsys):
    monkeypatch.setenv("CHECK_WORKER", "https://abc.workers.dev/check?sstp=vpn:vpn@")
    monkeypatch.setenv("MAX_PUBLISH_TOTAL", "17")
    vpngate.main(check_config=True)
    assert "MAX_PUBLISH_TOTAL=17" in capsys.readouterr().out
