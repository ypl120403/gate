from dataclasses import replace

import pytest

import gate_route_quality as quality
import vpngate
from tests.helpers import make_config
from tests.test_route_quality import ENTRY, HOST, NOW, data, routes


@pytest.mark.parametrize("observed", [None, {}, {"ip": None}, {"ip": True}, {"ip": "invalid"}, {"ip": "1.1.1.1"}])
def test_worker_exit_conflict_blocks_subscription(monkeypatch, observed):
    monkeypatch.setattr(vpngate.time, "time", lambda: NOW)
    cfg = make_config(require_route_evidence=True, qualified_routes=routes(), edge_hosts=(ENTRY,))
    payload = data()
    for node in payload["countries"]["JP"]["nodes"]:
        node["exit"] = observed
    assert vpngate.build_nodes_text(payload, [ENTRY], cfg) == ""
    for node in payload["countries"]["JP"]["nodes"]:
        node["exit"] = {"ip": "8.8.8.8", "country_code": "JP"}
    assert quality.verify_subscription(vpngate.build_nodes_text(payload, [ENTRY], cfg), cfg, NOW) == 1


def test_ipv6_worker_exit_normalization_and_endpoint_only_lookup():
    route = replace(routes()[0], expected_exit="2001:4860:4860::8888")
    cfg = make_config(qualified_routes=(route,))
    node = {"host": HOST, "port": 995}
    assert quality.choose(cfg, node, NOW) == route
    node["exit"] = {"ip": "2001:4860:4860:0:0:0:0:8888"}
    assert quality.choose(cfg, node, NOW) == route
