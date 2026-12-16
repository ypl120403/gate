import json
from unittest.mock import MagicMock

import pytest

import vpngate as v
from acceptance.native_preflight import pairs, verify_source

NODE = v.Node("test.example", 443, "", "Japan", "JP")


def test_pairs():
    nodes = [NODE, v.Node("TEST.EXAMPLE.", 443, "", "", ""), v.Node("b.example", 443, "", "", "")]
    assert pairs(nodes, 2, 0)["max_requests"] == 0
    assert pairs(nodes, 4, 0)["max_requests"] == 3
    plan = pairs(nodes, 6, 0)
    assert plan["max_requests"] == 5
    assert [x["index"] for x in plan["pairs"]] == [0, 2]
    assert plan["pairs"][1]["order"] == pairs(nodes, 6, 1)["pairs"][0]["order"]
    assert not plan["reserved"] and NODE.host not in json.dumps(plan)
    for invalid in (-1, True, 1001):
        with pytest.raises(ValueError):
            pairs(nodes, invalid, 0)
    with pytest.raises(ValueError):
        verify_source(b"unknown")


@pytest.mark.parametrize("native", [True, False])
def test_contract(native):
    session = MagicMock()
    response = session.get.return_value.__enter__.return_value
    response.status_code = 200
    response.headers = {}
    payload = {"success": True, "responseTime": 25}
    if native:
        payload.update(proxy="sstp://vpn:vpn@test.example:443", ip="8.8.8.8", loc="US")
    else:
        payload.update(exit={"ip": "8.8.8.8", "country_code": "US"})
    response.iter_content.return_value = [json.dumps(payload).encode()]
    base = (v.normalize_edgetunnel_base if native else v.normalize_worker_base)("https://mock.example")
    record = v.check_one(NODE, session, base, 5)
    assert record["success"] and record["exit"]["country_code"] == "US"
    assert record["exit"]["is_datacenter"] is None
    assert record["latency_ms"] == 25
    assert not session.get.call_args.kwargs["allow_redirects"]
    assert session.get.call_args.args[0].endswith("test.example%3A443")
