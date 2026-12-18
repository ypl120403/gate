import pytest
import vpngate as v
from tests.helpers import make_config
from tests.test_route_quality import ENTRY, HOST, NOW, data, routes


def sample(monkeypatch):
    monkeypatch.setattr(v.time, "time", lambda: NOW)
    cfg = make_config(require_route_evidence=True, qualified_routes=routes(), edge_hosts=(ENTRY,))
    payload = data()
    for n in payload["countries"]["JP"]["nodes"]:
        n.update(exit={"ip": "8.8.8.8"}, residential="residential")
    text = v.build_nodes_text(payload, [ENTRY], cfg)
    v.record_publish_counts(payload, cfg)
    return payload, cfg, text


def test_only_final_bound_routes_in_public_data(monkeypatch):
    payload, cfg, text = sample(monkeypatch)
    result = v.strict_public_view(payload, cfg, text)
    group = result["countries"]["JP"]
    assert result["strict_publication"] is True
    assert group["unknown"] == group["count"] == 1
    assert group["residential"] == result["stats"]["residential_est"] == 0
    assert [(n["host"], n["port"], n["residential"]) for n in group["nodes"]] == [(HOST, 995, "unknown")]
    assert len(payload["countries"]["JP"]["nodes"]) == 3


def test_no_duplicate_or_missing_exit(monkeypatch):
    payload, cfg, text = sample(monkeypatch)
    with pytest.raises((ValueError, v.ConfigError)):
        v.strict_public_view(payload, cfg, text + text)
    for n in payload["countries"]["JP"]["nodes"]:
        del n["exit"]
    with pytest.raises(v.ConfigError):
        v.strict_public_view(payload, cfg, text)
