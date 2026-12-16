import json

import pytest

import vpngate as v
from gate_exit_evidence import enrich_native, load_catalog
from gate_history import record_history
from gate_planner import plan
from tests.test_phase3_planner import SCOPE, pool, record


def row(ip="192.0.2.7", country="JP"):
    return {
        "success": True,
        "request_submitted": True,
        "exit": {"ip": ip, "country_code": country},
        "residential": "unknown",
    }


def catalog(tmp_path, **kw):
    p = tmp_path / "catalog.json"
    entry = dict(ip="192.0.2.7", observed_at=100000, asn=12345, org="COMCAST", country_code="JP", is_datacenter=False)
    p.write_text(json.dumps({"version": 1, "records": [{**entry, **kw}]}))
    return p


def test_exact_ip_country_fresh(tmp_path):
    c = load_catalog(catalog(tmp_path), tmp_path / "public")
    rows = [row(), row("192.0.2.8"), row(country="KR")]
    counts = enrich_native(rows, c, v.classify_network, v.clean_text, 100001)
    assert counts == {"matched": 1, "missing": 1, "stale": 0, "conflict": 1}
    assert rows[0]["exit"]["asn"] == 12345 and rows[0]["exit_metadata_source"] == "operator_catalog"
    assert all(r["residential"] == "unknown" for r in rows[1:])


@pytest.mark.parametrize("when", [99999, 186401])
def test_stale_or_future(tmp_path, when):
    c = load_catalog(catalog(tmp_path), tmp_path / "public")
    r = row()
    assert enrich_native([r], c, v.classify_network, v.clean_text, when)["stale"] == 1
    assert "asn" not in r["exit"]


@pytest.mark.parametrize(
    "kw",
    [
        {"asn": True},
        {"asn": 0},
        {"ip": "not-ip"},
        {"observed_at": True},
        {"is_datacenter": "false"},
        {"country_code": "123"},
    ],
)
def test_bad_record(tmp_path, kw):
    with pytest.raises(ValueError):
        load_catalog(catalog(tmp_path, **kw), tmp_path / "public")


def test_duplicate_public_path(tmp_path):
    p = catalog(tmp_path)
    with pytest.raises(ValueError):
        load_catalog(p, tmp_path)
    d = json.loads(p.read_text())
    d["records"] *= 2
    p.write_text(json.dumps(d))
    with pytest.raises(ValueError):
        load_catalog(p, tmp_path / "public")


def test_unchecked_not_enriched(tmp_path):
    c = load_catalog(catalog(tmp_path), tmp_path / "public")
    r = row()
    r["request_submitted"] = False
    assert enrich_native([r], c, v.classify_network, v.clean_text, 100001)["matched"] == 0
    assert "asn" not in r["exit"]


def test_adaptive_coverage_50():
    ns = pool()
    h = {}
    seen = set()
    for i in range(50):
        now = 100000 + 1800 * i
        p = plan(ns, h, 20, i, now, SCOPE)
        assert len(p) == len(set(n.host for n in p)) == 20
        seen.update(n.host for n in p)
        h = record_history(h, [record(n) for n in p], now, scope=SCOPE)
    assert len(seen) == 400


def test_unstable_pool_conservative():
    ns = pool()
    h = record_history({}, [record(n, i < 60) for i, n in enumerate(ns[:100])], 100000, scope=SCOPE)
    pick = plan(ns, h, 20, 0, 100001, SCOPE)
    assert sum(n in ns[:60] for n in pick) == 15


def test_invalid_catalog_no_network(monkeypatch, tmp_path):
    from tests.test_integration import prepare_env

    prepare_env(
        monkeypatch,
        "https://fixture.invalid",
        tmp_path / "public",
        CHECK_BACKEND="edgetunnel",
        EDGETUNNEL_PASSWORD="test",
    )
    monkeypatch.setenv("GATE_EXIT_CATALOG", str(tmp_path / "absent.json"))
    monkeypatch.setattr(v, "make_session", lambda **kw: pytest.fail("network session created"))
    with pytest.raises(SystemExit):
        v.main()
