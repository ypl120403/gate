import copy
import json
import pytest
import gate_route_quality as q
import gate_entry_probe as probe
import gate_budget
from tests.test_full_request_control import control, qualified
from tests.test_route_quality import NOW, PROFILE, HOST, ENTRY, evidence, data
from tests.helpers import make_config
import vpngate


def test_only_one_entry_and_expiry_switch(monkeypatch):
    d = evidence()
    a = d["routes"][0]
    b = copy.deepcopy(a)
    b["entry"] = "backup.example.net:8443"
    for s in b["samples"]:
        s["at"] += 60
    for k in ("start", "end"):
        b["telemetry"][k] += 60
    d["routes"].insert(0, b)
    entries = (b["entry"], ENTRY)

    def load():
        c = control({"routes":[a]})
        c["controls"] += control({"routes":[b]})["controls"]
        return q.eligible_routes(json.dumps(d), PROFILE, entries, NOW, require_native_control=True,
                                 native_control_raw=json.dumps(c), keep_backups=True)

    routes = load()
    assert [r.entry for r in routes] == [ENTRY, b["entry"]]
    cfg = make_config(require_route_evidence=True, qualified_routes=routes, edge_hosts=entries)
    for now, entry in [(NOW, ENTRY), (routes[0].valid_until+1, b["entry"])]:
        monkeypatch.setattr(vpngate.time, "time", lambda: now)
        text = vpngate.build_nodes_text(data(), list(entries), cfg)
        assert text.startswith(entry+"#") and len(text.splitlines()) == 1
        assert q.verify_subscription(text, cfg, now) == 1
    assert q.choose(cfg, dict(host=HOST,port=995), routes[1].valid_until+1) is None
    b["expected_exit"] = "1.1.1.1"
    for sample in b["samples"]:
        sample["exit"] = b["expected_exit"]
    assert not load()


def test_matching_inflation_is_not_a_pass():
    d = evidence()
    d["routes"][0]["telemetry"]["requests"] = 4
    assert not qualified(d, control(d))


def test_probe_needs_lease(monkeypatch):
    monkeypatch.setattr(gate_budget._pilot, "permit", (None,0,0), raising=False)
    with pytest.raises(gate_budget.BudgetError):
        probe.preflight("1.1.1.1", 443)
    with pytest.raises(ValueError):
        probe.preflight("127.0.0.1", 8443)

def test_singbox_relay_only():
    import gate_live_pilot as pilot
    from tests.test_single_dial import config
    c = config()
    c["settings"]["vnext"][0].update(users=[{"id":"fixture"}], address="127.0.0.1")
    stream = c["streamSettings"]
    stream["tlsSettings"].update(serverName=pilot.HOST, fingerprint="chrome")
    stream["wsSettings"]["headers"]["Host"] = pilot.HOST
    out = pilot.singbox_config(c, 10001)["outbounds"][0]
    assert out["server"] == "127.0.0.1" and out["tls"]["insecure"] is False
    assert out["transport"]["path"] == "/fixture"
    c["settings"]["vnext"][0]["address"] = "1.1.1.1"
    with pytest.raises(ValueError):
        pilot.singbox_config(c, 10001)


def test_no_false_attribution():
    row = dict(ok=False, failed_phase="target_tls")
    assert probe.failure_scope(row) == "unknown"
    row.update(transport=dict(entry_tcp=True, sent=1748))
    assert probe.failure_scope(row) == "entry_no_reply"
    row["transport"]["received"] = 1500
    assert probe.failure_scope(row) == "unresolved_before_target_http"
    row["attempts"] = 1
    assert probe.failure_scope(row) == "after_target_tls"


def test_backup_does_not_inherit_failed_entry_labels():
    from gate_equivalent import stage
    from dataclasses import replace
    d = evidence()
    route, = qualified(d, control(d))
    spare = replace(route, entry="spare.example.net:8443")
    def pair(entry, ok):
        row = copy.deepcopy(d["routes"][0])
        row.update(profile=PROFILE, route=dict(entry=entry, host=HOST, port=995))
        arm = dict(report=row, observation=dict(sample_counts=[1]*3, all_planned_samples_observed=ok))
        return dict(deployment_unchanged=True, arms=dict(native=copy.deepcopy(arm), chain=arm))
    pairs = [pair(ENTRY, False), pair(spare.entry, True)]
    result = stage(pairs, PROFILE, d["routes"][0]["target"], NOW, [route, spare], {}, set())
    assert len(result["specified"]) == 1 and result["specified"][0].startswith(spare.entry+"#")
    assert result["ai"] == result["residential"] == []
    assert not stage(pairs, PROFILE, d["routes"][0]["target"], NOW, [route, spare], {}, {(HOST,995)})["specified"]
