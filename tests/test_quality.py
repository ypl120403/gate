"""Offline checks for evidence isolation, cold start, derived feeds and rollback."""

import json
import tarfile
from datetime import datetime, timezone

import pytest

import gate_observations as obs
import gate_quality as quality
import vpngate as gate
from gate_planner import scope_for
from pages_recovery import restore_artifact
from tests.helpers import FakeResponse, make_config
from tests.test_integration import CHECK_OK
from tests.test_phase1_resource_guard import Scenario
from tests.test_phase3_planner import pool

NOW = 2000000
EDGES = ["a.example.com:443", "b.example.com:443"]
SCOPE = "a" * 64


def node(**kw):
    return {
        "host": "n.invalid",
        "ip": "192.0.2.1",
        "port": 443,
        "success": True,
        "exit": {"ip": "1.1.1.1", "asn": 1234},
        "residential": "residential",
        "country_code": "JP",
        "latency_ms": 1,
    } | kw


def profile(row):
    samples = [
        {"observed_at": NOW - sec, "ok": True, "observed_ip": "1.1.1.1", "ttfb_ms": 190, "download_mbps": 30}
        for sec in [90000, 80000, 70000, 60000, 50000, 40000, 30000, 10000, 5000, 1]
    ]
    return {
        "subject": obs.subject_identity(row),
        "expected_ip": "1.1.1.1",
        "edge": EDGES[1],
        "route_identity_verified": True,
        "samples": samples,
        "residential_proof": {"ip": "1.1.1.1", "asn": 1234, "observed_at": NOW - 60, "source_sha256": "b" * 64},
    }


def load(tmp, rec):
    path = tmp / "reports.json"
    data = {"version": 1, "scope": SCOPE, "client": "v2rayN", "context_sha256": "c" * 64, "records": [rec]}
    path.write_text(json.dumps(data))
    return quality.load_evidence(path, tmp / "public", SCOPE)


def staged(tmp):
    rows = [node(), node(host="other.invalid", pool_evidence_state="preferred"), node(host="n.invalid", port=8443)]
    quality.annotate(rows, load(tmp, profile(rows[0])), EDGES, NOW)
    data = gate.build_outputs(rows, 3, 3, "fixture", 1, 0)
    text = gate.build_nodes_text(data, EDGES, make_config())
    gate.record_publish_counts(data, make_config())
    quality.summarize(data, feeds=True)
    root = tmp / "staged"
    root.mkdir()
    (root / "nodes.txt").write_bytes(text.encode())
    (root / "data.json").write_text(json.dumps(data))
    (root / "index.html").write_text("<html></html>")
    counts = quality.write_subscriptions(root)
    assert counts["country-JP"] == 2
    return root


def test_bound_route_pinned_entry_and_groups(tmp_path):
    root = staged(tmp_path)
    data = json.loads((root / "data.json").read_text())
    assert "c" * 64 not in str(data) and "b" * 64 not in str(data) and "samples'" not in str(data["quality"])
    text = (root / "nodes.txt").read_bytes()
    lines = text.splitlines(keepends=True)
    assert lines[0].startswith(EDGES[1].encode()) and lines[0].endswith(b"n.invalid:443\n")
    for tag in ("balanced", "exit-match", "verified-home", "stable", "low-latency", "fast", "client"):
        assert (root / "groups" / f"{tag}.txt").read_bytes() == lines[0]
    assert (root / "groups/worker-repeat.txt").read_bytes() == lines[1]
    assert (root / "groups/country-JP.txt").read_bytes() == text
    with pytest.raises(ValueError):
        quality.subscriptions(data, text.decode().replace("n.invalid:443", "n.invalid:8443"))


@pytest.mark.parametrize("change", ["ip", "exit", "stale", "future", "edge", "no-file"])
def test_cannot_inherit_client_status(tmp_path, change):
    r = node(pool_origin="retained", client={"secret": "hidden"}, quality=["fast"], client_exit_verified=True)
    reports = load(tmp_path, profile(r))
    now = NOW
    edges = EDGES
    if change == "ip":
        r["ip"] = "192.0.2.2"
    if change == "exit":
        r["exit"]["ip"] = "1.0.0.1"
    if change == "stale":
        now += 7 * 3600
    if change == "future":
        now -= 120
    if change == "edge":
        edges = EDGES[:1]
    if change == "no-file":
        reports = {}
    quality.annotate([r], reports, edges, now)
    assert r["client"] is None and r["client_exit_verified"] is False and r["quality"] == ["standard"]


@pytest.mark.parametrize("change", ["mismatch", "failure"])
def test_exclude_unusable_route(tmp_path, change):
    r = node()
    rec = profile(r)
    if change == "mismatch":
        rec["samples"][-1]["observed_ip"] = "1.0.0.1"
    else:
        rec["samples"][-1] = {"observed_at": NOW, "ok": False}
    quality.annotate([r], load(tmp_path, rec), EDGES, NOW)
    assert not quality.eligible(r)
    data = gate.build_outputs([r], 1, 1, "fixture", 1, 0)
    assert not gate.select_for_publish(data, make_config())


def test_heuristic_and_single_samples_never_certify(tmp_path):
    r = node()
    rec = profile(r)
    rec.pop("residential_proof")
    quality.annotate([r], load(tmp_path, rec), EDGES, NOW)
    assert r["client_exit_verified"] and "verified-home" not in r["quality"]
    rec["samples"] = rec["samples"][-1:]
    quality.annotate([r], load(tmp_path, rec), EDGES, NOW)
    assert r["quality"] == ["client"] and not r["client_exit_verified"]


@pytest.mark.parametrize("bad", ["route", "scope", "sample", "public"])
def test_bad_evidence_refused(tmp_path, bad):
    rec = profile(node())
    if bad == "route":
        rec["route_identity_verified"] = False
    if bad == "sample":
        rec["samples"].append(rec["samples"][-1])
    with pytest.raises(ValueError):
        load(tmp_path, rec)
        quality.load_evidence(
            tmp_path / "reports.json",
            tmp_path if bad == "public" else tmp_path / "pub",
            "f" * 64 if bad == "scope" else SCOPE,
        )


@pytest.mark.parametrize("mode", ["ok", "missing", "tamper", "unexpected"])
def test_grouped_artifact_recovery(tmp_path, mode):
    root = staged(tmp_path)
    archive = tmp_path / "artifact.tar"
    expected = (root / "groups/stable.txt").read_bytes()
    if mode == "tamper":
        (root / "groups/stable.txt").write_bytes(b"altered\n")
    if mode == "unexpected":
        (root / "groups/other.txt").write_bytes(b"extra\n")
    with tarfile.open(archive, "w") as tar:
        for path in root.iterdir():
            if mode != "missing" or path.name != "groups":
                tar.add(path, arcname="./" + path.name)
    dest = tmp_path / "restored"
    if mode in ("tamper", "unexpected"):
        with pytest.raises(ValueError):
            restore_artifact(archive, dest)
        assert not dest.exists()
    else:
        restore_artifact(archive, dest, datetime.now(timezone.utc))
        assert (dest / "groups/stable.txt").read_bytes() == expected


def test_cold_start_history_survives_veto(monkeypatch, tmp_path):
    public = tmp_path / "public"
    public.mkdir()
    (public / "nodes.txt").write_bytes(b"old")
    path = tmp_path / "private.json"
    cfg = make_config(public_dir=str(public), history_file=str(path), incremental=True, probe_443=False)
    nodes = pool(3)
    monkeypatch.setattr(gate.Config, "load", lambda: cfg)
    monkeypatch.setattr(gate, "collect_sstp_nodes", lambda *_: ([{}] * 3, nodes, "fixture"))
    session = Scenario(lambda *_: FakeResponse(CHECK_OK))
    monkeypatch.setattr(gate, "make_session", lambda **_: session)
    journal = obs.initialize(tmp_path / "journal.sqlite", public)
    monkeypatch.setenv("GATE_SHADOW_JOURNAL", str(journal))
    policy = dict(
        window_seconds=1000, freshness_seconds=300, separation_seconds=10, formal_epochs=2, preferred_epochs=3
    )
    monkeypatch.setenv("GATE_EXPERIMENTAL_PUBLISH_GUARD", json.dumps(policy))
    with pytest.raises(SystemExit):
        gate.main()
    assert (public / "nodes.txt").read_bytes() == b"old"
    history = json.loads(path.read_bytes())["nodes"]
    assert len(history) == session.calls == 3
    assert all(h["outcomes"] == [True] and h["scope"] == scope_for(cfg) for h in history.values())


def test_snapshot_distinguishes_ledger_and_cloud(monkeypatch, tmp_path):
    public = tmp_path / "public"
    cfg = make_config(public_dir=str(public), incremental=True, probe_443=False)
    nodes = pool(3)
    monkeypatch.setattr(gate.Config, "load", lambda: cfg)
    monkeypatch.setattr(gate, "collect_sstp_nodes", lambda *_: ([{}] * 3, nodes, "fixture"))
    session = Scenario(lambda *_: FakeResponse(CHECK_OK))
    monkeypatch.setattr(gate, "make_session", lambda **_: session)
    gate.main()
    data = json.loads((public / "data.json").read_bytes())
    counts = data["budget_snapshot"]
    assert counts["provider_requests"] is counts["provider_cpu_exceeded"] is None
    assert counts["run_attempts"] == counts["charged"] == 3 and counts["remaining"] == 997
    assert data["quality"]["counts"] == {"standard": 3, "country-JP": 3}
