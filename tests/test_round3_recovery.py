"""Third-round regression: scheduling evidence is fresh and failure-safe."""

import json
import time

import pytest

import vpngate as v
from gate_history import record_history
from gate_planner import COVERAGE_MAX_AGE, plan, scope_for
from tests.helpers import FakeResponse, make_config
from tests.test_integration import CHECK_FAIL, CHECK_OK
from tests.test_phase1_resource_guard import Scenario
from tests.test_phase3_planner import SCOPE, pool, record


def test_stale_observations_do_not_certify_coverage():
    ns = pool(200)
    now = 200000
    h = record_history({}, [record(n) for n in ns[40:60]], now - COVERAGE_MAX_AGE - 1, scope=SCOPE)
    h = record_history(h, [record(n) for n in ns[:40]], now, scope=SCOPE)
    pick = plan(ns, h, 20, 0, now, SCOPE)
    assert sum(n in ns[:40] for n in pick) == 15


def test_fresh_coverage_allows_existing_adaptive_behavior():
    ns = pool(200)
    h = record_history({}, [record(n) for n in ns[:60]], 200000, scope=SCOPE)
    pick = plan(ns, h, 20, 0, 200001, SCOPE)
    assert sum(n in ns[:60] for n in pick) == 10


@pytest.mark.parametrize("case", ["all_failed", "provider_error", "mixed_low_ratio"])
def test_refused_round_history_and_publication(monkeypatch, tmp_path, case):
    public = tmp_path / "public"
    public.mkdir()
    old = {n: ("previous " + n).encode() for n in ("nodes.txt", "data.json", "index.html")}
    for n, content in old.items():
        (public / n).write_bytes(content)
    path = tmp_path / "history.json"
    ns = pool(4)
    cfg = make_config(
        public_dir=str(public),
        history_file=str(path),
        incremental=True,
        probe_443=False,
        min_success_ratio=0.9,
        concurrency=1,
    )
    before = record_history({}, [record(n) for n in ns], time.time() - 1, scope=scope_for(cfg))
    path.write_text(json.dumps({"version": 1, "nodes": before}))
    before_bytes = path.read_bytes()
    monkeypatch.setattr(v.Config, "load", lambda: cfg)
    monkeypatch.setattr(v, "collect_sstp_nodes", lambda *_: ([{}] * len(ns), ns, "fixture"))

    def response(i, *_):
        if case == "provider_error":
            return FakeResponse(status_code=429)
        return FakeResponse(CHECK_OK if case == "mixed_low_ratio" and i == 1 else CHECK_FAIL)

    sess = Scenario(response)
    monkeypatch.setattr(v, "make_session", lambda **_: sess)
    with pytest.raises(SystemExit):
        v.main()
    assert {n: (public / n).read_bytes() for n in old} == old
    if case == "provider_error":
        assert path.read_bytes() == before_bytes
    else:
        after = json.loads(path.read_text())["nodes"]
        assert all(len(r["outcomes"]) == 2 for r in after.values())
        assert sum(r["outcomes"][-1] for r in after.values()) == int(case == "mixed_low_ratio")
    assert sess.calls <= 4


def test_old_failure_not_erased_by_coverage_window():
    ns = pool(200)
    now = 200000
    h = record_history({}, [record(ns[199], False)], now - COVERAGE_MAX_AGE - 1, scope=SCOPE)
    h = record_history(h, [record(n) for n in ns[:60]], now, scope=SCOPE)
    pick = plan(ns, h, 20, 0, now, SCOPE)
    assert sum(n in ns[:60] for n in pick) == 15


def test_history_save_failure_preserves_outputs(monkeypatch, tmp_path):
    public = tmp_path / "public"
    public.mkdir()
    old = {n: b"previous" for n in ("nodes.txt", "data.json", "index.html")}
    for n, content in old.items():
        (public / n).write_bytes(content)
    cfg = make_config(
        public_dir=str(public),
        history_file=str(tmp_path / "history.json"),
        incremental=True,
        probe_443=False,
        concurrency=1,
    )
    ns = pool(2)
    monkeypatch.setattr(v.Config, "load", lambda: cfg)
    monkeypatch.setattr(v, "collect_sstp_nodes", lambda *_: ([{}] * len(ns), ns, "fixture"))
    sess = Scenario(lambda *_: FakeResponse(CHECK_FAIL))
    monkeypatch.setattr(v, "make_session", lambda **_: sess)

    def fail(*_):
        raise OSError("synthetic failure")

    monkeypatch.setattr(v, "atomic_write_text", fail)
    with pytest.raises(SystemExit):
        v.main()
    assert {n: (public / n).read_bytes() for n in old} == old
    assert sess.calls == 2
