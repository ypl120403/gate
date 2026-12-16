import concurrent.futures

import pytest

from gate_budget import Budget, BudgetError, LocalStore
from gate_history import record_history
from gate_planner import plan, scope_for
from tests.helpers import make_config
from vpngate import Node


def pool(n=400):
    return [Node(f"n{i}.invalid", 443, "192.0.2.1", "Japan", "JP", i) for i in range(n)]


def record(node, success=True):
    return {**node.to_dict(), "success": success, "request_submitted": True}


SCOPE = scope_for(make_config())


@pytest.mark.parametrize("period,quota", [(1800, 20), (3600, 40), (7200, 80)])
def test_paced_budget(tmp_path, period, quota):
    now = [100000]
    b = Budget(LocalStore(tmp_path / "budget"), clock=lambda: now[0])
    k, n, _ = b.reserve(200, pace_seconds=period)
    assert n == quota
    b.finish(k, n)
    assert b.reserve(200, pace_seconds=period)[2] == "paced"
    now[0] += period
    assert b.reserve(200, pace_seconds=period)[1] == quota


def test_pacing_partial_settlement_and_login(tmp_path):
    b = Budget(LocalStore(tmp_path / "budget"), clock=lambda: 100000)
    k, n, _ = b.reserve(201, minimum=2, pace_seconds=3600)
    assert n == 40
    b.finish(k, 11)
    assert b.reserve(201, minimum=2, pace_seconds=3600)[1] == 29


def test_pacing_race_and_restart(tmp_path):
    def reserve(_):
        return Budget(LocalStore(tmp_path / "budget"), clock=lambda: 100000).reserve(200, pace_seconds=3600)

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        rows = list(executor.map(reserve, range(5)))
    assert sum(r[1] for r in rows) == 40
    assert sum(r[2] == "active_run" for r in rows) == 4


def test_bad_period(tmp_path):
    with pytest.raises(BudgetError):
        Budget(LocalStore(tmp_path / "budget")).reserve(10, pace_seconds=-1)


def test_explore_entire_pool_and_no_duplicate():
    ns = pool()
    h = {}
    seen = set()
    for i in range(80):
        pick = plan(ns, h, 20, i, 100000 + 1800 * i, SCOPE)
        assert len(pick) == len(set(n.host for n in pick)) == 20
        seen.update(n.host for n in pick)
        h = record_history(h, [record(n) for n in pick], 100000 + 1800 * i, scope=SCOPE)
    assert len(seen) == 400


def test_exploit_and_explore_balance():
    ns = pool(100)
    h = record_history({}, [record(n) for n in ns[:60]], 100000, scope=SCOPE)
    pick = plan(ns, h, 40, 0, 100001, SCOPE)
    assert sum(n in ns[:60] for n in pick) == 30
    assert sum(n in ns[60:] for n in pick) == 10


def test_scope_ip_change_and_expired_history_are_not_exploited():
    ns = pool(100)
    h = record_history({}, [record(n) for n in ns[50:]], 100000, scope=SCOPE)
    assert all(n in ns[:20] for n in plan(ns, h, 20, 0, 100001, "different"))
    assert all(n in ns[:20] for n in plan(ns, h, 20, 0, 100000 + 7 * 3600, SCOPE))
    changed = Node(ns[50].host, 443, "192.0.2.2", "Japan", "JP")
    refreshed = record_history(h, [record(changed, False)], 100001, scope=SCOPE)
    assert refreshed[f"{changed.host}:443"]["outcomes"] == [False]


def test_empty_or_tiny_pool():
    assert plan([], {}, 20, 0, 100000, SCOPE) == []
    ns = pool(3)
    assert {n.host for n in plan(ns, {}, 40, 10, 100000, SCOPE)} == {n.host for n in ns}


def test_failed_history_eventually_retested():
    ns = pool(20)
    history = record_history({}, [record(n, False) for n in ns], 100000, scope=SCOPE)
    seen = set()
    for i in range(4):
        pick = plan(ns, history, 5, i, 100001 + i, SCOPE)
        seen.update(n.host for n in pick)
        history = record_history(history, [record(n, False) for n in pick], 100001 + i, scope=SCOPE)
    assert len(seen) == 20


def test_real_pipeline_incremental(monkeypatch, tmp_path):
    import json

    import vpngate as v
    from tests.helpers import FakeResponse
    from tests.test_integration import CHECK_OK, prepare_env
    from tests.test_phase1_resource_guard import Scenario

    public = tmp_path / "public"
    prepare_env(monkeypatch, "http://127.0.0.1:9999", public, GATE_INCREMENTAL="true", PROBE_443="false")
    ns = pool()
    monkeypatch.setattr(v, "collect_sstp_nodes", lambda *_: ([{}] * len(ns), ns, "fixture"))
    session = Scenario(lambda *_: FakeResponse(CHECK_OK))
    monkeypatch.setattr(v, "make_session", lambda **_: session)
    v.main()
    assert session.calls == 40
    data = json.loads((public / "data.json").read_text(encoding="utf-8"))
    assert data["stats"]["success"] == data["stats"]["submitted"] == 40
    assert data["stats"]["published"] == 20  # existing country quota
    assert data["stats"]["history_reused_as_results"] == 0
    prior = (public / "nodes.txt").read_bytes()
    with pytest.raises(SystemExit):
        v.main()
    assert session.calls == 40 and (public / "nodes.txt").read_bytes() == prior
