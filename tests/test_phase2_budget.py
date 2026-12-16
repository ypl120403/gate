import concurrent.futures
import sqlite3
import subprocess
import time

import pytest
import requests

import vpngate as v
from gate_budget import WINDOW, Budget, BudgetError, GitStore, LocalStore, ReservedSession
from tests.helpers import FakeResponse, make_config
from tests.test_integration import CHECK_OK, prepare_env
from tests.test_phase1_resource_guard import Scenario


class Clock:
    now = 100000

    def __call__(self):
        return self.now


def test_rolling_limit_and_restart(tmp_path):
    clock = Clock()
    path = tmp_path / "state.db"
    for _ in range(5):
        b = Budget(LocalStore(path), clock=clock)
        key, n, _ = b.reserve(200)
        assert n == 200
        b.finish(key, n)
    clock.now += 86400
    assert b.reserve(1)[2] == "budget_exhausted"
    clock.now += WINDOW - 86400
    assert b.reserve(1000)[1] == 1000


def test_crash_keeps_reservation_and_blocks_parallel(tmp_path):
    c = Clock()
    path = tmp_path / "state.db"
    b = Budget(LocalStore(path), limit=10, clock=c)
    assert b.reserve(8)[1] == 8
    b = Budget(LocalStore(path), limit=10, clock=c)
    assert b.reserve(8)[2] == "active_run"
    c.now += 3600
    key, n, _ = b.reserve(8)
    assert n == 2
    b.finish(key, 1)
    assert b.reserve(10)[1] == 1


def test_concurrent_reservation(tmp_path):
    c = Clock()

    def reserve(_):
        return Budget(LocalStore(tmp_path / "state.db"), clock=c).reserve(700)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        result = list(pool.map(reserve, range(8)))
    assert sum(r[1] for r in result) == 700
    assert sum(r[2] == "active_run" for r in result) == 7


def test_cooldown_and_login_minimum(tmp_path):
    c = Clock()
    b = Budget(LocalStore(tmp_path / "state.db"), limit=5, clock=c)
    k, n, _ = b.reserve(5, minimum=2)
    assert n == 5
    b.finish(k, 4, cooldown=3600)
    c.now += 3599
    assert b.reserve(2, minimum=2)[2] == "cooldown"
    c.now += 1
    assert b.reserve(2, minimum=2)[2] == "budget_exhausted"
    assert b.reserve(1)[1] == 1


def test_corrupt_and_clock_rollback_fail_closed(tmp_path):
    p = tmp_path / "state.db"
    p.write_bytes(b"not a database")
    with pytest.raises(BudgetError):
        Budget(LocalStore(p)).reserve(1)
    p.unlink()
    c = Clock()
    b = Budget(LocalStore(p), clock=c)
    k, _, _ = b.reserve(1)
    b.finish(k, 1)
    c.now -= 1
    with pytest.raises(BudgetError):
        b.reserve(1)
    with sqlite3.connect(p) as db:
        db.execute("UPDATE ledger SET state='{}'")
    with pytest.raises(BudgetError):
        b.reserve(1)


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def test_remote_ledger_survives_fresh_runner(tmp_path):
    git(tmp_path, "init", "--bare", "remote.git")
    for name in ("a", "b"):
        git(tmp_path, "init", name)
        git(tmp_path / name, "remote", "add", "origin", str(tmp_path / "remote.git"))
    c = Clock()
    a = Budget(GitStore(tmp_path / "a"), clock=c)
    with pytest.raises(BudgetError):
        a.reserve(1)
    a = Budget(GitStore(tmp_path / "a", init=True), clock=c)
    k, n, _ = a.reserve(1000)
    assert n == 1000
    b = Budget(GitStore(tmp_path / "b"), clock=c)
    assert b.reserve(1)[2] == "active_run"
    a.finish(k, 997, cooldown=60)
    assert b.reserve(10)[2] == "cooldown"
    c.now += 60
    k, n, _ = b.reserve(10)
    assert n == 3
    b.finish(k, n)
    assert a.reserve(1)[2] == "budget_exhausted"


@pytest.mark.parametrize("width", [1, 2, 4, 16, 32])
@pytest.mark.parametrize("code", ["handshake", "timeout", "transport"])
def test_persistent_timeout_is_bounded(width, code):
    def response(*_):
        if code == "transport":
            raise requests.exceptions.Timeout()
        return FakeResponse({"success": False, "error": code})

    s = Scenario(response)
    results, t = v.check_all(
        [v.Node(f"n{i}.invalid", 443, "", "", "") for i in range(200)], s, make_config(concurrency=width)
    )
    assert s.calls == 32 and t == 0 and len(results) == 200
    assert any(r["failure_code"] == "node_failure_circuit" for r in results)
    assert not any(r["success"] for r in results)


def test_sparse_success_and_isolated_timeout():
    for predicate in (lambda i, _: i != 1, lambda _, url: "n74.invalid" in url or "n144.invalid" in url):
        s = Scenario(
            lambda i, url: FakeResponse(CHECK_OK)
            if predicate(i, url)
            else FakeResponse({"success": False, "error": "timeout"})
        )
        results, _ = v.check_all(
            [v.Node(f"n{i}.invalid", 443, "", "", "") for i in range(200)], s, make_config(concurrency=16)
        )
        assert any(r["success"] for r in results)
        assert s.calls == 200


def test_pipeline_budget_and_failure_preserve_outputs(monkeypatch, tmp_path):
    public = tmp_path / "public"
    public.mkdir()
    (public / "nodes.txt").write_text("previous")
    prepare_env(monkeypatch, "http://127.0.0.1:9999", public)
    monkeypatch.setenv("GATE_DAILY_REQUEST_LIMIT", "5")
    cfg = make_config(public_dir=str(public), history_file="", concurrency=4)
    monkeypatch.setattr(v.Config, "load", lambda: cfg)
    nodes = [v.Node(f"n{i}.invalid", 443, "", "Japan", "JP") for i in range(30)]
    monkeypatch.setattr(v, "collect_sstp_nodes", lambda *_: ([], nodes, "fixture"))
    s = Scenario(lambda *_: FakeResponse(status_code=503, content=b"Error 1102"))
    monkeypatch.setattr(v, "make_session", lambda **_: s)
    for _ in range(2):
        with pytest.raises(SystemExit):
            v.main()
    assert s.calls == 4
    assert (public / "nodes.txt").read_text() == "previous"


def test_native_login_charged_even_on_failure(monkeypatch, tmp_path):
    cfg = make_config(public_dir=str(tmp_path / "public"), check_backend="edgetunnel", concurrency=4)
    monkeypatch.setenv("GATE_DAILY_REQUEST_LIMIT", "2")
    monkeypatch.setattr(v.Config, "load", lambda: cfg)
    monkeypatch.setattr(v, "collect_sstp_nodes", lambda *_: ([], [v.Node("n.invalid", 443, "", "", "")], "fixture"))
    calls = []

    def login(*_):
        calls.append("login")
        raise v.ConfigError("fixture")

    monkeypatch.setattr(v, "login_edgetunnel", login)
    for _ in range(2):
        with pytest.raises(SystemExit):
            v.main()
    assert calls == ["login"]
    with sqlite3.connect(tmp_path / "budget.sqlite") as db:
        import json

        state = json.loads(db.execute("SELECT state FROM ledger").fetchone()[0])
    assert sum(e["count"] for e in state["entries"].values()) == 1


def test_request_boundary_guard_and_seal():
    session = Scenario(lambda *_: FakeResponse(CHECK_OK))
    guard = ReservedSession(session, 2, time.time(), time.monotonic())
    with pytest.raises(BudgetError):
        guard.get("fixture", allow_redirects=True)
    guard.get("fixture", allow_redirects=False)
    guard.get("fixture", allow_redirects=False)
    with pytest.raises(BudgetError):
        guard.get("fixture", allow_redirects=False)
    assert session.calls == 2
    guard = ReservedSession(session, 10, time.time(), time.monotonic())
    guard.seal()
    with pytest.raises(BudgetError):
        guard.get("fixture", allow_redirects=False)
    guard = ReservedSession(session, 10, time.time() - 3601, time.monotonic() - 3601)
    with pytest.raises(BudgetError):
        guard.get("fixture", allow_redirects=False)
    assert session.calls == 2


def test_native_success_login_and_get_share_limit(monkeypatch, tmp_path):
    from urllib.parse import unquote

    from tests.test_edgetunnel import BASE, LoginSession

    public = tmp_path / "public"
    cfg = make_config(
        worker_base=BASE,
        check_backend="edgetunnel",
        public_dir=str(public),
        template_html=str(v.Path(v.REPO_DIR) / "web/index.html"),
        concurrency=4,
    )
    monkeypatch.setenv("EDGETUNNEL_PASSWORD", "test-only")
    monkeypatch.setenv("GATE_DAILY_REQUEST_LIMIT", "5")
    monkeypatch.setattr(v.Config, "load", lambda: cfg)
    monkeypatch.setattr(
        v,
        "collect_sstp_nodes",
        lambda *_: ([], [v.Node(f"n{i}.invalid", 443, "", "Japan", "JP") for i in range(12)], "fixture"),
    )

    class Native(LoginSession):
        checks = 0

        def get(self, url, **kwargs):
            self.checks += 1
            hostport = unquote(url.split("sstp=vpn:vpn@")[1])
            return FakeResponse(
                {
                    "success": True,
                    "ip": "192.0.2.7",
                    "loc": "JP",
                    "proxy": "sstp://vpn:vpn@" + hostport,
                    "responseTime": 20,
                }
            )

    session = Native(FakeResponse({"success": True}), True)
    monkeypatch.setattr(v, "make_session", lambda **_: session)
    v.main()
    assert session.calls == 1 and session.checks == 4
    before = (public / "nodes.txt").read_bytes()
    with pytest.raises(SystemExit):
        v.main()
    assert session.calls == 1 and session.checks == 4
    assert (public / "nodes.txt").read_bytes() == before


def test_epoch_rotation_persists_and_covers_fixed_pool(tmp_path):
    c = Clock()
    path = tmp_path / "rotation.db"
    nodes = [v.Node(f"n{i}.invalid", 443, "", "", "") for i in range(200)]
    seen = set()
    for epoch in range(7):
        budget = Budget(LocalStore(path), clock=c)
        k, n, _ = budget.reserve(200)
        assert n == 200 and budget.probe_epoch == epoch

        def response(_, url):
            seen.add(url)
            return FakeResponse({"success": False, "error": "handshake timeout"})

        session = Scenario(response)
        rs, t = v.check_all(nodes, session, make_config(concurrency=16, probe_epoch=budget.probe_epoch))
        assert session.calls == 32 and t == 0 and not any(r["success"] for r in rs)
        budget.finish(k, session.calls, cooldown=600)
        c.now += 600
    assert len(seen) == 200


def test_rotation_recovers_previously_missed_single_candidate():
    nodes = [v.Node(f"n{i}.invalid", 443, "", "", "") for i in range(200)]
    outcomes = []
    for epoch in (0, 1):
        session = Scenario(
            lambda _, url: FakeResponse(CHECK_OK)
            if "n5.invalid" in url
            else FakeResponse({"success": False, "error": "timeout"})
        )
        rs, _ = v.check_all(nodes, session, make_config(concurrency=16, probe_epoch=epoch))
        outcomes.append((session.calls, sum(r["success"] for r in rs)))
    assert outcomes == [(32, 0), (200, 1)]
