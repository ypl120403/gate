"""Offline regression cases for phase 1 resource guards."""

import threading

import pytest
import requests

import vpngate as v
from tests.helpers import FakeResponse, FakeSession, make_config
from tests.test_integration import CHECK_OK, make_csv, prepare_env


@pytest.mark.parametrize(
    "status,body",
    [
        (503, b"Error 1102: Worker exceeded resource limits"),
        (500, b'<span class="cf-error-code">1102</span>'),
        (200, b"Worker exceeded resource limits"),
    ],
)
def test_explicit_resource_error(status, body):
    response = FakeResponse(status_code=status, content=body + b" secret.invalid")
    r = v.check_one(
        v.Node("x.invalid", 443, "", "", ""), FakeSession(response), "https://worker.invalid/check?sstp=", 5
    )
    assert r["failure_code"] == "resource_limit" and r["worker_error"] and not r["success"]
    assert "secret.invalid" not in str(r) and response.closed


@pytest.mark.parametrize("body", [b"order 1102", b"Error 11020", b"Service unavailable"])
def test_generic_503_is_not_resource_error(body):
    response = FakeResponse(status_code=503, content=body)
    r = v.check_one(
        v.Node("x.invalid", 443, "", "", ""), FakeSession(response), "https://worker.invalid/check?sstp=", 5
    )
    assert r["failure_code"] == "http_error" and r["http_status"] == 503


def test_oversized_error_body_is_bounded(monkeypatch):
    monkeypatch.setattr(v, "MAX_CHECK_RESPONSE_BYTES", 16)
    response = FakeResponse(status_code=503, content=b"x" * 17)
    r = v.check_one(
        v.Node("x.invalid", 443, "", "", ""), FakeSession(response), "https://worker.invalid/check?sstp=", 5
    )
    assert r["failure_code"] == "response_too_large" and response.closed


def test_error_body_disconnect_preserves_status():
    class Response(FakeResponse):
        def iter_content(self, chunk_size):
            raise requests.exceptions.ConnectionError("private address")

    r = v.check_one(
        v.Node("x.invalid", 443, "", "", ""),
        FakeSession(Response(status_code=503)),
        "https://worker.invalid/check?sstp=",
        5,
    )
    assert r["failure_code"] == "http_error" and r["http_status"] == 503


class Scenario:
    def __init__(self, fn):
        self.fn = fn
        self.lock = threading.Lock()
        self.calls = 0

    def get(self, url, *args, **kwargs):
        with self.lock:
            self.calls += 1
            n = self.calls
        return self.fn(n, url)


@pytest.mark.parametrize("width", [1, 2, 4, 16, 32])
@pytest.mark.parametrize("status", [502, 503, 504])
def test_persistent_service_circuit(width, status):
    s = Scenario(lambda *_: FakeResponse(status_code=status))
    rs, t = v.check_all(
        [v.Node(f"n{i}.invalid", 443, "", "", "") for i in range(100)], s, make_config(concurrency=width)
    )
    assert s.calls <= 8 and len(rs) == 100 and t == 0
    assert sum(r["request_submitted"] for r in rs) == s.calls
    assert any(r["failure_code"] == "service_circuit" for r in rs)
    assert not any(r["success"] for r in rs)


@pytest.mark.parametrize("width", [1, 2, 4, 16, 32])
def test_one_error_then_healthy(width):
    s = Scenario(lambda i, _: FakeResponse(status_code=503) if i == 1 else FakeResponse(CHECK_OK))
    rs, t = v.check_all(
        [v.Node(f"n{i}.invalid", 443, "", "", "") for i in range(40)], s, make_config(concurrency=width)
    )
    assert s.calls == 40 and sum(r["success"] for r in rs) == 39 and t == 0


@pytest.mark.parametrize("backend", ["legacy", "edgetunnel"])
@pytest.mark.parametrize(
    "status,body",
    [(503, b"Error 1102: Worker exceeded resource limits"), (429, b"Rate limited"), (503, b"Service unavailable")],
)
def test_main_preserves_existing_artifacts(monkeypatch, tmp_path, backend, status, body):
    public = tmp_path / "public"
    public.mkdir()
    files = {k: b"previous " + k.encode() for k in ("nodes.txt", "data.json", "index.html")}
    for k, b in files.items():
        (public / k).write_bytes(b)
    history = tmp_path / ".gate-history.json"
    history.write_bytes(b"{}")
    prepare_env(monkeypatch, "http://127.0.0.1:9999", public)
    cfg = make_config(
        public_dir=str(public),
        history_file=str(history),
        check_backend=backend,
        worker_base="https://worker.invalid/" + ("admin/check" if backend == "edgetunnel" else "check") + "?sstp=",
    )
    monkeypatch.setattr(v.Config, "load", lambda: cfg)
    nodes = [v.Node(f"n{i}.invalid", 443, "", "Japan", "JP") for i in range(24)]
    monkeypatch.setattr(v, "collect_sstp_nodes", lambda *_: (v.parse_csv(make_csv()), nodes, "fixture"))
    monkeypatch.setattr(v, "login_edgetunnel", lambda *_: None)  # auth behavior is covered by existing tests
    session = Scenario(lambda *_: FakeResponse(status_code=status, content=body))
    monkeypatch.setattr(v, "make_session", lambda **_: session)
    with pytest.raises(SystemExit):
        v.main()
    assert session.calls <= 8
    assert all((public / k).read_bytes() == b for k, b in files.items()) and history.read_bytes() == b"{}"
