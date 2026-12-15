"""Offline contract tests against edgetunnel's 2026-11-24 native API."""
import json

import pytest
import requests

import vpngate
from tests.helpers import FakeResponse, FakeSession, make_config

BASE = "https://edt.example.net/admin/check?sstp=vpn:vpn@"
NODE = vpngate.Node("a.opengw.net", 443, "192.0.2.1", "Japan", "JP")
PAYLOAD = {"success": True, "proxy": "sstp://vpn:vpn@a.opengw.net:443",
           "ip": "198.51.100.7", "loc": "KR", "responseTime": 123}


@pytest.mark.parametrize("raw", ["edt.example.net", "https://edt.example.net", BASE,
                                 "https://edt.example.net/check"])
def test_native_config(monkeypatch, raw):
    monkeypatch.setenv("CHECK_WORKER", raw)
    monkeypatch.setenv("CHECK_BACKEND", "edgetunnel")
    monkeypatch.setenv("EDGETUNNEL_PASSWORD", "test-only")
    monkeypatch.delenv("GROUP_BY", raising=False)
    cfg = vpngate.Config.load()
    assert cfg.worker_base == BASE
    assert cfg.group_by == "exit"


@pytest.mark.parametrize("raw", ["http://edt.example.net", "https://edt.example.net/sub",
                                 "https://edt.example.net/admin/check?token=abc",
                                 "https://edt.example.net/check?sstp=other:other@"])
def test_native_rejects_wrong_route(raw):
    with pytest.raises(vpngate.ConfigError):
        vpngate.normalize_edgetunnel_base(raw)


def test_native_requires_secret(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", BASE)
    monkeypatch.setenv("CHECK_BACKEND", "edgetunnel")
    monkeypatch.delenv("EDGETUNNEL_PASSWORD", raising=False)
    with pytest.raises(vpngate.ConfigError, match="EDGETUNNEL_PASSWORD"):
        vpngate.Config.load()


def test_native_response_to_public_subscription():
    result = vpngate.check_one(NODE, FakeSession(FakeResponse(PAYLOAD)), BASE, 5)
    assert result["success"] and result["latency_ms"] == 123
    assert result["exit"]["ip"] == "198.51.100.7"
    assert result["exit"]["country_code"] == "KR"
    assert result["exit"]["asn"] is None and result["exit"]["is_datacenter"] is None
    assert result["residential"] == "unknown"
    data = vpngate.build_outputs([result], 1, 1, "test", 1, 0, "exit")
    assert data["stats"]["country_mismatch"] == 1
    text = vpngate.build_nodes_text(data, ["edge.example.net:443"], make_config(group_by="exit"))
    assert text == "edge.example.net:443#韩国-未知-01$sstp://vpn:vpn@a.opengw.net:443\n"


@pytest.mark.parametrize("override", [{"ip": "invalid"}, {"loc": "invalid"},
                                      {"proxy": "sstp://vpn:vpn@wrong.opengw.net:443"},
                                      {"proxy": None}])
def test_native_invalid_success_stops(override):
    result = vpngate.check_one(NODE, FakeSession(FakeResponse({**PAYLOAD, **override})), BASE, 5)
    assert not result["success"] and result["failure_code"] == "invalid_response"
    assert result["worker_error"]


def test_native_failure_does_not_publish():
    result = vpngate.check_one(NODE, FakeSession(FakeResponse({"success": False, "error": "timeout"})), BASE, 5)
    assert not result["success"] and result["failure_code"] == "reported_timeout"


class LoginSession(requests.Session):
    def __init__(self, response, cookie):
        super().__init__()
        self.response = response
        self.cookie = cookie
        self.calls = 0

    def post(self, url, *, data, timeout, allow_redirects, stream):
        self.calls += 1
        assert url == "https://edt.example.net/login"
        assert data == {"password": "test-only"}
        assert not allow_redirects and stream
        if self.cookie:
            self.cookies.set("auth", "fake-cookie", domain="edt.example.net", path="/", secure=True)
        return self.response


def test_native_login_cookie_scope(monkeypatch):
    monkeypatch.setenv("EDGETUNNEL_PASSWORD", "test-only")
    session = LoginSession(FakeResponse({"success": True}), True)
    vpngate.login_edgetunnel(session, make_config(worker_base=BASE))
    assert session.calls == 1
    assert session.prepare_request(requests.Request("GET", BASE)).headers["Cookie"] == "auth=fake-cookie"
    assert "Cookie" not in session.prepare_request(requests.Request("GET", "https://other.example.net")).headers


@pytest.mark.parametrize("status,payload,cookie", [(302, {}, False), (200, {"success": False}, False),
                                                   (200, {"success": True}, False),
                                                   (200, None, False)])
def test_native_login_failure(monkeypatch, status, payload, cookie):
    monkeypatch.setenv("EDGETUNNEL_PASSWORD", "test-only")
    session = LoginSession(FakeResponse(payload, status), cookie)
    with pytest.raises(vpngate.ConfigError) as err:
        vpngate.login_edgetunnel(session, make_config(worker_base=BASE))
    assert "test-only" not in str(err.value)
    assert session.calls == 1


def test_native_does_not_trust_extra_metadata():
    result = vpngate.check_one(NODE, FakeSession(FakeResponse({**PAYLOAD, "exit": {"asn": {"asn": 1},
                                    "is_datacenter": True}})), BASE, 5)
    assert result["residential"] == "unknown"
    assert "fake-cookie" not in json.dumps(result)


def test_native_pipeline_login_failure_preserves_previous_output(monkeypatch, tmp_path):
    monkeypatch.setenv("EDGETUNNEL_PASSWORD", "test-only")
    public = tmp_path / "public"
    public.mkdir()
    previous = public / "nodes.txt"
    previous.write_text("old subscription", encoding="utf-8")
    cfg = make_config(worker_base=BASE, check_backend="edgetunnel", public_dir=str(public))
    monkeypatch.setattr(vpngate.Config, "load", lambda: cfg)
    monkeypatch.setattr(vpngate, "collect_sstp_nodes", lambda *_: ([{}], [NODE], "test"))
    monkeypatch.setattr(vpngate, "make_session", lambda **_: LoginSession(FakeResponse({}, 403), False))
    monkeypatch.setattr(vpngate, "check_all", lambda *_: pytest.fail("checked without successful login"))
    with pytest.raises(SystemExit):
        vpngate.main()
    assert previous.read_text(encoding="utf-8") == "old subscription"
