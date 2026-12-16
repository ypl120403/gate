import pytest

from acceptance.client_prepare import isolated, verify


@pytest.fixture
def row():
    return {
        "type": "vless",
        "tag": "fixture",
        "uuid": "00000000-0000-4000-8000-000000000000",
        "server": "example.org",
        "server_port": 443,
        "tls": {"enabled": True, "server_name": "example.org"},
        "transport": {"type": "ws", "path": "/video/test", "headers": {"Host": "example.org"}},
    }


def test_single_route(row):
    config = isolated(row)
    assert config["outbounds"] == [dict(row, tag="measured")]
    assert config["inbounds"] == [{"type": "http", "listen": "127.0.0.1", "listen_port": 39181}]
    assert config["route"] == {"final": "measured"}
    assert row["tag"] == "fixture"


@pytest.mark.parametrize("field", ["detour", "multiplex", "tls", "transport"])
def test_reject_unverified_routes(row, field):
    row[field] = {}
    assert verify([row], "unused", 39181)["rejected"] == 1


def test_stdin_only(row, monkeypatch):
    def mock(cmd, **kw):
        assert cmd == ["core", "check", "-c", "stdin"]
        assert b"measured" in kw["input"]
        return type("Result", (), {"returncode": 0})

    monkeypatch.setattr("subprocess.run", mock)
    assert verify([row], "core", 39181)["accepted"] == 1
