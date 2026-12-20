import copy
import socket

import pytest

import gate_single_dial as dial


def config():
    return {
        "protocol": "vless",
        "settings": {"vnext": [{"address": "edge.invalid", "port": 443}]},
        "streamSettings": {
            "network": "ws",
            "security": "tls",
            "tlsSettings": {"serverName": "edge.invalid", "allowInsecure": False},
            "wsSettings": {"headers": {"Host": "edge.invalid"}, "path": "/fixture"},
        },
    }


@pytest.mark.parametrize(
    "ip", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "224.0.0.1", "::1", "fc00::1", "::ffff:127.0.0.1"]
)
def test_disallow_non_public(monkeypatch, ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    addr = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(family, 1, 6, "", addr)])
    with pytest.raises(ValueError):
        dial._resolve("edge.invalid", 443)


@pytest.mark.parametrize("armed", [False, True])
def test_loopback_single_connection(monkeypatch, armed):
    conf = config()
    original = copy.deepcopy(conf["streamSettings"])
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(1)
        monkeypatch.setattr(dial, "_resolve", lambda *a: (socket.AF_INET, server.getsockname()))
        stats = {}
        with dial.single_dial(conf, stats=stats) as arm:
            assert conf["streamSettings"] == original
            row = conf["settings"]["vnext"][0]
            endpoint = (row["address"], row["port"])
            assert endpoint[0] == "127.0.0.1"
            if armed:
                arm()
            with socket.create_connection(endpoint, timeout=1) as client:
                if armed:
                    with server.accept()[0] as peer:
                        peer.settimeout(1)
                        client.sendall(b"a")
                        assert peer.recv(1) == b"a"
                        peer.sendall(b"b")
                        assert client.recv(1) == b"b"
                        assert stats == dict(entry_tcp=True, sent=1, received=1)
                else:
                    assert client.recv(1) == b""
                with pytest.raises(OSError):
                    socket.create_connection(endpoint, timeout=0.3)
        server.settimeout(0.1)
        with pytest.raises(socket.timeout):
            server.accept()


def test_redial_is_counted_and_never_forwarded(monkeypatch):
    conf = config()
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(1)
        monkeypatch.setattr(dial, "_resolve", lambda *a: (socket.AF_INET, server.getsockname()))
        counters = {}
        with dial.single_dial(conf, stats=counters, audit=True) as arm:
            row = conf["settings"]["vnext"][0]
            dest = row["address"],row["port"]
            arm()
            with socket.create_connection(dest, timeout=1) as client:
                with server.accept()[0] as peer:
                    with socket.create_connection(dest, timeout=1) as extra:
                        assert extra.recv(1)==b""
                    peer.sendall(b"1")
                    assert client.recv(1)==b"1"
                assert client.recv(1)==b""
            with socket.create_connection(dest, timeout=1) as extra:
                assert extra.recv(1)==b""
        assert counters["upstream_attempts"] == 1
        assert counters["blocked_local_redials"] == 2
        assert counters["first_eof"] == "remote_side"
        server.settimeout(.1)
        with pytest.raises(socket.timeout):
            server.accept()


def test_fragmented_first_flight_has_one_timeline_and_no_body(monkeypatch):
    import time
    conf = config()
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(1)
        monkeypatch.setattr(dial, "_resolve", lambda *a: (socket.AF_INET, server.getsockname()))
        trace = {"_exchange_start": time.monotonic()}
        with dial.single_dial(conf, stats=trace, audit=True) as arm:
            dest = conf["settings"]["vnext"][0]
            arm()
            with socket.create_connection((dest["address"], dest["port"]), timeout=1) as client:
                with server.accept()[0] as peer:
                    for octet in b"\x16\x03\x03\x00\x10\x02":
                        peer.sendall(bytes([octet]))
                        assert client.recv(1) == bytes([octet])
                assert client.recv(1) == b""
        assert trace["server_hello"] and trace["dial_start_ms"] >= 0
        assert trace["entry_tcp_ms"] <= trace["first_received_ms"] <= trace["server_hello_ms"] <= trace["first_eof_ms"]
        assert not any(isinstance(v, (bytes, bytearray)) for v in trace.values())
