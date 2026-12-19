import socket
import pytest
import gate_cross as cross


def test_cross(monkeypatch):
    monkeypatch.setattr(cross, "_resolve", lambda host, port: (socket.AF_INET, (host, port)))

    def outbound(h, path):
        return dict(settings={"vnext": [dict(address=h, port=443, users=["dummy"])]}, path=path)

    def pair(h, node):
        return outbound(h, "/"), outbound(h, node), dict(profile="p", host=node, port=443)

    a, b = pair("first", "a"), pair("second", "b")
    groups = cross.matrix([a, b])
    assert groups[0]["B"]["settings"]["vnext"][0]["address"] == "first"
    assert groups[1]["A"]["path"] == "a"
    assert len(list(cross.plan())) == 18
    with pytest.raises(ValueError):
        cross.matrix([a, pair("second", "a")])
