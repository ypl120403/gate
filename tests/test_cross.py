import socket
import pytest
import gate_cross as cross


def test_cross(monkeypatch):
    monkeypatch.setattr(cross, "_resolve", lambda host, port: (socket.AF_INET, (host, port)))

    def outbound(h, path):
        return dict(settings={"vnext": [dict(address=h, port=443, users=["dummy"])]}, streamSettings={"wsSettings": {"path": path}})

    def pair(h, node):
        return outbound(h, "/"), outbound(h, "/video/" + node), dict(profile="p", host=node, port=443)

    a, b = pair("first", "a"), pair("second", "b")
    groups = cross.matrix([a, b])
    assert groups[0]["B"]["settings"]["vnext"][0]["address"] == "first"
    assert groups[1]["A"]["streamSettings"]["wsSettings"]["path"] == "/video/a"
    with pytest.raises(ValueError):
        cross.matrix([(a[0], a[0], a[2]), b])
    with pytest.raises(ValueError):
        cross.matrix([(a[0], a[1], dict(a[2], host=None)), b])
    assert len(list(cross.plan())) == 18
    with pytest.raises(ValueError):
        cross.matrix([a, pair("second", "a")])


def test_complete_batches():
    first, second = cross.batch("reconnect"), cross.batch("remaining")
    assert first + second == list(cross.plan())
    assert len(first) == 6 and len(second) == 12
    for block in (first, second):
        for i in range(0,len(block),3):
            assert {r[2] for r in block[i:i+3]} == {"native","A","B"}
