from gate_consistency import verdict


def test_three():
    d = {k: dict(ip="8.8.8.8", at=500, route="r") for k in ("cn", "cloudflare", "claude")}
    assert verdict(d, "r", 501) == "consistent"
    assert verdict(d, "r", 501, "1.1.1.1") == "mismatch"
    assert verdict(d, "r", 621) == "unknown"
    d["cn"]["ip"] = "1.1.1.1"
    assert verdict(d, "r", 501) == "mismatch"
    del d["claude"]
    assert verdict(d, "r", 501) == "unknown"


def test_target_binding():
    from gate_consistency import parse_target, TARGETS

    b = b"h=claude.ai\nip=8.8.8.8\n"
    assert parse_target(TARGETS["claude"], b) == "8.8.8.8"
    assert parse_target(TARGETS["cloudflare"], b) is None
    assert parse_target(TARGETS["claude"], b + b) is None
    assert parse_target(TARGETS["cn"], b"127.0.0.1") is None
    assert parse_target(TARGETS["cn"], b"1.1.1.1") == "1.1.1.1"
    assert parse_target("https://myip.ipip.net/", "当前 IP：8.8.8.8 地区".encode()) == "8.8.8.8"
