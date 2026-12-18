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


def test_strict_scope_and_success():
    from gate_consistency import TARGETS

    profile = "a" * 64
    route = dict(entry="edge.example:443", host="test.invalid", port=995)
    d = {
        k: dict(
            route=route.copy(),
            profile=profile,
            target=url,
            at=500,
            ok=True,
            tls_verified=True,
            status=200,
            ip="8.8.8.8",
        )
        for k, url in TARGETS.items()
    }

    def check():
        return verdict(d, route, 501, "8.8.8.8", profile=profile)

    assert check() == "consistent"
    for key in d:
        original = d[key]
        for field, value in (
            ("ok", False),
            ("status", 403),
            ("tls_verified", False),
            ("profile", "b" * 64),
            ("at", 502),
            ("at", 380),
            ("target", "https://example.org/"),
            ("route", dict(route, port=443)),
            ("ip", 134744072),
        ):
            d[key] = {**original, field: value}
            assert check() == "unknown"
            del d[key][field]
            assert check() == "unknown"
        d[key] = original
    d["cn"]["target"] = "https://myip.ipip.net/"
    assert check() == "consistent"
    d["cloudflare"]["ip"] = "1.1.1.1"
    assert check() == "mismatch"
