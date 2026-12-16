"""Regression tests for untrusted source fields and diagnostic logging."""

import base64
import json

import pytest

import vpngate
from tests.helpers import FakeResponse, make_config, run_check
from tests.test_vpngate import HEADER


def source_row(host, **overrides):
    values = {
        "host": host,
        "ip": "203.0.113.9",
        "country_long": "Japan",
        "country_short": "JP",
        "ping": 10,
        "score": 20,
        "config_b64": base64.b64encode(b"proto tcp\nremote 203.0.113.9 443\n").decode(),
    }
    values.update(overrides)
    return values


@pytest.mark.parametrize(
    "host",
    [
        "some.example#other",
        "foo$bad",
        "https://example.invalid",
        "bad host",
        "host\n::warning::",
        "a..b",
        "-a.invalid",
        "value_.invalid",
        "999.0.0.1",
        "a" * 64,
    ],
)
def test_invalid_source_hostname_is_not_sent_to_checker(host):
    assert vpngate.to_sstp_nodes([source_row(host)]) == []


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("PUBLIC-VPN-12", "public-vpn-12.opengw.net"),
        ("Example.Invalid", "example.invalid"),
        ("198.51.100.22", "198.51.100.22"),
    ],
)
def test_valid_source_hostname_preserves_compatibility(host, expected):
    nodes = vpngate.to_sstp_nodes([source_row(host)])
    assert len(nodes) == 1 and nodes[0].host == expected


def test_malformed_source_metadata_cannot_corrupt_display():
    nodes = vpngate.to_sstp_nodes(
        [
            source_row(
                "fixture.invalid",
                country_long="Japan\n\x00\u202e" + "x" * 1000,
                country_short="J\nP",
                ip="not-an-ip",
                ping="²",
                score="9" * 1000,
            )
        ]
    )
    assert len(nodes) == 1
    node = nodes[0]
    assert node.country_code == ""
    assert node.ip == ""
    assert node.ping is None and node.score is None
    assert len(node.country) <= 160 and not any(c in node.country for c in "\n\x00\u202e")


def test_oversized_or_non_scalar_source_configuration_is_rejected():
    assert (
        vpngate.to_sstp_nodes([source_row("fixture.invalid", config_b64="A" * (vpngate.MAX_CONFIG_B64_LENGTH + 1))])
        == []
    )
    assert vpngate.to_sstp_nodes([source_row("fixture.invalid", config_b64={"unexpected": "value"})]) == []


def test_csv_numeric_fields_with_non_ascii_digits_do_not_crash():
    config = source_row("fixture")["config_b64"]
    text = f"{HEADER}\nfixture,203.0.113.9,²,12,1000000,Japan,JP,1,1,1,1,2weeks,op,,{config}"
    rows = vpngate.parse_csv(text)
    assert len(rows) == 1
    assert rows[0]["score"] is None and rows[0]["ping"] == 12


def test_structured_worker_fields_never_leak_into_public_data():
    result = run_check(
        {
            "success": True,
            "responseTime": 10,
            "colo": {"private": "private-marker"},
            "exit": {
                "ip": {"token": "private-marker"},
                "country": "Japan\n",
                "country_code": "jp",
                "city": ["private-marker"],
                "continent": "AS",
                "asn": {"asn": "AS12345", "org": "Provider\x00Name"},
                "is_datacenter": {"token": "private-marker"},
            },
        }
    )
    assert result["success"] and result["colo"] is None
    assert result["exit"] == {
        "ip": None,
        "country": "Japan",
        "country_code": "JP",
        "city": None,
        "continent": "AS",
        "asn": 12345,
        "org": "Provider Name",
        "is_datacenter": None,
    }
    public = vpngate.build_outputs([result], 1, 1, "fixture", 1, 0)
    assert "private-marker" not in json.dumps(public, allow_nan=False)


@pytest.mark.parametrize(("read_timeout", "expected"), [(25, (8, 25)), (5, (5, 5))])
def test_worker_request_uses_separate_timeouts_and_does_not_redirect(read_timeout, expected):
    calls = []

    class Session:
        def get(self, url, timeout, *, allow_redirects, stream):
            calls.append((timeout, allow_redirects, stream))
            return FakeResponse({"success": True})

    node = vpngate.Node("fixture.invalid", 443, "", "", "")
    result = vpngate.check_one(node, Session(), "https://checker.invalid/check?sstp=", read_timeout)
    assert result["success"]
    assert calls == [(expected, False, True)]


def test_source_error_logs_do_not_disclose_configured_urls(capsys):
    class Session:
        def get(self, url, timeout, *, stream):
            raise RuntimeError("https://fixture.invalid/?token=private-marker")

    cfg = make_config(optimal_api="https://fixture.invalid/?token=private-marker")
    assert vpngate.fetch_optimal_endpoints(cfg, Session()) == []
    assert "private-marker" not in capsys.readouterr().out


def test_user_pages_repo_generates_root_url(monkeypatch):
    monkeypatch.delenv("NODES_URL", raising=False)
    monkeypatch.setenv("GITHUB_REPOSITORY", "Owner/owner.github.io")
    assert vpngate.derive_nodes_url() == "https://Owner.github.io/nodes.txt"


def test_nested_mirror_metadata_is_not_stringified():
    row = source_row("fixture.invalid", country_long={"private": "private-marker"})
    parsed = vpngate.parse_mirror_json([row])
    assert len(parsed) == 1
    assert "private-marker" not in str(parsed)
    assert vpngate.to_sstp_nodes(parsed)[0].country == ""
