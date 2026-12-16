import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

import pytest

import vpngate

HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_csv() -> str:
    tcp = b64("proto tcp\nremote 203.0.113.9 443\n")
    udp = b64("proto udp\nremote 203.0.113.10 1194\n")
    return "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-1,203.0.113.9,1000,12,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp}",
            f"public-vpn-2,203.0.113.10,900,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp}",
            "*",
        ]
    )


CHECK_OK = {
    "success": True,
    "responseTime": 120,
    "colo": "NRT",
    "exit": {
        "ip": "198.51.100.7",
        "country": "Japan",
        "country_code": "JP",
        "city": "Tokyo",
        "continent": "AS",
        "asn": {"asn": 1234, "name": "NTT", "org": "NTT EAST"},
        "is_datacenter": False,
    },
}

CHECK_FAIL = {"success": False, "error": "sstp handshake timeout"}


def build_handler(csv_body: str, payload: dict, mirror_body: str = "[]") -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server 接口
            path = urlsplit(self.path).path
            if path == "/api":
                body, ctype = csv_body.encode("utf-8"), "text/plain; charset=utf-8"
            elif path == "/mirror":
                body, ctype = mirror_body.encode("utf-8"), "application/json"
            elif path == "/check":
                body, ctype = json.dumps(payload).encode("utf-8"), "application/json"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: A003 - 静默
            pass

    return Handler


@pytest.fixture
def server():
    servers: list[HTTPServer] = []

    def start(csv_body: str, payload: dict, mirror_body: str = "[]") -> str:
        httpd = HTTPServer(("127.0.0.1", 0), build_handler(csv_body, payload, mirror_body))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def prepare_env(monkeypatch, base: str, public_dir, **extra):
    monkeypatch.setenv("VPNGATE_API", f"{base}/api")
    monkeypatch.setenv("VPNGATE_MIRROR", f"{base}/mirror")
    monkeypatch.setenv("CHECK_WORKER", f"{base}/check?sstp=vpn:vpn@")
    monkeypatch.setenv("PUBLIC_DIR", str(public_dir))
    monkeypatch.setenv("HISTORY_FILE", str(public_dir.parent / ".gate-history.json"))
    monkeypatch.setenv("OPTIMAL_API", "")
    monkeypatch.setenv("EDGE_HOSTS", "edge.example.com:443")
    monkeypatch.setenv("CHECK_CONCURRENCY", "2")
    monkeypatch.setenv("CHECK_TIMEOUT", "5")
    monkeypatch.setenv("CHECK_DEADLINE", "60")
    monkeypatch.setenv("HTTP_TIMEOUT", "5")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    for key, value in extra.items():
        monkeypatch.setenv(key, value)
    for key in (
        "DOMAIN",
        "MAX_CHECK_NODES",
        "MIN_SUCCESS_RATIO",
        "GROUP_BY",
        "MAX_RESIDENTIAL_PER_COUNTRY",
        "MAX_DATACENTER_PER_COUNTRY",
        "MAX_UNKNOWN_PER_COUNTRY",
        "EDGE_PRIORITY",
        "PROBE_443",
        "CHECK_REQUEST_BUDGET",
        "MAX_WORKER_ERROR_RATIO",
    ):
        if key not in extra:
            monkeypatch.delenv(key, raising=False)


def test_main_generates_all_artifacts(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")

    vpngate.main()

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert data["stats"]["raw_nodes"] == 2
    assert data["stats"]["sstp_nodes"] == 1
    assert data["stats"]["success"] == 1
    assert data["stats"]["published"] == 1
    assert data["countries"]["JP"]["count"] == 1
    assert data["countries"]["JP"]["published"] == 1
    assert data["countries"]["JP"]["nodes"][0]["residential"] == "residential"
    assert "worker_host" not in data  # 公开产物里不应出现检测 Worker 的域名
    assert "127.0.0.1" not in json.dumps(data)

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert nodes_text.strip() == ("edge.example.com:443#日本-住宅-01$sstp://vpn:vpn@public-vpn-1.opengw.net:443")

    html = (tmp_path / "public" / "index.html").read_text(encoding="utf-8")
    assert "VPN Gate SSTP" in html


def test_main_refuses_to_publish_when_all_checks_fail(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_FAIL)
    public_dir = tmp_path / "public"
    prepare_env(monkeypatch, base, public_dir)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert not (public_dir / "data.json").exists()
    assert not (public_dir / "nodes.txt").exists()


def test_main_fails_fast_without_worker_config(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")
    monkeypatch.delenv("CHECK_WORKER", raising=False)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert not (tmp_path / "public").exists()


def test_derive_nodes_url_uses_github_repository(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "someone/gate")
    monkeypatch.delenv("NODES_URL", raising=False)
    assert vpngate.derive_nodes_url() == "https://someone.github.io/gate/nodes.txt"


def test_main_falls_back_to_mirror_when_primary_has_no_tcp_candidates(server, monkeypatch, tmp_path):
    udp_only = make_csv().replace(
        b64("proto tcp\nremote 203.0.113.9 443\n"), b64("proto udp\nremote 203.0.113.9 1194\n")
    )
    mirror = json.dumps(
        [
            {
                "servers": [
                    {
                        "hostname": "public-vpn-7",
                        "ip": "203.0.113.7",
                        "countrylong": "Japan",
                        "countryshort": "JP",
                        "ping": "20",
                        "score": "500",
                        "openvpn_configdata_base64": b64("proto tcp\nremote 203.0.113.7 443\n"),
                    }
                ]
            }
        ]
    )
    base = server(udp_only, CHECK_OK, mirror)
    prepare_env(monkeypatch, base, tmp_path / "public")

    vpngate.main()

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["source"] == "github-mirror"
    assert data["stats"]["success"] == 1
    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "public-vpn-7.opengw.net:443" in nodes_text


def test_main_refuses_empty_subscription_and_keeps_previous_files(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_OK)
    public_dir = tmp_path / "public"
    prepare_env(monkeypatch, base, public_dir)
    public_dir.mkdir()
    (public_dir / "nodes.txt").write_text("old\n", encoding="utf-8")
    monkeypatch.setattr(vpngate, "build_nodes_text", lambda *args, **kwargs: "")

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert (public_dir / "nodes.txt").read_text(encoding="utf-8") == "old\n"
    assert not (public_dir / "data.json").exists()


def test_main_accepts_secret_with_https_prefix(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")
    monkeypatch.delenv("CHECK_WORKER", raising=False)
    monkeypatch.setenv("DOMAIN", base)  # 带协议前缀的 host

    vpngate.main()

    assert (tmp_path / "public" / "nodes.txt").exists()


def test_443_candidates_and_history_across_runs(server, monkeypatch, tmp_path):
    csv_body = make_csv().replace(
        b64("proto tcp\nremote 203.0.113.9 443\n"),
        b64("proto tcp\nremote 203.0.113.9 8443\n"),
    )
    base = server(csv_body, CHECK_OK)
    public_dir = tmp_path / "public"
    prepare_env(monkeypatch, base, public_dir)
    for check_count in (1, 2):
        vpngate.main()
        data = json.loads((public_dir / "data.json").read_text(encoding="utf-8"))
        assert data["stats"]["extra_443_candidates"] == 1
        assert data["stats"]["unique_candidates"] == 2
        assert data["stats"]["published"] == 1  # 同一台服务器的两个端口都通过，只发布一条
        nodes = data["countries"]["JP"]["nodes"]
        assert {node["port"] for node in nodes} == {443, 8443}
        assert [node["port"] for node in nodes if node["published"]] == [443]  # 同分时优先 443
        assert all(node["history_checks"] == check_count for node in nodes)
        assert all(node["history_successes"] == check_count for node in nodes)
    assert (tmp_path / ".gate-history.json").exists()
    assert not (public_dir / ".gate-history.json").exists()

    monkeypatch.setenv("PROBE_443", "false")
    vpngate.main()
    data = json.loads((public_dir / "data.json").read_text(encoding="utf-8"))
    assert data["stats"]["extra_443_candidates"] == 0
    assert data["stats"]["published"] == 1
    assert data["countries"]["JP"]["nodes"][0]["port"] == 8443
    assert data["countries"]["JP"]["nodes"][0]["history_checks"] == 3


def test_preview_is_offline_and_does_not_publish(monkeypatch, tmp_path, capsys):
    prepare_env(monkeypatch, "https://private.invalid", tmp_path / "public", MAX_CHECK_NODES="100")
    monkeypatch.setattr(vpngate, "make_session", lambda **kw: pytest.fail("preview started networking"))
    vpngate.main(check_config=True)
    output = capsys.readouterr().out
    assert "100 次" in output
    assert "private.invalid" not in output
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("path", ["/admin", "/sub?token=private", "/nodes.txt"])
def test_preview_rejects_wrong_service_url(monkeypatch, tmp_path, path, capsys):
    prepare_env(monkeypatch, "https://private.invalid", tmp_path / "public")
    monkeypatch.setenv("CHECK_WORKER", "https://private.invalid" + path)
    with pytest.raises(SystemExit):
        vpngate.main(check_config=True)
    output = capsys.readouterr()
    assert "private" not in output.out + output.err


@pytest.mark.parametrize("status", [302, 429, 503])
def test_one_candidate_one_http_attempt(monkeypatch, tmp_path, status):
    handler = build_handler(make_csv(), CHECK_OK)

    class CountingHandler(handler):
        checks = 0

        def do_GET(self):
            if urlsplit(self.path).path != "/check":
                return super().do_GET()
            type(self).checks += 1
            self.send_response(status)
            self.send_header("Location", "/check")
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), CountingHandler) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            prepare_env(monkeypatch, f"http://127.0.0.1:{httpd.server_port}", tmp_path / "public", MAX_CHECK_NODES="1")
            with pytest.raises(SystemExit):
                vpngate.main()
            assert CountingHandler.checks == 1
            assert not (tmp_path / "public").exists()
        finally:
            httpd.shutdown()


def test_html_fallback_explains_checker_mismatch(server):
    base = server(make_csv(), CHECK_OK)
    with vpngate.make_session(retries=0) as session:
        # /api returns a non-JSON document, as can a wrong service or fallback page.
        node = vpngate.Node("demo.invalid", 443, "", "", "")
        result = vpngate.check_one(node, session, base + "/api?sstp=", 2)
    assert result["worker_error"]
    assert "非 JSON" in result["error"]
    assert base not in result["error"]
