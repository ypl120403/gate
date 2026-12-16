"""Offline regressions for quota protection, safe diagnostics and failed publication."""

import json
import threading
import time
from http.server import HTTPServer
from urllib.parse import urlsplit

import pytest
import requests

import gate_history
import vpngate
from gate_monitor import extract_metrics
from tests.helpers import make_config, run_check
from tests.test_integration import CHECK_OK, build_handler, make_csv, prepare_env


@pytest.mark.parametrize(
    ("max_nodes", "budget", "expected"), [(0, 200, 200), (999, 200, 200), (10, 200, 10), (100, 7, 7)]
)
def test_effective_request_budget(max_nodes, budget, expected):
    cfg = make_config(max_check_nodes=max_nodes, request_budget=budget)
    assert cfg.effective_request_limit == expected


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("CHECK_REQUEST_BUDGET", "0"),
        ("CHECK_REQUEST_BUDGET", "-1"),
        ("CHECK_CONCURRENCY", "33"),
        ("MAX_WORKER_ERROR_RATIO", "1.1"),
    ],
)
def test_unsafe_configuration_fails_offline(monkeypatch, variable, value):
    monkeypatch.setenv("CHECK_WORKER", "checker.invalid")
    monkeypatch.setenv(variable, value)
    with pytest.raises(vpngate.ConfigError):
        vpngate.Config.load()


@pytest.mark.parametrize(
    ("exception", "expected"),
    [
        (requests.exceptions.ReadTimeout, "timeout"),
        (requests.exceptions.SSLError, "tls"),
        (requests.exceptions.ConnectionError, "connection"),
        (RuntimeError, "worker_error"),
    ],
)
def test_failure_category_hides_exception_secrets(exception, expected):
    result = run_check({}, error=exception("https://hidden.invalid/?key=private-secret"))
    assert result["failure_code"] == expected
    assert result["worker_error"] and result["request_submitted"]
    assert "private-secret" not in str(result)
    assert vpngate.summarize_failures([result]) == {vpngate.FAILURE_LABELS[expected]: 1}


@pytest.mark.parametrize(
    ("payload", "category"),
    [
        ({"success": False, "error": "handshake failed: token-secret"}, "reported_handshake"),
        ({"success": False, "error": "timeout: token-secret"}, "reported_timeout"),
        ({"success": None}, "invalid_response"),
        ({"success": "unexpected"}, "invalid_response"),
        ({"message": "token-secret"}, "invalid_response"),
    ],
)
def test_worker_payload_diagnostic_is_controlled(payload, category):
    result = run_check(payload)
    assert result["failure_code"] == category
    assert not result["success"]
    assert "token-secret" not in str(result)


def fixture_csv(count):
    lines = make_csv().splitlines()
    return "\n".join(
        [*lines[:2], *[lines[2].replace("public-vpn-1", f"public-vpn-{i + 10}") for i in range(count)], "*"]
    )


def run_pipeline_fixture(monkeypatch, tmp_path, statuses, **config):
    handler = build_handler(fixture_csv(6), CHECK_OK)

    class CountingHandler(handler):
        checks = 0

        def do_GET(self):
            if urlsplit(self.path).path != "/check":
                return super().do_GET()
            type(self).checks += 1
            status = statuses[min(type(self).checks - 1, len(statuses) - 1)]
            if status == 200:
                return super().do_GET()
            self.send_response(status)
            self.end_headers()

    public = tmp_path / "public"
    summary = tmp_path / "summary.md"
    with HTTPServer(("127.0.0.1", 0), CountingHandler) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            prepare_env(monkeypatch, f"http://127.0.0.1:{httpd.server_port}", public, **config)
            monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
            if all(status == 200 for status in statuses):
                vpngate.main()
            else:
                with pytest.raises(SystemExit) as exc:
                    vpngate.main()
                assert exc.value.code == 2
        finally:
            httpd.shutdown()
    return CountingHandler.checks, public, summary.read_text(encoding="utf-8")


@pytest.mark.parametrize("max_nodes", ["0", "999"])
def test_actual_http_attempts_are_bounded(monkeypatch, tmp_path, max_nodes):
    count, public, summary = run_pipeline_fixture(
        monkeypatch,
        tmp_path,
        [200],
        CHECK_REQUEST_BUDGET="3",
        MAX_CHECK_NODES=max_nodes,
    )
    data = json.loads((public / "data.json").read_text(encoding="utf8"))
    assert count == 3
    assert data["stats"]["unique_candidates"] == 6
    assert data["stats"]["checked"] == data["stats"]["submitted"] == 3
    assert data["stats"]["request_budget"] == 3
    assert "请求数上界" in summary


@pytest.mark.parametrize("status", [429, 403, 302])
def test_partial_success_followed_by_service_failure_preserves_publication(monkeypatch, tmp_path, status):
    public = tmp_path / "public"
    public.mkdir()
    previous = {"nodes.txt": "previous nodes\n", "data.json": '{"previous":true}', "index.html": "previous page"}
    for filename, body in previous.items():
        (public / filename).write_text(body, encoding="utf8")
    count, _, summary = run_pipeline_fixture(monkeypatch, tmp_path, [200, status])
    assert count == 2  # No subsequent batch of the six candidates was sent.
    for filename, body in previous.items():
        assert (public / filename).read_text(encoding="utf8") == body
    assert "未发布" in summary
    assert "| 已提交（请求数上界） | 2 |" in summary
    assert "| 未提交 | 4 |" in summary
    assert "127.0.0.1" not in summary


def test_excessive_service_errors_block_partial_publication(monkeypatch, tmp_path):
    count, public, summary = run_pipeline_fixture(monkeypatch, tmp_path, [200, 503, 503])
    assert count == 6
    assert not public.exists()
    assert "检测服务异常比例超过发布保护阈值" in summary
    assert "HTTP 503" in summary


@pytest.mark.parametrize("status", [200, 429])
def test_monitor_snapshot_for_success_and_failure(monkeypatch, tmp_path, status):
    metrics_path = tmp_path / "monitor.json"
    monkeypatch.setenv("GATE_MONITOR_METRICS_PATH", str(metrics_path))
    count, public, _ = run_pipeline_fixture(monkeypatch, tmp_path, [status])
    metrics = extract_metrics(metrics_path)
    assert metrics["submitted"] == count
    if status == 200:
        assert metrics["published"] > 0
        assert (public / "nodes.txt").exists()
    else:
        assert metrics["published"] == 0
        assert metrics["success"] == 0
        assert not public.exists()
    assert "127.0.0.1" not in metrics_path.read_text(encoding="utf-8")


def test_template_failure_does_not_overwrite_existing_output(tmp_path):
    previous = tmp_path / "public"
    previous.mkdir()
    (previous / "data.json").write_text("old", encoding="utf8")
    template = tmp_path / "bad.html"
    template.write_bytes(b"\xff")
    cfg = make_config(public_dir=str(previous), template_html=str(template))
    with pytest.raises(UnicodeDecodeError):
        vpngate.write_outputs({"stats": {}}, cfg, "new")
    assert (previous / "data.json").read_text(encoding="utf8") == "old"


def test_stale_mirror_stops_before_any_worker_request(monkeypatch, tmp_path):
    from tests.test_integration import b64

    udp_csv = make_csv().replace(
        b64("proto tcp\nremote 203.0.113.9 443\n"),
        b64("proto udp\nremote 203.0.113.9 443\n"),
    )
    old_timestamp = int((time.time() - 72 * 3600) * 1000)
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
            },
            old_timestamp,
        ]
    )
    handler = build_handler(udp_csv, CHECK_OK, mirror)

    class CountingHandler(handler):
        checks = 0

        def do_GET(self):
            if urlsplit(self.path).path == "/check":
                type(self).checks += 1
            return super().do_GET()

    public = tmp_path / "public"
    public.mkdir()
    (public / "nodes.txt").write_text("previous", encoding="utf8")
    summary = tmp_path / "summary.md"
    with HTTPServer(("127.0.0.1", 0), CountingHandler) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            prepare_env(monkeypatch, f"http://127.0.0.1:{httpd.server_port}", public)
            monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
            with pytest.raises(SystemExit):
                vpngate.main()
        finally:
            httpd.shutdown()
    assert CountingHandler.checks == 0
    assert (public / "nodes.txt").read_text(encoding="utf8") == "previous"
    assert "本轮检测请求为零" in summary.read_text(encoding="utf8")


def test_history_ignores_tasks_never_submitted():
    prior = {"fixture.invalid:443": {"last_seen": 1000, "outcomes": [True]}}
    node = vpngate.Node("fixture.invalid", 443, "", "", "")
    skipped = vpngate.new_result(node, failure_code="aborted")
    assert gate_history.record_history(prior, [skipped], now=1001) == prior
