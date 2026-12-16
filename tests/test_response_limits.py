"""Exercise streaming bounds and artifact accounting without external traffic."""

import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import requests
from urllib3.exceptions import ReadTimeoutError

import gate_history
import vpngate
from tests.helpers import FakeResponse, FakeSession, make_config
from tests.test_final_features import make_data, node_result
from tests.test_integration import make_csv


def test_bounded_body_accepts_exact_limit_and_rejects_extra_byte():
    assert vpngate.read_bounded_response(FakeResponse(content=b"a" * 8), 8) == b"a" * 8
    with pytest.raises(vpngate.ResponseTooLarge):
        vpngate.read_bounded_response(FakeResponse(content=b"a" * 9), 8)


def test_declared_oversize_is_rejected_before_body_is_read():
    class Response(FakeResponse):
        def iter_content(self, chunk_size):
            pytest.fail("oversized response should not be read")

    with pytest.raises(vpngate.ResponseTooLarge):
        vpngate.read_bounded_response(Response(content=b"", headers={"Content-Length": "1000"}), 10)


def test_decompressed_body_is_bounded_with_real_local_http():
    compressed = gzip.compress(b"x" * 65536)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(compressed)))
            self.end_headers()
            self.wfile.write(compressed)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with requests.get(f"http://127.0.0.1:{server.server_port}/", stream=True, timeout=5) as response:
                assert int(response.headers["Content-Length"]) < 256
                with pytest.raises(vpngate.ResponseTooLarge):
                    vpngate.read_bounded_response(response, 256)
        finally:
            server.shutdown()


def test_oversized_checker_response_closes_and_stops_next_batch(monkeypatch):
    monkeypatch.setattr(vpngate, "MAX_CHECK_RESPONSE_BYTES", 32)
    responses = []

    class Session:
        def get(self, url, timeout, *, allow_redirects, stream):
            assert stream and not allow_redirects
            response = FakeResponse({"success": True, "padding": "x" * 100})
            responses.append(response)
            return response

    nodes = [vpngate.Node(f"fixture-{i}.invalid", 443, "", "", "") for i in range(5)]
    results, timed_out = vpngate.check_all(nodes, Session(), make_config(concurrency=2))
    assert timed_out == 0
    assert len(responses) == 2 and all(r.closed for r in responses)
    assert sum(r["failure_code"] == "response_too_large" for r in results) == 2
    assert sum(r["failure_code"] == "aborted" for r in results) == 3
    assert not any(r["success"] for r in results)


def test_checker_stream_wrapped_read_timeout_keeps_correct_category():
    class Response(FakeResponse):
        def iter_content(self, chunk_size):
            raise requests.exceptions.ConnectionError(ReadTimeoutError(None, "/check", "read timed out"))

    response = Response()
    node = vpngate.Node("fixture.invalid", 443, "", "", "")
    result = vpngate.check_one(node, FakeSession(response), "https://checker.invalid/check?sstp=", 10)
    assert result["failure_code"] == "timeout"
    assert response.closed


def test_primary_source_decodes_utf8_and_closes_response():
    response = FakeResponse(content=make_csv().replace("Japan", "日本").encode("utf-8-sig"))
    rows = vpngate.fetch_primary_rows(make_config(), FakeSession(response))
    assert rows[0]["country_long"] == "日本"
    assert response.closed


def test_oversized_primary_source_falls_back_to_valid_mirror(monkeypatch):
    monkeypatch.setattr(vpngate, "MAX_SOURCE_BYTES", 1024)
    primary = FakeResponse(content=b"x" * 1025)
    mirror_row = vpngate.parse_csv(make_csv())[0]
    mirror = FakeResponse(content=json.dumps([mirror_row]).encode())
    cfg = make_config()

    class Session:
        def get(self, url, timeout, *, stream):
            assert stream
            return primary if url == cfg.vpngate_api else mirror

    _, nodes, source = vpngate.collect_sstp_nodes(cfg, Session())
    assert source == "github-mirror" and len(nodes) == 1
    assert primary.closed and mirror.closed


def test_oversized_entry_api_response_is_not_partially_used(monkeypatch):
    monkeypatch.setattr(vpngate, "MAX_ENTRY_RESPONSE_BYTES", 12)
    response = FakeResponse(content=b"example.invalid:443\n")
    assert (
        vpngate.fetch_optimal_endpoints(make_config(optimal_api="https://fixture.invalid"), FakeSession(response)) == []
    )
    assert response.closed


def test_history_file_size_limit_preserves_file(monkeypatch, tmp_path):
    monkeypatch.setattr(gate_history, "MAX_HISTORY_BYTES", 10)
    path = tmp_path / "history.json"
    original = b"x" * 11
    path.write_bytes(original)
    with pytest.raises(ValueError, match="size limit"):
        gate_history.load_history(str(path))
    assert path.read_bytes() == original


def test_per_result_publication_flag_matches_actual_subscription():
    data = make_data([node_result("a.invalid"), node_result("b.invalid"), node_result("c.invalid")])
    cfg = make_config(max_unknown_per_country=1)
    expected = vpngate.build_nodes_text(data, ["entry.invalid:443"], cfg)
    vpngate.record_publish_counts(data, cfg)
    flags = {r["host"]: r["published"] for r in data["countries"]["JP"]["nodes"]}
    assert sum(flags.values()) == data["stats"]["published"] == 1
    assert all((host + ":443" in expected) == published for host, published in flags.items())
    assert vpngate.build_nodes_text(data, ["entry.invalid:443"], cfg) == expected


def test_deeply_nested_history_is_treated_as_invalid_cache(tmp_path):
    path = tmp_path / "history.json"
    path.write_bytes(b"[" * 2000 + b"]" * 2000)
    with pytest.raises(ValueError):
        gate_history.load_history(str(path))


def test_history_decoder_recursion_error_recovers_as_invalid_cache(monkeypatch, tmp_path):
    path = tmp_path / "history.json"
    path.write_bytes(b"{}")

    def fail(_raw):
        raise RecursionError()

    monkeypatch.setattr(gate_history.json, "loads", fail)
    with pytest.raises(ValueError, match="nesting"):
        gate_history.load_history(str(path))
