"""Budgeted TLS preflight for a pinned entry. No HTTP, fallback, or redirects."""
import ipaddress
import socket
import ssl
import time

from gate_budget import consume_pilot


def preflight(address, port, interface=None):
    from gate_live_pilot import HOST
    ip = ipaddress.IPv4Address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or port not in (443, 8443):
        raise ValueError("unapproved entry")
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    phase = "tcp"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        if interface is not None:
            index, local = interface
            sock.setsockopt(socket.IPPROTO_IP, 31, index.to_bytes(4, "big"))
            sock.bind((local, 0))
        consume_pilot()
        start = time.monotonic()
        try:
            sock.connect((str(ip), port))
            tcp = time.monotonic()
            phase = "entry_tls"
            with context.wrap_socket(sock, server_hostname=HOST) as conn:
                return dict(ok=True, tcp_ms=round((tcp-start)*1000, 1),
                            tls_ms=round((time.monotonic()-tcp)*1000, 1), version=conn.version())
        except OSError as exc:
            return dict(ok=False, failed_phase=phase, error=type(exc).__name__)


def failure_scope(report):
    """Local CONNECT acceptance alone proves neither WS upgrade nor target TLS."""
    stats = report.get("transport", {})
    if report.get("ok") or not stats:
        return "unknown"
    if stats.get("entry_tcp") and stats.get("sent", 0) and not stats.get("received", 0):
        return "entry_no_reply"
    if stats.get("tls_alert"):
        return "entry_tls_alert"
    if stats.get("core_connect") and stats.get("sent") and not stats.get("received"):
        return "core_no_reply"
    if report.get("error") == "exit_changed":
        return "exit_drift"
    if report.get("error") == "truncated_response":
        return "truncated_response"
    if report.get("verified_responses", 0) > 0:
        last = report["rows"][-1]
        if last.get("will_close") and report.get("failed_phase") == "before_wait":
            return "target_announced_close"
        if report.get("failed_phase") == "during_wait":
            return "closed_during_pause"
        return "reuse_failure"
    if report.get("attempts", 0):
        return "after_target_tls"
    return "unresolved_before_target_http"
