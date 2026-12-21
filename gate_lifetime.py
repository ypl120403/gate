"""A single TLS connection. No transparent redial, no fallback, aggregate metrics only."""

import http.client
import ssl
import time
from gate_consistency import parse_target, TARGETS


# Both long workloads do five requests on a single socket, with 145 s of
# planned pauses. The isolated final gap in soak is deliberately over 60 s.
WAITS = {
    "browse": (0, 1, 2), "idle": (0, 65), "reconnect": (0,), "speed": (0,), "ping": (0,),
    "soak": (0, 20, 25, 25, 75), "active": (0, 35, 35, 35, 40),
    # Equal ten-minute elapsed load, with or without a three-minute pause.
    "steady": (0,) + (40,) * 15, "pause": (0,) + (30,) * 14 + (180,),
}


class MeasuredConnection(http.client.HTTPSConnection):
    phase = "local_proxy"

    def _tunnel(self):
        self.phase = "local_connect"
        super()._tunnel()
        # The local HTTP proxy accepted CONNECT. This does not prove a
        # remote 101, PPP establishment, or target TCP handshake.
        self.phase = "target_tls"


def observe(port, mode, arm, *, trace=None):
    from gate_budget import consume_pilot

    if mode not in WAITS:
        raise ValueError("unapproved workload")
    consume_pilot()
    arm()
    host = {"ping": "www.google.com", "speed": "cachefly.cachefly.net"}.get(mode, "www.cloudflare.com")
    c = MeasuredConnection("127.0.0.1", port, context=ssl.create_default_context(), timeout=12)
    c.set_tunnel(host, 443)
    c.auto_open = False
    try:
        return exchange(c, mode, trace=trace)
    finally:
        c.close()


def exchange(c, mode, clock=time.monotonic, sleep=time.sleep, *, trace=None):
    from gate_budget import PILOT_BODY
    waits = WAITS[mode]
    # Include the oversize sentinel in the existing per-connection reservation.
    body_limit = min(3072 if len(waits) > 3 else 4096, PILOT_BODY // len(waits) - 1)
    began = clock()
    if trace is not None:
        trace["_exchange_start"] = began
    rows = []
    ips = set()
    report = {"ok": False, "rows": rows, "attempts": 0, "planned": len(waits)}
    request_start = None
    counters = None
    try:
        c.connect()
        report["tls_ms"] = round((clock() - began) * 1000, 1)
        original = c.sock
        for gap in waits:
            report["pending_gap_s"] = gap
            if c.sock is not original or not original:
                report.update(error="closed", failed_phase="before_wait")
                break
            if gap:
                sleep(gap)
                if trace is not None and (trace.get("first_eof") or trace.get("relay_error")):
                    report.update(error="closed", failed_phase="during_wait")
                    break
            if c.sock is not original or not original:
                report.update(error="closed", failed_phase="during_wait")
                break
            start = clock()
            report["attempts"] += 1
            request_start = start
            if trace is not None:
                counters = (trace.get("sent", 0), trace.get("received", 0))
            path = {"ping": "/generate_204", "speed": "/50mb.test"}.get(mode, "/cdn-cgi/trace")
            headers = {"Accept-Encoding": "identity"}
            if mode == "speed":
                headers["Range"] = "bytes=0-8191"
            c.phase = "send_http"
            c.request("GET", path, headers=headers)
            c.phase = "response_headers"
            resp = c.getresponse()
            c.phase = "response_body"
            elapsed = clock() - start
            row = {"status": resp.status, "ttfb_ms": round(elapsed * 1000, 1),
                   "gap_s": gap, "request_at_ms": round((start - began) * 1000, 1),
                   "will_close": bool(getattr(resp, "will_close", False))}
            rows.append(row)
            if mode == "ping" and resp.status == 204:
                row["verified"] = True
                continue
            if (
                mode == "speed"
                and resp.status == 206
                and resp.getheader("Content-Range", "").startswith("bytes 0-8191/")
            ):
                if len(resp.read(8193)) != 8192:
                    break
                row.update(verified=True, bytes=8192)
                continue
            if resp.status != 200 or mode in ("ping", "speed"):
                report["status"] = resp.status
                break
            raw = resp.read(body_limit + 1)
            if len(raw) > body_limit:
                report.update(error="body_limit", failed_phase="response_body")
                break
            if getattr(resp, "length", None) not in (0, None):
                # A bounded HTTPResponse.read(n) can return a truncated body
                # without raising IncompleteRead, even with a valid-looking IP.
                report.update(error="truncated_response", failed_phase="response_body")
                break
            row["bytes"] = len(raw)
            ip = parse_target(TARGETS["cloudflare"], raw)
            if not ip:
                report.update(error="invalid_trace", failed_phase="response_body")
                break
            ips.add(ip)
            row.update(verified=True, completed_ms=round((clock() - began) * 1000, 1))
            if len(ips) > 1:
                report.update(error="exit_changed", failed_phase="exit_check")
                break
        else:
            report.pop("pending_gap_s", None)
            report["ok"] = True
    except (OSError, http.client.HTTPException) as exc:
        report["error"] = type(exc).__name__
        report["failed_phase"] = getattr(c, "phase", "unknown")
        if request_start is not None and counters is not None and report["attempts"] > len(rows):
            # Relay reads, including possible TLS/WS control traffic. These do
            # not prove upstream delivery or identify HTTP response bytes.
            report["unanswered_request"] = dict(
                number=report["attempts"],
                elapsed_ms=round((clock() - request_start) * 1000, 1),
                from_client=trace.get("sent", 0) - counters[0],
                from_entry=trace.get("received", 0) - counters[1],
            )
    if rows:
        report["initial_response_ms"] = round(rows[0]["request_at_ms"] + rows[0]["ttfb_ms"], 1)
    report["verified_responses"] = sum(row.get("verified") is True for row in rows)
    report.update(distinct_ips=len(ips), duration_s=round(clock() - began, 3))
    return report
