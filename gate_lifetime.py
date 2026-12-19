"""A single TLS connection. No transparent redial, no fallback, aggregate metrics only."""

import http.client
import ssl
import time
from gate_consistency import parse_target, TARGETS


class MeasuredConnection(http.client.HTTPSConnection):
    phase = "local_proxy"

    def _tunnel(self):
        self.phase = "local_connect"
        super()._tunnel()
        # The local HTTP proxy accepted CONNECT. This does not prove a
        # remote 101, PPP establishment, or target TCP handshake.
        self.phase = "target_tls"


def observe(port, mode, arm):
    from gate_budget import consume_pilot

    if mode not in ("browse", "idle", "reconnect", "ping", "speed"):
        raise ValueError("unapproved workload")
    consume_pilot()
    arm()
    host = {"ping": "www.google.com", "speed": "cachefly.cachefly.net"}.get(mode, "www.cloudflare.com")
    c = MeasuredConnection("127.0.0.1", port, context=ssl.create_default_context(), timeout=12)
    c.set_tunnel(host, 443)
    c.auto_open = False
    try:
        return exchange(c, mode)
    finally:
        c.close()


def exchange(c, mode, clock=time.monotonic, sleep=time.sleep):
    waits = {"browse": [0, 1, 2], "idle": [0, 65], "reconnect": [0], "speed": [0], "ping": [0]}[mode]
    began = clock()
    rows = []
    ips = set()
    report = {"ok": False, "rows": rows, "attempts": 0}
    try:
        c.connect()
        report["tls_ms"] = round((clock() - began) * 1000, 1)
        original = c.sock
        for gap in waits:
            if gap:
                sleep(gap)
            if c.sock is not original or not original:
                report["error"] = "closed"
                break
            start = clock()
            report["attempts"] += 1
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
            row = {"status": resp.status, "ttfb_ms": round(elapsed * 1000, 1)}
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
            raw = resp.read(4097)
            if len(raw) > 4096:
                break
            ip = parse_target(TARGETS["cloudflare"], raw)
            if not ip:
                break
            ips.add(ip)
            row["verified"] = True
            if len(ips) > 1:
                break
        else:
            report["ok"] = True
    except (OSError, http.client.HTTPException) as exc:
        report["error"] = type(exc).__name__
        report["failed_phase"] = getattr(c, "phase", "unknown")
    report.update(distinct_ips=len(ips), duration_s=round(clock() - began, 3))
    return report
