"""Opt-in measurement of operator-authorized HTTPS endpoints; no routing changes.

Results are local observations, never publication or proof of a specific tunnel identity.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from gate_budget import (
    CLOUD_MARGIN,
    MEASUREMENT_BYTES_CAP,
    SAMPLE_BODY_CAP,
    WINDOW,
    Budget,
    BudgetError,
    GitStore,
    LocalStore,
)
from gate_budget_cloud import CloudStore
from gate_budget_guard import configured_budget
from gate_remote_state import PUBLIC

MAX_SAMPLES = 10
MAX_BODY = 16384
MAX_DOWNLOAD = SAMPLE_BODY_CAP
MAX_SECONDS = 15
TIMES = ("time_namelookup", "time_connect", "time_appconnect", "time_starttransfer", "time_total")


def endpoint(value):
    if not isinstance(value, str) or len(value) > 1024 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError("invalid endpoint")
    p = urlsplit(value)
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment or "\\" in value:
        raise ValueError("use an authorized HTTPS URL without credentials, query or fragment")
    if p.port is not None and not 1 <= p.port <= 65535:
        raise ValueError("invalid endpoint port")
    return value


def proxy_url(port):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid local proxy port")
    return f"http://127.0.0.1:{port}"


def curl_executable():
    return "curl.exe" if os.name == "nt" else "curl"


def clean_env():
    # curl must never inherit repository credentials, Worker secrets or proxies.
    return {
        k: v
        for k, v in os.environ.items()
        if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PATHEXT", "LANG", "LC_ALL"}
    }


def check_curl():
    proc = subprocess.run(
        [curl_executable(), "-q", "--version"], env=clean_env(), capture_output=True, text=True, timeout=5, check=True
    )
    match = re.match(r"curl (\d+)\.(\d+)\.(\d+)", proc.stdout)
    if not match or tuple(map(int, match.groups())) < (8, 4, 0):
        raise ValueError("curl >=8.4.0 required for streamed body size limit")


def parse_ip(raw):
    try:
        val = json.loads(raw)
        if not isinstance(val, dict) or not isinstance(val.get("ip"), str) or "%" in val["ip"]:
            return None
        ip = ipaddress.ip_address(val["ip"])
        return str(ip) if ip.is_global else None
    except (ValueError, TypeError, RecursionError):
        return None


def parse_metrics(raw, returncode, body, mode, via_proxy, url=None):
    if returncode != 0:
        return {"ok": False, "error": "curl_failure", "curl_code": returncode}
    try:
        d = json.loads(raw)
        status = d["response_code"]
        if type(status) is not int:
            raise ValueError("status")
        if via_proxy and d.get("http_connect") != 200:
            return {"ok": False, "error": "proxy_connect_failed"}
        if status != 200 and not (mode == "download" and status == 206):
            return {"ok": False, "error": "http_status", "status": status}
        t = [d[k] for k in TIMES]
        if (
            any(type(x) not in (float, int) or not math.isfinite(x) or x < 0 for x in t)
            or not t[0] <= t[1] <= t[2] <= t[3] <= t[4] <= MAX_SECONDS + 1
            or d.get("ssl_verify_result") != 0
        ):
            raise ValueError("timing or TLS")
        size = d["size_download"]
        if type(size) not in (int, float) or not math.isfinite(size) or size != len(body):
            raise ValueError("body length")
        if size > (MAX_BODY if mode == "ip" else MAX_DOWNLOAD):
            raise ValueError("body limit")
        result = {
            "ok": True,
            "status": status,
            "bytes": int(size),
            "timing_ms": {k: round(v * 1000, 3) for k, v in zip(TIMES, t)},
            "tcp_increment_ms": round((t[1] - t[0]) * 1000, 3),
            "tls_or_connect_increment_ms": round((t[2] - t[1]) * 1000, 3),
            "post_tls_ttfb_ms": round((t[3] - t[2]) * 1000, 3),
        }
        if mode == "ip":
            if url in ("https://claude.ai/cdn-cgi/trace","https://www.cloudflare.com/cdn-cgi/trace","https://4.ipw.cn/","https://myip.ipip.net/"):
                from gate_consistency import parse_target
                ip=parse_target(url,body)
            else:
                ip = parse_ip(body)
            if not ip:
                return {"ok": False, "error": "invalid_ip_response"}
            result["observed_ip"] = ip
        elif size >= 65536 and t[4] - t[3] >= 0.05:
            result["download_mbps"] = round(size * 8 / (t[4] - t[3]) / 1e6, 3)
        else:
            result["download_mbps"] = None
        return result
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return {"ok": False, "error": "invalid_measurement"}


def sample(url, mode, proxy_port=None, ca_file=None):
    """Loopback fixtures or a pre-reserved RC1 IP pilot only."""
    if proxy_port is not None and mode == "ip" and ca_file is None:
        from gate_budget import PILOT_BODY, consume_pilot

        if MAX_BODY != PILOT_BODY:
            raise BudgetError("pilot body cap mismatch")
        consume_pilot()
        return _curl_sample(url, mode, proxy_port, None)
    if proxy_port is not None or urlsplit(endpoint(url)).hostname not in ("127.0.0.1", "::1"):
        raise BudgetError("external probes require the shared budget via measure()")
    return _curl_sample(url, mode, None, ca_file)


def _curl_sample(url, mode, proxy_port, ca_file):
    url = endpoint(url)
    if mode not in ("ip", "download"):
        raise ValueError("invalid mode")
    cap = MAX_BODY if mode == "ip" else MAX_DOWNLOAD
    with tempfile.TemporaryDirectory() as tmp:
        body = Path(tmp) / "body"
        cmd = [
            curl_executable(),
            "-q",
            "--silent",
            "--show-error",
            "--globoff",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "0",
            "--retry",
            "0",
            "--connect-timeout",
            "5",
            "--max-time",
            str(MAX_SECONDS),
            "--max-filesize",
            str(cap),
            "--http1.1",
            "--output",
            str(body),
            "--write-out",
            "%{json}",
        ]
        cmd += (
            ["--proxy", proxy_url(proxy_port), "--noproxy", ""]
            if proxy_port is not None
            else ["--proxy", "", "--noproxy", "*"]
        )
        if mode == "download":
            cmd += ["--range", f"0-{cap - 1}"]
        if ca_file is not None:
            cmd += ["--cacert", str(ca_file)]
        try:
            proc = subprocess.run(cmd + ["--url", url], env=clean_env(), capture_output=True, timeout=MAX_SECONDS + 3)
            if proc.returncode:
                return {"ok":False,"error":"curl_failure","curl_code":proc.returncode}
            with body.open("rb") as f:
                raw = f.read(cap + 1)
            return parse_metrics(proc.stdout, proc.returncode, raw, mode, proxy_port is not None, url)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "process_timeout"}
        except OSError:
            return {"ok": False, "error": "process_or_body_unavailable"}


def percentile(values, q):
    """Nearest-rank percentile. No extrapolation or claim of population tails."""
    return sorted(values)[max(0, math.ceil(q * len(values)) - 1)] if values else None


def summarize(rows, expected_ip=None):
    good = [r for r in rows if r["ok"]]
    latency = [r["timing_ms"]["time_starttransfer"] for r in good]
    ips = [r["observed_ip"] for r in good if "observed_ip" in r]
    speeds = [r["download_mbps"] for r in good if r.get("download_mbps") is not None]
    status = "not_compared"
    if expected_ip is not None:
        if any(ip != expected_ip for ip in ips):
            status = "mismatch_observed"
        elif len(ips) == len(rows) and len(ips) >= 3:
            status = "all_observed_match"
        else:
            status = "insufficient_evidence"
    return {
        "attempts": len(rows),
        "successes": len(good),
        "failure_rate": (len(rows) - len(good)) / len(rows) if rows else None,
        "ttfb_p50_ms": percentile(latency, 0.5),
        "ttfb_p95_ms": percentile(latency, 0.95),
        "ttfb_p99_ms": percentile(latency, 0.99),
        "tail_estimate_low_sample": len(latency) < 100,
        "ttfb_stddev_ms": statistics.pstdev(latency) if len(latency) >= 2 else None,
        "download_mbps_median": statistics.median(speeds) if speeds else None,
        "observed_ips": sorted(set(ips)),
        "expected_ip_comparison": status,
        "route_identity_verified": False,
        "packet_loss_measured": False,
    }


def _verify_authority(budget):
    """Client machines may not create, bootstrap or replace a cloud ledger."""
    env = os.environ
    if (
        not isinstance(budget, Budget)
        or not isinstance(budget.store, CloudStore)
        or budget.hourly_cap is None
        or budget.expiry_margin != CLOUD_MARGIN
        or budget.store.repo != PUBLIC
        or budget.store.anchor != env.get("GATE_CLOUD_ANCHOR")
        or env.get("GATE_CLOUD_REPOSITORY") != PUBLIC
        or env.get("GATE_INIT_BUDGET", "false") != "false"
        or any(
            env.get(k) != "true" for k in ("GATE_CLOUD_RULES_VERIFIED", "GATE_WRITERS_ISOLATED", "GATE_CLOUD_BUDGET")
        )
    ):
        raise BudgetError("migrated shared cloud ledger required")
    api = budget.store.authority
    legacy, _, _ = api.get("/actions/workflows/check.yml")
    if not isinstance(legacy, dict) or legacy.get("state") != "disabled_manually":
        raise BudgetError("legacy workflow still active or unknown")
    for status in ("queued", "in_progress", "waiting", "pending", "requested"):
        runs, _, _ = api.get(f"/actions/workflows/check.yml/runs?status={status}&per_page=1")
        if not isinstance(runs, dict) or type(runs.get("total_count")) is not int or runs["total_count"] != 0:
            raise BudgetError("legacy runs present or unknown")
    # CloudStore.update rechecks branch rules, ancestry and current parent on
    # reserve. A measurement must never be the first writer at the anchor.
    tip, _, _ = api.sample()
    if tip == budget.store.anchor:
        raise BudgetError("pre-migration budget anchor")


def measure(
    budget,
    url,
    count=3,
    mode="ip",
    proxy_port=None,
    expected_ip=None,
    ca_file=None,
    *,
    probe=None,
    measurement_limit=None,
    shared_pace_minutes=None,
    byte_limit=MEASUREMENT_BYTES_CAP,
    isolated_client=False,
    worker_requests_per_sample=None,
    client_label=None,
    site_label=None,
    arm_download=None,
):
    url = endpoint(url)
    if type(count) is not int or not 1 <= count <= MAX_SAMPLES or mode not in ("ip", "download"):
        raise ValueError("invalid sample count or mode")
    for label in (client_label, site_label):
        if label is not None and (not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", label)):
            raise ValueError("invalid private measurement label")
    if proxy_port is not None:
        proxy_url(proxy_port)
    if expected_ip is not None:
        ip = parse_ip(json.dumps({"ip": expected_ip}))
        if not ip or mode != "ip":
            raise ValueError("expected IP must be global and mode ip")
        expected_ip = ip
    if shared_pace_minutes is not None and (
        type(shared_pace_minutes) is not int or not 30 <= shared_pace_minutes <= 120
    ):
        raise ValueError("shared pace must be 30..120 minutes")
    host = urlsplit(url).hostname
    loopback = proxy_port is None and host in ("127.0.0.1", "::1")
    synthetic = probe is not None and probe is not sample
    if synthetic and (not host.endswith(".invalid") or proxy_port is not None):
        raise BudgetError("fixture probes require an .invalid host and no proxy")
    live = not synthetic and not loopback
    if arm_download is not None and (
        not callable(arm_download) or not live or mode != "download" or count != 1
        or proxy_port is None or isolated_client is not True or ca_file is not None
        or worker_requests_per_sample != 2 or shared_pace_minutes is not None
    ):
        raise BudgetError("one isolated, verified, two-charge transfer required")
    factor = 1
    if live:
        if proxy_port is not None:
            if (
                isolated_client is not True
                or type(worker_requests_per_sample) is not int
                or not 1 <= worker_requests_per_sample <= 100
            ):
                raise BudgetError("isolated route and validated per-sample request ceiling required")
            factor = worker_requests_per_sample
        elif worker_requests_per_sample is not None:
            raise ValueError("request multiplier requires an explicit local proxy")
        _verify_authority(budget)
        check_curl()
        max_requests = min(100, budget.limit // 10)
        if measurement_limit is None:
            measurement_limit = max_requests
        if type(measurement_limit) is not int or not 0 <= measurement_limit <= max_requests:
            raise BudgetError("measurement quota may only be lowered")
    if not synthetic:
        probe = _curl_sample
    pacing = {} if shared_pace_minutes is None else {"pace_seconds": shared_pace_minutes * 60, "split_pace": True}
    if arm_download is not None:
        pacing = {"pace_seconds": 3600}
    reserved_bytes = count * (MAX_DOWNLOAD if mode == "download" else MAX_BODY)
    wall_start, start = time.time(), time.monotonic()
    key, n, reason = budget.reserve(
        count * factor,
        minimum=count * factor,
        purpose="measurement",
        measurement_limit=measurement_limit,
        measurement_bytes=reserved_bytes,
        byte_limit=byte_limit,
        **pacing,
    )
    if not key:
        return {"status": reason, "summary": summarize([], expected_ip), "samples": []}
    rows = []
    # On unexpected exception, leave the entire reservation in the ledger.
    for _ in range(count):
        if not 0 <= time.time() - wall_start < 3600 - MAX_SECONDS - 3 or time.monotonic() - start >= MAX_SAMPLES * (
            MAX_SECONDS + 3
        ):
            break
        if arm_download is not None:
            if n != 2 or reserved_bytes != MAX_DOWNLOAD:
                raise BudgetError("incomplete transfer reservation")
            arm_download()
        row = probe(url, mode, proxy_port, ca_file)
        if (arm_download is not None and row.get("ok") is True
                and (row.get("status") != 206 or row.get("bytes") != MAX_DOWNLOAD)):
            row = {"ok":False,"error":"unexpected_download_range","status":row.get("status")}
        rows.append(row)
        if row.get("status") in (429, 502, 503, 504) or len(rows) >= 3 and all(not r["ok"] for r in rows[-3:]):
            break
    # A failed transfer cannot tell us how many upstream requests or bytes
    # were consumed. Hold the full live reservation, including early stops.
    charged = n if live else len(rows)
    cooldown = 3600 if live and any(r.get("status") in (429, 502, 503, 504) for r in rows) else 0
    ledger_count = budget.finish(key, charged, cooldown=cooldown)
    accounting = {
        "authority": "shared_cloud" if live else "fixture",
        "window_seconds": WINDOW + budget.expiry_margin,
        "worker_requests_observed": None,
        "request_charge": charged,
        "request_reservation": n,
        "ledger_total_after": ledger_count,
        "body_bytes_reservation": reserved_bytes,
        "body_bytes_limit": byte_limit,
        "successful_body_bytes": sum(r.get("bytes", 0) for r in rows if r.get("ok")),
        "wire_bytes": None,
    }
    context = {
        "platform": platform.system(),
        "operator_client": client_label,
        "operator_site": site_label,
        "protocol": "HTTPS/HTTP1.1",
        "timeout_s": MAX_SECONDS,
        "body_cap": reserved_bytes // count,
        "mode": mode,
        "endpoint_sha256": hashlib.sha256(url.encode()).hexdigest(),
        "path": "local_http_proxy" if proxy_port is not None else "direct",
        "operator_worker_ceiling_per_sample": worker_requests_per_sample,
        "ttfb_statistic": "nearest_rank_from_start",
        "speed_statistic": "median_post_first_byte_mbps",
    }
    return {
        "status": "completed" if len(rows) == count else "stopped_early",
        "requested_samples": count,
        "observed_at": time.time(),
        "mode": mode,
        "path": context["path"],
        "measurement_scope": "operator_host_only",
        "endpoint_sha256": context["endpoint_sha256"],
        "context": context,
        "context_sha256": hashlib.sha256(
            json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        if live and site_label and client_label
        else None,
        "accounting": accounting,
        "summary": summarize(rows, expected_ip),
        "samples": rows,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", required=True, help="HTTPS endpoint you are authorized to test")
    p.add_argument("--mode", choices=("ip", "download"), default="ip")
    p.add_argument("--samples", type=int, default=3)
    p.add_argument("--proxy-port", type=int, help="explicit loopback HTTP CONNECT proxy; no auto configuration")
    p.add_argument("--expected-ip")
    p.add_argument("--measurement-limit", type=int, help="lower the default 10% measurement subquota (max 100)")
    p.add_argument(
        "--byte-limit",
        type=int,
        default=MEASUREMENT_BYTES_CAP,
        help="lower the rolling response-body limit (default 16 MiB)",
    )
    p.add_argument(
        "--isolated-client",
        action="store_true",
        help="confirm isolated route without background probes or automatic reconnects",
    )
    p.add_argument("--worker-requests-per-sample", type=int, help="verified upper bound for a proxied test")
    p.add_argument("--client-label", help="private client and version label, e.g. v2rayN-<version>")
    p.add_argument("--site-label", help="private location and network label, e.g. siteA-wifi")
    p.add_argument("--shared-pace-minutes", type=int, help="match Gate split pacing period; optional")
    p.add_argument("--ca-file", type=Path)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--public-dir", type=Path, default=Path(os.environ.get("PUBLIC_DIR", "public")))
    p.add_argument("--authorized", action="store_true", required=True)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--ledger-file", type=Path, help="existing SQLite ledger, literal loopback TLS fixtures only")
    group.add_argument("--git-ledger", type=Path, help="existing Gate clone with shared budget branch")
    a = p.parse_args()
    try:
        if a.output.resolve().is_relative_to(a.public_dir.resolve()) or a.output.exists():
            raise ValueError("use a new private report outside public directory")
        if a.ledger_file is not None:
            if a.proxy_port is not None or urlsplit(endpoint(a.url)).hostname not in ("127.0.0.1", "::1"):
                raise BudgetError("local ledgers cannot authorize external traffic")
            if not a.ledger_file.is_file() or a.ledger_file.resolve().is_relative_to(a.public_dir.resolve()):
                raise ValueError("existing private ledger required")
            store = LocalStore(a.ledger_file, require_initialized=True)
        else:
            store = GitStore(str(a.git_ledger), init=False)
        if a.ledger_file is not None:
            check_curl()
        budget = configured_budget(store, int(os.environ.get("GATE_DAILY_REQUEST_LIMIT", "1000")), a.public_dir)
        cap = min(100, budget.limit // 10)
        if a.measurement_limit is not None:
            if not 0 <= a.measurement_limit <= cap:
                raise ValueError("measurement quota may only be lowered")
            cap = a.measurement_limit
        # Exclusive creation prevents overwriting; private permissions on POSIX.
        with os.fdopen(os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
            result = measure(
                budget,
                a.url,
                a.samples,
                a.mode,
                a.proxy_port,
                a.expected_ip,
                a.ca_file,
                measurement_limit=cap,
                shared_pace_minutes=a.shared_pace_minutes,
                byte_limit=a.byte_limit,
                isolated_client=a.isolated_client,
                worker_requests_per_sample=a.worker_requests_per_sample,
                client_label=a.client_label,
                site_label=a.site_label,
            )
            json.dump(result, out, indent=2, allow_nan=False)
        return 0 if result["status"] == "completed" and result["summary"]["successes"] == a.samples else 2
    except (ValueError, OSError, BudgetError, subprocess.SubprocessError):
        print("Measurement refused or failed; check private configuration, curl and budget ledger.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
