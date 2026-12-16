"""Private, offline comparison of operator-labelled HTTPS measurement series.
No route identity inference, network traffic, configuration changes, or publication.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import statistics
import time
from pathlib import Path

from gate_measure import MAX_SECONDS, TIMES, parse_ip, percentile

MAX_RECORDS = 2000
MAX_AGE = 24 * 3600
MIN_GAP = 30
MIN_ATTEMPTS = 10
MIN_BATCHES = 3
MIN_SPAN = 120
MAX_PAIR_GAP = 300
MAX_LATEST_AGE = 900


def finite(x):
    return type(x) in (int, float) and math.isfinite(x)


def label(x):
    if not isinstance(x, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", x):
        raise ValueError("invalid operator label")
    return x


def wilson_lower(successes, n):
    if not n:
        return 0.0
    z = 1.959963984540054
    p = successes / n
    return (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n)


def evaluate(records, *, now, incumbent, quick_review=False):
    """Return a cautious recommendation, not a statistically proven causal ranking."""
    label(incumbent)
    if not finite(now) or not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError("invalid record collection")
    context, endpoint = None, None
    groups = {}
    seen = set()
    fresh_reports = {}
    for item in records:
        if not isinstance(item, dict):
            raise ValueError("invalid record")
        route, ctx = label(item.get("route")), label(item.get("context"))
        report = item.get("report")
        if not isinstance(report, dict):
            raise ValueError("invalid report")
        ep = report.get("endpoint_sha256")
        if not isinstance(ep, str) or not re.fullmatch("[0-9a-f]{64}", ep):
            raise ValueError("invalid endpoint hash")
        if context is not None and (context != ctx or endpoint != ep):
            raise ValueError("mixed measurement context or endpoint")
        context, endpoint = ctx, ep
        if (
            report.get("mode") != "ip"
            or report.get("measurement_scope") != "operator_host_only"
            or report.get("path") not in ("direct", "local_http_proxy")
        ):
            raise ValueError("only comparable IP-mode host measurements are supported")
        at, rows = report.get("observed_at"), report.get("samples")
        if not finite(at) or at > now:
            raise ValueError("invalid observation time")
        if now - at > MAX_AGE:
            continue
        if (
            not isinstance(rows, list)
            or not 1 <= len(rows) <= 10
            or report.get("status") not in ("completed", "stopped_early")
        ):
            raise ValueError("invalid batch")
        requested = report.get("requested_samples")
        if (
            type(requested) is not int
            or not len(rows) <= requested <= 10
            or (report["status"] == "completed") != (len(rows) == requested)
        ):
            raise ValueError("inconsistent requested sample count")
        summary = report.get("summary")
        if not isinstance(summary, dict) or summary.get("route_identity_verified") is not False:
            raise ValueError("untrusted identity claim")
        comparison = summary.get("expected_ip_comparison")
        if comparison not in ("not_compared", "insufficient_evidence", "all_observed_match", "mismatch_observed"):
            raise ValueError("invalid comparison")
        digest = hashlib.sha256(json.dumps(report, sort_keys=True, allow_nan=False).encode()).hexdigest()
        if digest in seen:
            raise ValueError("duplicate measurement report")
        seen.add(digest)
        values = []
        for row in rows:
            if not isinstance(row, dict) or type(row.get("ok")) is not bool:
                raise ValueError("invalid sample")
            if not row["ok"]:
                values.append(None)
                continue
            try:
                ts = [row["timing_ms"][k] for k in TIMES]
            except (KeyError, TypeError):
                raise ValueError("missing timing") from None
            if not all(finite(x) and 0 <= x <= (MAX_SECONDS + 1) * 1000 for x in ts) or ts != sorted(ts) or ts[3] <= 0:
                raise ValueError("invalid timing sequence")
            values.append(ts[3])
        # A report mismatch is negative evidence; do not promote that route.
        groups.setdefault(route, []).append((at, values, comparison == "mismatch_observed", report["path"]))
        if route not in fresh_reports or at > fresh_reports[route][0]:
            fresh_reports[route] = (at, rows, comparison, report["status"])
    stats = {}
    for route, batches in sorted(groups.items()):
        batches.sort(key=lambda b: b[0])
        if len({b[3] for b in batches}) != 1 or any(b[0] - a[0] < MIN_GAP for a, b in zip(batches, batches[1:])):
            raise ValueError("route label reused across paths or overlapping/too-close batches")
        values = [v for _, vs, _, _ in batches for v in vs]
        good = [v for v in values if v is not None]
        n, k = len(values), len(good)
        eligible = (
            n >= MIN_ATTEMPTS
            and len(batches) >= MIN_BATCHES
            and batches[-1][0] - batches[0][0] >= MIN_SPAN
            and now - batches[-1][0] <= MAX_LATEST_AGE
            and k / n >= 0.9
            and len(values) >= 3
            and all(v is not None for v in values[-3:])
            and not any(b[2] for b in batches)
        )
        stats[route] = {
            "attempts": n,
            "successes": k,
            "batches": len(batches),
            "success_rate": k / n,
            "wilson_lower": wilson_lower(k, n),
            "ttfb_p50_ms": statistics.median(good) if good else None,
            "ttfb_p95_ms": percentile(good, 0.95) if len(good) >= 100 else None,
            "ttfb_p99_ms": percentile(good, 0.99) if len(good) >= 100 else None,
            "tail_sample_count": len(good),
            "eligible": eligible,
        }
    # Do not trade observed stability for latency. Abstain if incumbent evidence is inadequate.
    base = stats.get(incumbent)
    choice = incumbent
    reason = "incumbent_evidence_insufficient" if not base or not base["eligible"] else "no_supported_improvement"
    if base and base["eligible"]:
        candidates = []
        for route, r in stats.items():
            if (
                route == incumbent
                or not r["eligible"]
                or r["success_rate"] < base["success_rate"]
                or r["wilson_lower"] < base["wilson_lower"]
            ):
                continue
            # Require contemporaneous observation windows, not disjoint time-of-day comparisons.
            btimes = [b[0] for b in groups[incumbent]]
            rtimes = [b[0] for b in groups[route]]
            if (
                max(btimes[0], rtimes[0]) > min(btimes[-1], rtimes[-1])
                or any(min(abs(t - u) for u in btimes) > MAX_PAIR_GAP for t in rtimes)
                or any(min(abs(t - u) for u in rtimes) > MAX_PAIR_GAP for t in btimes)
            ):
                continue
            if base["ttfb_p95_ms"] is not None and (r["ttfb_p95_ms"] is None or r["ttfb_p95_ms"] > base["ttfb_p95_ms"]):
                continue
            if base["ttfb_p99_ms"] is not None and (r["ttfb_p99_ms"] is None or r["ttfb_p99_ms"] > base["ttfb_p99_ms"]):
                continue
            if (r["wilson_lower"] >= base["wilson_lower"] + 0.05 and r["success_rate"] > base["success_rate"]) or r[
                "ttfb_p50_ms"
            ] <= 0.9 * base["ttfb_p50_ms"]:
                candidates.append((route, r))
        if candidates:
            choice, _ = min(
                candidates, key=lambda p: (-p[1]["success_rate"], -p[1]["wilson_lower"], p[1]["ttfb_p50_ms"], p[0])
            )
            reason = "candidate_for_operator_review"
    result = {
        "context": context,
        "endpoint_sha256": endpoint,
        "incumbent": incumbent,
        "review_candidate": choice,
        "reason": reason,
        "routes": stats,
        "route_identity_verified": False,
        "automatic_switch": False,
        "measurement_scope": "operator_labelled_observations_only",
    }
    if quick_review:
        result["quick_review"] = _quick_review(stats, fresh_reports, now, incumbent)
    return result


def _quick_review(stats, reports, now, incumbent):
    """Provisional review only, from already collected evidence, not a route change."""
    result = {
        "candidate": None,
        "reason": "insufficient_fresh_evidence",
        "new_requests": 0,
        "provisional": True,
        "automatic_switch": False,
        "route_identity_verified": False,
        "reference_scope": "eligible_observed_candidates_only",
    }

    def latest(route):
        r = reports.get(route)
        return r if r and 0 <= now - r[0] <= 60 and len(r[1]) >= 3 else None

    def healthy(r):
        if not r or r[2] != "all_observed_match" or r[3] != "completed" or not all(row["ok"] for row in r[1]):
            return False
        ips = [parse_ip(json.dumps({"ip": row.get("observed_ip")})) for row in r[1]]
        return None not in ips and len(set(ips)) == 1

    def median(r):
        return statistics.median(row["timing_ms"]["time_starttransfer"] for row in r[1])

    def transport_failure(row):
        return not row["ok"] and row.get("error") == "curl_failure" and row.get("curl_code") in (7, 28, 52, 56)

    b = latest(incumbent)
    if not b:
        return result
    emergency = all(transport_failure(row) for row in b[1][-3:])
    base = stats[incumbent]
    if not emergency and not (base["eligible"] and healthy(b)):
        return result
    candidates = []
    for route, r in stats.items():
        recent = latest(route)
        if route == incumbent or not r["eligible"] or not healthy(recent) or abs(recent[0] - b[0]) > 30:
            continue
        if not emergency:
            if r["success_rate"] < base["success_rate"] or r["wilson_lower"] < base["wilson_lower"]:
                continue
            if any(base[k] is not None and (r[k] is None or r[k] > base[k]) for k in ("ttfb_p95_ms", "ttfb_p99_ms")):
                continue
            if median(recent) > 0.9 * median(b) or r["ttfb_p50_ms"] > 0.9 * base["ttfb_p50_ms"]:
                continue
        candidates.append((route, r, median(recent)))
    if candidates:
        route, _, recent_ms = min(candidates, key=lambda x: (-x[1]["success_rate"], -x[1]["wilson_lower"], x[2], x[0]))
        result.update(
            candidate=route,
            reason="transport_failure_review" if emergency else "fresh_comparison_review",
            recent_ttfb_median_ms=recent_ms,
            eligible_candidates=len(candidates),
        )
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", type=Path, required=True, help="private JSON list of route/context/report records")
    p.add_argument("--incumbent", required=True)
    p.add_argument(
        "--quick-review", action="store_true", help="additional provisional review from fresh existing observations"
    )
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--public-dir", type=Path, default=Path(os.environ.get("PUBLIC_DIR", "public")))
    a = p.parse_args()
    try:
        if a.output.resolve().is_relative_to(a.public_dir.resolve()):
            raise ValueError("private output required")
        with a.input.open("rb") as f:
            raw = f.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise ValueError("input exceeds limit")
        result = evaluate(json.loads(raw), now=time.time(), incumbent=a.incumbent, quick_review=a.quick_review)
        with os.fdopen(os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, allow_nan=False)
        return 0
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        print("Decision refused; check comparable private reports and output path.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
