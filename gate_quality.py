"""Evidence-bound groups. Only the staging step derives groups/*.txt after commit.

GATE_CLIENT_EVIDENCE is an optional private JSON file from an approved collector.
Version 1 requires scope=scope_for(cfg), context_sha256 identifying one measurement
site/client/target set, client (v2rayN, Mihomo or Clash), and records with:
subject=subject_identity(row), edge, expected_ip, route_identity_verified=true,
samples ordered by observed_at (Unix seconds), ok and optional observed_ip,
ttfb_ms and download_mbps. Optional residential_proof requires ip, asn,
observed_at and independent source_sha256 (an operator-verified residential
classification, not an ASN keyword guess). Import is a trust boundary, not an
authentication mechanism. Never accept uploaded client reports from the public.
The unbound summaries from gate_measure.py do not qualify on their own.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from gate_observations import HEX, subject_identity

DAY = 86400
FRESH = 6 * 3600
LABELS = {
    "fresh": "本轮初筛通过，待复检",
    "balanced": "综合优质",
    "stable": "高稳定",
    "verified-home": "住宅出口已核验",
    "fast": "高速",
    "low-latency": "低延迟",
    "client": "客户端连接成功",
    "exit-match": "客户端出口一致",
    "worker-repeat": "Worker 多轮通过",
    "standard": "普通合格",
}


def _num(x, maximum):
    return type(x) in (int, float) and 0 < x <= maximum


def _ip(text):
    if not isinstance(text, str) or "%" in text:
        raise ValueError("invalid client observation")
    addr = ipaddress.ip_address(text)
    if not addr.is_global or addr.is_multicast:
        raise ValueError("non-public exit")
    return str(addr)


def _record(row):
    if not isinstance(row, dict) or row.get("route_identity_verified") is not True:
        raise ValueError("route identity required")
    subject = row["subject"]
    if not HEX.fullmatch(subject) or not isinstance(row["edge"], str) or not 1 <= len(row["edge"]) <= 260:
        raise ValueError("invalid route binding")
    row["expected_ip"] = _ip(row["expected_ip"])
    samples = row["samples"]
    if not isinstance(samples, list) or not 1 <= len(samples) <= 512:
        raise ValueError("invalid client history")
    last = 0
    for sample in samples:
        if not isinstance(sample, dict) or type(sample["ok"]) is not bool:
            raise ValueError("invalid client response")
        stamp = sample["observed_at"]
        if not _num(stamp, 1e12) or stamp <= last:
            raise ValueError("duplicate or unordered measurements")
        last = stamp
        for key in ("download_mbps", "ttfb_ms"):
            if sample.get(key) is not None and (not sample["ok"] or not _num(sample[key], 1e6)):
                raise ValueError("invalid performance metric")
        if sample.get("observed_ip") is not None:
            if not sample["ok"]:
                raise ValueError("invalid IP sample")
            sample["observed_ip"] = _ip(sample["observed_ip"])
    proof = row.get("residential_proof")
    if proof is not None and (
        not isinstance(proof, dict)
        or _ip(proof["ip"]) != row["expected_ip"]
        or not _num(proof["observed_at"], 1e12)
        or type(proof["asn"]) is not int
        or not 1 <= proof["asn"] <= 4294967295
        or not HEX.fullmatch(proof["source_sha256"])
    ):
        raise ValueError("invalid independent residential record")
    return subject


def load_evidence(path, public_dir, scope):
    if not path:
        return {}
    src = Path(path)
    if src.is_symlink() or src.resolve().is_relative_to(Path(public_dir).resolve()) or not src.is_file():
        raise ValueError("private client evidence required")
    limit = 2 * 1024 * 1024
    with src.open("rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("client evidence exceeds limit")
    try:
        obj = json.loads(raw)
        if (
            not isinstance(obj, dict)
            or type(obj["version"]) is not int
            or obj["version"] != 1
            or obj["scope"] != scope
            or not HEX.fullmatch(scope)
            or not HEX.fullmatch(obj["context_sha256"])
            or obj["client"] not in ("v2rayN", "Mihomo", "Clash")
            or not isinstance(obj["records"], list)
            or len(obj["records"]) > 5000
        ):
            raise ValueError("invalid client environment")
        result = {}
        for row in obj["records"]:
            subject = _record(row)
            if subject in result:
                raise ValueError("ambiguous client record")
            result[subject] = {**row, "client": obj["client"]}
        return result
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
        raise ValueError("invalid private client evidence") from None


def _classify(row, record, edge_hosts, now):
    """Publish a bounded aggregate only. Never persist client targets, IP lists or raw reports."""
    samples = record["samples"]
    last = samples[-1]
    if not 0 <= now - last["observed_at"] <= FRESH or record["edge"] not in edge_hosts:
        return []
    info = row.get("exit") or {}
    try:
        if _ip(info.get("ip")) != record["expected_ip"]:
            return []
    except ValueError:
        return []
    week = [s for s in samples if now - s["observed_at"] <= 7 * DAY]
    recent = [s for s in week if now - s["observed_at"] <= FRESH]
    ips = [s["observed_ip"] for s in recent if s.get("observed_ip")]
    mismatch = any(ip != record["expected_ip"] for ip in ips)
    matched = len(ips) >= 3 and not mismatch
    speeds = [s["download_mbps"] for s in recent if s.get("download_mbps")]
    delays = [s["ttfb_ms"] for s in recent if s.get("ttfb_ms")]
    successes = sum(s["ok"] for s in week)
    row["client"] = {
        "name": record["client"],
        "attempts": len(week),
        "successes": successes,
        "latest_ok": last["ok"],
        "last_observed_at": int(last["observed_at"]),
        "ttfb_p50_ms": round(median(delays), 2) if delays else None,
        "download_mbps_median": round(median(speeds), 2) if speeds else None,
        "exit_comparison": "mismatch" if mismatch else "match" if matched else "insufficient",
        "exit_samples": len(ips),
        "edge_index": edge_hosts.index(record["edge"]),
    }
    if mismatch or not last["ok"]:
        return []
    row["client_exit_verified"] = matched
    tags = ["client"]
    if matched:
        tags.append("exit-match")
    if len(speeds) >= 3 and median(speeds) >= 30:
        tags.append("fast")
    if len(delays) >= 3 and median(delays) <= 200:
        tags.append("low-latency")
    if (
        len(week) >= 10
        and successes / len(week) >= 0.9
        and last["observed_at"] - week[0]["observed_at"] >= DAY
        and len({int(s["observed_at"] // 3600) for s in week if s["ok"]}) >= 3
    ):
        tags.append("stable")
    proof = record.get("residential_proof")
    if (
        matched
        and proof
        and 0 <= now - proof["observed_at"] <= DAY
        and info.get("asn") == proof["asn"]
        and info.get("is_datacenter") is not True
        and row.get("residential") != "datacenter"
    ):
        tags.append("verified-home")
    if matched and "stable" in tags and ("fast" in tags or "low-latency" in tags):
        tags.append("balanced")
    return tags


def eligible(row):
    c = row.get("client")
    return row.get("success") is not False and (not c or (c["latest_ok"] and c["exit_comparison"] != "mismatch"))


def annotate(nodes, evidence, edge_hosts, now):
    """Reclassify historical rows on every run, never inherit prior client evaluations."""
    for row in nodes:
        row.update(client=None, client_exit_verified=False, quality=[])
        record = evidence.get(subject_identity(row)) if evidence and row.get("ip") else None
        tags = _classify(row, record, edge_hosts, now) if record else []
        if not eligible(row):
            continue
        if row.get("pool_evidence_state") == "preferred":
            tags.append("worker-repeat")
        if row.get("pool_evidence_state") == "candidate":
            tags.append("fresh")
        row["quality"] = tags or ["standard"]


def rank(row):
    tags = row.get("quality", ())
    client = row.get("client")
    return (
        not eligible(row),
        "balanced" not in tags,
        "exit-match" not in tags,
        "stable" not in tags,
        "verified-home" not in tags,
        "client" not in tags,
        -(client["successes"] + 1) / (client["attempts"] + 2) if client else 0,
        "low-latency" not in tags,
        "fast" not in tags,
        "fresh" in tags,
        row.get("pool_origin") == "retained",
        "worker-repeat" not in tags,
    )


def _groups(code, row):
    tags = row["quality"]
    if not tags or any(tag not in LABELS for tag in tags) or len(tags) != len(set(tags)):
        raise ValueError("invalid classification")
    yield from tags
    if re.fullmatch("[A-Z]{2}", code):
        yield "country-" + code


def summarize(data, *, feeds=False):
    counts = Counter()
    rejected = 0
    for code, group in data["countries"].items():
        for row in group["nodes"]:
            if row.get("published"):
                counts.update(_groups(code, row))
            elif not eligible(row):
                rejected += 1
    data["quality"] = {
        "version": 1,
        "feeds": feeds,
        "labels": LABELS,
        "counts": dict(counts),
        "client_rejected": rejected,
    }


def subscriptions(data, text):
    """Return only line-for-line subsets of the validated primary feed."""
    meta = data.get("quality")
    if not meta:
        return {}
    if meta["version"] != 1:
        raise ValueError("unsupported quality metadata")
    selected = {}
    for code, group in data["countries"].items():
        for row in group["nodes"]:
            if row.get("published") is not True:
                continue
            key = row["host"].lower()
            if key in selected or not eligible(row):
                raise ValueError("invalid subscription member")
            selected[key] = (code, row)
    grouped = defaultdict(list)
    lines = text.splitlines()
    if len(lines) != len(selected) or not lines:
        raise ValueError("subscription count mismatch")
    for line in lines:
        entry, sep, tail = line.partition("$sstp://vpn:vpn@")
        host = tail.rpartition(":")[0].lower()
        if not sep or "#" not in entry or host not in selected:
            raise ValueError("unmatched subscription")
        code, row = selected.pop(host)
        if tail != f"{row['host']}:{row['port']}":
            raise ValueError("member address mismatch")
        for key in _groups(code, row):
            grouped[key].append(line)
    counts = {key: len(values) for key, values in grouped.items()}
    if counts != meta["counts"]:
        raise ValueError("group summary mismatch")
    return {key: ("\n".join(values) + "\n").encode() for key, values in grouped.items()}


def write_subscriptions(dest):
    """Only in a fresh staging directory. Never change the committed three files."""
    dest = Path(dest)
    data = json.loads((dest / "data.json").read_bytes())
    grouped = subscriptions(data, (dest / "nodes.txt").read_text(encoding="utf8"))
    if not grouped:
        return {}
    root = dest / "groups"
    root.mkdir()
    for key, values in grouped.items():
        (root / f"{key}.txt").write_bytes(values)
    return data["quality"]["counts"]
