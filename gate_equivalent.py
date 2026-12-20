"""Private staging only. Never substitute an ordinary entry for a requested exit."""

import ipaddress
from gate_consistency import verdict
import statistics
import re
from gate_route_quality import MIN_GAP, MAX_AGE, number
from vpngate import normalize_endpoint, stable_route_remark


def inspect_pair(result, profile, target, now):
    if result["deployment_unchanged"] is not True or not re.fullmatch("[0-9a-f]{64}", profile):
        raise ValueError("deployment changed")
    arms = result["arms"]
    observed = {}
    for arm in ("native", "chain"):
        report = arms[arm]["report"]
        obs = arms[arm]["observation"]
        samples = report["samples"]
        entry = report["route"]["entry"]
        if (
            not entry
            or normalize_endpoint(entry) != entry
            or report["profile"] != profile
            or report["target"] != target
        ):
            raise ValueError("scope mismatch")
        if arm == "chain" and entry != observed["native"]["entry"]:
            raise ValueError("unmatched entry")
        if len(samples) != 3 or obs["all_planned_samples_observed"] is not True or obs["sample_counts"] != [1, 1, 1]:
            raise ValueError("incomplete or amplified")
        ips = set()
        for i, s in enumerate(samples):
            ip = ipaddress.ip_address(s["exit"])
            if (
                not ip.is_global
                or ip.is_multicast
                or s["ok"] is not True
                or s["tls_verified"] is not True
                or not number(s["ttfb_ms"], 0, 15000)
                or not number(s["at"], now - MAX_AGE, now)
                or (i and s["at"] - samples[i - 1]["at"] < MIN_GAP)
            ):
                raise ValueError("quality failure")
            if arm == "chain" and abs(s["at"] - arms["native"]["report"]["samples"][i]["at"]) > 900:
                raise ValueError("unpaired")
            ips.add(str(ip))
        if len(ips) != 1 or (arm == "chain" and ips != {report["expected_exit"]}):
            raise ValueError("exit drift")
        observed[arm] = dict(entry=entry, exit=ips.pop(), median_ms=statistics.median(s["ttfb_ms"] for s in samples))
    return observed


def stage(pairs, profile, target, now, qualified, residential_until, quarantine, limit=30):
    """qualified comes from strict paired route admission. Residential attestations keyed by verified IP."""
    if type(limit) != int or not 1 <= limit <= 1000:
        raise ValueError("limit")
    groups = {k: {} for k in ("ordinary", "specified", "ai", "residential")}
    blocked = set(quarantine)
    candidates = {}
    failed = set()
    for result in pairs:
        r = result["arms"]["chain"]["report"]["route"]
        key = (r["host"], r["port"])
        try:
            pair = inspect_pair(result, profile, target, now)
        except (ValueError, TypeError, KeyError):
            failed.add((key, r.get("entry")))
            continue
        entry = pair["native"]["entry"]
        ordinary = entry + "#" + stable_route_remark(entry, "native", 0)
        groups["ordinary"][entry] = (pair["native"]["median_ms"], ordinary)
        ip = pair["chain"]["exit"]
        candidates.setdefault(key, {})[entry] = (result, pair, ip)
    for key, entries in candidates.items():
        if key in blocked or len({row[2] for row in entries.values()}) != 1:
            continue
        selected = next((q for q in qualified if (q.host, q.port) == key
                         and q.entry in entries and (key, q.entry) not in failed
                         and q.observed_at <= now <= q.valid_until
                         and q.expected_exit == entries[q.entry][2]), None)
        if selected is None:
            continue
        entry = selected.entry
        result, pair, ip = entries[entry]
        line = entry + "#" + stable_route_remark(entry, *key) + "$sstp://vpn:vpn@" + key[0] + ":" + str(key[1])
        row = (pair["chain"]["median_ms"], line)
        groups["specified"][ip] = min(row, groups["specified"].get(ip, row))
        binding = {"entry": entry, "host": key[0], "port": key[1]}
        if verdict(result.get("consistency"), binding, now, ip, profile=profile) != "consistent":
            continue
        groups["ai"][ip] = min(row, groups["ai"].get(ip, row))
        if number(residential_until.get(ip), now, now + 86400) and residential_until[ip] > now:
            groups["residential"][ip] = min(row, groups["residential"].get(ip, row))
    return {
        name: [line for _, line in sorted(v for k, v in rows.items() if k not in blocked)[:limit]]
        for name, rows in groups.items()
    }
