"""Optional operator-provided IP metadata. Never evidence of a client route."""

from __future__ import annotations

import ipaddress
import json
import math
import time
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
MAX_AGE = 86400


def canonical_ip(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def load_catalog(path, public_dir):
    p = Path(path).resolve()
    if p.is_relative_to(Path(public_dir).resolve()):
        raise ValueError("catalog must be outside public directory")
    with p.open("rb") as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("catalog too large")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("records"), list):
        raise ValueError("catalog schema")
    result = {}
    for item in data["records"]:
        if not isinstance(item, dict):
            raise ValueError("catalog row")
        ip = canonical_ip(item.get("ip"))
        seen = item.get("observed_at")
        asn = item.get("asn")
        org = item.get("org")
        country = item.get("country_code")
        flag = item.get("is_datacenter")
        if (
            not ip
            or ip in result
            or type(seen) not in (int, float)
            or not math.isfinite(seen)
            or type(asn) is not int
            or not 1 <= asn <= 4294967295
            or not isinstance(org, str)
            or not 1 <= len(org) <= 200
            or not isinstance(country, str)
            or len(country) != 2
            or not country.isascii()
            or not country.isalpha()
            or (flag is not None and type(flag) is not bool)
        ):
            raise ValueError("catalog invalid or duplicate row")
        result[ip] = dict(observed_at=seen, asn=asn, org=org, country_code=country.upper(), is_datacenter=flag)
    return result


def enrich_native(results, catalog, classify, clean, now=None):
    now = time.time() if now is None else now
    counts = {"matched": 0, "missing": 0, "stale": 0, "conflict": 0}
    for row in results:
        if not row.get("success") or not row.get("request_submitted"):
            continue
        exit_info = row.get("exit") or {}
        ip = canonical_ip(exit_info.get("ip"))
        entry = catalog.get(ip)
        if not entry:
            counts["missing"] += 1
        elif not 0 <= now - entry["observed_at"] <= MAX_AGE:
            counts["stale"] += 1
        elif entry["country_code"] != exit_info.get("country_code"):
            counts["conflict"] += 1
        else:
            org = clean(entry["org"])
            exit_info.update(asn=entry["asn"], org=org, is_datacenter=entry["is_datacenter"])
            row["residential"] = classify(org, entry["is_datacenter"])
            row["exit_metadata_source"] = "operator_catalog"
            row["exit_metadata_observed_at"] = entry["observed_at"]
            counts["matched"] += 1
    return counts
