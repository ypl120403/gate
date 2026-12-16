"""Offline only. No HTTP transport, no credentials and no ledger mutations."""

import argparse
import hashlib
import json
from pathlib import Path

STOCK = "5982354b0ef28d51d7d5dd5c215ecd0540deb6ff82a4c9b77ee15e7d697d85df"


def verify_source(raw):
    if hashlib.sha256(raw).hexdigest() != STOCK:
        raise ValueError("unreviewed EdgeTunnel source")
    required = (
        "params.get('password')",
        "HttpOnly; Secure",
        "访问路径 === 'admin/check'",
        "'sstp'].find",
        "ip, loc, responseTime:",
        "检测主机 = 'cloudflare.com'",
    )
    if not all(item in raw.decode("utf8") for item in required):
        raise ValueError("stock contract changed")
    return True


def pairs(candidates, allowance, round_number):
    """Return candidate indices only. The caller must preserve the input order."""
    if type(allowance) is not int or not 0 <= allowance <= 1000 or type(round_number) is not int or round_number < 0:
        raise ValueError("invalid planning input")
    seen = set()
    rows = []
    for i, node in enumerate(candidates):
        if 1 + 2 * (len(rows) + 1) > allowance:
            break
        key = (node.host.lower().rstrip("."), node.port)
        if key in seen:
            continue
        seen.add(key)
        order = ["legacy", "edgetunnel"]
        if (round_number + len(rows)) % 2:
            order.reverse()
        rows.append({"index": i, "order": order})
    return {"pairs": rows, "login": int(bool(rows)), "max_requests": 2 * len(rows) + int(bool(rows)), "reserved": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    print(json.dumps({"stock_contract": verify_source(parser.parse_args().source.read_bytes()), "requests_sent": 0}))
