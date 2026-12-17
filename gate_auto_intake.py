"""Discover fresh SSTP candidates without spending the Cloudflare probe budget.

The output is an internal test plan, never a subscription or runtime evidence.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import replace
from pathlib import Path

import vpngate


def plan(nodes, quarantine, epoch, limit=5):
    if type(epoch) is not int or epoch < 0 or type(limit) is not int or not 1 <= limit <= 10:
        raise ValueError('invalid candidate plan bounds')
    unique = {}
    for n in nodes:
        key = (n.host, n.port)
        if key in quarantine or vpngate.normalize_hostname(n.host) != n.host or not 1 <= n.port <= 65535:
            continue
        rank = (n.ping if n.ping is not None and n.ping >= 0 else 10**9,
                -(n.score or 0), n.host, n.port)
        if key not in unique or rank < unique[key][0]:
            unique[key] = (rank, n)
    ordered = [item[1] for item in sorted(unique.values(), key=lambda x: x[0])]
    if not ordered:
        return []
    # Rotate a bounded fast-candidate pool so a bad first endpoint cannot starve all exploration.
    pool = ordered[:min(len(ordered), max(30, limit))]
    start = (epoch * limit) % len(pool)
    return (pool[start:] + pool[:start])[:limit]


def discover(cfg, epoch, *, collect=vpngate.collect_sstp_nodes):
    # This stage explicitly does NOT invoke login, check_one, check_all, or main.
    # Config is used only for the existing public discovery API and mirror.
    with vpngate.make_session(retries=0) as session:
        session.trust_env = False
        raw, nodes, source = collect(replace(cfg, probe_443=False), session)
    selected = plan(nodes, cfg.runtime_quarantine, epoch)
    return {'source': source, 'raw_count': len(raw), 'candidate_count': len(nodes),
            'planned': len(selected), 'active_probe_requests': 0,
            'verified_routes': 0, 'publishable': False}, selected


def main():
    # Relax the evidence condition only for discovery, never for detection or publication.
    os.environ['GATE_REQUIRE_ROUTE_EVIDENCE'] = 'false'
    try:
        cfg = vpngate.Config.load()
        report, _ = discover(cfg, int(time.time()) // 3600)
        print(json.dumps(report, ensure_ascii=False))
        Path('intake-status.json').write_text(json.dumps(report, indent=2), encoding='utf8')
        return 0 if report['planned'] else 2
    except (OSError, ValueError, vpngate.ConfigError, SystemExit):
        print('Fresh candidate intake unavailable; no node probes or publication.')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
