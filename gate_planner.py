"""Budget-aware candidate planning. History is evidence for scheduling, never publication."""
from __future__ import annotations

import hashlib
import math


MAX_TRUST_AGE = 6 * 3600
COVERAGE_MAX_AGE = 12 * 3600
RECOVERY_AGE = 24 * 3600


def scope_for(cfg):
    return hashlib.sha256(f'{cfg.check_backend}\0{cfg.worker_base}'.encode()).hexdigest()


def plan(nodes, history, limit, epoch, now, scope):
    """Reserve at least 25% for exploration; expand it when observed stability is high.

    Input is the entire deduplicated, ping-ranked candidate list, not a truncated prefix.
    Historical failures are deprioritized, never permanently excluded.
    """
    nodes = list(nodes)
    limit = min(limit, len(nodes))
    if limit <= 0:
        return []
    offset = (epoch * max(1, math.ceil(limit / 4))) % len(nodes)
    rotated = nodes[offset:] + nodes[:offset]
    positions = {(n.host, n.port): i for i, n in enumerate(rotated)}

    def record(n):
        r = history.get(f'{n.host}:{n.port}', {})
        if r.get('scope') != scope or r.get('source_ip') != n.ip:
            return {}
        return r

    def trusted(n):
        r = record(n)
        return bool(r.get('outcomes') and r['outcomes'][-1] and 0 <= now - r['last_seen'] <= MAX_TRUST_AGE)

    def stable_key(n):
        r = record(n)
        o = r['outcomes']
        return (-(sum(o) + 1) / (len(o) + 2), r['last_seen'], positions[n.host, n.port])

    known = sorted((n for n in nodes if trusted(n)), key=stable_key)
    # Expand exploration only with a substantial, highly successful observed pool.
    observed = [record(n) for n in nodes if record(n)]
    recent_coverage = sum(0 <= now - r['last_seen'] <= COVERAGE_MAX_AGE for r in observed)
    # Stability takes precedence: require evidence from at least a quarter of the
    # pool, and no recorded failures in its retained observation window.
    def recovered(r):
        outcomes = r['outcomes']
        if all(outcomes):
            return True
        last_failure = r.get('last_failure_at', r['last_seen'])
        return now - last_failure >= RECOVERY_AGE and outcomes[-3:] == [True, True, True]

    healthy = (len(known) >= 2 * limit and recent_coverage >= math.ceil(len(nodes) / 4)
               and all(recovered(r) for r in observed))
    exploration = max(1, math.ceil(limit / (2 if healthy else 4)))
    exploit = known[:max(0, limit - exploration)]
    used = {(n.host, n.port) for n in exploit}
    remaining = [n for n in rotated if (n.host, n.port) not in used]
    # Never-tested/changed endpoints first; then oldest evidence. Recently failed
    # endpoints remain eligible, so changed conditions can eventually be discovered.
    def priority(n):
        r = record(n)
        streak = 0
        for ok in reversed(r.get('outcomes', [])):
            if ok:
                break
            streak += 1
        # Two conclusive failures: prefer alternatives for 2h, then 4h, up to 8h.
        # A changed source IP has no inherited penalty. Never shrink the pool.
        wait = 3600 * (2 ** min(streak - 1, 3)) if streak >= 2 else 0
        seen = r.get('last_seen', -1)
        return (0 <= now - seen < wait, seen, positions[n.host, n.port])

    remaining.sort(key=priority)
    explore = remaining[:limit-len(exploit)]
    # Interleave exploration early, so a deadline/first batch does not exclusively test incumbents.
    result = []
    while exploit or explore:
        result.extend(exploit[:3]); del exploit[:3]
        result.extend(explore[:1]); del explore[:1]
    return result
