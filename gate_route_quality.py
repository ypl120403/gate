"""Private route admission policy for native EdgeTunnel SSTP records.

The evidence producer is a separate trust boundary. This module cannot establish
that an operator-supplied measurement is genuine. It does not send requests.
"""
from __future__ import annotations

import json
import math
import statistics
import re
import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_BYTES = 32768
MAX_AGE = 6 * 3600
MIN_GAP = 60
MIN_SAMPLES = 3
MAX_SAMPLES = 10
MAX_ROUTES = 100


@dataclass(frozen=True)
class Route:
    entry: str
    host: str
    port: int
    observed_at: float
    latency_ms: float
    valid_until: float
    expected_exit: str | None = None
    slowest_ms: float | None = None

    @property
    def selection_cost(self):
        """End-to-end HTTPS cost. Keep the measured median separate for reporting."""
        worst = self.slowest_ms if self.slowest_ms is not None else self.latency_ms
        return self.latency_ms + (worst - self.latency_ms) / 4


def rank_verified(routes):
    """Prefer lower measured cost. Within the noise band preserve stable 443/entry order."""
    pending = sorted(routes, key=lambda r: (r.selection_cost, r.entry))
    while pending:
        floor = pending[0].selection_cost
        ceiling = floor + max(50, floor * .10)
        end = next((i for i, r in enumerate(pending) if r.selection_cost > ceiling), len(pending))
        yield from sorted(pending[:end], key=lambda r: (r.entry.rsplit(":", 1)[-1] != "443", r.entry))
        pending = pending[end:]


def number(value, low, high):
    return type(value) in (int, float) and math.isfinite(value) and low <= value <= high


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate evidence field')
        result[key] = value
    return result


def eligible_routes(raw, profile, entries, now, *, native_control_raw=None, require_native_control=False, keep_backups=False):
    """Return one qualified route per exact SSTP endpoint; unknown is not good.

    Require an explicitly trusted private report, profile match, independent
    time-separated HTTPS measurements, matching expected exit, and complete
    scoped server telemetry. Any failure in the record vetoes that route.
    These thresholds are conservative operational defaults, not proof of uptime.
    """
    import vpngate
    if not re.fullmatch(r'[0-9a-f]{64}', profile or '') or not number(now, 1, 1e12):
        raise ValueError('invalid deployment/transport profile or time')
    if not isinstance(raw, str) or not raw or len(raw.encode()) > MAX_BYTES:
        raise ValueError('private runtime evidence missing or too large')
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict) or set(data) != {'version','profile','routes'} or type(data['version']) is not int or data['version'] != 1 or data['profile'] != profile:
        raise ValueError('runtime evidence profile/schema mismatch')
    if not isinstance(data['routes'], list) or not 1 <= len(data['routes']) <= MAX_ROUTES:
        raise ValueError('invalid runtime evidence routes')
    import gate_request_cost as cost
    controls = cost.load_controls(native_control_raw, profile) if require_native_control else {}
    allowed = set(entries)
    seen = set()
    best = {}
    backups = {}
    for row in data['routes']:
        if not isinstance(row, dict) or set(row) != {'entry','host','port','target','expected_exit','samples','telemetry'}:
            raise ValueError('invalid route evidence fields')
        entry, host, port = row['entry'], row['host'], row['port']
        if (not isinstance(entry, str) or vpngate.normalize_endpoint(entry) != entry or
            not isinstance(host, str) or vpngate.normalize_hostname(host) != host or
            type(port) is not int or not 1 <= port <= 65535):
            raise ValueError('invalid route identity')
        key = (entry, host, port)
        if key in seen:
            raise ValueError('duplicate route evidence')
        seen.add(key)
        target = row['target']
        if not isinstance(target, str) or len(target)>1024:
            raise ValueError('invalid target')
        u = urlsplit(target)
        if (u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment or
            any(u.hostname == x or u.hostname.endswith('.'+x) for x in ('speed.cloudflare.com','cp.cloudflare.com'))):
            raise ValueError('target must use real HTTPS, not the native local speed-test shortcut')
        try:
            expected = ipaddress.ip_address(row['expected_exit'])
            if not expected.is_global: raise ValueError('non-global exit')
        except (TypeError, ValueError):
            raise ValueError('invalid expected exit') from None
        samples = row['samples']
        if not isinstance(samples, list) or not MIN_SAMPLES <= len(samples) <= MAX_SAMPLES:
            raise ValueError('invalid sample count')
        stamps, times = [], []
        good = True
        for s in samples:
            if not isinstance(s, dict) or set(s) != {'at','ok','exit','ttfb_ms','tls_verified'} or not number(s['at'], 1, now) or type(s['ok']) is not bool or type(s['tls_verified']) is not bool:
                raise ValueError('invalid sample')
            stamps.append(s['at'])
            if not s['ok'] or not s['tls_verified'] or s['exit'] != str(expected) or not number(s['ttfb_ms'], 0, 15000):
                good = False
            else:
                times.append(s['ttfb_ms'])
        if any(b-a < MIN_GAP for a,b in zip(stamps,stamps[1:])):
            good = False
        t = row['telemetry']
        if (not isinstance(t, dict) or set(t) != {'start','end','complete','requests','cpu_errors','disconnect_errors'} or
            not number(t['start'],1,now) or not number(t['end'],t['start'],now) or type(t['complete']) is not bool or
            any(type(t[k]) is not int or t[k]<0 for k in ('requests','cpu_errors','disconnect_errors'))):
            raise ValueError('invalid scoped telemetry')
        # These counts must come from a controlled run, not a sampled domain-wide estimate.
        # At most two server invocations per planned HTTPS sample is an incident-specific initial threshold.
        if not (t['complete'] and t['start'] <= stamps[0] <= stamps[-1] <= t['end'] and
                len(samples) <= t['requests'] <= 2*len(samples) and t['cpu_errors']==t['disconnect_errors']==0 and
                now-stamps[-1] <= MAX_AGE and now-t['end'] <= MAX_AGE and now-stamps[0] <= MAX_AGE):
            good = False
        if not good or entry not in allowed:
            continue
        if require_native_control and not cost.compare(row, controls, now):
            continue
        # Both control and chain results must remain fresh. The native
        # samples can predate the chain, so use the earliest sample.
        valid_until = stamps[0]+MAX_AGE
        if require_native_control:
            native = controls[cost.route_digest(row)]
            valid_until = min(valid_until, native['telemetry']['start']+MAX_AGE)
        route = Route(entry, host, port, stamps[-1], statistics.median(times),
                      valid_until, str(expected), max(times))
        if require_native_control:
            backups.setdefault((host, port), []).append((route, target))
            continue
        old = best.get((host, port))
        if old is None or (route.latency_ms, -route.observed_at, route.entry) < (
                old.latency_ms, -old.observed_at, old.entry):
            best[(host, port)] = route
    if require_native_control:
        result = []
        for _, candidates in sorted(backups.items()):
            # An entry change must never change the measured exit or target.
            if len({(r.expected_exit, target) for r, target in candidates}) != 1:
                continue
            ranked = list(rank_verified(r for r, _ in candidates))
            result.extend(ranked[:3 if keep_backups else 1])
        return tuple(result)
    return tuple(sorted(best.values(), key=lambda x: (x.host, x.port)))


def choose(cfg, node, now):
    for r in cfg.qualified_routes:
        if (r.host,r.port)==(str(node.get('host','')).lower(),node.get('port')) and r.observed_at <= now <= r.valid_until:
            # Candidate preselection and nodes.txt carry only the endpoint.
            # A Worker result includes exit, even when it could not resolve it.
            if "exit" in node:
                observed = node["exit"]
                ip = observed.get("ip") if isinstance(observed, dict) else None
                if not isinstance(ip, str) or not r.expected_exit:
                    return None
                try:
                    if str(ipaddress.ip_address(ip)) != r.expected_exit:
                        return None
                except ValueError:
                    return None
            return r
    return None


def verify_subscription(text, cfg, now):
    """Second independent staged-artifact gate: exact tested pairs only."""
    import gate_runtime_guard
    parsed=gate_runtime_guard.endpoints(text)
    lines=[l for l in text.splitlines() if l.strip()]
    seen_exits = set()
    for line, (host,port) in zip(lines,parsed,strict=True):
        r=choose(cfg,{'host':host,'port':port},now)
        if not r or line.split('#',1)[0] != r.entry:
            raise ValueError('unqualified or expired complete route in publication')
        if r.expected_exit:
            if r.expected_exit in seen_exits:
                raise ValueError('duplicate measured egress in subscription')
            seen_exits.add(r.expected_exit)
        if cfg.stable_route_identity:
            import vpngate
            if line.split('#', 1)[1].split('$', 1)[0] != vpngate.stable_route_remark(r.entry, host, port):
                raise ValueError('unstable complete route identity')
    if not parsed:
        raise ValueError('no qualified routes')
    return len(parsed)
