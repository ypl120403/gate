"""Paired native-EdgeTunnel request-cost admission.

Private, operator-attested controlled measurements only. No network calls.
A sampled tail without an exhaustive count must never be marked complete.
"""
from __future__ import annotations

import hashlib
import json
import re

MAX_PAIR_GAP = 15 * 60
# Equal number of successful controlled transactions; allow at most 25% overhead.
OVERHEAD_NUMERATOR = 5
OVERHEAD_DENOMINATOR = 4


def route_digest(row):
    return hashlib.sha256(json.dumps(row, sort_keys=True, separators=(',', ':'),
                                    allow_nan=False).encode()).hexdigest()


def load_controls(raw, profile):
    import gate_route_quality as q
    if not isinstance(raw, str) or not raw or len(raw.encode()) > q.MAX_BYTES:
        raise ValueError('native baseline missing or oversized')
    data = json.loads(raw, object_pairs_hook=q.unique)
    if (not isinstance(data, dict) or set(data) != {'version', 'profile', 'controls'}
            or type(data['version']) is not int or data['version'] != 1
            or data['profile'] != profile or not isinstance(data['controls'], list)
            or not 1 <= len(data['controls']) <= q.MAX_ROUTES):
        raise ValueError('native baseline schema/profile mismatch')
    controls = {}
    for row in data['controls']:
        if (not isinstance(row, dict) or set(row) != {
                'route_sha256', 'entry', 'target', 'samples', 'telemetry', 'gate_internal_errors'}
                or not isinstance(row['route_sha256'], str)
                or not re.fullmatch('[0-9a-f]{64}', row['route_sha256'])
                or row['route_sha256'] in controls):
            raise ValueError('invalid or duplicate native control')
        controls[row['route_sha256']] = row
    return controls


def compare(gate, controls, now):
    """Both paths must pass; same ingress/target and time-matched samples.

    The profile binds the deployment, TLS and transport settings. The route
    hash binds the control to the exact chain measurements and telemetry.
    It cannot authenticate the underlying data source.
    """
    import gate_route_quality as q
    control = controls.get(route_digest(gate))
    if not control or control['entry'] != gate['entry'] or control['target'] != gate['target']:
        return False
    if type(control['gate_internal_errors']) is not int or control['gate_internal_errors'] != 0:
        return False
    samples = control['samples']
    if not isinstance(samples, list) or len(samples) != len(gate['samples']):
        return False
    stamps = []
    for native, chain in zip(samples, gate['samples'], strict=True):
        if (not isinstance(native, dict) or set(native) != {'at', 'ok', 'tls_verified'}
                or native['ok'] is not True or native['tls_verified'] is not True
                or not q.number(native['at'], max(1, now-q.MAX_AGE), now)
                or abs(native['at']-chain['at']) > MAX_PAIR_GAP):
            return False
        stamps.append(native['at'])
    if any(b-a < q.MIN_GAP for a, b in zip(stamps, stamps[1:])):
        return False
    t = control['telemetry']
    if (not isinstance(t, dict) or set(t) != {'start', 'end', 'complete', 'requests',
                'cpu_errors', 'disconnect_errors', 'internal_errors'}
            or t['complete'] is not True
            or not q.number(t['start'], max(1, now-q.MAX_AGE), stamps[0])
            or not q.number(t['end'], stamps[-1], now)
            or any(type(t[k]) is not int or t[k] != 0 for k in
                   ('cpu_errors', 'disconnect_errors', 'internal_errors'))
            or type(t['requests']) is not int or not len(samples) <= t['requests'] <= 2*len(samples)):
        return False
    return OVERHEAD_DENOMINATOR * gate['telemetry']['requests'] <= OVERHEAD_NUMERATOR * t['requests']
