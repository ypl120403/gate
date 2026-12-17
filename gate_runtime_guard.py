"""Validate native SSTP subscription handoff; analyze sanitized runtime evidence.

Offline only. No network I/O, credentials, or automatic blocking from volume.
"""
from __future__ import annotations

from collections import Counter
import re


class RuntimeGuardError(ValueError):
    pass


NATIVE_SUFFIX = re.compile(r'sstp://vpn:vpn@([A-Za-z0-9.-]+):([0-9]{1,5})', re.ASCII)


def endpoints(text):
    """Parse the exact native records produced by Gate; reject ambiguity."""
    import vpngate
    if not isinstance(text, str) or len(text) > 10 * 1024 * 1024:
        raise RuntimeGuardError('invalid subscription size or type')
    result = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.count('$') != 1 or line.count('#') != 1:
            raise RuntimeGuardError('ambiguous native subscription record')
        prefix, suffix = line.split('$')
        entry, remark = prefix.split('#')
        if not entry or not remark or any(ord(c) < 32 for c in line):
            raise RuntimeGuardError('invalid native subscription record')
        match = NATIVE_SUFFIX.fullmatch(suffix)
        if not match:
            raise RuntimeGuardError('non-native SSTP subscription record')
        host, port = vpngate.normalize_hostname(match[1]), int(match[2])
        if not host or not 1 <= port <= 65535:
            raise RuntimeGuardError('invalid native SSTP endpoint')
        result.append((host, port))
    return tuple(result)


def verify(text, quarantine):
    """Reject a new staged artifact if any exact quarantined endpoint survives."""
    parsed = endpoints(text)
    if not parsed:
        raise RuntimeGuardError('empty native subscription')
    if set(parsed) & set(quarantine):
        raise RuntimeGuardError('quarantined endpoint present in staged subscription')
    return len(parsed)


def concentration(rows):
    """Rank request-path concentration without interpreting it as fault or billing.

    `rows` are trusted, already aggregated path counts, using opaque IDs only.
    Duplicated path IDs are rejected rather than accidentally double counted.
    This report never authorizes a release, clears quarantine, or calls a server.
    """
    counts = Counter()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'path_id', 'requests'}:
            raise RuntimeGuardError('invalid aggregate evidence')
        ident, count = row['path_id'], row['requests']
        if not isinstance(ident, str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,128}', ident):
            raise RuntimeGuardError('opaque path ID required')
        if ident in counts or type(count) is not int or count < 0:
            raise RuntimeGuardError('duplicate ID or invalid count')
        counts[ident] = count
    total = sum(counts.values())
    top = sorted(counts.items(), key=lambda x: (-x[1], x[0]))[:2]
    return {'requests': total, 'path_groups': len(counts),
            'top_two_requests': sum(x[1] for x in top),
            'top_two_share': sum(x[1] for x in top)/total if total else None,
            'top_two': [{'path_id': k, 'requests': n} for k, n in top],
            'fault_proven': False, 'billing_count_verified': False,
            'automatic_quarantine_authorized': False}
