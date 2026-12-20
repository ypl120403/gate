"""Matched native/chain comparisons. The original two-entry protocol stays fixed."""

import copy
import ipaddress
import re
from gate_single_dial import _resolve
import socket


def diagnostic_panel(native_links, chain_links, own_host, deployment, *, quarantine):
    """Cross vetted, pinned entries with canonical SSTP paths, without dialing.

    N labels identify original subscription controls. S labels are supplementary
    physical entries, never evidence of success for an original subscription.
    This is a diagnostic builder, not a route admission or publication path.
    """
    from gate_client_canary import parse_link

    if not (1 <= len(native_links) <= 16 and 1 <= len(chain_links) <= 8):
        raise ValueError("invalid panel size")
    blocked = set(quarantine)
    hosts = set()
    chains = {}
    for label, link in chain_links.items():
        route, out = parse_link(link, own_host, deployment)
        endpoint = (route["host"], route["port"])
        if not re.fullmatch("[A-H]", label) or endpoint in blocked or route["host"] in hosts:
            raise ValueError("unknown label, duplicate or quarantined endpoint")
        hosts.add(route["host"])
        chains[label] = (route["profile"], out)
    grids = {}
    seen = set()
    for name, link in native_links.items():
        route, native = parse_link(link, own_host, deployment, native_control=True)
        edge, = native["settings"]["vnext"]
        addr = ipaddress.IPv4Address(edge["address"])
        if (not re.fullmatch("[NS][1-9][0-9]?", name) or not addr.is_global
                or addr.is_multicast or addr.is_reserved or edge["port"] not in (443, 8443)
                or (addr, edge["port"]) in seen):
            raise ValueError("invalid or duplicate physical entry")
        seen.add((addr, edge["port"]))
        grid = grids[name] = {"native": native}
        for label, (profile, chain) in chains.items():
            if profile != route["profile"]:
                raise ValueError("different TLS, user or deployment")
            out = copy.deepcopy(native)
            # All transport settings except the canonical WebSocket path are
            # now byte-for-byte the same, including the physical destination.
            out["streamSettings"]["wsSettings"]["path"] = chain["streamSettings"]["wsSettings"]["path"]
            grid[label] = out
    return grids


def matrix(pairs):
    if len(pairs) != 2:
        raise ValueError("exactly two vetted routes required")
    a, b = (p[2] for p in pairs)
    if a["profile"] != b["profile"] or (a["host"], a["port"]) == (b["host"], b["port"]):
        raise ValueError("unmatched profile or duplicate chain")
    for ctrl, chain, route in pairs:
        if not route.get("host") or not route.get("port"):
            raise ValueError("missing chain destination")
        if (ctrl["streamSettings"]["wsSettings"]["path"] != "/"
                or not chain["streamSettings"]["wsSettings"]["path"].startswith("/video/")):
            raise ValueError("mixed control and chain")
    grids = []
    for control, _, route in pairs:
        edge = control["settings"]["vnext"][0]
        family, addr = _resolve(edge["address"], edge["port"])
        if family != socket.AF_INET or edge["port"] not in (443, 8443):
            raise ValueError("IPv4 TLS entry required")
        batch = {}
        for label, source in zip(("native", "A", "B"), (control, pairs[0][1], pairs[1][1]), strict=True):
            out = copy.deepcopy(source)
            server = out["settings"]["vnext"][0]
            if (server["port"] not in (443, 8443) or server["users"] != edge["users"]
                    or out["streamSettings"].get("tlsSettings") != control["streamSettings"].get("tlsSettings")
                    or out["streamSettings"]["wsSettings"].get("headers") != control["streamSettings"]["wsSettings"].get("headers")):
                raise ValueError("route mismatch")
            server["address"], server["port"] = addr[0], edge["port"]
            batch[label] = out
        grids.append(batch)
    if grids[0]["native"] == grids[1]["native"]:
        raise ValueError("duplicate physical entry")
    return grids


def plan():
    # Two independent connects per route on entry 1, plus a cross-check on entry 2.
    for index, (entry, mode) in enumerate(
        ((0, "reconnect"), (0, "reconnect"), (0, "ping"), (0, "speed"), (1, "reconnect"), (1, "ping"))
    ):
        arms = ("A", "native", "B") if index % 2 == 0 else ("B", "native", "A")
        for arm in arms:
            yield entry, mode, arm


def batch(name):
    """Keep both reconnect attempts together. Never drop the native control."""
    if name not in ("reconnect", "remaining"):
        raise ValueError("unknown batch")
    return [step for step in plan() if (step[:2] == (0, "reconnect")) == (name == "reconnect")]
