"""Diagnostic attribution of one-dial client samples. No publication or budget grants."""
import math
from gate_lifetime import WAITS
from gate_request_cost import MAX_PAIR_GAP


def _finite(x):
    return type(x) in (int, float) and math.isfinite(x) and x >= 0


def scoped_events(events, native):
    """Empty adaptive results are unknown, never authoritative zero counts."""
    if not events:
        return None, None
    path = "native" if native else "chain"
    total = upgrades = 0
    for kind, status, count in events:
        if (kind != path or type(status) is not int or not 100 <= status <= 599
                or type(count) is not int or count < 1):
            raise ValueError("mixed path or invalid observation")
        total += count
        if status == 101:
            upgrades += count
    return total, upgrades


def describe(result, mode, *, native, events=None):
    """Report transport, upgrade and HTTPS separately, never infer PPP status."""
    if type(native) is not bool or mode not in WAITS:
        raise ValueError("unknown workload or path")
    expected = len(WAITS[mode])
    rows = result["rows"]
    attempts = result["attempts"]
    verified = sum(row.get("verified") is True for row in rows)
    stats = result["transport"]
    dials = stats["upstream_attempts"]
    blocked = stats["blocked_local_redials"]
    if (type(result["ok"]) is not bool or result["planned"] != expected
            or type(attempts) is not int or not len(rows) <= attempts <= expected
            or result.get("verified_responses", verified) != verified
            or type(dials) is not int or dials not in (0, 1)
            or type(blocked) is not int or blocked < 0
            or (verified and dials != 1)
            or (result["ok"] and (verified != expected or result.get("error")))):
        raise ValueError("inconsistent client counts")
    observed, upgrades = scoped_events(events, native)
    tls = result.get("tls_ms")
    first = result.get("initial_response_ms")
    if any(t is not None and not _finite(t) for t in (tls, first)):
        raise ValueError("invalid client time")
    hello = stats.get("server_hello_ms")
    start = stats.get("dial_start_ms")
    residual = None
    if all(_finite(t) for t in (tls, hello, start)) and tls >= hello + start:
        # Includes the remainder of entry TLS, WS, forwarding, target TLS,
        # and local overhead. This is not a direct measurement of SSTP time.
        residual = round(tls - hello - start, 1)
    phase = result.get("failed_phase")
    scope = result.get("failure_scope", "unknown")
    if result["ok"]:
        stage = "complete"
    elif verified:
        stage = scope
    elif upgrades and phase == "target_tls" and not attempts:
        stage = "upgrade_seen_target_tls_incomplete"
    elif observed and not upgrades:
        stage = "edge_response_without_observed_upgrade"
    elif attempts:
        stage = "target_http_incomplete"
    elif stats.get("relay_operation") == "entry_connect":
        stage = "entry_connect_failed"
    else:
        stage = scope
    return dict(ok=result["ok"], stage=stage, dials=dials, blocked=blocked,
                observed=observed, upgrades=upgrades, attempts=attempts, verified=verified,
                planned=expected, tls_ms=tls, first_ms=first if verified else None,
                after_hello_ms=residual, failed_after_data=bool(verified and not result["ok"]),
                extra_observed=observed is not None and observed > dials,
                live_billing_verified=False)


def paired(native, chain, native_events=None, chain_events=None):
    """Call only within one fixed-profile batch. Include failures in denominators."""
    if (native["arm"] != "native" or chain["arm"] not in tuple("ABCDEFGH")
            or any(native[k] != chain[k] for k in ("group", "entry", "mode"))
            or not all(_finite(r["at"]) for r in (native, chain))
            or abs(native["at"] - chain["at"]) > MAX_PAIR_GAP
            or native["marker"] == chain["marker"]):
        raise ValueError("unmatched control, repeated marker or excessive time gap")
    n = describe(native["result"], native["mode"], native=True, events=native_events)
    g = describe(chain["result"], chain["mode"], native=False, events=chain_events)
    delta = None
    if n["verified"] and g["verified"] and n["tls_ms"] is not None and g["tls_ms"] is not None:
        delta = round(g["tls_ms"] - n["tls_ms"], 1)
    return dict(native=n, chain=g, delta_tls_ms=delta,
                chain_only_interruption=n["ok"] and g["failed_after_data"],
                native_only_interruption=g["ok"] and n["failed_after_data"],
                same_observed_upgrade_count=(n["upgrades"] == g["upgrades"]
                    if n["observed"] and g["observed"] else None),
                chain_only_extra_dial_attempt=bool(g["blocked"] and not n["blocked"]))


def failed_binding(observation, profile, now):
    """Use private, bound diagnostics only to invalidate a previously tested path.

    Adaptive events cannot establish a positive qualification. An entry that
    also fails on the native path is not evidence against any SSTP exit.
    """
    from gate_consistency import TARGETS
    from gate_route_quality import MAX_AGE
    n, c = observation["native"], observation["chain"]
    if (observation["deployment_unchanged"] is not True
            or n.get("endpoint") is not None or c["mode"] not in {"browse", "active", "soak", "steady", "pause"}
            or not all(row["profile"] == profile and row["target"] == TARGETS["cloudflare"]
                       and _finite(row["at"]) and _finite(row["end"])
                       and now - MAX_AGE <= row["at"] <= row["end"] <= now for row in (n, c))):
        raise ValueError("unverified context for session feedback")
    report = paired(n, c, observation["native_events"], observation["chain_events"])
    if not all(arm["observed"] == arm["upgrades"] == arm["dials"] == 1 and not arm["blocked"]
               for arm in (report["native"], report["chain"])):
        return None
    if not report["native"]["ok"] or report["chain"]["ok"] or c["result"].get("status"):
        return None
    if report["chain"]["stage"] not in {
            "upgrade_seen_target_tls_incomplete", "closed_during_pause", "reuse_failure",
            "exit_drift", "truncated_response"}:
        return None
    endpoint = c["endpoint"]
    return (c["entry"], endpoint["host"], endpoint["port"]), c["end"]
