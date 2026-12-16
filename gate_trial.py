"""Shared-sample Worker trial. No calls, budget grants, deployment or client claims here."""

from collections import defaultdict
from hashlib import sha256
from json import dumps

from gate_planner import plan


def _key(node):
    return node.host.lower(), node.port, node.ip


def _rank(node):
    # Same deterministic ordering and tie break as v1.2.7 prioritize().
    return node.ping is None, node.ping or 0, -(node.score or 0), node.host


def _unique(nodes):
    unique = {}
    for node in nodes:
        unique.setdefault(_key(node)[:2], node)
    return sorted(unique.values(), key=_rank)


def _digest(items):
    return sha256(dumps(items, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def cohort_sha256(nodes):
    """Hash the entire deduplicated, ranked source before selection. Never emit endpoints."""
    return _digest([(*_key(n), n.ping, n.score) for n in _unique(nodes)])


def choose_pair(nodes, history, allowance, epoch, now, scope):
    """Split a reserved node allowance AFTER authentication. No duplicate sends or backfill."""
    if type(allowance) is not int or not 0 <= allowance <= 1000 or type(epoch) is not int or epoch < 0:
        raise ValueError("invalid paired trial parameters")
    ranked = _unique(nodes)
    size = min(allowance // 2, len(ranked))
    if not size:
        return [], [], []
    baseline = ranked[:size]
    candidate = plan(ranked, history, size, epoch, now, scope)
    if len({_key(n) for n in candidate}) != size:
        raise ValueError("invalid candidate arm")
    # Alternate the first arm by epoch. Shared endpoints represent ONE observation.
    arms = (baseline, candidate) if epoch % 2 == 0 else (candidate, baseline)
    combined = {}
    for pair in zip(*arms, strict=True):
        for n in pair:
            combined.setdefault(_key(n), n)
    return list(combined.values()), baseline, candidate


def summarize_pair(baseline_nodes, candidate_nodes, results):
    """Attribute an identical observation to each selecting arm; the union counts it once.

    Submitted is a conservative scheduler count, never the authoritative request charge.
    Worker successes are not proof of usable client routes or independently verified exits.
    """
    baseline = {_key(n) for n in baseline_nodes}
    candidate = {_key(n) for n in candidate_nodes}
    shared = baseline & candidate
    union = baseline | candidate
    rows = defaultdict(list)
    unexpected = 0
    for result in results:
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("host"), str)
            or type(result.get("port")) is not int
            or not isinstance(result.get("ip"), str)
        ):
            unexpected += 1
            continue
        key = result["host"].lower(), result["port"], result["ip"]
        if key not in union:
            unexpected += 1
            continue
        rows[key].append(result)

    def counts(keys):
        selected = [rows[k][0] for k in keys if len(rows[k]) == 1]
        submitted = [r for r in selected if r.get("request_submitted") is True]
        valid = [r for r in submitted if r.get("worker_error") is False]
        good = [r for r in valid if r.get("success") is True and r.get("failure_code") is None]
        failed = sum(
            r.get("success") is False
            and r.get("failure_code")
            in ("reported_timeout", "reported_handshake", "check_failed", "node_failure_circuit")
            for r in valid
        )
        return {
            "planned": len(keys),
            "shared": len(keys & shared),
            "submitted": len(submitted),
            "not_submitted": sum(r.get("request_submitted") is False for r in selected),
            "missing": sum(not rows[k] for k in keys),
            "duplicate_subjects": sum(len(rows[k]) > 1 for k in keys),
            "worker_success": len(good),
            "successful_hosts": len({r["host"].lower() for r in good}),
            "confirmed_node_failures": failed,
            "service_errors": sum(r.get("worker_error") is True for r in submitted),
            "resource_limit_signals": sum(r.get("failure_code") == "resource_limit" for r in submitted),
            "conclusive": len(good) + failed,
            "worker_success_per_submission": round(len(good) / len(submitted), 6) if submitted else None,
        }

    total = counts(union)
    return {
        "method": "shared_worker_sample_v1",
        "baseline": counts(baseline),
        "candidate": counts(candidate),
        "union": total,
        "shared_successes": counts(shared)["worker_success"],
        "unexpected_rows": unexpected,
        "comparable": bool(union)
        and len(baseline) == len(candidate)
        and not unexpected
        and total["conclusive"] == len(union),
        "cpu_exceeded": None,
        "client_success_rate": None,
        "measured_requests": None,
    }
