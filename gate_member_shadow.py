"""Private opt-in membership audit and experimental bound-snapshot publication.

The journal is a local trusted input, not a cloud authority or reliability
certificate. Historical payloads may only come from a verified committed output.
A checksum detects partial edits, not coordinated edits/rollback.
"""

import json
import math
from contextlib import closing
from dataclasses import asdict

from gate_observations import HEX, MAX_EVENTS, JournalError, _hash, _normalize
from gate_state_view import EvidencePolicy, project


def _context(scope, policy):
    if not isinstance(scope, str) or not HEX.fullmatch(scope) or not isinstance(policy, EvidencePolicy):
        raise JournalError("invalid membership context")
    return _hash([scope, asdict(policy)])


def _stamp(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1e12:
        raise JournalError("invalid membership time")
    return float(value)


def initialize(journal, scope, policy, *, as_of):
    """Explicit setup on an existing private journal; no silent reset."""
    context, stamp = _context(scope, policy), _stamp(as_of)
    with closing(journal._connect()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        project(journal, scope, as_of=stamp, policy=policy, verify_integrity=True)
        c.execute(
            "CREATE TABLE membership_shadow (id INTEGER PRIMARY KEY CHECK(id=1), context TEXT NOT NULL, stamp REAL NOT NULL, members TEXT NOT NULL, digest TEXT NOT NULL)"
        )
        c.execute(
            "INSERT INTO membership_shadow VALUES(1,?,?,?,?)", (context, stamp, "[]", _hash([context, stamp, []]))
        )


def _read(c, context, as_of):
    rows = c.execute("SELECT id,context,stamp,members,digest FROM membership_shadow").fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        raise JournalError("membership state missing or ambiguous")
    _, ctx, stamp, raw, digest = rows[0]
    stamp = _stamp(stamp)
    if ctx != context or stamp > as_of or len(raw) > MAX_EVENTS * 68:
        raise JournalError("membership context or time mismatch")
    try:
        members = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise JournalError("invalid membership record") from exc
    if (
        not isinstance(members, list)
        or len(members) > MAX_EVENTS
        or any(not isinstance(x, str) or not HEX.fullmatch(x) for x in members)
        or members != sorted(set(members))
        or digest != _hash([ctx, stamp, members])
    ):
        raise JournalError("membership integrity mismatch")
    return set(members)


def read(journal, scope, policy, *, as_of):
    """Last persisted audit snapshot, not a live availability evaluation."""
    context, stamp = _context(scope, policy), _stamp(as_of)
    with closing(journal._connect()) as c, c:
        return tuple(sorted(_read(c, context, stamp)))


def update(journal, scope, policy, *, as_of, results):
    """Persist opaque audit membership from recorded observations, not output rows.

    Add only currently observed positive evidence meeting the policy; carry
    previously admitted IDs while their evidence remains eligible. No payload
    reconstruction, ranking, or actual subscription modification.
    """
    context, stamp = _context(scope, policy), _stamp(as_of)
    current = {subject for subject, outcome, _ in _normalize(results) if outcome == "success"}
    with closing(journal._connect()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        old = _read(c, context, stamp)
        states = {s.subject: s for s in project(journal, scope, as_of=stamp, policy=policy, verify_integrity=True)}
        # Require this run's claimed success to match the latest durable evidence
        # timestamp. The main passes the same timestamp to record and update.
        if any(x not in states or states[x].last_success != stamp for x in current):
            raise JournalError("positive evidence not recorded at observation time")
        eligible = {x for x, s in states.items() if s.state in ("formal", "preferred")}
        new = sorted((old | current) & eligible)
        if len(new) > MAX_EVENTS:
            raise JournalError("membership capacity exceeded")
        c.execute(
            "UPDATE membership_shadow SET stamp=?,members=?,digest=? WHERE id=1",
            (stamp, json.dumps(new, separators=(",", ":")), _hash([context, stamp, new])),
        )
        return {
            "before": len(old),
            "after": len(new),
            "retained": len(old & set(new)),
            "added": len(set(new) - old),
            "removed": len(old - set(new)),
        }


def publication_members(journal, scope, policy, *, as_of, stamp, results, previous, linked, allow_fresh=False):
    """Select current qualified records and previously committed qualified members.

    The caller must obtain previous from a verified, evidence-bound snapshot.
    This is an experimental local policy, not a calibrated availability guarantee.
    Retained rows are explicitly historical; never count them as a new observation.
    """
    from gate_observations import subject_identity

    context = _context(scope, policy)
    now, stamp = _stamp(as_of), _stamp(stamp)
    states = {s.subject: s for s in project(journal, scope, as_of=now, policy=policy, verify_integrity=True)}
    eligible = {s for s, r in states.items() if r.state in ("formal", "preferred")}
    # Single, freshly observed successes are never carried to another epoch
    # or promoted to repeated evidence. No readmission after a known failure.
    if allow_fresh:
        eligible.update(
            s
            for s, r in states.items()
            if r.state == "candidate" and r.last_success == stamp and r.last_failure is None and r.success_epochs == 1
        )
    normalized = {s: (o, latency) for s, o, latency in _normalize(results)}
    if stamp > now:
        raise JournalError("future publication observation")
    current = {}
    hosts = {}
    for r in results:
        key = subject_identity(r)
        hosts.setdefault(r["host"].lower(), set()).add(key)
        if normalized[key][0] == "success" and key in eligible:
            if states[key].last_success != stamp or states[key].latest_success_latency_ms != normalized[key][1]:
                raise JournalError("current publication evidence mismatch")
            current[key] = {
                **r,
                "pool_origin": "current",
                "pool_observed_at": stamp,
                "pool_evidence_state": states[key].state,
            }
    retained = {}
    previous_keys = set()
    if linked and previous is not None:
        try:
            data = json.loads(previous)
            # Unmarked legacy outputs are never adopted as trusted payloads.
            if not isinstance(data, dict):
                raise JournalError("invalid previous output")
            marker = data.get("pool")
            if marker is not None:
                if marker != {"version": 1, "context": context}:
                    raise JournalError("publication policy or scope changed; explicit migration required")
                for group in data["countries"].values():
                    for r in group["nodes"]:
                        if r.get("published") is not True:
                            continue
                        key = subject_identity(r)
                        if key in previous_keys:
                            raise JournalError("duplicate committed member")
                        previous_keys.add(key)
                        if r.get("pool_origin") not in ("current", "retained"):
                            raise JournalError("unmarked committed member")
                        observed = _stamp(r.get("pool_observed_at"))
                        if observed > now:
                            raise JournalError("future committed member")
                        if key in current or key not in eligible or states[key].state == "candidate":
                            continue
                        # A host observed with a different identity must not reuse old metadata.
                        if hosts.get(r["host"].lower(), {key}) != {key}:
                            continue
                        if states[key].last_success != observed:
                            continue
                        if r.get("latency_ms") != states[key].latest_success_latency_ms:
                            raise JournalError("committed member latency evidence mismatch")
                        retained[key] = {
                            **r,
                            "pool_origin": "retained",
                            "pool_evidence_state": states[key].state,
                            "request_submitted": False,
                            "client_exit_verified": False,
                            "success": True,
                            "status": "historical",
                        }
        except (KeyError, TypeError, AttributeError, RecursionError, ValueError) as exc:
            raise JournalError("committed member data unverifiable") from exc
    return list(current.values()) + list(retained.values()), context, previous_keys, set(current), set(retained)
