"""Local experimental veto for proposed output, not a selection or routing policy."""

import json
from collections import Counter

from gate_observations import JournalError, subject_identity
from gate_state_view import EvidencePolicy, project


def parse_policy(raw):
    keys = {"window_seconds", "freshness_seconds", "separation_seconds", "formal_epochs", "preferred_epochs"}

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise JournalError("duplicate policy key")
        return obj

    try:
        if len(raw) > 2048:
            raise JournalError("policy too large")
        obj = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(obj, dict) or set(obj) != keys:
            raise JournalError("explicit complete experimental policy required")
        return EvidencePolicy(**obj)
    except (ValueError, TypeError, RecursionError) as exc:
        raise JournalError("invalid experimental policy") from exc


def inspect_proposal(journal, scope, rows, *, as_of, policy):
    """Return aggregate evidence counts; never add/reorder records or claim availability."""
    states = {s.subject: s.state for s in project(journal, scope, as_of=as_of, policy=policy, verify_integrity=True)}
    counts = Counter(
        states.get(subject_identity(r), "missing")
        if (
            r.get("request_submitted") is True
            and r.get("worker_error") is False
            and r.get("success") is True
            and r.get("failure_code") is None
        )
        else "current_unverified"
        for r in rows
    )
    return dict(counts), bool(counts) and not (set(counts) - {"formal", "preferred"})
