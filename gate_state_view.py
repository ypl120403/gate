"""Offline, read-only evidence state view for a private observation journal.

No publication, network, scheduling or routing side effects. Labels indicate
observational evidence under an explicit experimental policy, not a calibrated
reliability estimate. Caller-supplied time must be trusted for operational use.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass

from gate_observations import HEX, MAX_EVENTS, JournalError


@dataclass(frozen=True)
class EvidencePolicy:
    window_seconds: int
    freshness_seconds: int
    separation_seconds: int
    formal_epochs: int
    preferred_epochs: int

    def __post_init__(self):
        vals = (
            self.window_seconds,
            self.freshness_seconds,
            self.separation_seconds,
            self.formal_epochs,
            self.preferred_epochs,
        )
        if any(type(x) is not int or x <= 0 for x in vals):
            raise JournalError("positive integer policy parameters required")
        if (
            self.freshness_seconds > self.window_seconds
            or self.formal_epochs < 2
            or self.preferred_epochs <= self.formal_epochs
            or (self.preferred_epochs - 1) * self.separation_seconds > self.window_seconds
        ):
            raise JournalError("inconsistent evidence policy")


@dataclass(frozen=True)
class EvidenceState:
    subject: str
    state: str
    reason: str
    success_epochs: int
    recent_successes: int
    recent_failures: int
    recent_unknowns: int
    last_success: float | None
    last_failure: float | None
    latest_success_latency_ms: float | None


def _valid_time(x):
    return type(x) in (int, float) and math.isfinite(x) and 0 <= x <= 1e12


def project(journal, scope, *, as_of, policy, verify_integrity=False):
    """Recompute a deterministic snapshot from persisted evidence.

    No observation is not a failure. A known failure or stale formerly
    successful evidence suspends qualification. Unknown does not refresh age.
    Same-time conflicting observations conservatively favor failure. A later
    recovery needs separated successes; samples do not prove independence.
    """
    if not isinstance(scope, str) or not HEX.fullmatch(scope) or not _valid_time(as_of):
        raise JournalError("invalid scope or evaluation time")
    if not isinstance(policy, EvidencePolicy):
        raise JournalError("explicit evidence policy required")
    rows = journal.snapshot(scope, verify_integrity=True) if verify_integrity else journal.snapshot(scope)
    if len(rows) > MAX_EVENTS:
        raise JournalError("journal capacity exceeded")
    subjects = defaultdict(list)
    for subject, stamp, outcome, latency in rows:
        if (
            not isinstance(subject, str)
            or not HEX.fullmatch(subject)
            or not _valid_time(stamp)
            or stamp > as_of
            or outcome not in ("success", "failure", "unknown")
            or (latency is not None and (outcome != "success" or not _valid_time(latency) or latency > 1e9))
        ):
            raise JournalError("invalid or future observation; view unavailable")
        subjects[subject].append((stamp, outcome, latency))
    result = []
    for subject, events in sorted(subjects.items()):
        successes = [(t, x) for t, o, x in events if o == "success"]
        failures = [t for t, o, _ in events if o == "failure"]
        last_success = max((t for t, _ in successes), default=None)
        last_failure = max(failures, default=None)
        latest_latency = max((x for t, x in successes if t == last_success and x is not None), default=None)
        cutoff = as_of - policy.window_seconds
        recent = [o for t, o, _ in events if t >= cutoff]
        epochs = []
        for t in sorted({t for t, _ in successes if t >= cutoff and (last_failure is None or t > last_failure)}):
            if not epochs or t - epochs[-1] >= policy.separation_seconds:
                epochs.append(t)
        n = len(epochs)
        if last_success is None:
            state, reason = (
                ("observe", "known_failure") if last_failure is not None else ("candidate", "no_positive_evidence")
            )
        elif as_of - last_success > policy.freshness_seconds:
            state, reason = "observe", "stale_evidence"
        elif n < policy.formal_epochs:
            state, reason = (
                ("observe", "recovery_evidence_insufficient")
                if last_failure is not None
                else ("candidate", "evidence_insufficient")
            )
        elif n >= policy.preferred_epochs:
            state, reason = "preferred", "more_separated_positive_evidence"
        else:
            state, reason = "formal", "separated_positive_evidence"
        result.append(
            EvidenceState(
                subject,
                state,
                reason,
                n,
                recent.count("success"),
                recent.count("failure"),
                recent.count("unknown"),
                last_success,
                last_failure,
                latest_latency,
            )
        )
    return tuple(result)
