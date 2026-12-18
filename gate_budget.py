"""Crash-conservative rolling request budget for one Gate installation."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import threading
import time
import uuid
from pathlib import Path

CAP = 1000
WINDOW = 25 * 3600  # 24 hours plus a one-hour reservation-to-send margin.
RUN_WINDOW = 3600
CLOUD_MARGIN = 60
SAMPLE_BODY_CAP = 1024 * 1024
MEASUREMENT_BYTES_CAP = 16 * SAMPLE_BODY_CAP
BRANCH = "refs/heads/gate-budget-v1"


class BudgetError(RuntimeError):
    pass


def empty():
    return {"version": 1, "last": 0, "cooldown": 0, "epoch": 0, "entries": {}}


def validate(s):
    if (
        not isinstance(s, dict)
        or type(s.get("version")) is not int
        or s["version"] != 1
        or any(type(s.get(k)) is not int or s[k] < 0 for k in ("last", "cooldown"))
        or not isinstance(s.get("entries"), dict)
    ):
        raise BudgetError("invalid ledger; refuse to reset")
    # Accept the initial Phase 2 ledger schema without an exploration epoch.
    if type(s.get("epoch", 0)) is not int or s.get("epoch", 0) < 0:
        raise BudgetError("invalid exploration epoch")
    s.setdefault("epoch", 0)
    if "recovery" in s:
        recovery = s["recovery"]
        if (
            not isinstance(recovery, dict)
            or type(recovery.get("not_before")) is not int
            or not 0 <= recovery["not_before"] <= s["cooldown"]
        ):
            raise BudgetError("invalid recovery hold")
    policy = s.get("split_policy")
    if policy is not None and (
        not isinstance(policy, dict)
        or set(policy) != {"limit", "period", "at"}
        or any(type(policy[k]) is not int for k in policy)
        or not 1 <= policy["limit"] <= CAP
        or not 1 <= policy["period"] <= WINDOW
        or not 0 <= policy["at"] <= s["last"]
    ):
        raise BudgetError("invalid split pacing policy")
    for k, e in s["entries"].items():
        if (
            not isinstance(k, str)
            or not k
            or not isinstance(e, dict)
            or any(type(e.get(x)) is not int or e[x] < 0 for x in ("at", "count"))
            or type(e.get("active")) is not bool
            or e["at"] > s["last"]
            or e["count"] > CAP
            or (e["active"] and not e["count"])
            or e.get("purpose", "legacy") not in ("legacy", "detection", "measurement")
        ):
            raise BudgetError("invalid reservation")
        if "measurement_bytes" in e and (
            e.get("purpose") != "measurement"
            or type(e["measurement_bytes"]) is not int
            or not 1 <= e["measurement_bytes"] <= MEASUREMENT_BYTES_CAP
        ):
            raise BudgetError("invalid measurement byte reservation")
    if sum(e["count"] for e in s["entries"].values()) > CAP:
        raise BudgetError("ledger exceeds cap")
    if sum(e.get("measurement_bytes", 0) for e in s["entries"].values()) > MEASUREMENT_BYTES_CAP:
        raise BudgetError("measurement byte cap exceeded")
    return s


def _decode_ledger(raw):
    """A duplicate reservation key must never silently erase a larger debit."""

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise BudgetError("duplicate ledger field")
        return obj

    try:
        return validate(json.loads(raw, object_pairs_hook=unique))
    except (TypeError, ValueError, RecursionError) as exc:
        raise BudgetError("invalid ledger encoding") from exc


def _live_entry(entry, now, margin):
    # Pre-migration writers cannot be assumed to have used ReservedSession.
    lease = WINDOW if entry.get("purpose", "legacy") == "legacy" else RUN_WINDOW
    return entry["active"] and now - entry["at"] < lease + margin


def has_live_reservation(ledger, stamp):
    """Read-only check using authority time. Expired send leases remain charged.

    Never synthesize a settlement. Only Budget.tick can forget an unsettled
    charge, after the entire accounting window including its safety margin.
    """
    validate(dict(ledger) if isinstance(ledger, dict) else ledger)
    if type(stamp) is not int or stamp < ledger["last"]:
        raise BudgetError("invalid authority time")
    return any(_live_entry(entry, stamp, CLOUD_MARGIN) for entry in ledger["entries"].values())


class LocalStore:
    def __init__(self, path, *, require_initialized=False):
        self.path = Path(path)
        self.require_initialized = require_initialized

    def update(self, fn):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            target = self.path.resolve().as_uri() + "?mode=rw" if self.require_initialized else self.path
            with sqlite3.connect(target, uri=self.require_initialized, timeout=15, isolation_level=None) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ledger'").fetchone()
                if exists:
                    rows = db.execute("SELECT id, state FROM ledger LIMIT 2").fetchall()
                    if len(rows) != 1 or rows[0][0] != 1:
                        raise BudgetError("existing ledger has missing or unexpected state; refuse reset")
                    s = _decode_ledger(rows[0][1])
                elif self.require_initialized:
                    raise BudgetError("existing initialized ledger required")
                else:
                    db.execute("CREATE TABLE ledger (id INTEGER PRIMARY KEY, state TEXT NOT NULL)")
                    s = empty()
                result = fn(s)
                db.execute("INSERT OR REPLACE INTO ledger VALUES (1,?)", (json.dumps(s),))
                db.commit()
                return result
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise BudgetError("local ledger unavailable") from exc


class GitStore:
    """Durable compare-and-swap through a non-force push to a separate branch."""

    def __init__(self, cwd=".", *, init=False):
        self.cwd, self.init = cwd, init

    def git(self, *args, input=None, allow=()):
        env = {
            **os.environ,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "Gate Budget",
            "GIT_AUTHOR_EMAIL": "gate-budget@users.noreply.github.com",
            "GIT_COMMITTER_NAME": "Gate Budget",
            "GIT_COMMITTER_EMAIL": "gate-budget@users.noreply.github.com",
        }
        try:
            p = subprocess.run(
                ["git", *args], cwd=self.cwd, input=input, text=True, capture_output=True, timeout=30, env=env
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BudgetError("git ledger unavailable") from exc
        if p.returncode and p.returncode not in allow:
            raise BudgetError("git ledger operation failed")
        return p

    def update(self, fn, *, expected_parent=None, return_commit=False, cloud_writer=False):
        for _ in range(4):
            ref = self.git("ls-remote", "--exit-code", "origin", BRANCH, allow=(2,))
            parent = None
            if ref.returncode == 2:
                if not self.init:
                    raise BudgetError("budget branch missing; explicit initialization required")
                s = empty()
            else:
                self.git("fetch", "--no-tags", "origin", BRANCH)
                parent = self.git("rev-parse", "FETCH_HEAD").stdout.strip()
                s = _decode_ledger(self.git("show", f"{parent}:budget.json").stdout)
            if expected_parent is not None and parent != expected_parent:
                raise BudgetError("authority tip changed; no grant")
            if s.get("cloud_authority") is not None and not cloud_writer:
                raise BudgetError("cloud authority requires cloud writer")
            result = fn(s)
            blob = self.git("hash-object", "-w", "--stdin", input=json.dumps(s, sort_keys=True)).stdout.strip()
            tree = self.git("mktree", "-z", input=f"100644 blob {blob}\tbudget.json\0").stdout.strip()
            commit = self.git(
                "commit-tree", tree, *(["-p", parent] if parent else []), input="Gate budget reservation update\n"
            ).stdout.strip()
            # Guarded writer requires the exact remote parent even if it was
            # rolled back between fetch and push. The new commit is its child.
            lease = (
                [f"--force-with-lease={BRANCH}:{expected_parent}"]
                if expected_parent is not None and not cloud_writer
                else []
            )
            push = self.git("push", *lease, "origin", f"{commit}:{BRANCH}", allow=(1,))
            if not push.returncode:
                return (result, commit) if return_commit else result
        raise BudgetError("budget ledger conflict or write denied; no requests allowed")


PILOT_BODY = 16384
_pilot = threading.local()


def consume_pilot():
    key, start, left = getattr(_pilot, "permit", (None, 0, 0))
    if not key or left <= 0 or not 0 <= time.monotonic() - start < RUN_WINDOW - 60:
        raise BudgetError("missing live pilot reservation")
    _pilot.permit = (key, start, left - 1)


class Budget:
    def __init__(self, store, limit=CAP, clock=time.time, *, expiry_margin=0, hourly_cap=None):
        if type(limit) is not int or not 1 <= limit <= CAP:
            raise BudgetError("daily limit must be 1..1000")
        if type(expiry_margin) is not int or not 0 <= expiry_margin <= 300:
            raise BudgetError("invalid time margin")
        if hourly_cap is not None and (type(hourly_cap) is not int or not 1 <= hourly_cap <= 40):
            raise BudgetError("invalid hourly cloud cap")
        self.hourly_cap = hourly_cap
        self.expiry_margin = expiry_margin
        self.store, self.limit, self.clock = store, limit, clock
        self.probe_epoch = 0

    def tick(self, s):
        now = int(self.clock())
        if now < s["last"]:
            raise BudgetError("clock moved backwards")
        s["last"] = now
        s["entries"] = {k: e for k, e in s["entries"].items() if now - e["at"] < WINDOW + self.expiry_margin}
        return now

    def reserve(
        self,
        requested,
        minimum=1,
        *,
        pace_seconds=0,
        purpose="detection",
        measurement_limit=None,
        split_pace=False,
        measurement_bytes=None,
        byte_limit=MEASUREMENT_BYTES_CAP,
    ):
        if type(requested) is not int or type(minimum) is not int or not 1 <= minimum <= requested:
            raise BudgetError("invalid request reservation")
        if type(pace_seconds) is not int or pace_seconds < 0 or pace_seconds > WINDOW:
            raise BudgetError("invalid pacing period")
        if type(split_pace) is not bool or (split_pace and not pace_seconds):
            raise BudgetError("split pacing requires a positive period")
        if purpose not in ("detection", "measurement") or (
            measurement_limit is not None
            and (
                purpose != "measurement"
                or type(measurement_limit) is not int
                or not 0 <= measurement_limit <= self.limit
            )
        ):
            raise BudgetError("invalid measurement quota")
        if type(byte_limit) is not int or not 0 <= byte_limit <= MEASUREMENT_BYTES_CAP:
            raise BudgetError("invalid byte limit")
        pilot = purpose == "measurement" and measurement_bytes is None and self.hourly_cap is not None
        started = time.monotonic()
        if pilot:
            # RC1 canary and paired pilots only request IP bodies.
            measurement_bytes = requested * PILOT_BODY
        if measurement_bytes is not None and (
            purpose != "measurement"
            or (not pilot and minimum != requested)
            or type(measurement_bytes) is not int
            or not 1 <= measurement_bytes <= MEASUREMENT_BYTES_CAP
        ):
            raise BudgetError("exact request count and byte reservation required")
        key = uuid.uuid4().hex

        def mutate(s):
            now = self.tick(s)
            if "operator" in s:
                from gate_ops import settings

                if settings(s["operator"]).get("paused"):
                    return None, 0, "paused", s["epoch"]

            # A shared ledger must not silently accept a conflicting pacing policy.
            # Retain the policy for the full accounting window after the last admission.
            policy = s.get("split_policy")
            if policy and now - policy["at"] >= WINDOW + self.expiry_margin:
                s.pop("split_policy")
                policy = None
            if policy and (not split_pace or policy["limit"] != self.limit or policy["period"] != pace_seconds):
                return None, 0, "policy_conflict", s["epoch"]
            if split_pace and not policy and any(e["count"] for e in s["entries"].values()):
                return None, 0, "policy_transition", s["epoch"]
            if now < s["cooldown"]:
                return None, 0, "cooldown", s["epoch"]
            if any(_live_entry(e, now, self.expiry_margin) for e in s["entries"].values()):
                return None, 0, "active_run", s["epoch"]
            n = min(requested, max(0, self.limit - sum(e["count"] for e in s["entries"].values())))
            if n < minimum:
                return None, 0, "budget_exhausted", s["epoch"]
            if self.hourly_cap is not None:
                # The previous hour plus a full send lease bounds actual rolling sends.
                recent = sum(
                    e["count"] for e in s["entries"].values() if now - e["at"] < 2 * RUN_WINDOW + self.expiry_margin
                )
                n = min(n, max(0, self.hourly_cap - recent))
                if n < minimum:
                    return None, 0, "hard_hourly_cap", s["epoch"]
            if measurement_limit is not None:
                # Untagged pre-upgrade reservations are charged conservatively to the subquota.
                measured = sum(e["count"] for e in s["entries"].values() if e.get("purpose", "legacy") != "detection")
                n = min(n, max(0, measurement_limit - measured))
                if n < minimum:
                    return None, 0, "measurement_quota", s["epoch"]
            if measurement_bytes is not None:
                # Count untagged and pre-upgrade samples at maximum size.
                # No refund even on HTTP error, partial transfer or process loss.
                reserved = sum(
                    e.get("measurement_bytes", e["count"] * SAMPLE_BODY_CAP)
                    for e in s["entries"].values()
                    if e.get("purpose") != "detection"
                )
                if reserved + measurement_bytes > byte_limit:
                    return None, 0, "measurement_byte_quota", s["epoch"]
            if pace_seconds:
                quota = max(minimum, self.limit * pace_seconds // WINDOW)
                if split_pace:
                    # Reserve a fixed lane for each purpose, within the same hard total.
                    period_total = self.limit * pace_seconds // WINDOW
                    measurement_lane = min(100, self.limit // 10) * pace_seconds // WINDOW
                    quota = measurement_lane if purpose == "measurement" else period_total - measurement_lane
                recent = sum(
                    e["count"]
                    for e in s["entries"].values()
                    if now - e["at"] < pace_seconds
                    and (not split_pace or e.get("purpose", "legacy") in (purpose, "legacy"))
                )
                n = min(n, max(0, quota - recent))
                if n < minimum:
                    return None, 0, "paced", s["epoch"]
            s["entries"][key] = {"at": now, "count": n, "active": True, "purpose": purpose}
            if measurement_bytes is not None:
                s["entries"][key]["measurement_bytes"] = measurement_bytes
            epoch = s["epoch"]
            if purpose == "detection":
                s["epoch"] = epoch + 1
            if split_pace:
                s["split_policy"] = {"limit": self.limit, "period": pace_seconds, "at": now}
            return key, n, "reserved", epoch

        key, n, reason, self.probe_epoch = self.store.update(mutate)
        if key and pilot:
            from gate_budget_cloud import CloudStore

            if isinstance(self.store, CloudStore) and self.expiry_margin == CLOUD_MARGIN:
                _pilot.permit = (key, started, n)
        return key, n, reason

    def finish(self, key, used, cooldown=0):
        if getattr(_pilot, "permit", (None,))[0] == key:
            _pilot.permit = (None, 0, 0)
        if type(cooldown) is not int or cooldown < 0:
            raise BudgetError("invalid cooldown")

        def mutate(s):
            now = self.tick(s)
            e = s["entries"].get(key)
            if (
                not e
                or not _live_entry(e, now, self.expiry_margin)
                or type(used) is not int
                or not 0 <= used <= e["count"]
            ):
                raise BudgetError("invalid settlement")
            e["count"], e["active"] = used, False
            s["cooldown"] = max(s["cooldown"], now + cooldown)
            return sum(x["count"] for x in s["entries"].values())

        return self.store.update(mutate)


class ReservedSession:
    """Second guard at the actual call boundary; no retry or redirect is introduced."""

    def __init__(self, session, allowance, started, monotonic_started):
        self.session = session
        self.allowance = allowance
        self.started = started
        self.monotonic_started = monotonic_started
        self.attempts = 0
        self.sealed = False
        self.lock = threading.Lock()

    def __getattr__(self, name):
        return getattr(self.session, name)

    def seal(self):
        with self.lock:
            self.sealed = True

    def _send(self, method, *args, **kwargs):
        with self.lock:
            now = time.time()
            if (
                self.sealed
                or self.attempts >= self.allowance
                or now < self.started
                or now - self.started >= RUN_WINDOW
                or time.monotonic() - self.monotonic_started >= RUN_WINDOW
            ):
                raise BudgetError("request reservation expired, exhausted or sealed")
            if kwargs.get("allow_redirects") is not False:
                raise BudgetError("redirects are not allowed for budgeted requests")
            self.attempts += 1
        return getattr(self.session, method)(*args, **kwargs)

    def get(self, *args, **kwargs):
        return self._send("get", *args, **kwargs)

    def post(self, *args, **kwargs):
        return self._send("post", *args, **kwargs)
