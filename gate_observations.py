"""Opt-in local shadow observation journal. No network or publication decisions.

The database must be explicitly initialized, is not a shared cloud authority,
and is not a production quality certificate. Never publish or cache it publicly.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

MAX_EVENTS = 100_000
MAX_BATCH = 5_000
MIN_RETENTION = 14 * 86400
HEX = re.compile(r"[0-9a-f]{64}")
BATCH = re.compile(r"[0-9a-f]{32}")


class JournalError(ValueError):
    pass


def _hash(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def _path(path, public_dir):
    p = Path(path).absolute()
    if p.is_symlink() or p.resolve().is_relative_to(Path(public_dir).resolve()):
        raise JournalError("journal must be a private, non-link file")
    return p.resolve()


def initialize(path, public_dir):
    """Explicit local setup; never overwrite an existing journal."""
    p = _path(path, public_dir)
    fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(p)) as c, c:
        c.executescript("""
            CREATE TABLE meta (version INTEGER NOT NULL CHECK(version=1));
            INSERT INTO meta VALUES(1);
            CREATE TABLE batches (id TEXT PRIMARY KEY, digest TEXT NOT NULL, stamp REAL NOT NULL);
            CREATE TABLE events (batch TEXT NOT NULL REFERENCES batches(id), scope TEXT NOT NULL,
                subject TEXT NOT NULL, outcome TEXT NOT NULL CHECK(outcome IN ('success','failure','unknown')),
                latency REAL, PRIMARY KEY(batch,scope,subject));
            CREATE INDEX context ON events(scope,subject);
        """)
    return p


def subject_identity(r):
    """Exact identity used by the journal; not a verified client exit."""
    host, port, ip = r.get("host"), r.get("port"), r.get("ip")
    if (
        not isinstance(host, str)
        or not 0 < len(host) <= 253
        or type(port) is not int
        or not 1 <= port <= 65535
        or not isinstance(ip, str)
        or len(ip) > 45
    ):
        raise JournalError("invalid observation identity")
    return _hash([host, port, ip])


def _normalize(results):
    if len(results) > MAX_BATCH:
        raise JournalError("batch too large")
    rows = {}
    for r in results:
        subject = subject_identity(r)
        outcome = "unknown"
        latency = None
        if r.get("request_submitted") is True and r.get("worker_error") is False:
            if r.get("success") is True and r.get("failure_code") is None:
                outcome = "success"
                x = r.get("latency_ms")
                if type(x) in (int, float) and 0 <= x <= 1e9 and math.isfinite(x):
                    latency = float(x)
            elif r.get("success") is False and r.get("failure_code") in (
                "check_failed",
                "reported_timeout",
                "reported_handshake",
                "node_failure_circuit",
            ):
                outcome = "failure"
        value = (outcome, latency)
        if subject in rows and rows[subject] != value:
            raise JournalError("conflicting duplicate observation")
        rows[subject] = value
    return [(key, *rows[key]) for key in sorted(rows)]


class ObservationJournal:
    def __init__(self, path, public_dir):
        self.path = _path(path, public_dir)
        if not self.path.is_file():
            raise JournalError("journal must be explicitly initialized")
        with closing(self._connect()) as c, c:
            if c.execute("SELECT version FROM meta").fetchall() != [(1,)]:
                raise JournalError("invalid journal schema")
            c.execute("SELECT batch,scope,subject,outcome,latency FROM events LIMIT 0")
            c.execute("SELECT id,digest,stamp FROM batches LIMIT 0")

    def _connect(self):
        c = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA synchronous=FULL")
        return c

    def record(self, batch, scope, stamp, results):
        if (
            not isinstance(batch, str)
            or not BATCH.fullmatch(batch)
            or not isinstance(scope, str)
            or not HEX.fullmatch(scope)
        ):
            raise JournalError("invalid batch or scope")
        if type(stamp) not in (int, float) or not 0 <= stamp <= 1e12 or not math.isfinite(stamp):
            raise JournalError("invalid observation time")
        rows = _normalize(results)
        digest = _hash([scope, float(stamp), rows])
        with closing(self._connect()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            old = c.execute("SELECT digest FROM batches WHERE id=?", (batch,)).fetchone()
            if old is not None:
                if old[0] != digest:
                    raise JournalError("conflicting batch replay")
                return 0
            if not rows:
                return 0  # No observation: do not create an unverifiable empty batch.
            if (
                c.execute("SELECT count(*) FROM events").fetchone()[0] + len(rows) > MAX_EVENTS
                or c.execute("SELECT count(*) FROM batches").fetchone()[0] >= MAX_EVENTS
            ):
                raise JournalError("journal capacity reached; archive offline")
            c.execute("INSERT INTO batches VALUES(?,?,?)", (batch, digest, stamp))
            c.executemany("INSERT INTO events VALUES(?,?,?,?,?)", [(batch, scope, *r) for r in rows])
        return len(rows)

    def counts(self, scope):
        """Evidence counts only; not a current availability or quality claim."""
        if not isinstance(scope, str) or not HEX.fullmatch(scope):
            raise JournalError("invalid scope")
        with closing(self._connect()) as c, c:
            return c.execute(
                "SELECT subject,outcome,count(*) FROM events WHERE scope=? GROUP BY subject,outcome ORDER BY subject,outcome",
                (scope,),
            ).fetchall()

    def expired_batches(self, scope, policy, *, as_of):
        """Select whole expired batches in a verified, single-policy workspace.

        Only used on private immutable restores before admitting a writer.
        A wider evidence policy always wins over the default retention floor.
        The lower edge of a policy window is inclusive, even for failures.
        """
        from gate_state_view import EvidencePolicy

        if not isinstance(scope, str) or not HEX.fullmatch(scope) or not isinstance(policy, EvidencePolicy):
            raise JournalError("invalid retention scope or policy")
        if type(as_of) not in (int, float) or not 0 <= as_of <= 1e12:
            raise JournalError("invalid retention clock")
        horizon = max(MIN_RETENTION, policy.window_seconds)
        if as_of <= horizon:
            return frozenset()
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT b.id FROM batches b WHERE b.stamp < ?
                   AND EXISTS(SELECT 1 FROM events e WHERE e.batch=b.id AND e.scope=?)
                   AND NOT EXISTS(SELECT 1 FROM events e WHERE e.batch=b.id AND e.scope<>?)""",
                (as_of - horizon, scope, scope),
            )
            return frozenset(batch for (batch,) in rows)

    def snapshot(self, scope, *, verify_integrity=False, include_manifest=False):
        """One read-only SQLite snapshot, including failed and unknown evidence."""
        if not isinstance(scope, str) or not HEX.fullmatch(scope):
            raise JournalError("invalid scope")
        if include_manifest and not verify_integrity:
            raise JournalError("manifest requires integrity verification")
        # Recheck existence/path before opening. The journal is still a local
        # trusted input, not a tamper-proof or cross-reboot authority.
        if self.path.is_symlink() or not self.path.is_file():
            raise JournalError("journal missing or replaced with link")
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)) as c:
            c.execute("BEGIN")
            if c.execute("SELECT version FROM meta").fetchall() != [(1,)]:
                raise JournalError("invalid journal schema")
            if c.execute(
                """SELECT 1 FROM events e LEFT JOIN batches b ON b.id=e.batch
                WHERE e.scope=? AND b.id IS NULL LIMIT 1""",
                (scope,),
            ).fetchone():
                raise JournalError("orphaned observation; view unavailable")
            if verify_integrity:
                # Reconstruct each recorded nonempty batch in this same read transaction.
                # A digest is a consistency check, not a signature or anti-rollback anchor.
                batches = c.execute("SELECT id,digest,stamp FROM batches LIMIT ?", (MAX_EVENTS + 1,)).fetchall()
                events = c.execute(
                    "SELECT batch,scope,subject,outcome,latency FROM events ORDER BY batch,subject LIMIT ?",
                    (MAX_EVENTS + 1,),
                ).fetchall()
                if len(batches) > MAX_EVENTS or len(events) > MAX_EVENTS:
                    raise JournalError("journal capacity exceeded")
                grouped = {}
                for batch, ctx, subject, outcome, latency in events:
                    grouped.setdefault(batch, []).append((ctx, subject, outcome, latency))
                for batch, digest, stamp in batches:
                    records = grouped.pop(batch, [])
                    if (
                        not records
                        or len({r[0] for r in records}) != 1
                        or _hash([records[0][0], float(stamp), [r[1:] for r in records]]) != digest
                    ):
                        raise JournalError("batch integrity unverifiable")
                if grouped:
                    raise JournalError("orphaned observation")
            rows = c.execute(
                """SELECT e.subject,b.stamp,e.outcome,e.latency
                FROM events e JOIN batches b ON b.id=e.batch WHERE e.scope=?
                ORDER BY e.subject,b.stamp,e.batch LIMIT ?""",
                (scope, MAX_EVENTS + 1),
            ).fetchall()

            if include_manifest:
                return rows, tuple(sorted((batch, digest) for batch, digest, _ in batches))
            return rows
