"""Opt-in budget guard for an existing installation on a persistent Linux host.
No automatic initialization/recovery; anchor and boot clock are trust assumptions.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

from gate_budget import Budget, BudgetError, GitStore, LocalStore, validate


def digest(state):
    return hashlib.sha256(
        json.dumps(state, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def boot_sample():
    # Linux boot identity is stable across processes; monotonic excludes suspend,
    # which is conservative for expiring reservations. No wall-clock fallback.
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if not boot:
            raise ValueError("missing boot identity")
        return boot, time.monotonic_ns()
    except (OSError, ValueError) as exc:
        raise BudgetError("trusted boot clock unavailable") from exc


def connect(path):
    if path.is_symlink():
        raise BudgetError("authority symlink not allowed")
    return sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=15, isolation_level=None)


class GuardedStore:
    def __init__(self, store, anchor, *, sample=None):
        self.store, self.anchor = store, Path(anchor).absolute()
        self.sample = sample or boot_sample
        self._clock = threading.local()
        if isinstance(store, LocalStore):
            path = store.path.resolve()
            if self.anchor.resolve() == path or (self.anchor.exists() and path.exists() and self.anchor.samefile(path)):
                raise BudgetError("independent anchor required")
            self.store = LocalStore(path, require_initialized=True)
            identity = "sqlite:" + str(path)
        elif isinstance(store, GitStore):
            self.store = GitStore(store.cwd, init=False)
            identity = "git:" + self.store.git("remote", "get-url", "origin").stdout.strip()
        else:
            raise BudgetError("unsupported protected ledger")
        self.identity = hashlib.sha256(identity.encode()).hexdigest()

    def _sample(self):
        boot, ns = self.sample()
        if not isinstance(boot, str) or not boot or type(ns) is not int or ns < 0:
            raise BudgetError("invalid boot clock")
        return boot, ns

    def clock(self):
        if getattr(self._clock, "now", None) is None:
            raise BudgetError("clock available only inside protected transaction")
        return self._clock.now

    def _apply(self, fn, *, parent=None):
        if isinstance(self.store, GitStore):
            return self.store.update(fn, expected_parent=parent, return_commit=True)
        return self.store.update(fn), ""

    def migrate_existing(self):
        """Explicit migration, all legacy writers must be stopped first.
        Existing accounting is copied by digest, never reset. No repair operation.
        """
        try:
            boot, ns = self._sample()
            # Exclusive creation: no overwriting prior independent authority.
            fd = os.open(self.anchor, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            with closing(connect(self.anchor)) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "CREATE TABLE guard(id INTEGER PRIMARY KEY, identity TEXT, digest TEXT, tip TEXT, boot TEXT, origin_ns INTEGER, last_ns INTEGER, origin_time INTEGER)"
                )
                info, tip = self._apply(lambda s: (digest(s), s["last"]))
                db.execute(
                    "INSERT INTO guard VALUES(1,?,?,?,?,?,?,?)", (self.identity, info[0], tip, boot, ns, ns, info[1])
                )
                db.commit()
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise BudgetError("migration failed; do not reset either store") from exc

    def update(self, fn):
        try:
            with closing(connect(self.anchor)) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                rows = db.execute("SELECT * FROM guard LIMIT 2").fetchall()
                if len(rows) != 1:
                    raise BudgetError("missing independent authority")
                ident, identity, before, tip, boot, origin, last, t0 = rows[0]
                current_boot, ns = self._sample()
                if (
                    ident != 1
                    or identity != self.identity
                    or current_boot != boot
                    or any(type(n) is not int or n < 0 for n in (origin, last, t0))
                    or not origin <= last <= ns
                ):
                    raise BudgetError("authority or boot clock changed; no grant")
                self._clock.now = t0 + (ns - origin) // 1_000_000_000
                after = None

                def checked(s):
                    nonlocal after
                    if digest(s) != before:
                        raise BudgetError("ledger diverges from independent authority")
                    result = fn(s)
                    validate(s)
                    after = digest(s)
                    return result

                result, new_tip = self._apply(checked, parent=tip or None)
                if after is None:
                    raise BudgetError("missing commit evidence")
                # Mirror is committed first. Any interruption before anchor commit
                # leaves a mismatch and subsequent operations fail closed.
                db.execute("UPDATE guard SET digest=?,tip=?,last_ns=? WHERE id=1", (after, new_tip, ns))
                db.commit()
                return result
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise BudgetError("protected budget unavailable; no grant") from exc
        finally:
            self._clock.now = None


def configured_budget(store, limit, public_dir):
    """Shared entry for detection and measurement; legacy mode is unchanged.
    Persistent-host strict mode and optional cloud authority never silently fall back.
    """
    mode = os.environ.get("GATE_CLOUD_BUDGET", "false")
    if mode not in ("true", "false"):
        raise BudgetError("invalid cloud budget mode")
    if mode == "true":
        if os.environ.get("GATE_BUDGET_GUARD_FILE"):
            raise BudgetError("conflicting budget authorities")
        from gate_budget_cloud import cloud_budget

        return cloud_budget(
            store,
            limit,
            os.environ.get("GATE_CLOUD_REPOSITORY") or os.environ.get("GITHUB_REPOSITORY"),
            os.environ.get("GATE_CLOUD_ANCHOR"),
            os.environ.get("GATE_GITHUB_TOKEN"),
            os.environ.get("GATE_CLOUD_RULES_VERIFIED"),
        )
    required = os.environ.get("GATE_BUDGET_REQUIRE_GUARD", "false")
    anchor = os.environ.get("GATE_BUDGET_GUARD_FILE")
    if required not in ("true", "false"):
        raise BudgetError("invalid protected budget policy")
    if not anchor:
        if required == "true":
            raise BudgetError("independent budget authority required")
        return Budget(store, limit)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise BudgetError("persistent protected authority not configured for hosted workflow")
    p = Path(anchor)
    if not p.is_absolute() or p.resolve().is_relative_to(Path(public_dir).resolve()):
        raise BudgetError("private absolute authority path required")
    guarded = GuardedStore(store, p)
    return Budget(guarded, limit, clock=guarded.clock)
