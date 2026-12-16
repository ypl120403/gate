"""Opt-in local publication file transaction; independent of selection policy.

Single cooperating Linux filesystem authority. A durable undo record precedes
file replacements. Recovery restores a consistent snapshot before new writes.
Not simultaneous visibility to external readers, cloud authority, or protection
against coordinated rollback of files and journal.
"""

import hashlib
import json
import os
import sqlite3
import stat
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

import gate_output_binding as binding
import gate_staging

NAMES = ("data.json", "index.html", "nodes.txt")
MAX_FILE = 32 * 1024 * 1024


class OutputJournalError(ValueError):
    pass


def _paths(path, public_dir):
    root = Path(public_dir).absolute()
    p = Path(path).absolute()
    if root.is_symlink() or p.is_symlink() or p.resolve().is_relative_to(root.resolve()):
        raise OutputJournalError("private journal required outside output directory")
    return p.resolve(), root.resolve()


def _snapshot(root):
    values = []
    for name in NAMES:
        p = root / name
        if not os.path.lexists(p):
            values.append(None)
            continue
        st = p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > MAX_FILE:
            raise OutputJournalError("invalid output file")
        with p.open("rb") as f:
            data = f.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise OutputJournalError("output too large")
        values.append(data)
    return tuple(values)


def _digest(root, old, pending):
    def hashes(values):
        return None if values is None else [None if x is None else hashlib.sha256(x).hexdigest() for x in values]

    return hashlib.sha256(
        json.dumps([str(root), hashes(old), hashes(pending)], separators=(",", ":")).encode()
    ).hexdigest()


def _write(c, root, old, pending, *, evidence=None):
    c.execute(
        "UPDATE state SET root=?, old0=?,old1=?,old2=?, new0=?,new1=?,new2=?,pending=?,digest=? WHERE id=1",
        (
            str(root),
            *old,
            *(pending if pending is not None else (None,) * 3),
            int(pending is not None),
            _digest(root, old, pending),
        ),
    )
    if evidence is not None:
        if pending is not None:
            raise OutputJournalError("binding requires committed output")
        binding.write(c, evidence, _digest(root, old, None), linked=True)
    c.commit()


def _read(c, root):
    rows = c.execute("SELECT * FROM state").fetchall()
    if len(rows) != 1 or len(rows[0]) != 10:
        raise OutputJournalError("missing transaction state")
    ident, saved_root, *rest = rows[0]
    old = tuple(rest[:3])
    new = tuple(rest[3:6])
    pending, digest = rest[6:]
    if ident != 1 or saved_root != str(root) or type(pending) is not int or pending not in (0, 1):
        raise OutputJournalError("invalid transaction context")
    if any(x is not None and (not isinstance(x, bytes) or len(x) > MAX_FILE) for x in old + new):
        raise OutputJournalError("invalid snapshot data")
    if (
        (any(x is None for x in old) and any(x is not None for x in old))
        or (pending and any(x is None for x in new))
        or (not pending and any(x is not None for x in new))
    ):
        raise OutputJournalError("incomplete snapshot")
    new = new if pending else None
    if digest != _digest(root, old, new):
        raise OutputJournalError("transaction integrity mismatch")
    return old, new


@contextmanager
def _open(path, root):
    # No silent creation and no use on ephemeral/cloud or unsupported platform.
    if (
        os.environ.get("GITHUB_ACTIONS") == "true" and not (gate_staging.allowed(path) and gate_staging.allowed(root))
    ) or os.name != "posix":
        raise OutputJournalError("local filesystem authority required")
    import fcntl

    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    locked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o077:
            raise OutputJournalError("journal must be private regular file")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = True
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5)) as c:
            c.execute("PRAGMA synchronous=FULL")
            if c.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise OutputJournalError("unexpected SQLite journal mode")
            yield c
    finally:
        try:
            # Explicit release: a concurrent fork may briefly retain this
            # open file description even after the owning thread closes it.
            if locked:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def initialize(path, public_dir):
    p, root = _paths(path, public_dir)
    old = _snapshot(root)
    if any(x is None for x in old) and any(x is not None for x in old):
        raise OutputJournalError("cannot initialize from partial outputs")
    fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with _open(p, root) as c:
        c.execute(
            "CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1), root TEXT, old0 BLOB,old1 BLOB,old2 BLOB,new0 BLOB,new1 BLOB,new2 BLOB,pending INTEGER,digest TEXT)"
        )
        c.execute("INSERT INTO state(id) VALUES(1)")
        _write(c, root, old, None)


def _sync(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _install(root, name, value):
    p = root / name
    if value is None:
        p.unlink(missing_ok=True)
        _sync(root)
        return
    fd, tmp = tempfile.mkstemp(prefix=".gate-output-", dir=root)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
        _sync(root)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _recover(c, root, *, repair):
    old, new = _read(c, root)
    actual = _snapshot(root)
    if new is None:
        if actual != old:
            raise OutputJournalError("output differs from committed snapshot")
        return old, False
    if any(a not in (o, n) for a, o, n in zip(actual, old, new)):
        raise OutputJournalError("unexpected files during recovery")
    if not repair:
        raise OutputJournalError("pending transaction requires recovery")
    for name, a, o in zip(NAMES, actual, old):
        if a != o:
            _install(root, name, o)
    if _snapshot(root) != old:
        raise OutputJournalError("recovery verification failed")
    _write(c, root, old, None)
    return old, True


def initialize_binding(path, public_dir, evidence):
    """Explicit local migration. Existing outputs are NOT certified by migration."""
    p, root = _paths(path, public_dir)
    with _open(p, root) as c:
        if binding._exists(c):
            raise OutputJournalError("binding already initialized")
        old, new = _read(c, root)
        if new is not None or _snapshot(root) != old:
            raise OutputJournalError("clean committed snapshot required")
        with c:
            c.execute("BEGIN IMMEDIATE")
            binding.initialize(c, evidence, _digest(root, old, None))


def _check_binding(c, root, evidence):
    old, _ = _read(c, root)
    return binding.check(c, evidence, _digest(root, old, None))


def recover_bound_snapshot(path, public_dir, scope, *, repair=True):
    """Undo an interrupted publication using only its intact local authority.

    This never certifies current availability, changes the committed binding,
    or authorizes another publication. Normal preflight still needs live evidence.
    """
    p, root = _paths(path, public_dir)
    with _open(p, root) as c:
        old, _ = _read(c, root)
        binding.read_committed(c, scope, _digest(root, old, None))
        _, recovered = _recover(c, root, repair=repair)
        return recovered


def preflight(path, public_dir, *, repair=True, evidence=None):
    p, root = _paths(path, public_dir)
    with _open(p, root) as c:
        _check_binding(c, root, evidence)
        _, recovered = _recover(c, root, repair=repair)
        return recovered


def committed_snapshot(path, public_dir, *, evidence):
    """Read verified committed output and a token for compare-and-swap publication."""
    p, root = _paths(path, public_dir)
    with _open(p, root) as c:
        linked = _check_binding(c, root, evidence)
        old, _ = _recover(c, root, repair=False)
        return old, _digest(root, old, None), linked is True


def publish(path, public_dir, items, *, evidence=None, expected_snapshot=None):
    p, root = _paths(path, public_dir)
    if len(items) != 3 or set(Path(k).absolute() for k, _ in items) != set(root / n for n in NAMES):
        raise OutputJournalError("unexpected output set")
    by_name = {Path(k).name: v.encode("utf-8") for k, v in items}
    new = tuple(by_name[n] for n in NAMES)
    if any(len(x) > MAX_FILE for x in new):
        raise OutputJournalError("output too large")
    with _open(p, root) as c:
        _check_binding(c, root, evidence)
        old, _ = _recover(c, root, repair=True)
        if expected_snapshot is not None and _digest(root, old, None) != expected_snapshot:
            raise OutputJournalError("committed snapshot changed before publication")
        if old == new:
            return
        root.mkdir(parents=True, exist_ok=True)
        _write(c, root, old, new)  # durable intent BEFORE any output mutation
        try:
            for name, value in zip(NAMES, new):
                _install(root, name, value)
            if _snapshot(root) != new:
                raise OutputJournalError("publication verification failed")
            _write(c, root, new, None, evidence=evidence)
        except Exception:
            c.rollback()
            # Recover from durable intent, not from process-local counters.
            _recover(c, root, repair=True)
            raise
