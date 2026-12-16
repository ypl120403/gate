"""Offline, private checkpoint handoff for publication and observation state.

Requires a quiesced, cooperative local writer and a separately trusted latest
manifest digest. No budget, credentials, remote storage, or network operation.
A restored snapshot is historical evidence, not a new availability assertion.
"""

import hashlib
import json
import os
import shutil
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

import gate_history
import gate_observations as obs
import gate_output_binding as binding
import gate_output_journal as out
import gate_staging

MAX_DB = 128 * 1024 * 1024
MAX_MANIFEST = 16 * 1024 * 1024
MANIFEST = "manifest.json"
OBS = "observations.sqlite"
HISTORY = "history.json"


def _history_bytes(path):
    raw = _read(path, gate_history.MAX_HISTORY_BYTES)
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("nodes"), dict):
        raise ValueError("invalid private scheduling history")
    return raw


def valid_files(names):
    return names - {HISTORY} in ({OBS}, {OBS, *out.NAMES})


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _read(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > maximum:
            raise ValueError("invalid checkpoint file")
        data = f.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("checkpoint file too large")
        return data


def _put(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _destination(path):
    if os.name != "posix" or (os.environ.get("GITHUB_ACTIONS") == "true" and not gate_staging.allowed(path)):
        raise ValueError("offline local migration only")
    p = Path(path).absolute()
    if p.parent.resolve() != p.parent or p.is_symlink():
        raise ValueError("non-link destination required")
    return p


def _backup(source, target):
    # Destination is exclusively owned by this checkpoint operation.
    _put(target, b"")
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as a:
        if a.execute("PRAGMA page_count").fetchone()[0] * a.execute("PRAGMA page_size").fetchone()[0] > MAX_DB:
            raise ValueError("observation database too large")
        with closing(sqlite3.connect(target)) as b:
            a.backup(b)
            if b.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("observation database integrity failure")
    _read(target, MAX_DB)


def export_checkpoint(
    observation_path, output_path, public_dir, scope, destination, *, writers_stopped=False, history_path=None
):
    """Export only a committed, bound snapshot. Caller must stop all writers.

    Returns digest to pin in a separate trusted latest-version record.
    No modification to the source state and no automatic credential transfer.
    """
    if writers_stopped is not True:
        raise ValueError("quiesced writers required")
    dest = _destination(destination)
    p, root = out._paths(output_path, public_dir)
    if dest.is_relative_to(root) or root.is_relative_to(dest):
        raise ValueError("checkpoint must be separate from public files")
    j = obs.ObservationJournal(observation_path, root)
    dest.mkdir(mode=0o700)
    try:
        with out._open(p, root) as c:
            old, pending = out._read(c, root)
            if pending is not None or out._snapshot(root) != old:
                raise ValueError("clean committed snapshot required")
            previous, linked = binding.read_committed(c, scope, out._digest(root, old, None))
            _backup(j.path, dest / OBS)
            # Validate the copied evidence, not merely the live database.
            copied = obs.ObservationJournal(dest / OBS, root)
            _, batches = binding.manifest(copied, scope)
            latest = dict(batches)
            if any(latest.get(k) != v for k, v in previous):
                raise ValueError("checkpoint missing committed evidence")
            if binding.manifest(j, scope) != (scope, batches) or out._snapshot(root) != old:
                raise ValueError("source changed during export")
            files = {OBS: _sha(_read(dest / OBS, MAX_DB))}
            for name, data in zip(out.NAMES, old):
                if data is not None:
                    _put(dest / name, data)
                    files[name] = _sha(data)
            if history_path is not None:
                history = Path(history_path).absolute()
                if history.resolve() != history or history.is_relative_to(root) or history in (j.path, p):
                    raise ValueError("private scheduling history must be separate")
                if history.exists():
                    raw_history = _history_bytes(history)
                    _put(dest / HISTORY, raw_history)
                    files[HISTORY] = _sha(raw_history)
                    if _history_bytes(history) != raw_history:
                        raise ValueError("history changed during export")
            meta = {
                "version": 2 if HISTORY in files else 1,
                "scope": scope,
                "linked": linked,
                "anchored": previous,
                "files": files,
            }
            raw = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode()
            if len(raw) > MAX_MANIFEST:
                raise ValueError("manifest too large")
            _put(dest / MANIFEST, raw)
            out._sync(dest)
        return _sha(raw)
    except BaseException:
        shutil.rmtree(dest)
        raise


def restore_checkpoint(source, destination, expected_manifest, expected_scope):
    """Restore into a NEW private directory; never overwrite running state.

    Caller supplies the latest independently trusted digest and expected scope.
    Restores only state, not budget authority. No cloud activation.
    """
    dest = _destination(destination)
    src = Path(source).absolute()
    if src.resolve() != src or not src.is_dir() or dest.is_relative_to(src):
        raise ValueError("invalid checkpoint source or destination")
    raw = _read(src / MANIFEST, MAX_MANIFEST)
    if not isinstance(expected_manifest, str) or _sha(raw) != expected_manifest:
        raise ValueError("checkpoint does not match trusted pin")
    m = json.loads(raw)
    if (
        not isinstance(m, dict)
        or set(m) != {"version", "scope", "linked", "anchored", "files"}
        or type(m["version"]) is not int
        or m["version"] not in (1, 2)
        or m["scope"] != expected_scope
        or type(m["linked"]) is not bool
        or not isinstance(m["files"], dict)
    ):
        raise ValueError("invalid checkpoint manifest")
    scope, previous = binding.normalize((m["scope"], m["anchored"]))
    names = set(m["files"])
    if (
        not valid_files(names)
        or (m["version"] == 2) != (HISTORY in names)
        or {p.name for p in src.iterdir()} != names | {MANIFEST}
    ):
        raise ValueError("unexpected or partial checkpoint files")
    dest.mkdir(mode=0o700)
    try:
        root = dest / "public"
        root.mkdir(mode=0o700)
        for name, digest in m["files"].items():
            data = (
                _history_bytes(src / name)
                if name == HISTORY
                else _read(src / name, MAX_DB if name == OBS else out.MAX_FILE)
            )
            if _sha(data) != digest:
                raise ValueError("checkpoint file digest mismatch")
            _put(dest / name if name in (OBS, HISTORY) else root / name, data)
        j = obs.ObservationJournal(dest / OBS, root)
        evidence = binding.manifest(j, scope)
        latest = dict(evidence[1])
        if any(latest.get(k) != v for k, v in previous):
            raise ValueError("checkpoint missing anchored evidence")
        p = dest / "output.sqlite"
        out.initialize(p, root)
        out.initialize_binding(p, root, (scope, previous))
        # Preserve old evidence and linked flag, never certify the migration as new.
        with out._open(p, root) as c:
            old, pending = out._read(c, root)
            if pending is not None:
                raise ValueError("unexpected pending state")
            with c:
                binding.write(c, (scope, previous), out._digest(root, old, None), linked=m["linked"])
        out.preflight(p, root, repair=False, evidence=evidence)
        out._sync(root)
        out._sync(dest)
        return dest
    except BaseException:
        shutil.rmtree(dest)
        raise
