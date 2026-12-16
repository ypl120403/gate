"""Private publication-time evidence manifest, stored with the output transaction.

No connection payloads, selection, availability claims or external actions.
Detects loss of previously anchored batches if output authority remains intact.
Not an independent cloud authority or defense against coordinated rollback.
"""

import hashlib
import json
import re

MAX_BATCHES = 100_000
HEX = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[0-9a-f]{32}")


def _hash(obj):
    return hashlib.sha256(json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def manifest(journal, scope):
    _, batches = journal.snapshot(scope, verify_integrity=True, include_manifest=True)
    return normalize((scope, batches))


def normalize(value):
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        raise ValueError("invalid evidence manifest")
    scope, pairs = value
    if (
        not isinstance(scope, str)
        or not HEX.fullmatch(scope)
        or not isinstance(pairs, (list, tuple))
        or len(pairs) > MAX_BATCHES
    ):
        raise ValueError("invalid evidence manifest context")
    out = []
    for item in pairs:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("invalid evidence manifest entry")
        key, digest = item
        if (
            not isinstance(key, str)
            or not ID.fullmatch(key)
            or not isinstance(digest, str)
            or not HEX.fullmatch(digest)
        ):
            raise ValueError("invalid evidence manifest entry")
        out.append((key, digest))
    if out != sorted(out) or len(dict(out)) != len(out):
        raise ValueError("duplicate or unordered evidence manifest")
    return scope, tuple(out)


def _exists(c):
    return (
        c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence_binding'").fetchone() is not None
    )


def _digest(scope, pairs, linked, output_digest):
    return _hash([scope, pairs, linked, output_digest])


def read_committed(c, scope, output_digest):
    """Verify the saved binding without asserting that live evidence is valid.

    Only for recovery of previously committed bytes; not publication approval.
    """
    if not _exists(c) or not isinstance(scope, str) or not HEX.fullmatch(scope):
        raise ValueError("committed evidence binding required")
    rows = c.execute("SELECT id,scope,batches,linked,output_digest,digest FROM evidence_binding").fetchall()
    if len(rows) != 1:
        raise ValueError("missing evidence binding")
    ident, ctx, raw, linked, saved, digest = rows[0]
    if (
        ident != 1
        or ctx != scope
        or type(linked) is not int
        or linked not in (0, 1)
        or saved != output_digest
        or not isinstance(raw, str)
        or len(raw) > MAX_BATCHES * 110
    ):
        raise ValueError("invalid evidence binding context")
    _, previous = normalize((ctx, json.loads(raw)))
    if digest != _digest(ctx, previous, linked, saved):
        raise ValueError("evidence binding integrity mismatch")
    return previous, bool(linked)


def check(c, evidence, output_digest):
    """Check committed manifest before any mutation; appended batches are allowed."""
    if not _exists(c):
        if evidence is not None:
            raise ValueError("explicit binding initialization required")
        return None
    if evidence is None:
        raise ValueError("bound output requires evidence manifest")
    scope, pairs = normalize(evidence)
    previous, linked = read_committed(c, scope, output_digest)
    latest = dict(pairs)
    if any(latest.get(k) != v for k, v in previous):
        raise ValueError("anchored evidence missing or changed")
    return linked


def write(c, evidence, output_digest, *, linked):
    scope, pairs = normalize(evidence)
    c.execute(
        "UPDATE evidence_binding SET scope=?,batches=?,linked=?,output_digest=?,digest=? WHERE id=1",
        (
            scope,
            json.dumps(pairs, separators=(",", ":")),
            int(linked),
            output_digest,
            _digest(scope, pairs, int(linked), output_digest),
        ),
    )


def initialize(c, evidence, output_digest):
    c.execute(
        "CREATE TABLE evidence_binding(id INTEGER PRIMARY KEY CHECK(id=1),scope TEXT,batches TEXT,linked INTEGER,output_digest TEXT,digest TEXT)"
    )
    c.execute("INSERT INTO evidence_binding(id) VALUES(1)")
    write(c, evidence, output_digest, linked=False)
