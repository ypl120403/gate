"""Isolated state lifecycle for a synchronous, cooperative backend task.

The task receives a private, disposable workspace. This is not a production
runner, remote authority, scheduler, or network client. A separate budget
ledger must remain outside the workspace. The caller must durably retain the
returned version before handing off any staged publication to another system.
"""

from dataclasses import dataclass
from pathlib import Path

import gate_checkpoint_store as cs
import gate_member_shadow as members
import gate_observations as obs
import gate_output_binding as binding
import gate_output_journal as out
import gate_staging
import gate_state_checkpoint as cp
from gate_state_view import EvidencePolicy


class BackendError(ValueError):
    pass


@dataclass(frozen=True)
class RunResult:
    version: str
    completed: bool
    changed: bool
    # Staged bytes only; no deployment or availability assertion.
    publication: tuple[bytes, ...] | None


def _state(path, scope):
    root = path / "public"
    journal = obs.ObservationJournal(path / cp.OBS, root)
    evidence = binding.manifest(journal, scope)
    snapshot, _, linked = out.committed_snapshot(path / "output.sqlite", root, evidence=evidence)
    return journal, snapshot, linked


def _compact(work, journal, scope, expired):
    """Drop only approved expired batches in the disposable, quiescent copy.

    The parent checkpoint is immutable. The binding and observation files
    share a SQLite rollback-journal transaction. Never relabel appended
    evidence as publication evidence or change the public bytes.
    """
    path, root = out._paths(work / "output.sqlite", work / "public")
    with out._open(path, root) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("ATTACH DATABASE ? AS obs", (journal.path.as_uri() + "?mode=rw",))
        if db.execute("PRAGMA obs.journal_mode").fetchone() != ("delete",):
            raise BackendError("unsupported observation journal mode")
        db.execute("PRAGMA obs.synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        old, pending = out._read(db, root)
        if pending is not None or out._snapshot(root) != old:
            raise BackendError("clean output required before retention")
        digest = out._digest(root, old, None)
        previous, linked = binding.read_committed(db, scope, digest)
        remaining = tuple(pair for pair in previous if pair[0] not in expired)
        ids = [(key,) for key in sorted(expired)]
        db.executemany("DELETE FROM obs.events WHERE batch=?", ids)
        deleted = db.executemany("DELETE FROM obs.batches WHERE id=?", ids)
        if deleted.rowcount != len(ids):
            raise BackendError("retention batch set changed")
        binding.write(db, (scope, remaining), digest, linked=linked and bool(remaining))


def run_task(store, expected, scope, policy, *, as_of, task, initialize=False):
    """Restore, execute, checkpoint, verify, return staged output.

    task(workspace) must return True (normal completion) or False (explicit
    refusal without publication), and finish all writers before returning.
    Exceptions propagate without a state commit. A refusal can persist new
    evidence, but cannot change publication bytes. Never catch arbitrary
    process failure as a normal refusal. No credential or budget migration.
    """
    if not isinstance(store, cs.LocalCheckpointStore) or not isinstance(policy, EvidencePolicy):
        raise BackendError("local private store and evidence policy required")
    if type(initialize) is not bool or initialize != (expected == cs.ZERO):
        raise BackendError("explicit first-use initialization required")
    store._require_tip(expected)
    if initialize and store._git("for-each-ref").strip():
        raise BackendError("initialization requires empty reference set")
    with gate_staging.temporary(prefix="gate-private-run-") as temp:
        base = Path(temp)
        work = base / "work"
        if initialize:
            work.mkdir(mode=0o700)
            root = work / "public"
            root.mkdir(mode=0o700)
            obs.initialize(work / cp.OBS, root)
            journal = obs.ObservationJournal(work / cp.OBS, root)
            members.initialize(journal, scope, policy, as_of=as_of)
            out.initialize(work / "output.sqlite", root)
            out.initialize_binding(work / "output.sqlite", root, binding.manifest(journal, scope))
        else:
            store.restore(work, scope, expected)
        journal, before, _ = _state(work, scope)
        members.read(journal, scope, policy, as_of=as_of)
        expired = journal.expired_batches(scope, policy, as_of=as_of)
        if expired:
            _compact(work, journal, scope, expired)
            _state(work, scope)
        store._require_tip(expected)
        completed = task(work)
        if type(completed) is not bool:
            raise BackendError("task must return an explicit boolean outcome")
        _, after, linked = _state(work, scope)
        changed = before != after
        if not completed and changed:
            raise BackendError("refused task changed committed output")
        if changed and (not linked or any(x is None for x in after)):
            raise BackendError("changed output lacks complete evidence binding")
        checkpoint = base / "checkpoint"
        pin = cp.export_checkpoint(
            work / cp.OBS,
            work / "output.sqlite",
            work / "public",
            scope,
            checkpoint,
            writers_stopped=True,
            history_path=work / cp.HISTORY,
        )
        retention = {"retention": (policy, as_of)} if expired else {}
        version = store.commit(checkpoint, pin, scope, expected, **retention)
        # Independently restore the just-committed version before handoff.
        restored = store.restore(base / "verified", scope, version)
        _, verified, verified_linked = _state(restored, scope)
        if verified != after or verified_linked != linked:
            raise BackendError("committed output readback mismatch")
        return RunResult(version, completed, changed, verified if completed and changed else None)
