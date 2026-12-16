import subprocess

import pytest

import gate_backend_run as run
import gate_checkpoint_store as cs
import gate_observations as obs
import gate_output_binding as binding
import gate_output_journal as out
from gate_state_view import EvidencePolicy
from tests.test_E2_observations import row

S = "a" * 64
P = EvidencePolicy(window_seconds=100, freshness_seconds=90, separation_seconds=1, formal_epochs=2, preferred_epochs=3)


@pytest.fixture
def store(tmp_path):
    p = tmp_path / "state.git"
    subprocess.run(["git", "init", "--bare", str(p)], check=True, capture_output=True)
    p.chmod(0o700)
    return cs.LocalCheckpointStore(p)


def execute(store, expected, task, *, first=False, now=10):
    return run.run_task(store, expected, S, P, as_of=now, task=task, initialize=first)


def record(work, batch, stamp, *, publish=False):
    j = obs.ObservationJournal(work / "observations.sqlite", work / "public")
    j.record(batch * 32, S, stamp, [row()])
    if publish:
        root = work / "public"
        out.publish(
            work / "output.sqlite",
            root,
            [(str(root / n), "fixture " + n) for n in out.NAMES],
            evidence=binding.manifest(j, S),
        )


def test_commit_refusal_and_next_run(store):
    def first(work):
        record(work, "1", 10)
        return False

    a = execute(store, cs.ZERO, first, first=True)
    assert not a.completed and not a.changed and a.publication is None

    def second(work):
        assert len(obs.ObservationJournal(work / "observations.sqlite", work / "public").snapshot(S)) == 1
        record(work, "2", 11, publish=True)
        return True

    b = execute(store, a.version, second, now=11)
    assert b.completed and b.changed and b.publication == tuple(("fixture " + n).encode() for n in out.NAMES)
    c = execute(store, b.version, lambda _: False, now=12)
    assert not c.changed and c.publication is None
    assert store.tip() == c.version


def test_stale_version_never_executes(store):
    a = execute(store, cs.ZERO, lambda _: False, first=True)
    with pytest.raises(cs.StoreError):
        execute(store, cs.ZERO, lambda _: pytest.fail("task executed"), first=True)
    assert store.tip() == a.version


def test_refused_task_cannot_publish(store):
    def task(work):
        record(work, "1", 10, publish=True)
        return False

    with pytest.raises(run.BackendError, match="refused task changed"):
        execute(store, cs.ZERO, task, first=True)
    assert store.tip() == cs.ZERO


def test_crash_does_not_commit(store):
    def task(work):
        record(work, "1", 10, publish=True)
        raise RuntimeError("fixture crash")

    with pytest.raises(RuntimeError, match="fixture crash"):
        execute(store, cs.ZERO, task, first=True)
    assert store.tip() == cs.ZERO


def test_ambiguous_result_fails(store):
    with pytest.raises(run.BackendError, match="boolean"):
        execute(store, cs.ZERO, lambda _: None, first=True)
    assert store.tip() == cs.ZERO


def test_failed_commit_never_returns_publication(store, monkeypatch):
    def task(work):
        record(work, "1", 10, publish=True)
        return True

    def fail(*args):
        raise cs.StoreError("fixture commit conflict")

    monkeypatch.setattr(store, "commit", fail)
    with pytest.raises(cs.StoreError, match="conflict"):
        execute(store, cs.ZERO, task, first=True)
    assert store.tip() == cs.ZERO


def test_no_budget_in_workspace(store):
    def task(work):
        (work / "budget.sqlite").write_bytes(b"private fixture")
        return False

    a = execute(store, cs.ZERO, task, first=True)

    def next_task(work):
        assert not (work / "budget.sqlite").exists()
        return False

    execute(store, a.version, next_task)
