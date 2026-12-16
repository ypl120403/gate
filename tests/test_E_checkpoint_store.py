import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

import gate_checkpoint_store as cs
import gate_observations as obs
import gate_output_journal as out
import gate_state_checkpoint as cp
from tests.test_E2_observations import row
from tests.test_E_checkpoint import S, export
from tests.test_E_checkpoint import state as state_fixture

state = state_fixture


@pytest.fixture
def store(tmp_path):
    repo = tmp_path / "private.git"
    subprocess.run(["git", "init", "--bare", str(repo)], check=True, capture_output=True)
    repo.chmod(0o700)
    return cs.LocalCheckpointStore(repo)


def test_persistence_across_workdirs(state, tmp_path, store):
    q, p, r = state
    source, pin = export(state, tmp_path)
    expected = tuple((r / n).read_bytes() for n in out.NAMES)
    version = store.commit(source, pin, S, cs.ZERO)
    shutil.rmtree(r.parent)
    shutil.rmtree(source)
    fresh = cs.LocalCheckpointStore(store.repo)
    d = fresh.restore(tmp_path / "new", S, version)
    assert tuple((d / "public" / n).read_bytes() for n in out.NAMES) == expected
    assert len(obs.ObservationJournal(d / "observations.sqlite", d / "public").snapshot(S, verify_integrity=True)) == 2
    assert not (d / "budget.sqlite").exists()


def test_append_and_reject_old_snapshot(state, tmp_path, store):
    source, pin = export(state, tmp_path)
    v1 = store.commit(source, pin, S, cs.ZERO)
    q, p, r = state
    obs.ObservationJournal(q, r).record("3" * 32, S, 3, [row()])
    new = tmp_path / "new"
    newpin = cp.export_checkpoint(*state, S, new, writers_stopped=True)
    v2 = store.commit(new, newpin, S, v1)
    assert v1 != v2
    with pytest.raises(cs.StoreError, match="version conflict"):
        store.restore(tmp_path / "bad", S, v1)
    with pytest.raises(cs.StoreError, match="previous observation"):
        store.commit(source, pin, S, v2)
    assert store.tip() == v2


def test_concurrent_cas(state, tmp_path, store):
    source, pin = export(state, tmp_path)
    v1 = store.commit(source, pin, S, cs.ZERO)
    q, p, r = state
    j = obs.ObservationJournal(q, r)
    j.record("3" * 32, S, 3, [row()])
    a = tmp_path / "a"
    ap = cp.export_checkpoint(*state, S, a, writers_stopped=True)
    j.record("4" * 32, S, 4, [row()])
    b = tmp_path / "b"
    bp = cp.export_checkpoint(*state, S, b, writers_stopped=True)

    def attempt(pair):
        try:
            return cs.LocalCheckpointStore(store.repo).commit(*pair, S, v1)
        except cs.StoreError:
            return None

    with ThreadPoolExecutor(2) as ex:
        results = list(ex.map(attempt, [(a, ap), (b, bp)]))
    assert len([x for x in results if x]) == 1 and store.tip() in results


def test_deleted_ref_requires_trusted_tip(state, tmp_path, store):
    source, pin = export(state, tmp_path)
    v1 = store.commit(source, pin, S, cs.ZERO)
    store._git("update-ref", "-d", cs.REF, v1)
    with pytest.raises(cs.StoreError, match="version conflict"):
        store.restore(tmp_path / "bad", S, v1)
    with pytest.raises(cs.StoreError, match="version conflict"):
        store.commit(source, pin, S, v1)


def test_reverted_ref(state, tmp_path, store):
    source, pin = export(state, tmp_path)
    v1 = store.commit(source, pin, S, cs.ZERO)
    q, p, r = state
    obs.ObservationJournal(q, r).record("3" * 32, S, 3, [row()])
    new = tmp_path / "new"
    v2 = store.commit(new, cp.export_checkpoint(*state, S, new, writers_stopped=True), S, v1)
    store._git("update-ref", cs.REF, v1, v2)
    with pytest.raises(cs.StoreError, match="version conflict"):
        store.restore(tmp_path / "bad", S, v2)


def test_invalid_snapshot_preserves_tip(state, tmp_path, store):
    source, pin = export(state, tmp_path)
    v1 = store.commit(source, pin, S, cs.ZERO)
    (source / "nodes.txt").write_text("bad")
    with pytest.raises(ValueError):
        store.commit(source, pin, S, v1)
    assert store.tip() == v1


def test_idempotent(state, tmp_path, store):
    source, pin = export(state, tmp_path)
    v1 = store.commit(source, pin, S, cs.ZERO)
    assert store.commit(source, pin, S, v1) == v1


def test_private_and_no_hosted(store, monkeypatch):
    store.repo.chmod(0o755)
    with pytest.raises(cs.StoreError, match="private"):
        cs.LocalCheckpointStore(store.repo)
    store.repo.chmod(0o700)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(cs.StoreError, match="offline"):
        cs.LocalCheckpointStore(store.repo)


def test_no_overwrite(state, tmp_path, store):
    source, pin = export(state, tmp_path)
    v1 = store.commit(source, pin, S, cs.ZERO)
    d = tmp_path / "existing"
    d.mkdir()
    (d / "sentinel").write_text("keep")
    with pytest.raises(FileExistsError):
        store.restore(d, S, v1)
    assert (d / "sentinel").read_text() == "keep"
