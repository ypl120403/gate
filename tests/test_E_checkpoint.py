import hashlib
import json
import shutil
import sqlite3

import pytest

import gate_observations as obs
import gate_output_binding as bind
import gate_output_journal as out
import gate_state_checkpoint as cp
from tests.test_E2_observations import row

S = "a" * 64


@pytest.fixture
def state(tmp_path):
    root = tmp_path / "source" / "public"
    root.mkdir(parents=True)
    q = root.parent / "observations.sqlite"
    p = root.parent / "output.sqlite"
    obs.initialize(q, root)
    j = obs.ObservationJournal(q, root)
    j.record("1" * 32, S, 1, [row()])
    out.initialize(p, root)
    out.initialize_binding(p, root, bind.manifest(j, S))
    out.publish(p, root, [(str(root / n), "old " + n) for n in out.NAMES], evidence=bind.manifest(j, S))
    j.record("2" * 32, S, 2, [row(success=False, failure_code="reported_timeout")])
    return q, p, root


def export(state, tmp_path):
    dest = tmp_path / "checkpoint"
    pin = cp.export_checkpoint(*state, S, dest, writers_stopped=True)
    return dest, pin


def test_cross_directory_restore(state, tmp_path):
    q, p, root = state
    folder, pin = export(state, tmp_path)
    target = cp.restore_checkpoint(folder, tmp_path / "target", pin, S)
    newroot = target / "public"
    newj = obs.ObservationJournal(target / "observations.sqlite", newroot)
    evidence = bind.manifest(newj, S)
    assert evidence == bind.manifest(obs.ObservationJournal(q, root), S)
    snapshot, _, linked = out.committed_snapshot(target / "output.sqlite", newroot, evidence=evidence)
    assert linked and snapshot == tuple((root / n).read_bytes() for n in out.NAMES)
    with sqlite3.connect(target / "output.sqlite") as c:
        assert len(bind.read_committed(c, S, out._digest(newroot, snapshot, None))[0]) == 1
    assert not (target / "budget.sqlite").exists()


def test_old_database_path_binding_fails(state, tmp_path):
    q, p, r = state
    d = tmp_path / "new"
    d.mkdir()
    for n in out.NAMES:
        shutil.copyfile(r / n, d / n)
    with pytest.raises(ValueError, match="context"):
        out.preflight(p, d, evidence=bind.manifest(obs.ObservationJournal(q, r), S))


@pytest.mark.parametrize("name", [cp.OBS, *out.NAMES])
def test_changed_file_rejected(state, tmp_path, name):
    folder, pin = export(state, tmp_path)
    (folder / name).write_bytes(b"bad")
    dest = tmp_path / "target"
    with pytest.raises(ValueError):
        cp.restore_checkpoint(folder, dest, pin, S)
    assert not dest.exists()


def test_wrong_pin_and_scope(state, tmp_path):
    folder, pin = export(state, tmp_path)
    for pin_, scope in [("0" * 64, S), (pin, "b" * 64)]:
        with pytest.raises(ValueError):
            cp.restore_checkpoint(folder, tmp_path / "target", pin_, scope)


def test_no_overwrite(state, tmp_path):
    folder, pin = export(state, tmp_path)
    dest = tmp_path / "target"
    dest.mkdir()
    (dest / "sentinel").write_text("keep")
    with pytest.raises(FileExistsError):
        cp.restore_checkpoint(folder, dest, pin, S)
    assert (dest / "sentinel").read_text() == "keep"


def test_pending_export_refused(state, tmp_path):
    _, p, r = state
    with out._open(p, r) as c:
        old, _ = out._read(c, r)
        out._write(c, r, old, (b"new",) * 3)
    with pytest.raises(ValueError, match="clean committed"):
        export(state, tmp_path)
    assert not (tmp_path / "checkpoint").exists()


def test_empty_unlinked_restore(tmp_path):
    root = tmp_path / "source" / "public"
    root.mkdir(parents=True)
    q = root.parent / "obs"
    p = root.parent / "out"
    obs.initialize(q, root)
    out.initialize(p, root)
    out.initialize_binding(p, root, bind.manifest(obs.ObservationJournal(q, root), S))
    folder, pin = export((q, p, root), tmp_path)
    d = cp.restore_checkpoint(folder, tmp_path / "target", pin, S)
    evidence = bind.manifest(obs.ObservationJournal(d / "observations.sqlite", d / "public"), S)
    old, _, linked = out.committed_snapshot(d / "output.sqlite", d / "public", evidence=evidence)
    assert old == (None, None, None) and not linked


def test_reject_unverified_quiescence(state, tmp_path):
    with pytest.raises(ValueError, match="quiesced"):
        cp.export_checkpoint(*state, S, tmp_path / "checkpoint")


def test_no_cloud_override(state, tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(ValueError, match="offline"):
        export(state, tmp_path)


def test_reject_missing_anchored_evidence_even_with_recomputed_pin(state, tmp_path):
    folder, _ = export(state, tmp_path)
    m = json.loads((folder / cp.MANIFEST).read_text())
    m["anchored"] = [["f" * 32, "0" * 64]]
    raw = json.dumps(m).encode()
    (folder / cp.MANIFEST).write_bytes(raw)
    with pytest.raises(ValueError, match="anchored"):
        cp.restore_checkpoint(folder, tmp_path / "target", hashlib.sha256(raw).hexdigest(), S)


def test_empty_record_does_not_damage_database(state):
    q, _, r = state
    j = obs.ObservationJournal(q, r)
    before = bind.manifest(j, S)
    assert j.record("3" * 32, S, 3, []) == 0
    assert bind.manifest(j, S) == before


def test_latest_pin_rejects_older_checkpoint(state, tmp_path):
    folder, oldpin = export(state, tmp_path)
    q, p, r = state
    j = obs.ObservationJournal(q, r)
    j.record("3" * 32, S, 3, [row()])
    fresh = tmp_path / "fresh"
    newpin = cp.export_checkpoint(*state, S, fresh, writers_stopped=True)
    assert oldpin != newpin
    with pytest.raises(ValueError, match="trusted pin"):
        cp.restore_checkpoint(folder, tmp_path / "target", newpin, S)


def test_reject_extra_and_symlink(state, tmp_path):
    folder, pin = export(state, tmp_path)
    extra = folder / "budget.sqlite"
    extra.write_text("unexpected")
    with pytest.raises(ValueError, match="unexpected"):
        cp.restore_checkpoint(folder, tmp_path / "target", pin, S)
    extra.unlink()
    path = folder / "nodes.txt"
    outside = tmp_path / "outside"
    outside.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(outside)
    with pytest.raises(OSError):
        cp.restore_checkpoint(folder, tmp_path / "target", pin, S)
    assert outside.read_text() == "old nodes.txt"


def test_empty_replay_cannot_hide_conflict(state):
    q, _, r = state
    j = obs.ObservationJournal(q, r)
    with pytest.raises(obs.JournalError, match="conflicting batch"):
        j.record("1" * 32, S, 1, [])
