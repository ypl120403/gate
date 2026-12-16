import json

import pytest

import gate_state_checkpoint as cp
from tests.test_E_checkpoint import S
from tests.test_E_checkpoint import state as state_fixture
from tests.test_E_checkpoint_store import store as store_fixture

state = state_fixture
store = store_fixture


def sample(root):
    p = root.parent / "history.json"
    p.write_text(json.dumps({"version": 1, "nodes": {"fixture.invalid:443": {"last_seen": 1, "outcomes": [True]}}}))
    return p


def test_history_roundtrip(state, store, tmp_path):
    history = sample(state[2])
    dest = tmp_path / "checkpoint"
    pin = cp.export_checkpoint(*state, S, dest, writers_stopped=True, history_path=history)
    version = store.commit(dest, pin, S, "0" * 40)
    restored = store.restore(tmp_path / "fresh", S, version)
    assert (restored / cp.HISTORY).read_bytes() == history.read_bytes()
    assert not (restored / "public" / cp.HISTORY).exists()


def test_history_cannot_silently_disappear(state, store, tmp_path):
    history = sample(state[2])
    dest = tmp_path / "checkpoint"
    version = store.commit(
        dest, cp.export_checkpoint(*state, S, dest, writers_stopped=True, history_path=history), S, "0" * 40
    )
    new = tmp_path / "new"
    pin = cp.export_checkpoint(*state, S, new, writers_stopped=True)
    with pytest.raises(ValueError, match="history missing"):
        store.commit(new, pin, S, version)
    assert store.tip() == version


def test_tampered_history_rejected(state, tmp_path):
    history = sample(state[2])
    dest = tmp_path / "checkpoint"
    pin = cp.export_checkpoint(*state, S, dest, writers_stopped=True, history_path=history)
    (dest / cp.HISTORY).write_text('{"version":1,"nodes":{}}')
    with pytest.raises(ValueError, match="digest"):
        cp.restore_checkpoint(dest, tmp_path / "bad", pin, S)
    assert not (tmp_path / "bad").exists()


def test_history_public_rejected(state, tmp_path):
    p = state[2] / "history.json"
    p.write_text('{"version":1,"nodes":{}}')
    with pytest.raises(ValueError, match="separate"):
        cp.export_checkpoint(*state, S, tmp_path / "bad", writers_stopped=True, history_path=p)


def test_invalid_history_rejected(state, tmp_path):
    p = sample(state[2])
    p.write_text("{}")
    with pytest.raises(ValueError, match="invalid private"):
        cp.export_checkpoint(*state, S, tmp_path / "bad", writers_stopped=True, history_path=p)
