import hashlib
import sqlite3
import subprocess

import pytest

from gate_checkpoint_transport import Transfer, TransferError


def bare(path):
    subprocess.run(["git", "init", "--bare", str(path)], check=True, capture_output=True)
    path.chmod(0o700)
    return path


def fixture(tmp_path):
    local = bare(tmp_path / "source.git")
    remote = bare(tmp_path / "remote.git")
    db = tmp_path / "fixture.sqlite"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE fixture (v TEXT)")
        c.execute("INSERT INTO fixture VALUES (?)", ("synthetic",))
    raw = db.read_bytes()

    def git(*args, data=None):
        return subprocess.run(
            [
                "git",
                "--git-dir=" + str(local),
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                *args,
            ],
            input=data,
            check=True,
            capture_output=True,
        ).stdout.strip()

    blob = git("hash-object", "-w", "--stdin", data=raw)
    tree = git("mktree", data=b"100644 blob " + blob + b"\tfixture.sqlite\n")
    commit = git("commit-tree", tree.decode(), data=b"synthetic checkpoint\n").decode()
    return local, remote, commit, raw


def test_binary_exact_commit_roundtrip(tmp_path):
    local, remote, commit, raw = fixture(tmp_path)
    t = Transfer(local, remote)
    assert t.put(commit) == t.put(commit) == commit
    fresh = Transfer(bare(tmp_path / "fresh.git"), remote)
    assert fresh.get(commit) == commit
    recovered = fresh.git("show", commit + ":fixture.sqlite")
    assert hashlib.sha256(recovered).digest() == hashlib.sha256(raw).digest()
    assert recovered == raw


def test_absent_and_invalid_refs(tmp_path):
    local, remote, _, _ = fixture(tmp_path)
    t = Transfer(local, remote)
    with pytest.raises(TransferError, match="absent"):
        t.get("a" * 40)
    with pytest.raises(TransferError, match="invalid commit"):
        t.ref("../main")
    with pytest.raises(TransferError, match="isolated"):
        Transfer(local, "https://example.invalid/a.git", token="fixture")


def test_wrong_remote_ref_not_overwritten(tmp_path):
    local, remote, commit, _ = fixture(tmp_path)
    t = Transfer(local, remote)
    other = (
        subprocess.run(
            [
                "git",
                "--git-dir=" + str(local),
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit-tree",
                commit + "^{tree}",
            ],
            input=b"other\n",
            check=True,
            capture_output=True,
        )
        .stdout.decode()
        .strip()
    )
    t.git("push", str(remote), other + ":" + t.ref(commit))
    with pytest.raises(TransferError, match="ref mismatch"):
        t.put(commit)
    assert t.git("ls-remote", "--refs", str(remote), t.ref(commit)).decode().startswith(other)


def test_actual_backend_checkpoint_export_and_restore(tmp_path):
    import gate_backend_run as backend
    import gate_checkpoint_bridge as bridge
    import gate_checkpoint_store as cs
    import gate_observations as obs
    from tests.test_E_backend_run import P, S, record

    private = bridge.BareRepo(bare(tmp_path / "private.git"), private=True)
    public = bridge.BareRepo(bare(tmp_path / "authority.git"))
    remote = bare(tmp_path / "remote.git")
    marker = b'{"schema":1,"status":"uninitialized","generation":0,"checkpoint_commit":null}'
    blob = public.git("hash-object", "-w", "--stdin", data=marker).strip()
    tree = public.git("mktree", data=b"100644 blob " + blob + b"\tstate-pin.json\n").decode().strip()
    initial = public.git("commit-tree", tree, data=b"Fixture bootstrap\n").decode().strip()
    public.git("update-ref", bridge.PIN_REF, initial, cs.ZERO)

    def task(work):
        record(work, "1", 10, publish=True)
        return True

    pin, result = bridge.run(private, public, initial, S, P, as_of=10, task=task, initialize=True)
    assert result.publication and public.read_pin()[1]["checkpoint_commit"] == result.version
    transfer = Transfer(private.path, remote)
    transfer.put(result.version)
    fresh_path = bare(tmp_path / "fresh.git")
    fresh = Transfer(fresh_path, remote)
    assert fresh.get(result.version) == result.version
    store = cs.LocalCheckpointStore(fresh_path)
    store._git("update-ref", cs.REF, result.version, cs.ZERO)
    restored = store.restore(tmp_path / "restored", S, result.version)
    journal, publication, linked = backend._state(restored, S)
    assert isinstance(journal, obs.ObservationJournal)
    assert len(journal.snapshot(S)) == 1
    assert linked and publication == result.publication
    assert public.read_pin()[0] == pin
