import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

import gate_output_journal as j
import vpngate as v
from tests.helpers import make_config


@pytest.fixture
def store(tmp_path):
    root = tmp_path / "public"
    root.mkdir()
    for name in j.NAMES:
        (root / name).write_bytes(("old " + name).encode())
    db = tmp_path / "private.sqlite"
    j.initialize(db, root)
    return db, root


def snapshot(root):
    return tuple((root / n).read_bytes() if (root / n).exists() else None for n in j.NAMES)


def items(root):
    return [(str(root / n), "new " + n) for n in j.NAMES]


def test_commit_and_reopen(store):
    db, root = store
    j.publish(db, root, items(root))
    assert snapshot(root) == tuple(("new " + n).encode() for n in j.NAMES)
    assert j.preflight(db, root) is False
    j.publish(db, root, items(root))
    assert j.preflight(db, root) is False


@pytest.mark.parametrize("count", [1, 2, 3])
def test_real_exit_during_replacements(store, count):
    db, root = store
    old = snapshot(root)
    script = """import gate_output_journal as j, os, sys
from pathlib import Path
root=Path(sys.argv[2]); f=j._install; count=0
def interrupted(*a):
    global count
    f(*a);count+=1
    if count==int(sys.argv[3]):os._exit(73)
j._install=interrupted
j.publish(sys.argv[1],root,[(str(root/n),'new '+n) for n in j.NAMES])"""
    p = subprocess.run([sys.executable, "-c", script, str(db), str(root), str(count)], cwd=Path(j.__file__).parent)
    assert p.returncode == 73
    assert snapshot(root) != old
    with pytest.raises(j.OutputJournalError):
        j.preflight(db, root, repair=False)
    assert j.preflight(db, root) is True
    assert snapshot(root) == old
    assert j.preflight(db, root) is False


def test_first_publication_crash(tmp_path):
    root = tmp_path / "public"
    root.mkdir()
    db = tmp_path / "db"
    j.initialize(db, root)
    # Durable intent and exactly one replacement, then simulate process restart.
    with j._open(db, root) as c:
        j._write(c, root, (None,) * 3, (b"a", b"b", b"c"))
    (root / j.NAMES[0]).write_bytes(b"a")
    assert j.preflight(db, root) is True
    assert snapshot(root) == (None,) * 3


def test_interrupted_recovery_can_repeat(store, monkeypatch):
    db, root = store
    old = snapshot(root)
    new = (b"a", b"b", b"c")
    with j._open(db, root) as c:
        j._write(c, root, old, new)
    for n, x in zip(j.NAMES, new):
        (root / n).write_bytes(x)
    f = j._install

    def fail(*a):
        f(*a)
        raise OSError("recovery interrupted")

    with monkeypatch.context() as m:
        m.setattr(j, "_install", fail)
        with pytest.raises(OSError):
            j.preflight(db, root)
    assert j.preflight(db, root) is True and snapshot(root) == old


def test_unexpected_pending_bytes_not_overwritten(store):
    db, root = store
    old = snapshot(root)
    with j._open(db, root) as c:
        j._write(c, root, old, (b"a", b"b", b"c"))
    (root / j.NAMES[0]).write_bytes(b"unexpected")
    with pytest.raises(j.OutputJournalError):
        j.preflight(db, root)
    assert (root / j.NAMES[0]).read_bytes() == b"unexpected"


def test_unexpected_committed_bytes_refused(store):
    db, root = store
    (root / j.NAMES[0]).write_bytes(b"other")
    with pytest.raises(j.OutputJournalError):
        j.publish(db, root, items(root))


@pytest.mark.parametrize("sql", ["UPDATE state SET old0=x'61'", "DELETE FROM state", "UPDATE state SET digest='bad'"])
def test_corrupt_record(store, sql):
    db, root = store
    old = snapshot(root)
    with sqlite3.connect(db) as c:
        c.execute(sql)
    with pytest.raises(j.OutputJournalError):
        j.preflight(db, root)
    assert snapshot(root) == old


def test_missing_no_recreate(store):
    db, root = store
    db.unlink()
    with pytest.raises(OSError):
        j.preflight(db, root)
    assert not db.exists()


def test_lock_contention(store):
    db, root = store
    with j._open(db, root):
        with pytest.raises(BlockingIOError):
            j.preflight(db, root)


def test_release_lock_with_inherited_descriptor(store):
    # A cooperating child may inherit the file description until exec.
    # Keep it alive until the parent has reopened the journal.
    db, root = store
    script = """import os, sys
from pathlib import Path
import gate_output_journal as j
db,root=map(Path,sys.argv[1:])
r,w=os.pipe()
child=None
try:
    with j._open(db,root):
        child=os.fork()
        if child==0:
            os.close(w)
            os.read(r,1)
            os._exit(0)
        os.close(r)
        r=None
    assert j.preflight(db,root) is False
finally:
    if r is not None: os.close(r)
    os.close(w)
    if child: os.waitpid(child,0)
"""
    subprocess.run(
        [sys.executable, "-c", script, str(db), str(root)], cwd=Path(j.__file__).parent, check=True, timeout=10
    )


def test_private_and_scope(store, tmp_path):
    db, root = store
    with pytest.raises(j.OutputJournalError):
        j.initialize(root / "db", root)
    with pytest.raises(j.OutputJournalError):
        j.preflight(db, tmp_path / "other")
    db.chmod(0o644)
    with pytest.raises(j.OutputJournalError):
        j.preflight(db, root)


def test_symlink_output_refused(store, tmp_path):
    db, root = store
    victim = tmp_path / "victim"
    victim.write_bytes(b"untouched")
    p = root / j.NAMES[0]
    p.unlink()
    p.symlink_to(victim)
    with pytest.raises(j.OutputJournalError):
        j.preflight(db, root)
    assert victim.read_bytes() == b"untouched"


def test_partial_initialization(tmp_path):
    root = tmp_path / "public"
    root.mkdir()
    (root / "data.json").write_bytes(b"a")
    with pytest.raises(j.OutputJournalError):
        j.initialize(tmp_path / "db", root)
    assert not (tmp_path / "db").exists()


def test_workflow_not_supported(store, monkeypatch):
    db, root = store
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(j.OutputJournalError):
        j.preflight(db, root)


def test_actual_writer(store, monkeypatch):
    db, root = store
    monkeypatch.setenv("GATE_LOCAL_OUTPUT_JOURNAL", str(db))
    v.write_outputs({"stats": {}}, make_config(public_dir=str(root)), "fixture\n")
    assert j.preflight(db, root) is False
    assert (root / "nodes.txt").read_text() == "fixture\n"


def test_actual_main_preflight_refuses_before_network(store, monkeypatch):
    db, root = store
    from tests.test_integration import prepare_env

    prepare_env(monkeypatch, "http://127.0.0.1:9", root, GATE_LOCAL_OUTPUT_JOURNAL=str(db))
    (root / "data.json").write_text("corrupted")
    monkeypatch.setattr(v, "make_session", lambda *a, **k: pytest.fail("network must not start"))
    with pytest.raises(SystemExit):
        v.main()
