import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

import gate_observations as obs
import gate_output_binding as bind
import gate_output_journal as out
import vpngate as v
from gate_planner import scope_for
from tests.test_E2_observations import row
from tests.test_integration import CHECK_FAIL, CHECK_OK, make_csv, prepare_env
from tests.test_integration import server as server_fixture

server = server_fixture

S = "a" * 64


@pytest.fixture
def store(tmp_path):
    root = tmp_path / "public"
    root.mkdir()
    for n in out.NAMES:
        (root / n).write_text("old " + n)
    p = tmp_path / "output.db"
    out.initialize(p, root)
    q = tmp_path / "observations.db"
    obs.initialize(q, root)
    j = obs.ObservationJournal(q, root)
    j.record("1" * 32, S, 1, [row()])
    out.initialize_binding(p, root, bind.manifest(j, S))
    return p, root, j


def items(root):
    return [(str(root / n), "new " + n) for n in out.NAMES]


def contents(root):
    return tuple((root / n).read_bytes() for n in out.NAMES)


def state(p):
    with sqlite3.connect(p) as c:
        return c.execute("SELECT * FROM evidence_binding").fetchall()


def test_migration_not_certification(store):
    p, r, j = store
    assert state(p)[0][3] == 0
    out.publish(p, r, items(r), evidence=bind.manifest(j, S))
    assert state(p)[0][3] == 1


def test_append_allowed_no_relabel(store):
    p, r, j = store
    out.publish(p, r, items(r), evidence=bind.manifest(j, S))
    before = state(p)
    j.record("2" * 32, S, 2, [row()])
    assert not out.preflight(p, r, evidence=bind.manifest(j, S))
    out.publish(p, r, items(r), evidence=bind.manifest(j, S))
    assert state(p) == before


def test_old_observation_backup_refused(store, tmp_path):
    p, r, j = store
    bak = tmp_path / "old.db"
    shutil.copyfile(j.path, bak)
    j.record("2" * 32, S, 2, [row()])
    out.publish(p, r, items(r), evidence=bind.manifest(j, S))
    before = contents(r)
    shutil.copyfile(bak, j.path)
    with pytest.raises(ValueError, match="anchored evidence"):
        out.preflight(p, r, evidence=bind.manifest(j, S))
    assert contents(r) == before


def test_scope_mismatch(store):
    p, r, j = store
    with pytest.raises(ValueError):
        out.preflight(p, r, evidence=bind.manifest(j, "b" * 64))


def test_missing_binding_config_refused(store):
    p, r, j = store
    with pytest.raises(ValueError):
        out.preflight(p, r)
    with pytest.raises(ValueError):
        out.publish(p, r, items(r))


def test_reinitialize_refused(store):
    p, r, j = store
    with pytest.raises(ValueError):
        out.initialize_binding(p, r, bind.manifest(j, S))


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE evidence_binding SET digest='bad'",
        "DELETE FROM evidence_binding",
        "UPDATE evidence_binding SET output_digest='bad'",
        "DROP TABLE evidence_binding",
    ],
)
def test_corruption_refused(store, sql):
    p, r, j = store
    before = contents(r)
    with sqlite3.connect(p) as c:
        c.execute(sql)
    with pytest.raises(ValueError):
        out.preflight(p, r, evidence=bind.manifest(j, S))
    assert contents(r) == before


def test_binding_failure_rolls_back(store, monkeypatch):
    p, r, j = store
    old = contents(r)
    previous = state(p)

    def fail(*a, **k):
        raise OSError("fixture commit failure")

    monkeypatch.setattr(bind, "write", fail)
    with pytest.raises(OSError):
        out.publish(p, r, items(r), evidence=bind.manifest(j, S))
    assert contents(r) == old and state(p) == previous
    assert not out.preflight(p, r, evidence=bind.manifest(j, S))


@pytest.mark.parametrize("count", [1, 2, 3])
def test_crash_retains_previous_binding(store, count):
    p, r, j = store
    old = contents(r)
    previous = state(p)
    j.record("2" * 32, S, 2, [row()])
    script = """import gate_output_journal as o,gate_output_binding as b,gate_observations as j,os,sys
from pathlib import Path
p,r,q=map(Path,sys.argv[1:4]);f=o._install;n=0
def interrupt(*a):
 global n
 f(*a);n+=1
 if n==int(sys.argv[4]):os._exit(73)
o._install=interrupt
o.publish(p,r,[(str(r/k),'new '+k) for k in o.NAMES],evidence=b.manifest(j.ObservationJournal(q,r),'a'*64))"""
    proc = subprocess.run(
        [sys.executable, "-c", script, str(p), str(r), str(j.path), str(count)], cwd=Path(out.__file__).parent
    )
    assert proc.returncode == 73 and state(p) == previous
    assert out.preflight(p, r, evidence=bind.manifest(j, S))
    assert contents(r) == old and state(p) == previous


def test_manifest_requires_validation(store):
    _, _, j = store
    with pytest.raises(ValueError):
        j.snapshot(S, include_manifest=True)


def test_main_success_failure_and_rollback(server, monkeypatch, tmp_path):
    root = tmp_path / "public"
    root.mkdir()
    p = tmp_path / "out.db"
    out.initialize(p, root)
    q = tmp_path / "obs.db"
    obs.initialize(q, root)
    j = obs.ObservationJournal(q, root)
    response = dict(CHECK_OK)
    prepare_env(
        monkeypatch,
        server(make_csv(), response),
        root,
        GATE_SHADOW_JOURNAL=str(q),
        GATE_LOCAL_OUTPUT_JOURNAL=str(p),
        GATE_LOCAL_OUTPUT_BINDING="true",
    )
    scope = scope_for(v.Config.load())
    out.initialize_binding(p, root, bind.manifest(j, scope))
    bak = tmp_path / "old.db"
    shutil.copyfile(q, bak)
    v.main()
    old = contents(root)
    previous = state(p)
    assert previous[0][3] == 1
    response.clear()
    response.update(CHECK_FAIL)
    with pytest.raises(SystemExit):
        v.main()
    assert contents(root) == old and state(p) == previous
    shutil.copyfile(bak, q)
    monkeypatch.setattr(v, "make_session", lambda *a, **k: pytest.fail("unexpected session"))
    with pytest.raises(SystemExit):
        v.main()
    assert contents(root) == old and state(p) == previous


def test_missing_private_journals_fails_before_network(monkeypatch, tmp_path):
    prepare_env(monkeypatch, "http://127.0.0.1:9", tmp_path / "public", GATE_LOCAL_OUTPUT_BINDING="true")
    monkeypatch.setattr(v, "make_session", lambda *a, **k: pytest.fail("unexpected session"))
    with pytest.raises(SystemExit):
        v.main()


@pytest.mark.parametrize("value", [None, ("a" * 64, 123), ("a" * 64, [None]), ("a" * 64, [("1" * 32, "x")])])
def test_malformed_manifest(value):
    with pytest.raises(ValueError):
        bind.normalize(value)
