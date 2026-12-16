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
from tests.test_integration import prepare_env


def setup(tmp_path, scope):
    root = tmp_path / "public"
    root.mkdir()
    for name in out.NAMES:
        (root / name).write_bytes(("old " + name).encode())
    p = tmp_path / "output.db"
    out.initialize(p, root)
    q = tmp_path / "observations.db"
    obs.initialize(q, root)
    j = obs.ObservationJournal(q, root)
    j.record("1" * 32, scope, 1, [row()])
    out.initialize_binding(p, root, bind.manifest(j, scope))
    return p, root, q


def contents(root):
    return tuple((root / n).read_bytes() for n in out.NAMES)


def saved_binding(p):
    with sqlite3.connect(p) as c:
        return c.execute("SELECT * FROM evidence_binding").fetchall()


def crash(p, r, q, scope, count):
    script = """import gate_output_journal as o,gate_output_binding as b,gate_observations as j,os,sys
from pathlib import Path
p,r,q=map(Path,sys.argv[1:4]);scope=sys.argv[4];f=o._install;n=0
def interrupt(*a):
 global n
 f(*a);n+=1
 if n==int(sys.argv[5]):os._exit(73)
o._install=interrupt
o.publish(p,r,[(str(r/k),'new '+k) for k in o.NAMES],evidence=b.manifest(j.ObservationJournal(q,r),scope))"""
    proc = subprocess.run(
        [sys.executable, "-c", script, str(p), str(r), str(q), scope, str(count)], cwd=Path(out.__file__).parent
    )
    assert proc.returncode == 73


@pytest.mark.parametrize("count", [1, 2, 3])
@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_main_recovers_before_observation_error(tmp_path, monkeypatch, count, damage):
    r = tmp_path / "public"
    p = tmp_path / "output.db"
    q = tmp_path / "observations.db"
    prepare_env(
        monkeypatch,
        "http://127.0.0.1:9",
        r,
        GATE_SHADOW_JOURNAL=str(q),
        GATE_LOCAL_OUTPUT_JOURNAL=str(p),
        GATE_LOCAL_OUTPUT_BINDING="true",
    )
    scope = scope_for(v.Config.load())
    setup(tmp_path, scope)
    old = contents(r)
    previous = saved_binding(p)
    crash(p, r, q, scope, count)
    assert contents(r) != old
    if damage == "missing":
        q.unlink()
    else:
        q.write_bytes(b"not sqlite")
    monkeypatch.setattr(v, "make_session", lambda *a, **k: pytest.fail("unexpected network session"))
    with pytest.raises(SystemExit):
        v.main()
    assert contents(r) == old and saved_binding(p) == previous
    assert not out.recover_bound_snapshot(p, r, scope)
    with pytest.raises(ValueError):
        out.publish(p, r, [(str(r / n), "other") for n in out.NAMES])


@pytest.mark.parametrize("damage", ["binding", "scope", "unexpected", "read_only", "missing_table"])
def test_recovery_refuses_unsafe_state(tmp_path, damage):
    scope = "a" * 64
    p, r, q = setup(tmp_path, scope)
    crash(p, r, q, scope, 1)
    if damage == "binding":
        with sqlite3.connect(p) as c:
            c.execute("UPDATE evidence_binding SET digest='bad'")
    elif damage == "missing_table":
        with sqlite3.connect(p) as c:
            c.execute("DROP TABLE evidence_binding")
    elif damage == "scope":
        scope = "b" * 64
    elif damage == "unexpected":
        (r / out.NAMES[1]).write_bytes(b"unexpected")
    before = contents(r)
    with pytest.raises(ValueError):
        out.recover_bound_snapshot(p, r, scope, repair=damage != "read_only")
    assert contents(r) == before


def test_config_check_stays_read_only(tmp_path, monkeypatch):
    r = tmp_path / "public"
    p = tmp_path / "output.db"
    q = tmp_path / "observations.db"
    prepare_env(
        monkeypatch,
        "http://127.0.0.1:9",
        r,
        GATE_SHADOW_JOURNAL=str(q),
        GATE_LOCAL_OUTPUT_JOURNAL=str(p),
        GATE_LOCAL_OUTPUT_BINDING="true",
    )
    scope = scope_for(v.Config.load())
    setup(tmp_path, scope)
    crash(p, r, q, scope, 1)
    before = contents(r)
    q.unlink()
    monkeypatch.setattr(v, "make_session", lambda *a, **k: pytest.fail("unexpected network session"))
    with pytest.raises(SystemExit):
        v.main(check_config=True)
    assert contents(r) == before
