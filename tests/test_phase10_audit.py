import os
import sqlite3

import pytest

import vpngate as v
from gate_budget import Budget, BudgetError, LocalStore
from tests.helpers import make_config


def test_missing_ledger_state_never_resets(tmp_path):
    p = tmp_path / "budget.db"
    b = Budget(LocalStore(p), clock=lambda: 100000)
    key, n, _ = b.reserve(1000)
    b.finish(key, n)
    with sqlite3.connect(p) as db:
        db.execute("DELETE FROM ledger")
    with pytest.raises(BudgetError):
        b.reserve(1)
    with sqlite3.connect(p) as db:
        assert db.execute("SELECT count(*) FROM ledger").fetchone() == (0,)


@pytest.mark.parametrize("existing", [False, True])
def test_require_initialized(tmp_path, existing):
    p = tmp_path / "budget.db"
    if existing:
        p.touch()
    with pytest.raises(BudgetError):
        Budget(LocalStore(p, require_initialized=True)).reserve(1)
    assert p.exists() == existing
    b = Budget(LocalStore(p))
    k, n, _ = b.reserve(5)
    b.finish(k, n)
    assert Budget(LocalStore(p, require_initialized=True)).reserve(1)[1] == 1


@pytest.mark.parametrize("bad", [-1, 1.5, True])
def test_invalid_cooldown(tmp_path, bad):
    b = Budget(LocalStore(tmp_path / "db"), clock=lambda: 100000)
    k, n, _ = b.reserve(5)
    with pytest.raises(BudgetError):
        b.finish(k, n, cooldown=bad)
    assert b.reserve(1)[2] == "active_run"


@pytest.mark.parametrize("failed_file", ["data.json", "index.html", "nodes.txt"])
def test_replace_rollback(tmp_path, monkeypatch, failed_file):
    public = tmp_path / "public"
    public.mkdir()
    files = ["data.json", "index.html", "nodes.txt"]
    before = {f: ("old " + f).encode() for f in files}
    for f, value in before.items():
        (public / f).write_bytes(value)
    real = os.replace

    def replace(src, dst):
        if os.path.basename(src).startswith(".gate-stage-") and os.path.basename(dst) == failed_file:
            raise OSError("injected replacement failure")
        return real(src, dst)

    monkeypatch.setattr(v.os, "replace", replace)
    with pytest.raises(OSError):
        v.write_outputs({"stats": {}}, make_config(public_dir=str(public)), "new\n")
    assert {p.name: p.read_bytes() for p in public.iterdir()} == before


def test_stage_failure_preserves_all(tmp_path, monkeypatch):
    p = tmp_path / "public"
    p.mkdir()
    (p / "data.json").write_text("old")
    stage = v.stage_text

    def fail(path, text):
        if path.endswith("nodes.txt"):
            raise OSError("injected staging failure")
        return stage(path, text)

    monkeypatch.setattr(v, "stage_text", fail)
    with pytest.raises(OSError):
        v.write_outputs({"stats": {}}, make_config(public_dir=str(p)), "new\n")
    assert {f.name: f.read_text() for f in p.iterdir()} == {"data.json": "old"}


def test_predictable_temp_symlink_not_followed(tmp_path):
    target = tmp_path / "target"
    victim = tmp_path / "victim"
    victim.write_text("safe")
    link = tmp_path / f"target.tmp-{os.getpid()}"
    link.symlink_to(victim)
    v.atomic_write_text(str(target), "new")
    assert victim.read_text() == "safe" and target.read_text() == "new" and link.is_symlink()


def test_unexpected_ledger_rows_refused(tmp_path):
    p = tmp_path / "db"
    b = Budget(LocalStore(p))
    k, n, _ = b.reserve(1)
    b.finish(k, n)
    with sqlite3.connect(p) as db:
        db.execute("INSERT INTO ledger SELECT 2,state FROM ledger WHERE id=1")
    with pytest.raises(BudgetError):
        b.reserve(1)
    from gate_local import preflight

    with pytest.raises(BudgetError):
        preflight(p, tmp_path / "report.json", tmp_path / "public", "https://fixture.invalid")
