import json
import sqlite3
import time

import pytest

import vpngate
from gate_observations import JournalError
from gate_planner import scope_for
from gate_publish_guard import inspect_proposal, parse_policy
from tests.test_E2_observations import A, B, row
from tests.test_E2_observations import journal as journal_fixture
from tests.test_integration import CHECK_OK, make_csv, prepare_env
from tests.test_integration import server as server_fixture

journal = journal_fixture
server = server_fixture

RAW = json.dumps(
    dict(window_seconds=1000, freshness_seconds=300, separation_seconds=10, formal_epochs=2, preferred_epochs=3)
)
P = parse_policy(RAW)


def record(j, n, t, *rows, scope=A):
    j.record(f"{n:032x}", scope, t, list(rows))


def review(j, rows, t=20, scope=A):
    return inspect_proposal(j, scope, rows, as_of=t, policy=P)


@pytest.mark.parametrize(
    "raw", ["{}", "[]", "null", RAW.replace("1000", "true"), RAW[:-1] + ', "formal_epochs": 2}', "x" * 2049]
)
def test_invalid_policy(raw):
    with pytest.raises(JournalError):
        parse_policy(raw)


def test_first_success_is_vetoed(journal):
    record(journal, 1, 0, row())
    assert review(journal, [row()]) == ({"candidate": 1}, False)


def test_separated_evidence_allows_only_existing_proposal(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    assert review(journal, [row()]) == ({"formal": 1}, True)
    assert review(journal, [row(), row("other.invalid")]) == ({"formal": 1, "missing": 1}, False)
    assert review(journal, []) == ({}, False)


def test_current_unverified(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    assert review(journal, [row(request_submitted=False)]) == ({"current_unverified": 1}, False)


def test_scope_and_identity_mismatch(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    assert review(journal, [row(ip="192.0.2.2")]) == ({"missing": 1}, False)
    assert review(journal, [row()], scope=B) == ({"missing": 1}, False)


def test_failure_and_expiry(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    assert review(journal, [row()], t=311) == ({"observe": 1}, False)
    record(journal, 3, 15, row(success=False, failure_code="reported_timeout"))
    assert review(journal, [row()]) == ({"observe": 1}, False)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE events SET latency=123",
        "DELETE FROM events",
        "UPDATE batches SET stamp=5",
        "UPDATE batches SET digest='fake'",
        "UPDATE events SET scope='wrong'",
    ],
)
def test_corrupt_batch_veto(journal, sql):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    with sqlite3.connect(journal.path) as c:
        c.execute(sql)
    with pytest.raises(JournalError):
        review(journal, [row()])


def test_empty_batch_unverifiable(journal):
    # Inject legacy malformed state directly; valid record() no longer writes empty batches.
    with sqlite3.connect(journal.path) as c:
        c.execute("INSERT INTO batches VALUES(?,?,?)", ("1" * 32, "0" * 64, 0))
    with pytest.raises(JournalError):
        review(journal, [row()])


def test_read_only(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    before = journal.path.read_bytes()
    review(journal, [row()])
    assert journal.path.read_bytes() == before


def files(pub):
    return {p.name: p.read_bytes() for p in pub.iterdir() if p.is_file()}


def test_main_veto_preserves_old_bytes_then_accepts(server, monkeypatch, tmp_path, journal, capsys):
    pub = tmp_path / "public"
    prepare_env(monkeypatch, server(make_csv(), CHECK_OK), pub)
    vpngate.main()
    before = files(pub)
    monkeypatch.setenv("GATE_SHADOW_JOURNAL", str(journal.path))
    monkeypatch.setenv("GATE_EXPERIMENTAL_PUBLISH_GUARD", RAW)
    with pytest.raises(SystemExit):
        vpngate.main()
    assert files(pub) == before
    assert "当前可用性未经确认" in capsys.readouterr().out
    data = json.loads(before["data.json"])
    actual = [n for g in data["countries"].values() for n in g["nodes"]]
    scope = scope_for(vpngate.Config.load())
    journal.record("f" * 32, scope, time.time() - 20, actual)
    vpngate.main()
    assert files(pub)["nodes.txt"] == before["nodes.txt"]
    assert "实验发布证据计数" in capsys.readouterr().out


def test_main_no_journal_refused_before_network(monkeypatch, tmp_path):
    prepare_env(monkeypatch, "http://127.0.0.1:9", tmp_path / "public", GATE_EXPERIMENTAL_PUBLISH_GUARD=RAW)
    monkeypatch.setattr(vpngate, "make_session", lambda *a, **k: pytest.fail("network must not start"))
    with pytest.raises(SystemExit):
        vpngate.main()


def test_main_bad_policy_refused_before_network(monkeypatch, tmp_path, journal):
    prepare_env(
        monkeypatch,
        "http://127.0.0.1:9",
        tmp_path / "public",
        GATE_EXPERIMENTAL_PUBLISH_GUARD="{}",
        GATE_SHADOW_JOURNAL=str(journal.path),
    )
    monkeypatch.setattr(vpngate, "make_session", lambda *a, **k: pytest.fail("network must not start"))
    with pytest.raises(SystemExit):
        vpngate.main()


def test_main_corruption_preserves_files_and_settles(server, monkeypatch, tmp_path, journal):
    pub = tmp_path / "public"
    prepare_env(monkeypatch, server(make_csv(), CHECK_OK), pub, GATE_SHADOW_JOURNAL=str(journal.path))
    vpngate.main()
    before = files(pub)
    original_record = journal.__class__.record

    def corrupt_after_record(self, *args, **kwargs):
        count = original_record(self, *args, **kwargs)
        with sqlite3.connect(self.path) as c:
            c.execute("UPDATE events SET latency=999")
        return count

    monkeypatch.setattr(journal.__class__, "record", corrupt_after_record)
    monkeypatch.setenv("GATE_EXPERIMENTAL_PUBLISH_GUARD", RAW)
    from gate_budget import Budget

    original = Budget.finish
    finishes = []

    def finish(self, *args, **kwargs):
        ret = original(self, *args, **kwargs)
        finishes.append(ret)
        return ret

    monkeypatch.setattr(Budget, "finish", finish)
    with pytest.raises(SystemExit):
        vpngate.main()
    assert files(pub) == before and len(finishes) == 1


def test_main_preexisting_corruption_refused_before_network(monkeypatch, tmp_path, journal):
    prepare_env(
        monkeypatch,
        "http://127.0.0.1:9",
        tmp_path / "public",
        GATE_EXPERIMENTAL_PUBLISH_GUARD=RAW,
        GATE_SHADOW_JOURNAL=str(journal.path),
    )
    record(journal, 1, 0, row())
    with sqlite3.connect(journal.path) as c:
        c.execute("UPDATE events SET latency=999")
    monkeypatch.setattr(vpngate, "make_session", lambda *a, **k: pytest.fail("network must not start"))
    with pytest.raises(SystemExit):
        vpngate.main()
