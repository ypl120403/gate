import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

import vpngate
from gate_observations import JournalError, ObservationJournal, initialize
from gate_planner import scope_for
from tests.test_integration import CHECK_FAIL, CHECK_OK, make_csv, prepare_env
from tests.test_integration import server as server_fixture

server = server_fixture


A = "a" * 64
B = "b" * 64


def row(host="fixture.invalid", **changes):
    return (
        dict(
            host=host,
            port=443,
            ip="192.0.2.1",
            request_submitted=True,
            worker_error=False,
            success=True,
            failure_code=None,
            latency_ms=12,
            **{},
        )
        | changes
    )


@pytest.fixture
def journal(tmp_path):
    path = tmp_path / "journal.sqlite"
    public = tmp_path / "public"
    initialize(path, public)
    return ObservationJournal(path, public)


def test_explicit_initialization(tmp_path):
    p = tmp_path / "journal.sqlite"
    with pytest.raises(JournalError):
        ObservationJournal(p, tmp_path / "public")
    initialize(p, tmp_path / "public")
    with pytest.raises(FileExistsError):
        initialize(p, tmp_path / "public")


def test_no_public_storage(tmp_path):
    public = tmp_path / "public"
    public.mkdir()
    with pytest.raises(JournalError):
        initialize(public / "db", public)


def test_no_symlink(tmp_path, journal):
    p = tmp_path / "alias"
    p.symlink_to(journal.path)
    with pytest.raises(JournalError):
        ObservationJournal(p, tmp_path / "public")


def test_idempotent_and_conflict(journal):
    assert journal.record("1" * 32, A, 1, [row()]) == 1
    assert journal.record("1" * 32, A, 1, [row()]) == 0
    with pytest.raises(JournalError):
        journal.record("1" * 32, A, 1, [row(latency_ms=9)])
    assert journal.counts(A)[0][2] == 1


def test_isolation(journal):
    journal.record("1" * 32, A, 1, [row()])
    journal.record("2" * 32, B, 2, [row(success=False, failure_code="reported_timeout")])
    assert [(x[1], x[2]) for x in journal.counts(A)] == [("success", 1)]
    assert [(x[1], x[2]) for x in journal.counts(B)] == [("failure", 1)]


def test_changed_source_identity(journal):
    journal.record("1" * 32, A, 1, [row()])
    journal.record("2" * 32, A, 2, [row(ip="192.0.2.2")])
    assert len(journal.counts(A)) == 2


@pytest.mark.parametrize(
    "changes",
    [
        dict(request_submitted=False),
        dict(worker_error=True, success=False),
        dict(success=False, failure_code="deadline"),
        dict(success=False, failure_code="connection"),
        dict(success=False, failure_code="aborted"),
    ],
)
def test_unknown_is_not_failure(journal, changes):
    journal.record("1" * 32, A, 1, [row(**changes)])
    assert journal.counts(A)[0][1:] == ("unknown", 1)


def test_no_observation_is_not_failure(journal):
    journal.record("1" * 32, A, 1, [row()])
    journal.record("2" * 32, A, 2, [row("other.invalid")])
    assert len(journal.counts(A)) == 2
    assert all(x[1:] == ("success", 1) for x in journal.counts(A))


def test_conflict_rolls_back(journal):
    with pytest.raises(JournalError):
        journal.record("1" * 32, A, 1, [row(), row(latency_ms=40)])
    assert journal.counts(A) == []
    assert journal.record("1" * 32, A, 1, [row()]) == 1


def test_concurrent_replay(journal):
    with ThreadPoolExecutor(max_workers=4) as p:
        assert sorted(p.map(lambda _: journal.record("1" * 32, A, 1, [row()]), range(4))) == [0, 0, 0, 1]


def test_reopen_after_process_boundary(journal, tmp_path):
    journal.record("1" * 32, A, 1, [row()])
    assert ObservationJournal(journal.path, tmp_path / "public").counts(A) == journal.counts(A)


def test_main_failed_round_retains_evidence_and_files(server, monkeypatch, tmp_path, journal):
    payload = dict(CHECK_OK)
    pub = tmp_path / "public"
    prepare_env(monkeypatch, server(make_csv(), payload), pub, GATE_SHADOW_JOURNAL=str(journal.path))
    vpngate.main()
    before = {p.name: p.read_bytes() for p in pub.iterdir() if p.is_file()}
    assert "nodes.txt" in before
    scope = scope_for(vpngate.Config.load())
    assert [(r[1], r[2]) for r in journal.counts(scope)] == [("success", 1)]
    payload.clear()
    payload.update(CHECK_FAIL)
    with pytest.raises(SystemExit):
        vpngate.main()
    assert [(r[1], r[2]) for r in journal.counts(scope)] == [("failure", 1), ("success", 1)]
    assert {p.name: p.read_bytes() for p in pub.iterdir() if p.is_file()} == before


def test_main_publish_error_preserves_observations(server, monkeypatch, tmp_path, journal):
    pub = tmp_path / "public"
    prepare_env(monkeypatch, server(make_csv(), CHECK_OK), pub, GATE_SHADOW_JOURNAL=str(journal.path))

    def fail(*args):
        raise OSError("fixture publication failure")

    monkeypatch.setattr(vpngate, "write_outputs", fail)
    with pytest.raises(OSError):
        vpngate.main()
    assert journal.counts(scope_for(vpngate.Config.load()))[0][1:] == ("success", 1)


def test_main_missing_journal_stops_before_fetch(monkeypatch, tmp_path):
    prepare_env(monkeypatch, "http://127.0.0.1:9", tmp_path / "public", GATE_SHADOW_JOURNAL=str(tmp_path / "missing"))

    def fail(*args, **kwargs):
        pytest.fail("must not create session")

    monkeypatch.setattr(vpngate, "make_session", fail)
    with pytest.raises(SystemExit):
        vpngate.main()


def test_main_journal_commit_failure_settles_budget(server, monkeypatch, tmp_path, journal):
    pub = tmp_path / "public"
    prepare_env(monkeypatch, server(make_csv(), CHECK_OK), pub, GATE_SHADOW_JOURNAL=str(journal.path))
    vpngate.main()
    before = {p.name: p.read_bytes() for p in pub.iterdir() if p.is_file()}

    def fail(*args, **kwargs):
        raise sqlite3.OperationalError("fixture disk error")

    monkeypatch.setattr(ObservationJournal, "record", fail)
    from gate_budget import Budget

    original = Budget.finish
    finished = []

    def finish(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        finished.append(result)
        return result

    monkeypatch.setattr(Budget, "finish", finish)
    with pytest.raises(SystemExit):
        vpngate.main()
    assert len(finished) == 1
    assert {p.name: p.read_bytes() for p in pub.iterdir() if p.is_file()} == before


def test_cloud_shadow_rejects(monkeypatch, tmp_path, journal):
    prepare_env(
        monkeypatch,
        "http://127.0.0.1:9",
        tmp_path / "public",
        GATE_SHADOW_JOURNAL=str(journal.path),
        GITHUB_ACTIONS="true",
    )
    with pytest.raises(SystemExit):
        vpngate.main()
