import sqlite3

import pytest

from gate_member_shadow import initialize, read, update
from gate_observations import JournalError, subject_identity
from tests.test_E2_observations import A, B, row
from tests.test_E2_observations import journal as journal_fixture
from tests.test_E2_publish_guard import P, record

journal = journal_fixture


def start(j):
    initialize(j, A, P, as_of=0)


def step(j, n, t, *rows):
    record(j, n, t, *rows)
    return update(j, A, P, as_of=t, results=list(rows))


def test_first_then_admit_and_carry(journal):
    start(journal)
    a, b = row(), row("other.invalid")
    assert step(journal, 1, 0, a)["after"] == 0
    assert step(journal, 2, 10, a)["after"] == 1
    assert step(journal, 3, 20, b)["after"] == 1
    assert step(journal, 4, 30, b) == dict(before=1, after=2, retained=1, added=1, removed=0)
    assert set(read(journal, A, P, as_of=30)) == {subject_identity(a), subject_identity(b)}


def test_expiry_and_failure(journal):
    start(journal)
    a, b = row(), row("other.invalid")
    step(journal, 1, 0, a, b)
    step(journal, 2, 10, a, b)
    assert step(journal, 3, 20, row(success=False, failure_code="reported_timeout"))["removed"] == 1
    assert step(journal, 4, 311, row("third.invalid"))["after"] == 0


def test_unknown_no_refresh(journal):
    start(journal)
    step(journal, 1, 0, row())
    step(journal, 2, 10, row())
    assert step(journal, 3, 200, row(request_submitted=False))["after"] == 1
    assert step(journal, 4, 311, row(request_submitted=False))["after"] == 0


def test_recovery(journal):
    start(journal)
    step(journal, 1, 0, row())
    step(journal, 2, 10, row())
    step(journal, 3, 20, row(success=False, failure_code="reported_timeout"))
    assert step(journal, 4, 30, row())["after"] == 0
    assert step(journal, 5, 40, row())["after"] == 1


def test_unrecorded_success_rejected(journal):
    start(journal)
    with pytest.raises(JournalError):
        update(journal, A, P, as_of=10, results=[row()])
    assert read(journal, A, P, as_of=10) == ()


def test_scope_time_and_reinitialize(journal):
    start(journal)
    step(journal, 1, 0, row())
    step(journal, 2, 10, row())
    with pytest.raises(JournalError):
        read(journal, B, P, as_of=10)
    with pytest.raises(JournalError):
        read(journal, A, P, as_of=9)
    with pytest.raises(sqlite3.Error):
        initialize(journal, A, P, as_of=10)


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM membership_shadow",
        "UPDATE membership_shadow SET members='[]'",
        "UPDATE membership_shadow SET stamp=0",
    ],
)
def test_integrity(journal, sql):
    start(journal)
    step(journal, 1, 0, row())
    step(journal, 2, 10, row())
    with sqlite3.connect(journal.path) as c:
        c.execute(sql)
    with pytest.raises(JournalError):
        read(journal, A, P, as_of=10)


def test_missing_table(journal):
    with pytest.raises(sqlite3.Error):
        read(journal, A, P, as_of=10)


def test_main_missing_state_refuses_before_network(monkeypatch, tmp_path, journal):
    import vpngate
    from tests.test_E2_publish_guard import RAW
    from tests.test_integration import prepare_env

    prepare_env(
        monkeypatch,
        "http://127.0.0.1:9",
        tmp_path / "public",
        GATE_SHADOW_JOURNAL=str(journal.path),
        GATE_EXPERIMENTAL_PUBLISH_GUARD=RAW,
        GATE_SHADOW_MEMBERSHIP="true",
    )
    monkeypatch.setattr(vpngate, "make_session", lambda *a, **k: pytest.fail("network must not start"))
    with pytest.raises(SystemExit):
        vpngate.main()
