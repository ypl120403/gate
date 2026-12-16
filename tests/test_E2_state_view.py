import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from gate_observations import JournalError, ObservationJournal
from gate_state_view import EvidencePolicy, project
from tests.test_E2_observations import A, B, row
from tests.test_E2_observations import journal as journal_fixture

journal = journal_fixture

P = EvidencePolicy(100, 30, 10, 2, 3)  # synthetic time, not production thresholds


def record(j, n, t, *rows, scope=A):
    return j.record(f"{n:032x}", scope, t, list(rows))


def view(j, t, scope=A):
    return project(j, scope, as_of=t, policy=P)


def fail():
    return row(success=False, failure_code="reported_timeout")


def unknown():
    return row(worker_error=True, success=False)


def test_empty(journal):
    assert view(journal, 0) == ()


def test_first_success_not_formal(journal):
    record(journal, 1, 1, row())
    assert view(journal, 1)[0].state == "candidate"


def test_separated_evidence(journal):
    record(journal, 1, 1, row())
    record(journal, 2, 11, row())
    assert view(journal, 11)[0].state == "formal"
    record(journal, 3, 21, row())
    assert view(journal, 21)[0].state == "preferred"


def test_burst_not_independent_epochs(journal):
    for i in range(10):
        record(journal, i + 1, i, row())
    s = view(journal, 9)[0]
    assert (s.state, s.success_epochs, s.recent_successes) == ("candidate", 1, 10)


def test_same_time_conflict(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    record(journal, 3, 10, fail())
    assert view(journal, 10)[0].state == "observe"
    assert view(journal, 10)[0].success_epochs == 0


def test_failure_and_recovery(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    record(journal, 3, 11, fail())
    assert view(journal, 11)[0].state == "observe"
    record(journal, 4, 12, row())
    assert view(journal, 12)[0].state == "observe"
    record(journal, 5, 22, row())
    assert view(journal, 22)[0].state == "formal"


def test_unknown_neither_failure_nor_refresh(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    record(journal, 3, 39, unknown())
    assert view(journal, 40)[0].state == "formal"
    s = view(journal, 41)[0]
    assert (s.state, s.reason, s.recent_failures, s.last_success) == ("observe", "stale_evidence", 0, 10)


def test_missing_subject_retained(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    record(journal, 3, 20, row("other.invalid"))
    states = view(journal, 20)
    assert sorted(s.state for s in states) == ["candidate", "formal"]


def test_window_expiry(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 90, row())
    record(journal, 3, 100, row())
    assert view(journal, 100)[0].state == "preferred"
    assert view(journal, 101)[0].state == "formal"


def test_failure_only(journal):
    record(journal, 1, 0, fail())
    assert view(journal, 0)[0].reason == "known_failure"


def test_unknown_only(journal):
    record(journal, 1, 0, unknown())
    assert view(journal, 0)[0].state == "candidate"


def test_scope_isolation(journal):
    record(journal, 1, 0, row())
    record(journal, 2, 10, row())
    record(journal, 3, 11, fail(), scope=B)
    assert view(journal, 11)[0].state == "formal"
    assert view(journal, 11, B)[0].state == "observe"


def test_reopen_and_out_of_order(journal, tmp_path):
    record(journal, 1, 20, row())
    record(journal, 2, 0, row())
    record(journal, 3, 10, row())
    assert view(ObservationJournal(journal.path, tmp_path / "public"), 20) == view(journal, 20)
    assert view(journal, 20)[0].state == "preferred"


def test_new_latency_not_hidden(journal):
    record(journal, 1, 0, row(latency_ms=10))
    record(journal, 2, 10, row(latency_ms=1000))
    assert view(journal, 10)[0].latest_success_latency_ms == 1000
    # Evidence status is NOT a low-latency or production qualification claim.


def test_future_rejected(journal):
    record(journal, 1, 100, row())
    with pytest.raises(JournalError):
        view(journal, 99)


@pytest.mark.parametrize("t", [float("nan"), float("inf"), -1, True])
def test_invalid_time(journal, t):
    with pytest.raises(JournalError):
        view(journal, t)


@pytest.mark.parametrize(
    "args", [(100, 101, 10, 2, 3), (100, 30, 10, 1, 3), (100, 30, 10, 3, 3), (100, 30, 60, 2, 3), (100, 30, True, 2, 3)]
)
def test_invalid_policy(args):
    with pytest.raises(JournalError):
        EvidencePolicy(*args)


def test_deleted_journal(journal):
    journal.path.unlink()
    with pytest.raises(JournalError):
        view(journal, 0)
    assert not journal.path.exists()


def test_read_only(journal):
    record(journal, 1, 0, row())
    before = journal.path.read_bytes()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: view(journal, 0), range(8)))
    assert all(r == results[0] for r in results)
    assert journal.path.read_bytes() == before


def test_bad_latency_fails_closed(journal):
    record(journal, 1, 0, row())
    with sqlite3.connect(journal.path) as c:
        c.execute("UPDATE events SET latency=-1")
    with pytest.raises(JournalError):
        view(journal, 0)


def test_orphaned_event_fails_closed(journal):
    record(journal, 1, 0, row())
    with sqlite3.connect(journal.path) as c:
        c.execute("DELETE FROM batches")
    with pytest.raises(JournalError):
        view(journal, 0)
