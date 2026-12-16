"""Crash recovery and retention with real local files only."""

import sqlite3
import subprocess
from copy import deepcopy

import pytest

import gate_backend_run as backend
import gate_budget as budget
import gate_checkpoint_store as checkpoint
import gate_observations as observations
import gate_output_binding as binding
import gate_output_journal as outputs
from gate_state_view import EvidencePolicy, project
from tests.test_E2_observations import row

SCOPE = "a" * 64
DAY = 86400
POLICY = EvidencePolicy(7 * DAY, DAY, 30, 2, 3)


@pytest.mark.parametrize("purpose", ["detection", "measurement"])
def test_lost_lease_only_new_room_available(tmp_path, purpose):
    now = 1_800_000_000
    start = now
    db = budget.LocalStore(tmp_path / "ledger.sqlite")
    ledger = budget.Budget(db, clock=lambda: now, expiry_margin=budget.CLOUD_MARGIN)
    key, _, _ = ledger.reserve(997, purpose=purpose)
    snapshot = db.update(deepcopy)
    old = deepcopy(snapshot)
    now = start + budget.RUN_WINDOW + budget.CLOUD_MARGIN - 1
    assert budget.has_live_reservation(snapshot, now)
    assert ledger.reserve(10)[2] == "active_run"
    now += 1
    assert not budget.has_live_reservation(snapshot, now)
    assert snapshot == old
    with pytest.raises(budget.BudgetError):
        ledger.finish(key, 0)
    next_key, count, _ = ledger.reserve(10)
    assert count == 3
    assert ledger.finish(next_key, count) == 1000
    now = start + budget.WINDOW + budget.CLOUD_MARGIN - 1
    assert ledger.reserve(1)[2] == "budget_exhausted"
    now += 1
    assert ledger.reserve(1000)[1] == 997


def test_legacy_waits_in_full_unknown_clock_denied():
    state = budget.empty()
    state.update(last=100, entries={"old": {"count": 1000, "active": True, "at": 100}})
    expiry = 100 + budget.WINDOW + budget.CLOUD_MARGIN
    assert budget.has_live_reservation(state, expiry - 1)
    assert not budget.has_live_reservation(state, expiry)
    with pytest.raises(budget.BudgetError):
        budget.has_live_reservation(state, 99)
    state["entries"]["old"]["active"] = "false"
    with pytest.raises(budget.BudgetError):
        budget.has_live_reservation(state, expiry)


def test_stale_lease_never_bypasses_cooldown(tmp_path):
    store = budget.LocalStore(tmp_path / "ledger.sqlite")
    ledger = budget.Budget(store, clock=lambda: 1_800_000_000, expiry_margin=budget.CLOUD_MARGIN)
    store.update(
        lambda s: s.update(
            last=100,
            cooldown=253402300799,
            entries={"stale": {"count": 1000, "active": True, "at": 100}},
        )
    )
    assert ledger.reserve(1)[2] == "cooldown"


@pytest.mark.parametrize(
    "malformed",
    [
        '"version":true',
        '"entries":{"old":{"count":1000,"at":1,"active":false}},"entries":{}',
        '"recovery":{"not_before":333}',
        '"entries":{"active":{"count":0,"at":1,"active":true}}',
    ],
)
def test_ambiguous_or_shortened_ledger_refused(tmp_path, malformed):
    db = tmp_path / "ledger.sqlite"
    raw = ['"version":1', '"last":100', '"cooldown":0', '"entries":{}']
    fields = [field for field in raw if field.split(":")[0] != malformed.split(":")[0]]
    payload = "{" + ",".join([*fields, malformed]) + "}"
    with sqlite3.connect(db) as connection:
        connection.execute("CREATE TABLE ledger(id INTEGER PRIMARY KEY,state TEXT)")
        connection.execute("INSERT INTO ledger VALUES (1,?)", (payload,))
    with pytest.raises(budget.BudgetError):
        budget.Budget(budget.LocalStore(db), clock=lambda: 100).reserve(1)
    with sqlite3.connect(db) as connection:
        assert connection.execute("SELECT state FROM ledger").fetchone()[0] == payload


@pytest.fixture
def private_store(tmp_path):
    repo = tmp_path / "state.git"
    subprocess.run(["git", "init", "--bare", str(repo)], capture_output=True, check=True)
    repo.chmod(0o700)
    return checkpoint.LocalCheckpointStore(repo)


def execute(store, tip, now, task, policy=POLICY):
    return backend.run_task(store, tip, SCOPE, policy, as_of=now, task=task, initialize=tip == checkpoint.ZERO)


def journal(work):
    return observations.ObservationJournal(work / "observations.sqlite", work / "public")


def populate(work):
    j = journal(work)
    j.record("1" * 32, SCOPE, 1, [row(), row("two.invalid")])
    j.record("2" * 32, SCOPE, 2, [row(success=False, failure_code="reported_timeout")])
    j.record("3" * 32, SCOPE, 11 * DAY, [row()])
    root = work / "public"
    outputs.publish(
        work / "output.sqlite",
        root,
        [(str(root / name), "fixture " + name) for name in outputs.NAMES],
        evidence=binding.manifest(j, SCOPE),
    )
    # A later, unanchored failure must survive compaction and subsequent restores.
    j.record("4" * 32, SCOPE, 12 * DAY, [row(success=False, failure_code="check_failed")])
    return True


@pytest.mark.parametrize("horizon", [7 * DAY, 21 * DAY])
def test_atomic_cutoff_and_reopen(private_store, tmp_path, horizon):
    policy = EvidencePolicy(horizon, DAY, 30, 2, 3)
    first = execute(private_store, checkpoint.ZERO, 1, populate, policy)
    now = max(horizon, observations.MIN_RETENTION) + 2

    def inspect(work):
        j, before, linked = backend._state(work, SCOPE)
        assert before == first.publication and linked
        assert [r[1] for r in j.snapshot(SCOPE)] == [2, 11 * DAY, 12 * DAY]
        states = project(j, SCOPE, as_of=now, policy=policy, verify_integrity=True)
        assert len(states) == 1 and states[0].last_failure == 12 * DAY
        assert states[0].success_epochs == 0
        with sqlite3.connect(work / "output.sqlite") as db:
            pairs, linked = binding.read_committed(db, SCOPE, outputs._digest(work / "public", before, None))
            assert linked and [k for k, _ in pairs] == ["2" * 32, "3" * 32]
        return False

    second = execute(private_store, first.version, now, inspect, policy)
    assert second.version != first.version and second.publication is None
    inspect(private_store.restore(tmp_path / "fresh", SCOPE, second.version))
    third = execute(private_store, second.version, now + 15 * DAY, lambda _: False, policy)
    j, snapshot, linked = backend._state(private_store.restore(tmp_path / "empty", SCOPE, third.version), SCOPE)
    assert snapshot == first.publication and not linked and not j.snapshot(SCOPE)


def test_unanchored_recent_failure_loss_rejected(private_store):
    first = execute(private_store, checkpoint.ZERO, 1, populate)

    def missing(work):
        with sqlite3.connect(journal(work).path) as db:
            db.execute("DELETE FROM events WHERE batch=?", ("4" * 32,))
            db.execute("DELETE FROM batches WHERE id=?", ("4" * 32,))
        return False

    with pytest.raises(checkpoint.StoreError, match="previous observation"):
        execute(private_store, first.version, observations.MIN_RETENTION + 2, missing)
    assert private_store.tip() == first.version


def test_reused_retired_batch_rejected(private_store):
    first = execute(private_store, checkpoint.ZERO, 1, populate)

    def replay(work):
        journal(work).record("1" * 32, SCOPE, 15 * DAY, [row()])
        return False

    with pytest.raises(checkpoint.StoreError, match="reused"):
        execute(private_store, first.version, 15 * DAY, replay)
    assert private_store.tip() == first.version


def test_binding_write_failure_preserves_checkpoint(private_store, monkeypatch, tmp_path):
    first = execute(private_store, checkpoint.ZERO, 1, populate)
    original = binding.write

    def fail_compact(db, *args, **kwargs):
        if len(db.execute("PRAGMA database_list").fetchall()) > 1:
            raise OSError("injected rollback")
        original(db, *args, **kwargs)

    monkeypatch.setattr(binding, "write", fail_compact)
    with pytest.raises(OSError, match="injected"):
        execute(private_store, first.version, 15 * DAY, lambda _: pytest.fail("unexpected writer"))
    j, snapshot, linked = backend._state(private_store.restore(tmp_path / "verified", SCOPE, first.version), SCOPE)
    assert snapshot == first.publication and linked and len(j.snapshot(SCOPE)) == 5


def test_full_capacity_compacts_before_record(private_store, monkeypatch):
    monkeypatch.setattr(observations, "MAX_EVENTS", 5)
    first = execute(private_store, checkpoint.ZERO, 1, populate)

    def refill(work):
        assert journal(work).record("5" * 32, SCOPE, 15 * DAY, [row(), row("new.invalid")]) == 2
        return False

    second = execute(private_store, first.version, 15 * DAY, refill)
    assert second.publication is None and second.version != first.version
