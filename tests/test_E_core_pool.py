"""Core publication integration on synthetic identities only."""

import json

import pytest

from gate_member_shadow import _context, publication_members
from gate_monitor import extract_metrics, sanitize_metrics, save_run_metrics
from gate_observations import JournalError, subject_identity
from gate_output_binding import manifest
from gate_output_journal import NAMES, committed_snapshot, initialize, initialize_binding, publish
from tests.test_E2_observations import A, row
from tests.test_E2_observations import journal as journal_fixture
from tests.test_E2_publish_guard import P, record

journal = journal_fixture


def prior(r, observed=10, context=None):
    return json.dumps(
        {
            "pool": {"version": 1, "context": context or _context(A, P)},
            "countries": {
                "JP": {"nodes": [{**r, "published": True, "pool_origin": "current", "pool_observed_at": observed}]}
            },
        }
    ).encode()


def setup(j):
    a, b = row("a.invalid"), row("b.invalid")
    record(j, 1, 0, a)
    record(j, 2, 10, a)
    record(j, 3, 20, b)
    record(j, 4, 30, b)
    return a, b


def choose(j, results, previous, now=30, linked=True):
    return publication_members(j, A, P, as_of=now, stamp=now, results=results, previous=previous, linked=linked)


def test_current_and_retained(journal):
    a, b = setup(journal)
    rows, _, old, cur, ret = choose(journal, [b], prior(a))
    assert (old, cur, ret) == ({subject_identity(a)}, {subject_identity(b)}, {subject_identity(a)})
    assert rows[1]["request_submitted"] is False and rows[1]["pool_origin"] == "retained"
    assert rows[1]["pool_observed_at"] == 10


@pytest.mark.parametrize(
    "event", [dict(success=False, failure_code="reported_timeout"), dict(success=False, failure_code="check_failed")]
)
def test_known_failure_excluded(journal, event):
    a, b = setup(journal)
    record(journal, 5, 40, {**a, **event}, b)
    assert not choose(journal, [{**a, **event}, b], prior(a), 40)[4]


def test_expired_excluded(journal):
    a, b = setup(journal)
    record(journal, 5, 311, b)
    assert not choose(journal, [b], prior(a), 311)[4]


def test_changed_host_identity_not_retained(journal):
    a, b = setup(journal)
    new = {**a, "ip": "192.0.2.2"}
    record(journal, 5, 40, new, b)
    assert not choose(journal, [new, b], prior(a), 40)[4]


def test_newest_evidence_mismatch(journal):
    a, b = setup(journal)
    record(journal, 5, 40, a)
    record(journal, 6, 50, b)
    assert not choose(journal, [b], prior(a), 50)[4]


def test_unlinked_or_legacy_not_adopted(journal):
    a, b = setup(journal)
    assert not choose(journal, [b], prior(a), linked=False)[4]
    assert not choose(journal, [b], b'{"countries":{}}')[4]


def test_changed_policy_refuses(journal):
    a, b = setup(journal)
    with pytest.raises(JournalError):
        choose(journal, [b], prior(a, context="wrong"))


def test_forged_current_stamp_refuses(journal):
    a, b = setup(journal)
    with pytest.raises(JournalError):
        choose(journal, [b], prior(a), 40)


def test_insufficient_current_does_not_displace_retained(journal):
    a, b = row("a.invalid"), row("b.invalid")
    record(journal, 1, 0, a)
    record(journal, 2, 10, a)
    record(journal, 3, 20, b)
    rows, _, _, cur, ret = choose(journal, [b], prior(a), 20)
    assert len(rows) == 1 and not cur and ret == {subject_identity(a)}


def test_publish_compare_and_swap(journal, tmp_path):
    root = tmp_path / "public"
    root.mkdir()
    p = tmp_path / "out.sqlite"
    initialize(p, root)
    e = manifest(journal, A)
    initialize_binding(p, root, e)
    _, old, linked = committed_snapshot(p, root, evidence=e)
    assert not linked
    publish(p, root, [(str(root / n), "first") for n in NAMES], evidence=e, expected_snapshot=old)
    with pytest.raises(ValueError):
        publish(p, root, [(str(root / n), "second") for n in NAMES], evidence=e, expected_snapshot=old)
    assert all((root / n).read_text() == "first" for n in NAMES)


def test_metrics_preserve_current_vs_historical(tmp_path):
    stats = dict(submitted=1, success=1, published=2, worker_errors=0, not_submitted=0, pool_published_retained=1)
    data = dict(generated_at="2026-12-15 00:00:00 UTC", stats=stats)
    p = tmp_path / "data.json"
    p.write_text(json.dumps(data))
    assert extract_metrics(p)["pool_published_retained"] == 1
    save_run_metrics(p, data, 2)
    assert json.loads(p.read_text())["stats"] == stats
    save_run_metrics(p, data, None)
    assert json.loads(p.read_text())["stats"]["pool_published_retained"] == 0
    with pytest.raises(ValueError):
        sanitize_metrics(dict(data["stats"], generated_at=data["generated_at"], pool_published_retained=0))


def test_current_latency_evidence_mismatch(journal):
    a, b = setup(journal)
    with pytest.raises(JournalError):
        choose(journal, [{**b, "latency_ms": 999}], prior(a))


def test_previous_latency_evidence_mismatch(journal):
    a, b = setup(journal)
    with pytest.raises(JournalError):
        choose(journal, [b], prior({**a, "latency_ms": 999}))
