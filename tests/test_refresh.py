from datetime import datetime, timedelta, timezone

import pytest

from gate_refresh import allowed, timestamp

NOW = datetime(2026, 12, 14, 12, tzinfo=timezone.utc)
RUN = {"id": 4, "event": "schedule", "updated_at": NOW.isoformat()}


@pytest.mark.parametrize(
    "minutes,conclusion,due",
    [
        (59, "failed", False),
        (0, "success", False),
        (60, "success", True),
        (30, "skipped", True),
        (90, "success", True),
        (2, None, False),
    ],
)
def test_cooldown(minutes, conclusion, due):
    job = {"name": "check", "started_at": (NOW - timedelta(minutes=minutes)).isoformat(), "conclusion": conclusion}
    assert allowed([RUN], "5", NOW, lambda _: [job]) is due


def test_manual_check_but_not_preview_counts():
    manual = {**RUN, "event": "workflow_dispatch"}
    job = {"name": "preview", "started_at": NOW.isoformat()}
    assert allowed([manual], "5", NOW, lambda _: [job])
    assert not allowed([manual], "5", NOW, lambda _: [{**job, "name": "check"}])


def test_skip_self_but_stop_on_missing_history():
    assert allowed([RUN], "4", NOW, None)
    with pytest.raises(KeyError):
        allowed([{"id": 1}], "4", NOW, None)
    with pytest.raises(ValueError):
        timestamp("2026-12-14T12:00:00")
