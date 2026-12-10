import json
from datetime import datetime, timedelta, timezone

import pytest

from gate_monitor import (
    HISTORY_LIMIT,
    append_run,
    extract_metrics,
    load_history,
    make_record,
    render_report,
    save_history,
    save_run_metrics,
    summarize,
)

NOW = datetime(2026, 12, 10, 5, 47, tzinfo=timezone.utc)


def gate_data(generated=NOW, **stats):
    return {
        "generated_at": generated.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "stats": {"submitted": 30, "success": 12, "published": 10,
                  "worker_errors": 2, "not_submitted": 0, **stats},
        "countries": {"PRIVATE": {"nodes": [{"host": "secret-host.invalid", "token": "sensitive"}]}},
    }


def record(number, *, check="success", deploy="success", recover="skipped", data=None, attempt=1, now=NOW):
    return make_record(str(number), attempt, check, recover, deploy, data, now)


def test_extract_metrics_only_aggregate_values(tmp_path):
    path = tmp_path / "data.json"
    path.write_text(json.dumps(gate_data()), encoding="utf-8")
    metrics = extract_metrics(path)
    assert metrics["submitted"] == 30
    assert metrics["published"] == 10
    assert "secret-host" not in json.dumps(metrics)
    assert "sensitive" not in json.dumps(metrics)


@pytest.mark.parametrize("stats", [{"published": 13}, {"success": 31}, {"worker_errors": True}, {"submitted": -1}])
def test_invalid_aggregate_rejected(tmp_path, stats):
    path = tmp_path / "data.json"
    path.write_text(json.dumps(gate_data(**stats)), encoding="utf-8")
    with pytest.raises(ValueError):
        extract_metrics(path)


def test_failure_streak_stale_and_recovery_not_double_counted(tmp_path):
    path = tmp_path / "data.json"
    path.write_text(json.dumps(gate_data(NOW - timedelta(hours=4))), encoding="utf-8")
    metrics = extract_metrics(path)
    history = [record(1, data=metrics, now=NOW - timedelta(hours=3))]
    for i in range(2, 5):
        history = append_run(history, record(i, check="failure", deploy="skipped", now=NOW))
    health = summarize(history, NOW)
    assert health["consecutive_publication_failures"] == 3
    assert health["publication_age_hours"] == 4
    assert health["normal_metric_runs"] == 1
    assert health["submitted"] == 30
    assert len(health["warnings"]) == 2

    history = append_run(history, record(5, check="skipped", recover="success", data=metrics, now=NOW))
    health = summarize(history, NOW)
    assert health["consecutive_publication_failures"] == 0
    assert health["normal_metric_runs"] == 1
    assert health["submitted"] == 30
    assert health["publication_age_hours"] == 4  # Simulated old data remains old after republishing.


def test_duplicate_attempt_deduplicated_and_bound():
    rows = []
    for i in range(HISTORY_LIMIT + 3):
        rows = append_run(rows, record(i + 1, now=NOW + timedelta(minutes=i)))
    assert len(rows) == HISTORY_LIMIT
    assert rows[0]["run_id"] == "4"
    assert append_run(rows, rows[-1]) == rows


def test_missing_publication_metrics_does_not_claim_freshness(tmp_path):
    path = tmp_path / "data.json"
    path.write_text(json.dumps(gate_data(NOW - timedelta(hours=6))), encoding="utf-8")
    rows = [record(1, data=extract_metrics(path)), record(2)]
    health = summarize(rows, NOW)
    assert health["publication_age_hours"] is None
    assert summarize([], NOW)["publication_age_hours"] is None


def test_cache_is_bounded_and_sanitized(tmp_path):
    cache = tmp_path / "history.json"
    row = record(1)
    row["extra"] = "PRIVATE"
    save_history(cache, [row])
    assert load_history(cache) == [record(1)]
    assert "PRIVATE" not in cache.read_text(encoding="utf-8")
    cache.write_text("broken json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_history(cache)


def test_report_distinguishes_check_failure_and_deploy_failure():
    rows = [record(1, check="failure", deploy="skipped"), record(2, deploy="failure")]
    report = render_report(rows, NOW)
    assert "检测失败" in report
    assert "发布失败" in report
    assert "未知" in report
    assert "端到端" in report


def test_failed_check_stats_retained_and_retry_not_counted_twice(tmp_path):
    path = tmp_path / "metrics.json"
    save_run_metrics(path, gate_data(success=0, worker_errors=30), None)
    metrics = extract_metrics(path)
    assert metrics["published"] == 0
    rows = [record(1, check="failure", deploy="skipped", data=metrics)]
    rows = append_run(rows, record(1, check="failure", deploy="skipped", data=metrics, attempt=2))
    health = summarize(rows, NOW)
    assert health["normal_metric_runs"] == 1
    assert health["submitted"] == 30
    assert health["success"] == 0
    assert health["consecutive_publication_failures"] == 2
    assert "secret-host" not in path.read_text(encoding="utf-8")


def test_worker_errors_can_include_unsent_submission_failure(tmp_path):
    path = tmp_path / "data.json"
    path.write_text(json.dumps(gate_data(submitted=2, success=1, published=1, worker_errors=2, not_submitted=1)))
    assert extract_metrics(path)["worker_errors"] == 2
