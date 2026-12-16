"""Offline, aggregate-only operation monitoring; never initiates network checks."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

HISTORY_LIMIT = 168
MAX_HISTORY_BYTES = 256 * 1024
MAX_DATA_BYTES = 10 * 1024 * 1024
TIME_FORMAT = "%Y-%m-%d %H:%M:%S UTC"
COUNTS = ("submitted", "success", "published", "worker_errors", "not_submitted")
JOB_RESULTS = {"success", "failure", "cancelled", "skipped"}
STATUS_LABELS = {
    "withheld": "未发布或未到期",
    "published": "发布成功",
    "check_failed": "检测失败（含准备/上传）",
    "recover_failed": "恢复失败（含上传）",
    "deploy_failed": "发布失败",
}


def parse_time(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("Invalid timestamp")
    return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)


def format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime(TIME_FORMAT)


def read_bounded_json(path: Path, limit: int):
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Input exceeds limit")
    try:
        return json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError("Invalid JSON input") from exc


def sanitize_metrics(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Invalid metrics")
    generated_at = format_time(parse_time(data.get("generated_at")))
    fields = {key: data.get(key) for key in COUNTS}
    if any(type(count) is not int or not 0 <= count <= 1_000_000 for count in fields.values()):
        raise ValueError("Invalid count")
    retained = data.get("pool_published_retained", 0)
    if type(retained) is not int or not 0 <= retained <= fields["published"]:
        raise ValueError("Invalid historical publication count")
    if not 0 <= fields["published"] - retained <= fields["success"] <= fields["submitted"]:
        raise ValueError("Inconsistent counts")
    if "pool_published_retained" in data:
        fields["pool_published_retained"] = retained
    if fields["worker_errors"] > fields["submitted"] + fields["not_submitted"] - fields["success"]:
        raise ValueError("Inconsistent error counts")
    return {"generated_at": generated_at, **fields}


def extract_metrics(path: Path) -> dict:
    data = read_bounded_json(path, MAX_DATA_BYTES)
    if not isinstance(data, dict) or not isinstance(data.get("stats"), dict):
        raise ValueError("Invalid Gate output")
    counts = {key: data["stats"].get(key) for key in COUNTS}
    if "pool_published_retained" in data["stats"]:
        counts["pool_published_retained"] = data["stats"]["pool_published_retained"]
    return sanitize_metrics({**counts, "generated_at": data.get("generated_at")})


def write_json_atomic(path: Path, data: dict) -> None:
    temp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    try:
        temp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def save_run_metrics(path: Path, data: dict, generated_rows: int | None) -> None:
    counts = {key: data["stats"].get(key) for key in COUNTS}
    counts["published"] = generated_rows if generated_rows is not None else 0
    if "pool_published_retained" in data["stats"]:
        counts["pool_published_retained"] = (
            data["stats"]["pool_published_retained"] if generated_rows is not None else 0
        )
    metrics = sanitize_metrics({"generated_at": data["generated_at"], **counts})
    generated_at = metrics.pop("generated_at")
    write_json_atomic(path, {"generated_at": generated_at, "stats": metrics})


def make_record(
    run_id: str, attempt: int, check: str, recover: str, deploy: str, metrics: dict | None, now: datetime
) -> dict:
    if not isinstance(run_id, str) or not run_id.isascii() or not run_id.isdecimal() or len(run_id) > 24:
        raise ValueError("Invalid run ID")
    if type(attempt) is not int or not 1 <= attempt <= 1000:
        raise ValueError("Invalid run attempt")
    if any(not isinstance(state, str) or state not in JOB_RESULTS for state in (check, recover, deploy)):
        raise ValueError("Invalid job result")
    if (check == "skipped") == (recover == "skipped"):
        raise ValueError("Exactly one pipeline stage must have run")
    mode = "normal" if recover == "skipped" else "recovery"
    stage = check if mode == "normal" else recover
    if stage != "success":
        status = "check_failed" if mode == "normal" else "recover_failed"
    elif deploy == "skipped":
        status = "withheld"
    else:
        status = "published" if deploy == "success" else "deploy_failed"
    metrics = sanitize_metrics(metrics) if metrics is not None else None
    if status == "published" and metrics is not None and metrics["published"] == 0:
        metrics = None  # Inconsistent publication data cannot establish freshness.
    return {
        "run_id": run_id,
        "attempt": attempt,
        "recorded_at": format_time(now),
        "mode": mode,
        "check": check,
        "recover": recover,
        "deploy": deploy,
        "status": status,
        "metrics": metrics,
    }


def sanitize_record(row: dict) -> dict:
    if not isinstance(row, dict):
        raise ValueError("Invalid history record")
    return make_record(
        row.get("run_id"),
        row.get("attempt"),
        row.get("check"),
        row.get("recover"),
        row.get("deploy"),
        row.get("metrics"),
        parse_time(row.get("recorded_at")),
    )


def append_run(history: list[dict], record: dict) -> list[dict]:
    rows = {}
    for row in [*history, record]:
        row = sanitize_record(row)
        rows[(row["run_id"], row["attempt"])] = row
    return sorted(rows.values(), key=lambda row: parse_time(row["recorded_at"]))[-HISTORY_LIMIT:]


def load_history(path: Path) -> list[dict]:
    try:
        data = read_bounded_json(path, MAX_HISTORY_BYTES)
    except FileNotFoundError:
        return []
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("runs"), list):
        raise ValueError("Invalid monitor history")
    if len(data["runs"]) > HISTORY_LIMIT:
        raise ValueError("History exceeds record limit")
    return [sanitize_record(row) for row in data["runs"]]


def save_history(path: Path, history: list[dict]) -> None:
    rows = [sanitize_record(row) for row in history[-HISTORY_LIMIT:]]
    write_json_atomic(path, {"version": 1, "runs": rows})


def summarize(history: list[dict], now: datetime) -> dict:
    rows = sorted(history, key=lambda row: parse_time(row["recorded_at"]))
    failures = 0
    for row in reversed(rows):
        if row["status"] == "published":
            break
        if row["status"] != "withheld" or row["metrics"] is not None:
            failures += 1
    latest = next((row for row in reversed(rows) if row["status"] == "published"), None)
    age_hours = None
    if latest and latest["metrics"]:
        elapsed = now - parse_time(latest["metrics"]["generated_at"])
        if elapsed >= -timedelta(minutes=5):
            age_hours = round(max(0, elapsed.total_seconds() / 3600), 2)
    # The same detection may be reused by retrying a failed deployment of a run.
    samples = {
        (row["run_id"], row["metrics"]["generated_at"]): row["metrics"]
        for row in rows
        if row["mode"] == "normal" and row["metrics"]
    }
    warnings = []
    if failures >= 3:
        warnings.append(f"已记录的发布尝试连续 {failures} 次未成功，请检查 Actions 中的失败阶段。")
    if age_hours is not None and age_hours > 2:
        warnings.append(f"最近记录的成功发布内容已 {age_hours:.2f} 小时未生成新数据（依据任务记录，非实时探测）。")
    return {
        "consecutive_publication_failures": failures,
        "publication_age_hours": age_hours,
        "normal_metric_runs": len(samples),
        "submitted": sum(row["submitted"] for row in samples.values()),
        "success": sum(row["success"] for row in samples.values()),
        "warnings": warnings,
    }


def render_report(history: list[dict], now: datetime) -> str:
    health = summarize(history, now)
    age = health["publication_age_hours"]
    rate = f"{100 * health['success'] / health['submitted']:.1f}%" if health["submitted"] else "未知"
    lines = [
        "## Gate 运行监控（仅统计）",
        "",
        f"- 最近成功发布内容的数据年龄：{f'{age:.2f} 小时' if age is not None else '未知'}",
        f"- 已记录的连续发布未成功次数：{health['consecutive_publication_failures']}",
        f"- 有统计数据的普通检测次数：{health['normal_metric_runs']}；检测成功占已提交比例：{rate}",
        "- 仅统计有数据的检测样本，不是客户端端到端可用率；恢复或重试同一份产物不重复计入检测次数。",
        "- 历史为有限缓存中的已记录任务，缓存丢失、未运行或取消的任务可能造成缺口。",
        "",
    ]
    lines.extend(f"- ⚠️ {warning}" for warning in health["warnings"])
    lines += [
        "",
        "| 时间 (UTC) | 运行 / 尝试 | 阶段 | 状态 | 提交 | 成功 | 生成行数 | 服务异常 |",
        "|---|---:|---|---|---:|---:|---:|---:|",
    ]
    for row in reversed(history[-12:]):
        m = row["metrics"] or {}
        mode = "普通检测" if row["mode"] == "normal" else "恢复产物"
        values = [str(m.get(key, "—")) for key in ("submitted", "success", "published", "worker_errors")]
        lines.append(
            f"| {row['recorded_at']} | {row['run_id']} / {row['attempt']} | {mode} | "
            f"{STATUS_LABELS[row['status']]} | {' | '.join(values)} |"
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    metrics = sub.add_parser("metrics", help="Read only aggregate fields from a locally generated artifact")
    metrics.add_argument("data", type=Path)
    record = sub.add_parser("record", help="Record GitHub Actions job outcomes using the current environment")
    record.add_argument("--history", type=Path, default=Path(".gate-monitor.json"))
    args = parser.parse_args()
    if args.command == "metrics":
        result = json.dumps(extract_metrics(args.data), separators=(",", ":"))
        if output := os.environ.get("GITHUB_OUTPUT"):
            with Path(output).open("a", encoding="utf-8") as handle:
                handle.write(f"metrics={result}\n")
        else:
            print(result)
        return
    now = datetime.now(timezone.utc)
    try:
        history = load_history(args.history)
    except (ValueError, OSError):
        print("::warning::Monitor history unavailable; only newly recorded observations will be reported.")
        history = []
    check, recover = os.environ["CHECK_RESULT"], os.environ["RECOVER_RESULT"]
    raw_metrics = os.environ.get("RECOVER_METRICS" if check == "skipped" else "CHECK_METRICS", "")
    try:
        data = sanitize_metrics(json.loads(raw_metrics)) if raw_metrics else None
    except (ValueError, RecursionError):
        print("::warning::Aggregate metrics unavailable; publication freshness cannot be inferred from this run.")
        data = None
    row = make_record(
        os.environ["GITHUB_RUN_ID"],
        int(os.environ["GITHUB_RUN_ATTEMPT"]),
        check,
        recover,
        os.environ["DEPLOY_RESULT"],
        data,
        now,
    )
    history = append_run(history, row)
    save_history(args.history, history)
    report = render_report(history, now)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(report)
    else:
        print(report)
    for warning in summarize(history, now)["warnings"]:
        print(f"::warning::{warning}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        raise SystemExit(f"Monitor failed ({type(exc).__name__}); no network checks were started.") from None
