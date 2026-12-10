"""Bounded recent probe history for publication ordering."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

WINDOW = 8
RETENTION_SECONDS = 14 * 24 * 3600
MAX_RECORDS = 5000
MAX_HISTORY_BYTES = 2 * 1024 * 1024
History = dict[str, dict[str, Any]]


def _valid_history(records: dict[str, Any], now: float) -> History:
    valid: History = {}
    for key, record in records.items():
        if not isinstance(key, str) or not isinstance(record, dict):
            continue
        seen = record.get("last_seen")
        outcomes = record.get("outcomes")
        if (
            isinstance(seen, bool)
            or not isinstance(seen, (int, float))
            or not now - RETENTION_SECONDS <= seen <= now
            or not isinstance(outcomes, list)
            or not outcomes
            or any(type(value) is not bool for value in outcomes)
        ):
            continue
        valid[key] = {"last_seen": seen, "outcomes": outcomes[-WINDOW:]}
    return dict(sorted(valid.items(), key=lambda item: item[1]["last_seen"], reverse=True)[:MAX_RECORDS])


def load_history(path: str) -> History:
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(MAX_HISTORY_BYTES + 1)
        if len(raw) > MAX_HISTORY_BYTES:
            raise ValueError("History file exceeds size limit")
        try:
            data = json.loads(raw)
        except RecursionError as exc:
            raise ValueError("History file nesting exceeds limit") from exc
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("nodes"), dict):
        raise ValueError("Invalid history format")
    return _valid_history(data["nodes"], time.time())


def record_history(history: History, results: list[dict[str, Any]], now: float | None = None) -> History:
    """Add conclusive checks only; provider errors and deadline stubs do not alter stability."""
    now = time.time() if now is None else now
    updated = _valid_history(history, now)
    recorded: set[str] = set()
    for result in results:
        if (
            result.get("worker_error")
            or result.get("request_submitted") is False
            or result.get("error") == "整体检测超时，未完成"
        ):
            continue
        success = result.get("success")
        if type(success) is not bool:
            continue
        key = f"{result['host']}:{result['port']}"
        if key in recorded:
            continue
        recorded.add(key)
        previous = updated.get(key, {}).get("outcomes", [])
        outcomes = (previous + [success])[-WINDOW:]
        updated[key] = {"last_seen": now, "outcomes": outcomes}
        result["history_checks"] = len(outcomes)
        result["history_successes"] = sum(outcomes)
    return _valid_history(updated, now)


def stability_score(node: dict[str, Any]) -> float:
    """Smoothed recent success rate, with a neutral prior for unseen endpoints."""
    checked = node.get("history_checks", 0)
    successful = node.get("history_successes", 0)
    return (successful + 1) / (checked + 2)
