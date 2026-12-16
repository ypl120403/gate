"""Read-only operational snapshot; no node requests, no state writes."""

import base64
import json
import os
import subprocess
from datetime import datetime, timezone

REPO = "ypl120403/gate"


def api(path):
    return json.loads(
        subprocess.check_output(["gh", "api", "repos/" + REPO + "/" + path], stderr=subprocess.DEVNULL, timeout=20)
    )


def file(path, branch):
    payload = api("contents/" + path + "?ref=" + branch)
    return json.loads(base64.b64decode(payload["content"]))


def main():
    now = datetime.now(timezone.utc)
    result = {
        "observed_at": now.isoformat(),
        "budget": "unknown",
        "ledger_reserved": None,
        "budget_hold_until": None,
        "pin": "unknown",
        "generation": None,
        "legacy_state": "unknown",
        "inflight_count": None,
        "production_authorized": False,
    }
    try:
        ledger = file("budget.json", "gate-budget-v1")
        entries = ledger["entries"]
        counts = [e["count"] for e in entries.values()]
        end = ledger["cooldown"]
        if (
            type(ledger["version"]) is int
            and ledger["version"] == 1
            and type(end) is int
            and 0 <= end <= 253402300799
            and all(type(n) is int and 0 <= n <= 1000 for n in counts)
            and sum(counts) <= 1000
        ):
            result["ledger_reserved"] = sum(counts)
            if end == 253402300799:
                result["budget"] = "frozen"
            elif end > now.timestamp():
                result["budget"] = "cooldown"
                result["budget_hold_until"] = datetime.fromtimestamp(end, tz=timezone.utc).isoformat()
            else:
                result["budget"] = "recorded_not_authorized"
    except Exception:
        pass
    try:
        pin = file("state-pin.json", "gate-state-pin-v1")
        if (
            pin["schema"] == 1
            and pin["status"] == "uninitialized"
            and pin["generation"] == 0
            and pin["checkpoint_commit"] is None
        ):
            result["pin"], result["generation"] = "uninitialized", 0
    except Exception:
        pass
    try:
        state = api("actions/workflows/check.yml")["state"]
        if state in ("active", "disabled_manually", "disabled_inactivity", "disabled_fork"):
            result["legacy_state"] = state
        counts = [
            api("actions/workflows/check.yml/runs?status=" + s + "&per_page=1")["total_count"]
            for s in ("queued", "in_progress", "waiting", "pending", "requested")
        ]
        if all(type(n) is int and n >= 0 for n in counts):
            result["inflight_count"] = sum(counts)
    except Exception:
        pass
    message = json.dumps(result, ensure_ascii=False, indent=2)
    print(message)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as out:
        print("## Read-only preflight (non-atomic observation; never an authorization)", file=out)
        print("\n```json\n" + message + "\n```", file=out)
    if any(result[k] == "unknown" for k in ("budget", "pin", "legacy_state")) or result["inflight_count"] is None:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
