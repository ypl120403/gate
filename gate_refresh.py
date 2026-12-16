"""Admission control for automatic checks. No network calls to the detection Worker."""

import json
import os
import subprocess
from datetime import datetime, timedelta, timezone


def timestamp(value):
    value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("Expected a UTC timestamp")
    return value


def allowed(runs, current, now, load_jobs):
    cutoff = now - timedelta(hours=1)
    for run in runs:
        if str(run["id"]) == current or timestamp(run["updated_at"]) <= cutoff:
            continue
        if run["event"] not in {"schedule", "push", "workflow_dispatch"}:
            continue
        for job in load_jobs(int(run["id"])):
            if job["name"] == "check" and job.get("conclusion") != "skipped" and job.get("started_at"):
                if timestamp(job["started_at"]) > cutoff:
                    return False
    return True


def api(endpoint):
    raw = subprocess.check_output(["gh", "api", endpoint], timeout=25)
    return json.loads(raw)


def main():
    base = "repos/" + os.environ["GITHUB_REPOSITORY"] + "/actions/"
    runs = api(base + "workflows/check.yml/runs?per_page=100")["workflow_runs"]
    if (
        not runs
        or len(runs) >= 100
        and all(timestamp(run["updated_at"]) > datetime.now(timezone.utc) - timedelta(hours=1) for run in runs)
    ):
        raise ValueError("Unable to verify recent history; refusing automatic check")

    def jobs(run_id):
        return api(base + f"runs/{run_id}/jobs?per_page=100")["jobs"]

    proceed = allowed(runs, os.environ["GITHUB_RUN_ID"], datetime.now(timezone.utc), jobs)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as out:
        print(f"due={str(proceed).lower()}", file=out)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as out:
        print("允许执行本轮检查。" if proceed else "近 60 分钟已有检测，本轮跳过，不请求检测 Worker。", file=out)


if __name__ == "__main__":
    main()
