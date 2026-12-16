"""Reproduce the three targeted local acceptance groups; no deployments."""

import argparse
import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

GROUPS = {
    "integration": ["test_parallel_acceptance.py", "test_checkpoint_transport.py"],
    "authority": ["test_E1_cloud.py", "test_E1_recovery.py", "test_E_backend_run.py", "test_E_checkpoint_bridge.py"],
    "independent": [
        "test_phase3_planner.py",
        "test_phase6_decide.py",
        "test_phase9_integrity.py",
        "test_phase10_audit.py",
    ],
}


def run(name, files, destination):
    start = time.monotonic()
    command = [sys.executable, str(Path(__file__).with_name("isolated_test.py")), *["tests/" + f for f in files]]
    log = destination / (name + ".log")
    with log.open("wb") as handle:
        try:
            process = subprocess.run(command, stdout=handle, stderr=subprocess.STDOUT, timeout=180, check=False)
            code = process.returncode
        except subprocess.TimeoutExpired:
            code = 124
    output = log.read_text(errors="replace")
    match = re.search(r"(\d+) passed\b", output)
    passed = int(match.group(1)) if match else 0
    return {
        "group": name,
        "returncode": code,
        "passed": passed,
        "success": code == 0 and passed > 0,
        "seconds": round(time.monotonic() - start, 3),
        "log": log.name,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="New output directory, never overwrites previous evidence")
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=False)
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(run, name, files, args.destination) for name, files in GROUPS.items()]
        results = [j.result() for j in jobs]
    summary = {
        "results": results,
        "passed": sum(x["passed"] for x in results),
        "success": all(x["success"] for x in results),
        "scope": "targeted local synthetic acceptance only",
    }
    (args.destination / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    raise SystemExit(0 if summary["success"] else 1)
