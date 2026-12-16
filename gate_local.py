"""Read-only local measurement preflight. Does not contact any network endpoint."""

import argparse
import json
import platform
import sqlite3
import subprocess
import sys
from pathlib import Path

from gate_budget import BudgetError, validate
from gate_measure import check_curl, endpoint, proxy_url


def preflight(ledger, output, public, url, port=None):
    ledger, output, public = (Path(x).resolve() for x in (ledger, output, public))
    endpoint(url)
    if port is not None:
        proxy_url(port)
    if (
        not ledger.is_file()
        or ledger.is_relative_to(public)
        or output.is_relative_to(public)
        or output.exists()
        or not output.parent.is_dir()
    ):
        raise ValueError("existing private ledger and new private report path required")
    with sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True) as db:
        rows = db.execute("SELECT id, state FROM ledger LIMIT 2").fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise BudgetError("ledger state missing or unexpected")
        validate(json.loads(rows[0][1]))
    check_curl()
    return {
        "ready_for_operator_test": True,
        "platform": platform.system(),
        "python": ".".join(map(str, sys.version_info[:3])),
        "network_requests": 0,
        "route_identity_verified": False,
        "windows_runtime_verified": False,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ledger-file", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--public-dir", default="public")
    p.add_argument("--url", required=True)
    p.add_argument("--proxy-port", type=int)
    a = p.parse_args()
    try:
        print(json.dumps(preflight(a.ledger_file, a.output, a.public_dir, a.url, a.proxy_port)))
        return 0
    except (ValueError, OSError, BudgetError, sqlite3.Error, RuntimeError, subprocess.SubprocessError):
        print("Preflight failed; check local ledger, private paths, Python and curl.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
