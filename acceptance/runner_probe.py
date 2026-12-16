"""Offline end-to-end probe; each round starts a new interpreter and workspace."""

import contextlib
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))


import offline_guard  # noqa: F401, I001

import gate_checkpoint_bridge as bridge
import gate_checkpoint_store as cs
import gate_member_shadow as members
import gate_observations as obs
import gate_output_binding as bind
import gate_output_journal as out
import vpngate as v
from gate_planner import scope_for
from gate_publish_guard import parse_policy
from tests.helpers import FakeResponse, make_config
from tests.test_E_checkpoint_bridge import repo
from tests.test_integration import CHECK_FAIL, CHECK_OK
from tests.test_phase1_resource_guard import Scenario

src = Path(sys.argv[1]).resolve()

POLICY = json.dumps(
    dict(window_seconds=20000, freshness_seconds=15000, separation_seconds=3600, formal_epochs=2, preferred_epochs=3)
)
EPOCH = 1800000000


def config(p):
    return make_config(
        public_dir=str(p / "public"),
        history_file=str(p / "history.json"),
        template_html=str(src / "web/index.html"),
        incremental=True,
        probe_443=False,
        max_check_nodes=1,
    )


def snapshot(p):
    return {
        n: hashlib.sha256((p / "public" / n).read_bytes()).hexdigest()
        for n in out.NAMES
        if (p / "public" / n).is_file()
    }


def worker(base, n, expected, transfer):
    p = base / (f"runner-{n}" if transfer else "continuous")
    cfg = config(p)
    scope = scope_for(cfg)
    now = EPOCH + (n - 1) * 3601
    cs.LocalCheckpointStore(base / "state.git")
    if transfer:
        private = bridge.BareRepo(base / "private.git", private=True)
        public = bridge.BareRepo(base / "public.git")

    def task(p):
        cfg = config(p)
        before = snapshot(p)
        prior_history = (p / "history.json").exists()
        node = v.Node(
            "a.invalid" if n in (1, 2, 5) else "b.invalid",
            443,
            "192.0.2.1" if n in (1, 2, 5) else "192.0.2.2",
            "Japan",
            "JP",
        )
        sess = Scenario(lambda *_: FakeResponse(CHECK_FAIL if n == 5 else CHECK_OK))
        env = {
            "GATE_BUDGET_FILE": str(base / "budget.sqlite"),
            "GATE_BUDGET_BACKEND": "local",
            "GATE_DAILY_REQUEST_LIMIT": "1000",
            "GATE_SHADOW_JOURNAL": str(p / "observations.sqlite"),
            "GATE_EXPERIMENTAL_PUBLISH_GUARD": POLICY,
            "GATE_SHADOW_MEMBERSHIP": "true",
            "GATE_LOCAL_OUTPUT_JOURNAL": str(p / "output.sqlite"),
            "GATE_LOCAL_OUTPUT_BINDING": "true",
            "GATE_EXPERIMENTAL_PERSISTENT_POOL": "true",
        }
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(v.Config, "load", return_value=cfg),
            patch.object(v, "collect_sstp_nodes", return_value=([{}], [node], "fixture")),
            patch.object(v, "make_session", return_value=sess),
            patch.object(v, "get_combined_edge_hosts", return_value=["edge.invalid:443"]),
            patch("time.time", return_value=now),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            try:
                v.main()
                refused = False
            except SystemExit as e:
                assert e.code == 2
                refused = True
        after = snapshot(p)
        text = (p / "public" / "nodes.txt").read_text() if "nodes.txt" in after else ""
        with sqlite3.connect(base / "budget.sqlite") as c:
            ledger = json.loads(c.execute("select state from ledger").fetchone()[0])
        count = sum(e["count"] for e in ledger["entries"].values())
        j = obs.ObservationJournal(p / "observations.sqlite", p / "public")
        result.update(
            round=n,
            requests=sess.calls,
            refused=refused,
            before=before,
            after=after,
            unchanged=before == after,
            contains_A="a.invalid" in text,
            contains_B="b.invalid" in text,
            observations=len(j.snapshot(scope, verify_integrity=True)),
            budget_charged=count,
            legacy_history_restored=prior_history,
        )
        return not refused

    result = {}
    if transfer:
        pin, r = bridge.run(
            private, public, expected, scope, parse_policy(POLICY), as_of=now, task=task, initialize=n == 1
        )
        result.update(
            version=pin,
            private_version=r.version,
            staged_output=r.publication is not None,
            generation=public.read_pin()[1]["generation"],
        )
        assert r.completed != result["refused"]
        assert (r.publication is not None) == (not result["refused"] and not result["unchanged"])
    else:
        if n == 1:
            p.mkdir()
            obs.initialize(p / "observations.sqlite", p / "public")
            j = obs.ObservationJournal(p / "observations.sqlite", p / "public")
            members.initialize(j, scope, parse_policy(POLICY), as_of=now)
            out.initialize(p / "output.sqlite", p / "public")
            out.initialize_binding(p / "output.sqlite", p / "public", bind.manifest(j, scope))
        task(p)
    return result


if len(sys.argv) > 2:
    print(json.dumps(worker(Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5] == "transfer")))
else:
    with tempfile.TemporaryDirectory() as d:
        results = {}
        for mode in ("continuous", "transfer"):
            base = Path(d) / mode
            base.mkdir()
            repo = base / "state.git"
            subprocess.run(["git", "init", "--bare", str(repo)], check=True, capture_output=True)
            repo.chmod(0o700)
            rows = []
            expected = cs.ZERO
            if mode == "transfer":
                private = __import__("tests.test_E_checkpoint_bridge", fromlist=["repo"]).repo(
                    base / "private.git", True
                )
                public = __import__("tests.test_E_checkpoint_bridge", fromlist=["repo"]).repo(base / "public.git")
                marker = dict(schema=1, status="uninitialized", generation=0, checkpoint_commit=None)
                blob = public.git("hash-object", "-w", "--stdin", data=json.dumps(marker).encode()).strip()
                tree = public.git("mktree", data=b"100644 blob " + blob + b"\tstate-pin.json\n").decode().strip()
                expected = public.git("commit-tree", tree, data=b"Fixture bootstrap\n").decode().strip()
                public.git("update-ref", bridge.PIN_REF, expected, cs.ZERO)
            for n in range(1, 7):
                proc = subprocess.run(
                    [sys.executable, __file__, str(src), str(base), str(n), expected, mode],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                r = json.loads(proc.stdout)
                rows.append(r)
                expected = r.get("version", expected)
                if n > 1:
                    assert r["before"] == rows[-2]["after"]
                assert r["requests"] == 1 and r["budget_charged"] == n and r["observations"] == n
            results[mode] = rows
            if mode == "transfer":
                try:
                    bridge.run(
                        private,
                        public,
                        rows[-2]["version"],
                        scope_for(config(base / "stale")),
                        parse_policy(POLICY),
                        as_of=EPOCH + 7 * 3601,
                        task=lambda _: False,
                    )
                except bridge.BridgeError:
                    results["stale_version_rejected"] = True
                else:
                    raise AssertionError("stale version accepted")
        for a, b in zip(results["continuous"], results["transfer"]):
            for key in (
                "requests",
                "refused",
                "contains_A",
                "contains_B",
                "observations",
                "budget_charged",
                "unchanged",
            ):
                assert a[key] == b[key], key
        assert [(r["contains_A"], r["contains_B"]) for r in results["transfer"]] == [
            (False, False),
            (True, False),
            (True, False),
            (True, True),
            (True, True),
            (False, True),
        ]
        results["real_worker_requests"] = 0
        results["legacy_history_transfer_gap"] = any(
            a["legacy_history_restored"] and not b["legacy_history_restored"]
            for a, b in zip(results["continuous"], results["transfer"])
        )
        assert not results["legacy_history_transfer_gap"]
        print(json.dumps(results, indent=2))
