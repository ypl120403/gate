"""Real GitHub remotes, synthetic observations only; isolated run-specific refs."""

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gate_checkpoint_bridge as bridge
import gate_checkpoint_store as cs
import gate_observations as obs
import gate_remote_state as remote
import gate_staging
from gate_budget_cloud import GitHubAuthority
from tests.test_E_backend_run import P, S, record


def main():
    p = argparse.ArgumentParser()
    p.add_argument("stage", choices=["1", "2"])
    p.add_argument("--anchor")
    p.add_argument("--prior")
    a = p.parse_args()
    env = os.environ
    if (
        env.get("GITHUB_ACTIONS") != "true"
        or env.get("GITHUB_REPOSITORY") != remote.PUBLIC
        or env.get("GITHUB_REF")
        not in ("refs/heads/validation/round5-final-candidate", "refs/heads/validation/gate-128-beta1")
    ):
        raise SystemExit("isolated runner required")
    run = env["GITHUB_RUN_ID"] + "-" + env["GITHUB_RUN_ATTEMPT"]
    if not re.fullmatch(r"[0-9]+-[0-9]+", run):
        raise SystemExit("invalid run identity")
    pin_ref = "refs/heads/validation/round5-pin-" + run
    prefix = "refs/heads/validation/round5-checkpoints/" + run + "/"
    info, _, _ = GitHubAuthority(remote.PRIVATE, env["GATE_STATE_TOKEN"]).get("")
    if info.get("private") is not True or info.get("full_name") != remote.PRIVATE:
        raise SystemExit("private fixture store unverified")
    private = remote.Remote(
        "https://github.com/" + remote.PRIVATE + ".git", token=env["GATE_STATE_TOKEN"], repository=remote.PRIVATE
    )
    public = remote.Remote(
        "https://github.com/" + remote.PUBLIC + ".git", token=env["GATE_GITHUB_TOKEN"], repository=remote.PUBLIC
    )
    if a.stage == "1":
        with tempfile.TemporaryDirectory(prefix="gate-fixture-pin-") as d:
            base = Path(d)
            with gate_staging.staging(base):
                r = remote.bare(base / "seed.git")
                b = bridge.BareRepo(r)
                marker = dict(schema=1, status="uninitialized", generation=0, checkpoint_commit=None)
                blob = b.git("hash-object", "-w", "--stdin", data=json.dumps(marker).encode()).strip()
                tree = b.git("mktree", data=b"100644 blob " + blob + b"\tstate-pin.json\n").decode().strip()
                anchor = b.git("commit-tree", tree, data=b"Synthetic round5 initial marker\n").decode().strip()
                public.append(r, pin_ref, cs.ZERO, anchor)

        def task(w):
            record(w, "1", 10)
            return False

        pin, result = remote.transaction(
            private,
            public,
            pin_ref=pin_ref,
            checkpoint_prefix=prefix,
            anchor=anchor,
            scope=S,
            policy=P,
            as_of=10,
            task=task,
            initialize=True,
        )
        if result.publication is not None or result.completed:
            raise SystemExit("unexpected synthetic publication")
        with open(env["GITHUB_OUTPUT"], "a") as f:
            print("anchor=" + anchor, file=f)
            print("pin=" + pin, file=f)
    else:
        anchor = a.anchor
        if not remote.SHA.fullmatch(anchor or "") or not remote.SHA.fullmatch(a.prior or ""):
            raise SystemExit("invalid prior identity")
        with tempfile.TemporaryDirectory() as d:
            r = remote.bare(Path(d) / "read.git")
            if public.tip(r, pin_ref) != a.prior:
                raise SystemExit("unexpected fixture pin")

        def task(w):
            if len(obs.ObservationJournal(w / "observations.sqlite", w / "public").snapshot(S)) != 1:
                raise SystemExit("fixture restore mismatch")
            record(w, "2", 11, publish=True)
            return True

        pin, result = remote.transaction(
            private,
            public,
            pin_ref=pin_ref,
            checkpoint_prefix=prefix,
            anchor=anchor,
            scope=S,
            policy=P,
            as_of=11,
            task=task,
        )
        if (
            not result.completed
            or pin == a.prior
            or result.publication != tuple(("fixture " + n).encode() for n in ("data.json", "index.html", "nodes.txt"))
        ):
            raise SystemExit("fixture publication mismatch")
    print(
        json.dumps(
            {
                "synthetic": True,
                "stage": a.stage,
                "real_worker_requests": 0,
                "pin": pin,
                "private_version": result.version,
                "publication_staged": result.publication is not None,
            }
        )
    )


if __name__ == "__main__":
    main()
