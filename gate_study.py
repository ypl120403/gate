"""Finite, isolated paired study. Has no Pages permission and never writes a production pin."""

import json
import os
import re
import sys
import tempfile
from pathlib import Path

import gate_checkpoint_bridge as bridge
import gate_checkpoint_store as cs
import gate_production as production
import gate_remote_state as remote
import gate_staging
import vpngate
from gate_budget import GitStore, validate
from gate_budget_cloud import GitHubAuthority, cloud_budget
from gate_compare import trials
from gate_ops import apply_settings
from gate_planner import scope_for
from gate_publish_guard import parse_policy
from gate_quality import write_subscriptions

BRANCH = "validation/gate-128-study"
BASELINE = "b5a83f57d90d71e25dd6572a0faa8ce87e3820b1"
ORIGIN = "8f75ecc94a781d56bd0ca4e628ed81a6d68a937d"
MIGRATION = "a5203f5958b2d79758c7193998ff5831da289ef9"
PROD_PIN = "b1bbacb14b4cfdd7a7398043268ea5f4c38c0513"
NOT_BEFORE = 1797494369
CHECKS = {
    "GITHUB_REPOSITORY": remote.PUBLIC,
    "GITHUB_REF": "refs/heads/" + BRANCH,
    "GITHUB_ACTIONS": "true",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_EVENT_NAME": "push",
    "GATE_CLOUD_ANCHOR": ORIGIN,
    "GATE_CLOUD_BUDGET": "true",
    "GATE_INIT_BUDGET": "false",
    "GATE_PAIRED_TRIAL": "true",
    "GATE_BUDGET_BACKEND": "git",
    "GATE_CLOUD_REPOSITORY": remote.PUBLIC,
    "GATE_DAILY_REQUEST_LIMIT": "1000",
    "GATE_INCREMENTAL": "true",
    "GATE_PACE_MINUTES": "120",
    "CHECK_BACKEND": "legacy",
    "CHECK_REQUEST_BUDGET": "76",
    "GATE_PRODUCTION_ENABLED": "false",
}
require = production.require


def validate_env(env):
    require(all(env.get(k) == v for k, v in CHECKS.items()), "study settings mismatch")
    require(env.get("STUDY_STOP", "") in ("", "false"), "manual stop")
    run = env.get("GITHUB_RUN_ID", "")
    require(re.fullmatch("[1-9][0-9]{0,15}", run), "invalid study ID")
    require(re.fullmatch("r[0-9]{3}|prepare", env.get("GITHUB_JOB", "")), "invalid study job")
    return "validation/trial-pin-" + run + "-1", "refs/heads/validation/trial-checkpoints/" + run + "-1/"


def seed(public, ref):
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        with gate_staging.staging(base):
            repo = remote.bare(base / "seed.git")
            b = bridge.BareRepo(repo)
            marker = dict(schema=1, status="uninitialized", generation=0, checkpoint_commit=None)
            blob = b.git("hash-object", "-w", "--stdin", data=json.dumps(marker).encode()).strip()
            tree = b.git("mktree", data=b"100644 blob " + blob + b"\tstate-pin.json\n").decode().strip()
            anchor = b.git("commit-tree", tree, data=b"Create isolated Gate study marker\n").decode().strip()
            public.append(repo, ref, cs.ZERO, anchor)
            return anchor


def check_ref(api, branch, sha):
    ref, _, _ = api.get("/git/ref/heads/" + branch)
    require(ref.get("object", {}).get("sha") == sha, "unexpected branch tip")


def preflight(pub, priv, env):
    production.check_writers(pub, priv)
    check_ref(pub, "main", BASELINE)
    check_ref(pub, BRANCH, env["GITHUB_SHA"])
    check_ref(pub, "gate-state-pin-v1", PROD_PIN)
    tip, stamp, _ = pub.sample()
    store = GitStore(os.getcwd(), init=False)
    for commit in [MIGRATION, ORIGIN]:
        store.git("merge-base", "--is-ancestor", commit, tip)
    ledger, _ = production.read_json(pub, "/contents/budget.json?ref=" + tip)
    validate(ledger)
    require(
        ledger.get("recovery", {}).get("not_before") == NOT_BEFORE
        and ledger.get("cloud_authority", {}).get("anchor") == ORIGIN,
        "migration changed",
    )
    require(ledger["last"] <= stamp, "budget ahead of authority time")
    env["GATE_CLOUD_RULES_VERIFIED"] = "true"
    env["GATE_WRITERS_ISOLATED"] = "true"
    cloud_budget(store, 1000, remote.PUBLIC, ORIGIN, env["GATE_GITHUB_TOKEN"], "true")
    return ledger, stamp


def run(env):
    pin, prefix = validate_env(env)
    pub = GitHubAuthority(remote.PUBLIC, env["GATE_GITHUB_TOKEN"])
    priv = GitHubAuthority(remote.PRIVATE, env["GATE_STATE_TOKEN"])
    ledger, stamp = preflight(pub, priv, env)
    cfg = vpngate.Config.load()
    policy = parse_policy(env["GATE_EVIDENCE_POLICY"])
    public = remote.Remote(
        "https://github.com/" + remote.PUBLIC + ".git", token=env["GATE_GITHUB_TOKEN"], repository=remote.PUBLIC
    )
    private = remote.Remote(
        "https://github.com/" + remote.PRIVATE + ".git", token=env["GATE_STATE_TOKEN"], repository=remote.PRIVATE
    )
    if env["GITHUB_JOB"] == "prepare":
        vpngate.main(check_config=True)
        anchor = seed(public, "refs/heads/" + pin)
        with open(env["GITHUB_OUTPUT"], "a") as out:
            print("anchor=" + anchor, file=out)
        print("Study ready. No Worker requests. Earliest authority time", NOT_BEFORE)
        return
    require(NOT_BEFORE <= stamp < NOT_BEFORE + 10 * 86400, "outside observation period")
    require(apply_settings(ledger, env, stamp, manual=False), "paused or too soon")
    require(env["GATE_PACE_MINUTES"] == "120", "pacing changed")
    stamp = production.verify_authority(pub, priv, env)
    anchor = env["STUDY_ANCHOR"]
    require(remote.SHA.fullmatch(anchor), "missing seed")
    marker, _ = production.read_json(pub, "/contents/state-pin.json?ref=" + pin)
    first = marker.get("status") == "uninitialized"
    if first:
        check_ref(pub, pin, anchor)
    _, result = remote.transaction(
        private,
        public,
        pin_ref="refs/heads/" + pin,
        checkpoint_prefix=prefix,
        anchor=anchor,
        scope=scope_for(cfg),
        policy=policy,
        as_of=stamp,
        task=production.business_task(pub, priv, env),
        initialize=first,
    )
    path = Path("trial-summary.json")
    require(path.is_file(), "no settled trial record")
    doc = json.loads(path.read_bytes())
    doc["run"] = env["GITHUB_RUN_ID"] + env["GITHUB_JOB"][1:]
    doc["published_to_pages"] = False
    doc["test_lines"] = 0
    trials([doc], as_of=doc["at"])
    if result.publication is not None:
        production.validate_publication(result.publication)
        dst = Path("study-output")
        dst.mkdir(mode=0o700)
        for name, raw in zip(production.output.NAMES, result.publication, strict=True):
            (dst / name).write_bytes(raw)
        write_subscriptions(dst)
        doc["test_lines"] = json.loads(result.publication[0])["stats"]["published"]
    path.write_text(json.dumps(doc, sort_keys=True), encoding="utf8")
    with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as f:
        print("### Isolated Worker study / " + env["GITHUB_JOB"], file=f)
        print("Epoch UTC", doc["at"], "· requests charged", doc["charged"], "· test lines", doc["test_lines"], file=f)
        print(
            "\\n| Selection | Planned | Submitted | Worker success | Service errors |\\n|---|---:|---:|---:|---:|".replace(
                "\\n", "\n"
            ),
            file=f,
        )
        for arm in ("baseline", "candidate", "union"):
            r = doc[arm]
            print(
                f"| {arm} | {r['planned']} | {r['submitted']} | {r['worker_success']} | {r['service_errors']} |", file=f
            )
        print("\nProvider CPU and client metrics are not observed in this job.", file=f)
    print("Isolated transaction committed. No Pages deployment.")


if __name__ == "__main__":
    try:
        run(os.environ)
    except Exception as error:
        print(
            "::error::Study stopped without Pages publication.",
            type(error).__name__,
            str(error) if isinstance(error, production.NotReady) else "See the last completed phase.",
        )
        sys.exit(2)
