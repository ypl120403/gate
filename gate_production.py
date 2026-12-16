"""Opt-in production entry. No automatic initialization or budget unfreeze.

Requires disabled legacy workflow, verified remote authority, expired recovery
hold, a private repository, explicit policy, and an independently approved pin.
"""

import argparse
import base64
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import gate_output_journal as output
import gate_remote_state as remote
import vpngate
from gate_budget import has_live_reservation, validate
from gate_budget_cloud import GitHubAuthority
from gate_planner import scope_for
from gate_publish_guard import parse_policy
from gate_quality import write_subscriptions

SHA = re.compile(r"[0-9a-f]{40}")
ACTIVE = ("queued", "in_progress", "waiting", "pending", "requested")


class NotReady(RuntimeError):
    pass


def require(value, message):
    if not value:
        raise NotReady(message)


def config_gate(env):
    require(
        env.get("GITHUB_ACTIONS") == "true"
        and env.get("GITHUB_REPOSITORY") == remote.PUBLIC
        and env.get("GITHUB_REF") == "refs/heads/main",
        "approved main runner required",
    )
    require(
        env.get("GATE_PRODUCTION_ENABLED") == "true"
        and env.get("GATE_CLOUD_RULES_VERIFIED") == "true"
        and env.get("GATE_WRITERS_ISOLATED") == "true",
        "explicit activation and writer isolation required",
    )
    for key in ("GATE_CLOUD_ANCHOR", "GATE_PIN_ANCHOR"):
        require(SHA.fullmatch(env.get(key, "")), "approved authority anchor required")
    for key in ("GATE_GITHUB_TOKEN", "GATE_STATE_TOKEN"):
        require(bool(env.get(key)), "required scoped credential absent")
    require(env.get("GATE_INIT_BUDGET", "false") == "false", "budget initialization forbidden")
    require(env.get("GATE_INIT_STATE", "false") in ("true", "false"), "invalid state bootstrap setting")
    require(
        env.get("GATE_CLOUD_BUDGET") == "true"
        and env.get("GATE_BUDGET_BACKEND") == "git"
        and env.get("GATE_CLOUD_REPOSITORY") == remote.PUBLIC
        and env.get("GATE_DAILY_REQUEST_LIMIT") == "1000",
        "cloud budget must remain authoritative",
    )
    return parse_policy(env.get("GATE_EVIDENCE_POLICY", ""))


def read_json(api, path):
    result, stamp, _ = api.get(path)
    require(isinstance(result, dict) and result.get("encoding") == "base64", "authority payload absent")
    return json.loads(base64.b64decode(result["content"])), stamp


def verify_authority(api, private_api, env):
    # Read-only; no reset or repair. Effective rules are necessary, not a full
    # operator proof of every possible writer/bypass actor.
    check_writers(api, private_api)
    return verify_budget(api, env)


def check_writers(api, private_api):
    for branch in ("gate-budget-v1", "gate-state-pin-v1"):
        rules, _, _ = api.get("/rules/branches/" + branch)
        require(
            isinstance(rules, list) and {"deletion", "non_fast_forward"} <= {x.get("type") for x in rules},
            "effective authority rules missing",
        )
    legacy, _, _ = api.get("/actions/workflows/check.yml")
    require(legacy.get("state") == "disabled_manually", "legacy writer not disabled")
    for status in ACTIVE:
        runs, _, _ = api.get("/actions/workflows/check.yml/runs?status=" + status + "&per_page=1")
        require(type(runs.get("total_count")) is int and runs["total_count"] == 0, "legacy writer in flight or unknown")
    info, _, _ = private_api.get("")
    require(
        info.get("full_name") == remote.PRIVATE and info.get("private") is True, "private state repository unverified"
    )


def verify_budget(api, env):
    tip, stamp, _ = api.sample()
    ledger, stamp2 = read_json(api, "/contents/budget.json?ref=" + tip)
    validate(ledger)
    require(abs(stamp2 - stamp) <= 15 and ledger["last"] <= stamp2, "authority clock inconsistent")
    marker = ledger.get("cloud_authority", {})
    require(
        marker.get("repo") == remote.PUBLIC and marker.get("anchor") == env["GATE_CLOUD_ANCHOR"],
        "budget migration not verified",
    )
    require(ledger["cooldown"] <= stamp2, "recovery quarantine or cooldown still active")
    require(not has_live_reservation(ledger, stamp2), "outstanding reservation requires review")
    return stamp2


def validate_publication(items, now=None):
    require(
        isinstance(items, tuple)
        and len(items) == 3
        and all(isinstance(x, bytes) and 0 < len(x) <= 10 * 1024 * 1024 for x in items),
        "invalid publication bytes",
    )
    data = json.loads(items[0])
    items[1].decode("utf8")
    text = items[2].decode("utf8")
    lines = [x for x in text.splitlines() if x.strip()]
    count = data["stats"]["published"]
    require(type(count) is int and 1 <= count <= 1000 and count == len(lines), "publication count mismatch")
    generated = datetime.strptime(data["generated_at"], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
    age = (now or datetime.now(timezone.utc)) - generated
    require(-timedelta(minutes=5) <= age <= timedelta(hours=2), "staged publication too old")


def business_task(pub, priv, env):
    def task(work):
        verify_authority(pub, priv, env)
        settings = {
            "PUBLIC_DIR": str(work / "public"),
            "HISTORY_FILE": str(work / "history.json"),
            "GATE_SHADOW_JOURNAL": str(work / "observations.sqlite"),
            "GATE_LOCAL_OUTPUT_JOURNAL": str(work / "output.sqlite"),
            "GATE_LOCAL_OUTPUT_BINDING": "true",
            "GATE_SHADOW_MEMBERSHIP": "true",
            "GATE_EXPERIMENTAL_PUBLISH_GUARD": env["GATE_EVIDENCE_POLICY"],
            "GATE_EXPERIMENTAL_PERSISTENT_POOL": "true",
            "GATE_INCREMENTAL": "true",
        }
        with patch.dict(os.environ, settings):
            try:
                vpngate.main()
                return True
            except SystemExit as e:
                if e.code != 2:
                    raise
                return False

    return task


def run(dest):
    env = os.environ
    policy = config_gate(env)
    pub = GitHubAuthority(remote.PUBLIC, env["GATE_GITHUB_TOKEN"])
    priv = GitHubAuthority(remote.PRIVATE, env["GATE_STATE_TOKEN"])
    stamp = verify_authority(pub, priv, env)
    from gate_ops import apply_settings

    tip, _, _ = pub.sample()
    ledger, _ = read_json(pub, "/contents/budget.json?ref=" + tip)
    if not apply_settings(ledger, env, stamp):
        print("Paused or not due. Zero Worker requests.")
        return "", False
    cfg = vpngate.Config.load()
    scope = scope_for(cfg)
    marker, _ = read_json(pub, "/contents/state-pin.json?ref=gate-state-pin-v1")
    first = marker.get("status") == "uninitialized"
    require(not first or env.get("GATE_INIT_STATE") == "true", "explicit first-use approval required")
    require(not dest.exists(), "new staging destination required")
    public = remote.Remote(
        "https://github.com/" + remote.PUBLIC + ".git", token=env["GATE_GITHUB_TOKEN"], repository=remote.PUBLIC
    )
    private = remote.Remote(
        "https://github.com/" + remote.PRIVATE + ".git", token=env["GATE_STATE_TOKEN"], repository=remote.PRIVATE
    )

    pin, result = remote.transaction(
        private,
        public,
        pin_ref="refs/heads/gate-state-pin-v1",
        checkpoint_prefix="refs/heads/checkpoints/",
        anchor=env["GATE_PIN_ANCHOR"],
        scope=scope,
        policy=policy,
        as_of=stamp,
        task=business_task(pub, priv, env),
        initialize=first,
    )
    if result.publication is not None:
        validate_publication(result.publication)
        dest.mkdir(mode=0o700)
        for name, value in zip(output.NAMES, result.publication, strict=True):
            (dest / name).write_bytes(value)
        write_subscriptions(dest)
    else:
        print("::warning::No new publication. See the run summary for the veto reason.")
    return pin, result.publication is not None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    try:
        pin, publish = run(a.output.resolve())
    except Exception:
        print("Production gate refused or transaction failed. No new Pages artifact authorized.")
        return 2
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as f:
        print("pin=" + pin, file=f)
        print("publish=" + str(publish).lower(), file=f)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
