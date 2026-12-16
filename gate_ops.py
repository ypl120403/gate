"""Authenticated operations. Only the protected ledger persists non-secret settings."""

import json
import os

from gate_budget import CLOUD_MARGIN, WINDOW, GitStore, validate
from gate_budget_cloud import GitHubAuthority
from gate_budget_guard import configured_budget

FIELDS = {"minutes": (30, 120), "max_publish": (1, 1000), "min_publish": (1, 1000), "success_pct": (0, 100)}


def settings(value):
    if not isinstance(value, dict) or set(value) - {"paused", "fresh", *FIELDS}:
        raise ValueError("unexpected control field")
    for flag in ("paused", "fresh"):
        if flag in value and type(value[flag]) is not bool:
            raise ValueError("invalid flag")
    for key, (a, b) in FIELDS.items():
        if key in value and (type(value[key]) is not int or not a <= value[key] <= b):
            raise ValueError("invalid operational setting")
    if value.get("min_publish", 1) > value.get("max_publish", 1000):
        raise ValueError("incompatible limits")
    return value


def apply_settings(ledger, env, now, *, manual=None):
    opts = settings(ledger.get("operator", {}))
    if opts.get("paused"):
        return False
    for key, target in [
        ("max_publish", "MAX_PUBLISH_TOTAL"),
        ("min_publish", "GATE_MIN_PUBLISH_LINES"),
        ("minutes", "GATE_PACE_MINUTES"),
    ]:
        if key in opts:
            env[target] = str(opts[key])
    if "success_pct" in opts:
        env["MIN_SUCCESS_RATIO"] = str(opts["success_pct"] / 100)
    if "fresh" in opts:
        env["GATE_FRESH_TIER"] = str(opts["fresh"]).lower()
    minutes = int(env.get("GATE_PACE_MINUTES", "60"))
    if not 30 <= minutes <= 120:
        raise ValueError("invalid pacing")
    if manual is None:
        manual = env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
    return manual or not any(
        e.get("purpose") == "detection" and e["count"] and now - e["at"] < minutes * 60
        for e in ledger["entries"].values()
    )


def edit(ledger, command, values):
    old = settings(ledger.get("operator", {}))
    if command == "configure":
        new = settings(
            dict(old, **{k: int(values[k]) for k in FIELDS}, fresh={"true": True, "false": False}[values["fresh"]])
        )
    elif command in ("pause", "resume"):
        new = dict(old, paused=command == "pause")
    else:
        raise ValueError("unsupported command")
    ledger["operator"] = new
    return new


def main():
    import gate_remote_state as remote
    from gate_production import config_gate, read_json, require

    env = os.environ
    config_gate(env)
    require(
        env.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT") == "1",
        "manual first attempt required",
    )
    command = env["OPERATION"]
    api = GitHubAuthority(remote.PUBLIC, env["GATE_GITHUB_TOKEN"])
    tip, _, _ = api.sample()
    ledger, stamp = read_json(api, "/contents/budget.json?ref=" + tip)
    validate(ledger)
    if command == "status":
        reserved = sum(e["count"] for e in ledger["entries"].values() if stamp - e["at"] < WINDOW + CLOUD_MARGIN)
        info = {
            "settings": settings(ledger.get("operator", {})),
            "cooldown_until": ledger["cooldown"],
            "ledger_reserved": reserved,
            "budget_headroom": max(0, 1000 - reserved) if ledger["cooldown"] <= stamp else 0,
            "cloudflare_requests": None,
            "cpu_exceeded": None,
            "observed_at": stamp,
        }
    else:
        require(ledger.get("cloud_authority", {}).get("anchor") == env["GATE_CLOUD_ANCHOR"], "unmigrated")
        values = {key: env.get("SET_" + key.upper()) for key in [*FIELDS, "fresh"]}
        budget = configured_budget(GitStore(os.getcwd(), init=False), 1000, "public")
        info = budget.store.update(lambda s: edit(s, command, values))
    with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as f:
        print("## Gate / " + command + "\n\n    " + json.dumps(info, ensure_ascii=True), file=f)


if __name__ == "__main__":
    main()
