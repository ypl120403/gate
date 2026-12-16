import base64
import json
from datetime import datetime, timezone

import pytest

import gate_production as p

ANCHOR = "a" * 40
ENV = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_REPOSITORY": "ypl120403/gate",
    "GITHUB_REF": "refs/heads/main",
    "GATE_PRODUCTION_ENABLED": "true",
    "GATE_CLOUD_RULES_VERIFIED": "true",
    "GATE_WRITERS_ISOLATED": "true",
    "GATE_CLOUD_ANCHOR": ANCHOR,
    "GATE_PIN_ANCHOR": "b" * 40,
    "GATE_GITHUB_TOKEN": "synthetic",
    "GATE_STATE_TOKEN": "synthetic",
    "GATE_INIT_BUDGET": "false",
    "GATE_CLOUD_BUDGET": "true",
    "GATE_BUDGET_BACKEND": "git",
    "GATE_CLOUD_REPOSITORY": "ypl120403/gate",
    "GATE_DAILY_REQUEST_LIMIT": "1000",
    "GATE_EVIDENCE_POLICY": json.dumps(
        dict(window_seconds=100, freshness_seconds=90, separation_seconds=1, formal_epochs=2, preferred_epochs=3)
    ),
}


@pytest.mark.parametrize(
    "key,value",
    [
        ("GITHUB_REF", "refs/heads/validation/fixture"),
        ("GATE_PRODUCTION_ENABLED", "false"),
        ("GATE_WRITERS_ISOLATED", "false"),
        ("GATE_CLOUD_RULES_VERIFIED", "false"),
        ("GATE_INIT_BUDGET", "true"),
        ("GATE_DAILY_REQUEST_LIMIT", "1001"),
        ("GATE_CLOUD_BUDGET", "false"),
        ("GATE_STATE_TOKEN", ""),
        ("GATE_PIN_ANCHOR", "bad"),
    ],
)
def test_refuse_wrong_production_config(key, value):
    with pytest.raises(p.NotReady):
        p.config_gate(dict(ENV, **{key: value}))


class API:
    def __init__(self, mode="ready"):
        self.mode = mode

    def sample(self):
        return "c" * 40, 1000, 1

    def get(self, path):
        if path.startswith("/rules/"):
            data = [{"type": "deletion"}, {"type": "non_fast_forward"}] if self.mode != "rules" else []
        elif path == "/actions/workflows/check.yml":
            data = {"state": "active" if self.mode == "legacy" else "disabled_manually"}
        elif path.startswith("/actions/workflows/check.yml/runs?"):
            data = {"total_count": 1 if self.mode == "inflight" else 0}
        elif path == "":
            data = {"full_name": "ypl120403/gate-state", "private": self.mode != "public"}
        elif path.startswith("/contents/budget.json?ref="):
            ledger = {
                "version": 1,
                "last": 900,
                "cooldown": 999 if self.mode != "freeze" else 253402300799,
                "epoch": 0,
                "entries": {},
                "cloud_authority": {
                    "repo": "ypl120403/gate",
                    "anchor": ANCHOR if self.mode != "anchor" else "d" * 40,
                    "parent": "e" * 40,
                },
            }
            if self.mode == "reservation":
                ledger["entries"] = {"a": {"count": 1, "at": 900, "active": True, "purpose": "legacy"}}
            data = {"encoding": "base64", "content": base64.b64encode(json.dumps(ledger).encode()).decode()}
        else:
            raise AssertionError(path)
        return data, 1000, 1


@pytest.mark.parametrize("mode", ["rules", "legacy", "inflight", "public", "freeze", "anchor", "reservation"])
def test_authority_gate_blocks_unknown_or_unsafe(mode):
    with pytest.raises(p.NotReady):
        p.verify_authority(API(mode), API(mode), ENV)


def test_ready_fixture():
    assert p.config_gate(ENV).formal_epochs == 2
    assert p.verify_authority(API(), API(), ENV) == 1000


def test_publication_count_and_freshness():
    data = json.dumps({"generated_at": "2026-12-15 00:00:00 UTC", "stats": {"published": 1}}).encode()
    t = datetime(2026, 12, 15, tzinfo=timezone.utc)
    p.validate_publication((data, b"<html></html>", b"fixture\n"), t)
    with pytest.raises(p.NotReady):
        p.validate_publication((data, b"<html></html>", b"a\nb\n"), t)
    with pytest.raises(p.NotReady):
        p.validate_publication((data, b"<html></html>", b"a\n"), t.replace(hour=3))
