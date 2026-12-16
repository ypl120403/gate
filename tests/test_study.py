import json
from pathlib import Path
from unittest.mock import patch

import pytest

import gate_study as study
from gate_budget import Budget, LocalStore
from gate_production import NotReady
from tests.helpers import FakeResponse
from tests.test_E_checkpoint_bridge import repo
from tests.test_integration import CHECK_OK, prepare_env
from tests.test_phase1_resource_guard import Scenario
from tests.test_phase3_planner import pool


@pytest.mark.parametrize(
    "change",
    [
        {"GITHUB_REF": "refs/heads/main"},
        {"GATE_DAILY_REQUEST_LIMIT": "1001"},
        {"GITHUB_RUN_ATTEMPT": "2"},
        {"STUDY_STOP": "true"},
        {"GATE_INIT_BUDGET": "true"},
        {"GATE_CLOUD_ANCHOR": "0" * 40},
        {"GITHUB_EVENT_NAME": "schedule"},
        {"GITHUB_JOB": "debug"},
        {"GATE_PRODUCTION_ENABLED": "true"},
        {"GATE_PAIRED_TRIAL": "false"},
    ],
)
def test_study_scope(change):
    env = study.CHECKS | dict(GITHUB_RUN_ID="12345", GITHUB_JOB="prepare")
    with pytest.raises(NotReady):
        study.validate_env(env | change)


def test_study_pair_commits_isolated_pin_and_rechecks(tmp_path, monkeypatch):
    import os
    import time

    v = study.vpngate
    monkeypatch.chdir(tmp_path)
    prepare_env(monkeypatch, "http://127.0.0.1:8080", tmp_path / "public", PROBE_443="false")
    p, q = repo(tmp_path / "private.git", True), repo(tmp_path / "public.git", True)
    private, public = study.remote.Remote(p.path), study.remote.Remote(q.path)
    b = Budget(LocalStore(tmp_path / "test.db"))
    monkeypatch.setattr(v, "configured_budget", lambda *_: b)
    monkeypatch.setattr(
        study.remote,
        "Remote",
        lambda *args, repository, **kw: private if repository == study.remote.PRIVATE else public,
    )
    monkeypatch.setattr(study, "preflight", lambda *_: ({"entries": {}}, study.NOT_BEFORE + 1))
    monkeypatch.setattr(study.production, "verify_authority", lambda *_: int(time.time()))
    monkeypatch.setattr(study.production, "read_json", lambda *_: ({"status": "uninitialized"}, 0))
    monkeypatch.setattr(study, "check_ref", lambda *_: None)
    session = Scenario(lambda *_: FakeResponse(CHECK_OK))
    monkeypatch.setattr(v, "make_session", lambda **_: session)
    monkeypatch.setattr(v, "get_combined_edge_hosts", lambda *_: ["edge.invalid:443"])
    nodes = pool(100)
    monkeypatch.setattr(v, "collect_sstp_nodes", lambda *_: ([{}] * 100, nodes, "fixture"))
    env = study.CHECKS | dict(
        GITHUB_RUN_ID="12345",
        GITHUB_JOB="prepare",
        GITHUB_OUTPUT=str(tmp_path / "run-output"),
        GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"),
        GATE_GITHUB_TOKEN="fixture",
        GATE_STATE_TOKEN="fixture",
        GATE_FRESH_TIER="true",
        GATE_EVIDENCE_POLICY=json.dumps(
            dict(
                window_seconds=86400,
                freshness_seconds=21600,
                separation_seconds=1800,
                formal_epochs=2,
                preferred_epochs=3,
            )
        ),
    )
    with patch.dict(os.environ, env):
        study.run(os.environ)
        assert session.calls == 0
        os.environ.update(GITHUB_JOB="r000", STUDY_ANCHOR=Path("run-output").read_text().strip().split("=")[1])
        study.run(os.environ)
        assert 0 < session.calls <= 76 and q.tip(study.bridge.PIN_REF) == study.cs.ZERO
        r = json.loads(Path("trial-summary.json").read_bytes())
        assert r["run"] == "12345000" and r["charged"] == session.calls and r["test_lines"] > 0
        assert not r["published_to_pages"] and Path("study-output/groups/fresh.txt").is_file()
