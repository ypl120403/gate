import json

import pytest

import vpngate as v
from gate_budget import empty
from gate_member_shadow import publication_members
from gate_ops import apply_settings, edit
from tests.helpers import FakeResponse
from tests.test_E2_observations import A, row
from tests.test_E2_observations import journal as journal_fixture
from tests.test_E2_publish_guard import P, record
from tests.test_integration import CHECK_OK, prepare_env
from tests.test_phase1_resource_guard import Scenario

journal = journal_fixture


def test_manual_settings_do_not_grant_credit():
    ledger = empty()
    ledger["entries"] = {"r": {"purpose": "detection", "at": 1000, "count": 40, "active": False}}
    before = json.dumps(ledger)
    edit(ledger, "pause", {})
    assert not apply_settings(ledger, {}, 1001, manual=True)
    values = dict(minutes=60, min_publish=3, max_publish=33, success_pct=15, fresh="true")
    edit(ledger, "configure", values)
    assert not apply_settings(ledger, {}, 5001)
    edit(ledger, "resume", {})
    env = {}
    assert not apply_settings(ledger, env, 1001)
    assert apply_settings(ledger, env, 4600) and env["MAX_PUBLISH_TOTAL"] == "33"
    assert env["GATE_FRESH_TIER"] == "true"
    for change in (dict(minutes=29), dict(min_publish=34), dict(success_pct=101)):
        with pytest.raises(ValueError):
            edit(ledger, "configure", values | change)
    ledger.pop("operator")
    assert json.dumps(ledger) == before


def test_first_success_opt_in_no_carry_after_failure(journal):
    r = row()
    record(journal, 1, 10, r)

    def pick(t, flag=True):
        return publication_members(
            journal, A, P, as_of=t, stamp=t, results=[r], previous=None, linked=True, allow_fresh=flag
        )[0]

    assert not pick(10, False)
    assert pick(10)[0]["pool_evidence_state"] == "candidate"
    record(journal, 2, 20, r | dict(success=False, failure_code="check_failed"))
    record(journal, 3, 30, r)
    assert not pick(30)


def test_live_pair_accounting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    public = tmp_path / "public"
    prepare_env(
        monkeypatch,
        "http://127.0.0.1:9999",
        public,
        GATE_INCREMENTAL="true",
        GATE_PAIRED_TRIAL="true",
        PROBE_443="false",
        CHECK_REQUEST_BUDGET="8",
    )
    nodes = [v.Node(f"a{i}.invalid", 443, "192.0.2.1", "Japan", "JP", i) for i in range(30)]
    monkeypatch.setattr(v, "collect_sstp_nodes", lambda *_: ([{}] * 30, nodes, "fixture"))
    session = Scenario(lambda *_: FakeResponse(CHECK_OK))
    monkeypatch.setattr(v, "make_session", lambda **_: session)
    v.main()
    s = json.loads((tmp_path / "trial-summary.json").read_bytes())
    assert s["baseline"]["planned"] == s["candidate"]["planned"] == 4
    assert s["union"]["planned"] == s["charged"] == s["send_attempts"] == session.calls == 4
    assert s["client_success_rate"] is None
