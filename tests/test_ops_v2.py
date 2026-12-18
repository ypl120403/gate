from pathlib import Path

import gate_production as p
from tests.test_round5_production import API, ENV


def test_manual_dispatch_is_explicit_and_secrets_separated():
    s = (Path(__file__).resolve().parents[1] / ".github/workflows/gate-production.yml").read_text(encoding="utf8")
    assert "default: status" in s
    assert "inputs.operation == 'check'" in s
    assert "inputs.config_only" not in s
    assert "run: python gate_ops.py" in s
    assert s.count("== 'edgetunnel' && secrets.EDGETUNNEL_PASSWORD") == 2
    assert s.count("== 'edgetunnel' && secrets.EDGETUNNEL_DOMAIN") == 2
    assert s.count("== 'legacy' && secrets.DOMAIN") == 2
    assert "GATE_REQUIRE_NATIVE_CONTROL: 'true'" in s
    assert "GATE_REQUIRE_ROUTE_EVIDENCE: 'true'" in s
    assert "CHECK_REQUEST_BUDGET: '40'" in s


def test_pause_prevents_even_manual_transaction(monkeypatch, tmp_path):
    stamp, ledger = p.verify_authority(API(), API(), ENV, include_ledger=True)
    ledger["operator"] = {"paused": True}
    monkeypatch.setattr(p, "verify_authority", lambda *a, **kw: (stamp, ledger))
    monkeypatch.setattr(p, "GitHubAuthority", lambda *a: API())
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    assert p.run(tmp_path / "unused") == ("", False)
    assert not (tmp_path / "unused").exists()
