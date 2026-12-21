import json
import pytest
import gate_live_pilot as p

def test_missing_token_refuses_before_any_network(monkeypatch):
    e={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':p.REPO,'GITHUB_REF':p.BRANCH,
       'DOMAIN':'configured','GATE_GITHUB_TOKEN':'x','GATE_STATE_TOKEN':'y','GATE_PILOT_XRAY':'/fixture'}
    monkeypatch.setattr(p,'profile',lambda *_:pytest.fail('network before credential check'))
    status={'attempts':0,'reserved':0}
    assert p.run(status,env=e)==2
    assert status['missing']==['GATE_CF_TAIL_TOKEN'] and status['attempts']==status['reserved']==0

def test_wrong_branch_refuses_before_any_network():
    with pytest.raises(ValueError):
        p.run({},env={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':p.REPO,'GITHUB_REF':'refs/heads/main'})


@pytest.mark.parametrize("mode,url,budget", [
    ("download", "https://cachefly.cachefly.net/50mb.test", None),
    ("download", "https://not-approved.invalid/", object()),
    ("exit", "https://not-approved.invalid/", None),
    ("browse", "https://cachefly.cachefly.net/50mb.test", object()),
])
def test_unsupported_direct_transfers_do_not_start_a_relay(monkeypatch, mode, url, budget):
    from tests.test_single_dial import config
    monkeypatch.setattr(p,"single_dial",lambda *a,**kw:pytest.fail("unapproved relay"))
    with pytest.raises(ValueError):
        p.probe_one(None, config(), "fixture", 1, url, engine="sing-box",
                    workload=mode, download_budget=budget)
